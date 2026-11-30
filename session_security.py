# ==============================================================================
# Private Session Manager — Safe Session Revocation & MTProto Verification
# ==============================================================================
"""
Implements strict, verified revocation of OTHER Telegram sessions while
preserving the current executing session:
1. Confirms target account is authorized and NOT a bot session.
2. Fetches active authorizations BEFORE execution and confirms which
   authorization is marked `current=True`. If Telegram does not identify the
   current session safely, ABORTS without revoking anything.
3. Uses Telegram's official atomic `auth.ResetAuthorizations` when revoking all
   other sessions, or selective `account.ResetAuthorization(hash=...)` only for
   non-current, non-zero-hash, non-whitelisted authorizations.
4. Respects FloodWait / FreshResetAuthorisationForbidden without blind retries.
5. Re-fetches active authorizations AFTER execution to verify the current
   session remains authorized before reporting success.
"""

import asyncio
import logging
from typing import Any, Dict, List, Optional, Tuple

logger = logging.getLogger("newpvt.session_security")

MAX_SAFE_FLOODWAIT_SLEEP = 60


def _is_24h_rule_error(exc: Exception) -> bool:
    name = type(exc).__name__.upper()
    msg = str(exc).upper()
    return "FRESH_RESET_AUTHORISATION_FORBIDDEN" in msg or "FRESHRESETAUTHORISATIONFORBIDDEN" in name


def _extract_floodwait_seconds(exc: Exception) -> Optional[int]:
    name = type(exc).__name__.lower()
    if "floodwait" not in name and "flood" not in name:
        return None
    val = getattr(exc, "value", getattr(exc, "seconds", None))
    if isinstance(val, (int, float)) and val >= 0:
        return int(val)
    return None


async def _fetch_authorizations(client: Any, session_type: str, timeout: float = 15.0) -> List[Any]:
    if session_type == "pyrogram":
        from pyrogram.raw import functions

        res = await asyncio.wait_for(client.invoke(functions.account.GetAuthorizations()), timeout=timeout)
        return list(getattr(res, "authorizations", []) or [])
    if session_type == "telethon":
        from telethon.tl.functions.account import GetAuthorizationsRequest

        res = await asyncio.wait_for(client(GetAuthorizationsRequest()), timeout=timeout)
        return list(getattr(res, "authorizations", []) or [])
    raise ValueError(f"Unsupported session type: {session_type}")


async def _atomic_reset_others(client: Any, session_type: str, timeout: float = 15.0):
    if session_type == "pyrogram":
        from pyrogram.raw.functions.auth import ResetAuthorizations as PyroResetAuthorizations

        return await asyncio.wait_for(client.invoke(PyroResetAuthorizations()), timeout=timeout)
    if session_type == "telethon":
        from telethon.tl.functions.auth import ResetAuthorizationsRequest as TeleResetAuthorizationsRequest

        return await asyncio.wait_for(client(TeleResetAuthorizationsRequest()), timeout=timeout)
    raise ValueError(f"Unsupported session type: {session_type}")


async def _reset_single_auth(client: Any, session_type: str, auth_hash: int, timeout: float = 15.0):
    if auth_hash == 0:
        raise ValueError("Refusing to revoke authorization with hash == 0 (current session guard).")
    if session_type == "pyrogram":
        from pyrogram.raw import functions

        return await asyncio.wait_for(
            client.invoke(functions.account.ResetAuthorization(hash=int(auth_hash))),
            timeout=timeout,
        )
    if session_type == "telethon":
        from telethon.tl.functions.account import ResetAuthorizationRequest

        return await asyncio.wait_for(
            client(ResetAuthorizationRequest(hash=int(auth_hash))),
            timeout=timeout,
        )
    raise ValueError(f"Unsupported session type: {session_type}")


async def revoke_other_sessions_safely(
    client: Any,
    session_type: str,
    protected_devices: Optional[List[str]] = None,
    timeout: float = 15.0,
) -> Dict[str, Any]:
    """
    Safely revoke ONLY other sessions on `client`, preserving the current session
    and verifying post-execution state.

    Returns dict:
      {
        "ok": bool,
        "aborted": bool,
        "verified_current_preserved": bool,
        "reason": str,
        "phone": str,
        "name": str,
        "current_before": Any,
        "current_after": Any,
        "other_count_before": int,
        "other_count_after": int,
        "revoked_count": int,
        "protected_count": int,
        "failed_24h": bool,
        "per_item_statuses": list[(auth_obj, status_str)],
        "auths_before": list,
        "auths_after": list,
      }
    """
    protected_upper = [str(d).upper() for d in (protected_devices or []) if str(d).strip()]

    # 1. Confirm account authorization & non-bot identity
    if session_type == "telethon":
        if not await asyncio.wait_for(client.is_user_authorized(), timeout=timeout):
            return {
                "ok": False,
                "aborted": True,
                "verified_current_preserved": False,
                "reason": "Session is not authorized (inactive or revoked).",
                "failed_24h": False,
            }
    me = await asyncio.wait_for(client.get_me(), timeout=timeout)
    if getattr(me, "is_bot", False) or getattr(me, "bot", False):
        return {
            "ok": False,
            "aborted": True,
            "verified_current_preserved": False,
            "reason": "Bot sessions do not have user device authorizations.",
            "failed_24h": False,
        }
    phone = str(getattr(me, "phone_number", None) or getattr(me, "phone", None) or "Unknown").lstrip("+")
    name = f"{getattr(me, 'first_name', '') or ''} {getattr(me, 'last_name', '') or ''}".strip() or "Unknown"

    # 2. Fetch authorizations BEFORE execution & strictly verify current session identity
    try:
        auths_before = await _fetch_authorizations(client, session_type, timeout=timeout)
    except Exception as exc:
        return {
            "ok": False,
            "aborted": True,
            "verified_current_preserved": False,
            "phone": phone,
            "name": name,
            "reason": f"Aborted: could not fetch active authorizations before execution ({type(exc).__name__}).",
            "failed_24h": False,
        }

    current_before = [a for a in auths_before if getattr(a, "current", False) is True]
    if len(current_before) != 1:
        return {
            "ok": False,
            "aborted": True,
            "verified_current_preserved": False,
            "phone": phone,
            "name": name,
            "reason": (
                "Aborted: Telegram did not uniquely identify the current session "
                f"(found {len(current_before)} current entries). Refusing to risk self-revocation."
            ),
            "failed_24h": False,
            "auths_before": auths_before,
        }

    curr_auth = current_before[0]
    other_before = [
        a for a in auths_before
        if not getattr(a, "current", False) and getattr(a, "hash", 0) != 0
    ]

    if not other_before:
        return {
            "ok": True,
            "aborted": False,
            "verified_current_preserved": True,
            "phone": phone,
            "name": name,
            "reason": "No other active sessions found; current session remains authorized.",
            "current_before": curr_auth,
            "current_after": curr_auth,
            "other_count_before": 0,
            "other_count_after": 0,
            "revoked_count": 0,
            "protected_count": 0,
            "failed_24h": False,
            "per_item_statuses": [],
            "auths_before": auths_before,
            "auths_after": auths_before,
        }

    # Check if any devices match whitelist
    protected_items = []
    target_items = []
    for item in other_before:
        d_model = str(getattr(item, "device_model", "") or "Unknown Device")
        if protected_upper and any(p in d_model.upper() for p in protected_upper):
            protected_items.append(item)
        else:
            target_items.append(item)

    if not target_items:
        return {
            "ok": True,
            "aborted": False,
            "verified_current_preserved": True,
            "phone": phone,
            "name": name,
            "reason": "All other devices are protected/whitelisted.",
            "current_before": curr_auth,
            "current_after": curr_auth,
            "other_count_before": len(other_before),
            "other_count_after": len(other_before),
            "revoked_count": 0,
            "protected_count": len(protected_items),
            "failed_24h": False,
            "per_item_statuses": [(it, "protected") for it in protected_items],
            "auths_before": auths_before,
            "auths_after": auths_before,
        }

    # 3. Execute official MTProto revocation
    failed_24h = False
    error_reason = ""
    per_item_statuses: List[Tuple[Any, str]] = []
    revoked_count = 0

    if not protected_items:
        # Official atomic reset: revokes all OTHER authorizations on server, keeps current alive
        try:
            await _atomic_reset_others(client, session_type, timeout=timeout)
            revoked_count = len(target_items)
            per_item_statuses = [(it, "remove_success") for it in target_items]
        except Exception as exc:
            fw_secs = _extract_floodwait_seconds(exc)
            if fw_secs is not None:
                if fw_secs <= MAX_SAFE_FLOODWAIT_SLEEP:
                    await asyncio.sleep(fw_secs + 1)
                    try:
                        await _atomic_reset_others(client, session_type, timeout=timeout)
                        revoked_count = len(target_items)
                        per_item_statuses = [(it, "remove_success") for it in target_items]
                    except Exception as retry_exc:
                        if _is_24h_rule_error(retry_exc):
                            failed_24h = True
                            error_reason = "Telegram 24h Security Rule: Session was logged in less than 24h ago."
                        else:
                            error_reason = f"{type(retry_exc).__name__}: {retry_exc}"
                else:
                    error_reason = f"FloodWait of {fw_secs}s required by Telegram; aborted safely."
            elif _is_24h_rule_error(exc):
                failed_24h = True
                error_reason = "Telegram 24h Security Rule: Session was logged in less than 24h ago."
                per_item_statuses = [(it, "remove_failed_24h") for it in target_items]
            else:
                error_reason = f"{type(exc).__name__}: {exc}"
                per_item_statuses = [(it, "remove_failed") for it in target_items]
    else:
        # Selective revocation keeping whitelisted devices and NEVER touching current or hash == 0
        for item in other_before:
            d_model = str(getattr(item, "device_model", "") or "Unknown Device")
            if protected_upper and any(p in d_model.upper() for p in protected_upper):
                per_item_statuses.append((item, "protected"))
                continue
            item_hash = getattr(item, "hash", 0)
            if getattr(item, "current", False) or item_hash == 0:
                continue
            try:
                await _reset_single_auth(client, session_type, item_hash, timeout=timeout)
                revoked_count += 1
                per_item_statuses.append((item, "remove_success"))
            except Exception as exc:
                fw_secs = _extract_floodwait_seconds(exc)
                if fw_secs is not None and fw_secs <= MAX_SAFE_FLOODWAIT_SLEEP:
                    await asyncio.sleep(fw_secs + 1)
                    try:
                        await _reset_single_auth(client, session_type, item_hash, timeout=timeout)
                        revoked_count += 1
                        per_item_statuses.append((item, "remove_success"))
                        continue
                    except Exception as retry_exc:
                        exc = retry_exc
                if _is_24h_rule_error(exc):
                    failed_24h = True
                    per_item_statuses.append((item, "remove_failed_24h"))
                else:
                    per_item_statuses.append((item, "remove_failed"))

    # 4. Mandatory post-execution verification: re-fetch active authorizations and confirm current session survives
    auths_after: List[Any] = []
    current_after: List[Any] = []
    still_authorized = True
    try:
        if session_type == "telethon":
            still_authorized = await asyncio.wait_for(client.is_user_authorized(), timeout=timeout)
        auths_after = await _fetch_authorizations(client, session_type, timeout=timeout)
        current_after = [a for a in auths_after if getattr(a, "current", False) is True]
    except Exception as ver_exc:
        return {
            "ok": False,
            "aborted": False,
            "verified_current_preserved": False,
            "phone": phone,
            "name": name,
            "reason": f"Post-revocation verification failed ({type(ver_exc).__name__}: {ver_exc}).",
            "current_before": curr_auth,
            "current_after": None,
            "other_count_before": len(other_before),
            "other_count_after": -1,
            "revoked_count": revoked_count,
            "protected_count": len(protected_items),
            "failed_24h": failed_24h,
            "per_item_statuses": per_item_statuses,
            "auths_before": auths_before,
            "auths_after": [],
        }

    verified_current = bool(still_authorized and len(current_after) == 1)
    other_after = [
        a for a in auths_after
        if not getattr(a, "current", False) and getattr(a, "hash", 0) != 0
    ]

    if not verified_current:
        return {
            "ok": False,
            "aborted": False,
            "verified_current_preserved": False,
            "phone": phone,
            "name": name,
            "reason": "Verification failed: current session could not be confirmed active after revocation.",
            "current_before": curr_auth,
            "current_after": None,
            "other_count_before": len(other_before),
            "other_count_after": len(other_after),
            "revoked_count": revoked_count,
            "protected_count": len(protected_items),
            "failed_24h": failed_24h,
            "per_item_statuses": per_item_statuses,
            "auths_before": auths_before,
            "auths_after": auths_after,
        }

    if error_reason:
        return {
            "ok": False,
            "aborted": False,
            "verified_current_preserved": True,
            "phone": phone,
            "name": name,
            "reason": error_reason,
            "current_before": curr_auth,
            "current_after": current_after[0],
            "other_count_before": len(other_before),
            "other_count_after": len(other_after),
            "revoked_count": revoked_count,
            "protected_count": len(protected_items),
            "failed_24h": failed_24h,
            "per_item_statuses": per_item_statuses,
            "auths_before": auths_before,
            "auths_after": auths_after,
        }

    return {
        "ok": True,
        "aborted": False,
        "verified_current_preserved": True,
        "phone": phone,
        "name": name,
        "reason": "Verified: other session(s) revoked and current session remains authorized.",
        "current_before": curr_auth,
        "current_after": current_after[0],
        "other_count_before": len(other_before),
        "other_count_after": len(other_after),
        "revoked_count": max(revoked_count, len(other_before) - len(other_after)),
        "protected_count": len(protected_items),
        "failed_24h": failed_24h,
        "per_item_statuses": per_item_statuses,
        "auths_before": auths_before,
        "auths_after": auths_after,
    }
