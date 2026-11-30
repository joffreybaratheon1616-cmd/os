# ==============================================================================
# Private Session Manager — Official Telegram 2FA Recovery & Reset Timer Manager
# ==============================================================================
"""
Implements:
1. Official Telegram 2FA recovery workflow:
   - Accounts with recovery email: RequestPasswordRecovery -> email code -> RecoverPassword
   - Accounts without recovery email: account.ResetPassword (official waiting period)
   - Never invents waiting periods or eligibility timestamps
   - Never bypasses Telegram security or stores recovery passwords/codes
2. Centralized 2FA Reset Timer Manager:
   - Accessible from Main Menu -> ⏱️ 2FA Timers and My Packs -> TwoFA -> 2FA Timers
   - Persists records in MongoDB (twofa_timers) across restarts
   - Duplicate protection per (user_id, zip_id, account_key)
   - Refresh Timers checks each tracked account independently
"""

import asyncio
import logging
import os
import re
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from pyrogram.types import InlineKeyboardButton, InlineKeyboardMarkup

from config import (
    CONNECT_TIMEOUT,
    INVALID_EXCEPTIONS,
    PACKS_DIR,
    SAFE_CONCURRENCY,
    safe_pyrogram_disconnect,
    safe_telethon_disconnect,
)
from db import db_manager, mask_email, mask_phone
from i18n import t

logger = logging.getLogger("newpvt.twofa")


def format_ts_utc(ts: Optional[int]) -> str:
    if not ts or ts <= 0:
        return "Unknown"
    return datetime.fromtimestamp(int(ts), tz=timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


def format_remaining_time(eligible_at: Optional[int], lang: str = "en", now_ts: Optional[int] = None) -> str:
    """Format remaining wait duration from confirmed Telegram timestamp."""
    if not eligible_at or eligible_at <= 0:
        return t("timer_remaining_unknown", lang)
    now = int(now_ts if now_ts is not None else time.time())
    diff = int(eligible_at) - now
    if diff <= 0:
        return t("timer_remaining_ready", lang)
    days, rem = divmod(diff, 86400)
    hours, rem = divmod(rem, 3600)
    minutes, seconds = divmod(rem, 60)
    parts = []
    if days:
        parts.append(f"{days}d")
    if hours:
        parts.append(f"{hours}h")
    if minutes:
        parts.append(f"{minutes}m")
    if not parts:
        parts.append(f"{seconds}s")
    return " ".join(parts)


def _extract_email_hint(pwd_info: Any) -> str:
    raw = (
        getattr(pwd_info, "email_unconfirmed_pattern", None)
        or getattr(pwd_info, "email_pattern", None)
        or ""
    )
    raw = str(raw).strip()
    if not raw:
        return ""
    if "*" in raw:
        return raw
    return mask_email(raw)


def _resolve_session_path(zip_id: int, session_filename: str) -> str:
    return os.path.join(PACKS_DIR, f"zip_{int(zip_id)}", "sessions", os.path.basename(session_filename))


async def inspect_twofa_recovery_status(session_path: str) -> Dict[str, Any]:
    """
    Connect to a session and inspect official Telegram account.GetPassword status.
    Returns dict with ok, phone, phone_masked, has_password, has_recovery, email_hint,
    pending_reset_date, error_kind, error.
    """
    from session_core import detect_session_type, extract_session_phone_and_id, make_pyro_client, make_tele_client, safe_sqlite_session

    if not os.path.isfile(session_path):
        return {"ok": False, "error_kind": "missing", "error": "Session file missing on disk"}

    ext_phone, _, _, _ = extract_session_phone_and_id(session_path)
    phone_str = ext_phone or os.path.splitext(os.path.basename(session_path))[0].lstrip("+")
    session_type = detect_session_type(session_path)
    session_name = os.path.basename(session_path).replace(".session", "")
    workdir = os.path.dirname(session_path)

    if session_type == "pyrogram":
        client = None
        try:
            from pyrogram.raw import functions
            from pyrogram.errors import FloodWait

            client = make_pyro_client(session_name, workdir=workdir)
            await asyncio.wait_for(client.connect(), timeout=CONNECT_TIMEOUT)
            me = await asyncio.wait_for(client.get_me(), timeout=15)
            if getattr(me, "is_bot", False) or getattr(me, "bot", False):
                return {"ok": False, "phone": phone_str, "phone_masked": mask_phone(phone_str), "error_kind": "bot", "error": "Bot session"}
            if getattr(me, "phone_number", None):
                phone_str = str(me.phone_number).lstrip("+")
            pwd = await asyncio.wait_for(client.invoke(functions.account.GetPassword()), timeout=15)
            pending_ts = getattr(pwd, "pending_reset_date", None)
            if isinstance(pending_ts, datetime):
                pending_ts = int(pending_ts.timestamp())
            return {
                "ok": True,
                "phone": phone_str,
                "phone_masked": mask_phone(phone_str),
                "has_password": bool(getattr(pwd, "has_password", False)),
                "has_recovery": bool(getattr(pwd, "has_recovery", False)),
                "email_hint": _extract_email_hint(pwd),
                "pending_reset_date": int(pending_ts) if pending_ts else None,
                "error_kind": None,
                "error": "",
            }
        except INVALID_EXCEPTIONS as exc:
            return {"ok": False, "phone": phone_str, "phone_masked": mask_phone(phone_str), "error_kind": "revoked", "error": type(exc).__name__}
        except FloodWait as fw:
            return {"ok": False, "phone": phone_str, "phone_masked": mask_phone(phone_str), "error_kind": "floodwait", "error": f"FloodWait {fw.value}s"}
        except (asyncio.TimeoutError, ConnectionError, OSError) as exc:
            return {"ok": False, "phone": phone_str, "phone_masked": mask_phone(phone_str), "error_kind": "network", "error": type(exc).__name__}
        except Exception as exc:
            err_l = str(exc).lower()
            if "auth_key" in err_l or "unregistered" in err_l or "revoked" in err_l or "deactivated" in err_l:
                return {"ok": False, "phone": phone_str, "phone_masked": mask_phone(phone_str), "error_kind": "revoked", "error": str(exc)}
            return {"ok": False, "phone": phone_str, "phone_masked": mask_phone(phone_str), "error_kind": "error", "error": f"{type(exc).__name__}: {exc}"}
        finally:
            await safe_pyrogram_disconnect(client)

    if session_type == "telethon":
        client = None
        try:
            from telethon.errors import FloodWaitError
            from telethon.tl.functions.account import GetPasswordRequest

            client = make_tele_client(safe_sqlite_session(session_path))
            await asyncio.wait_for(client.connect(), timeout=CONNECT_TIMEOUT)
            if not await asyncio.wait_for(client.is_user_authorized(), timeout=15):
                return {"ok": False, "phone": phone_str, "phone_masked": mask_phone(phone_str), "error_kind": "revoked", "error": "Unauthorized / Disconnected"}
            me = await asyncio.wait_for(client.get_me(), timeout=15)
            if getattr(me, "bot", False):
                return {"ok": False, "phone": phone_str, "phone_masked": mask_phone(phone_str), "error_kind": "bot", "error": "Bot session"}
            if getattr(me, "phone", None):
                phone_str = str(me.phone).lstrip("+")
            pwd = await asyncio.wait_for(client(GetPasswordRequest()), timeout=15)
            pending_ts = getattr(pwd, "pending_reset_date", None)
            if isinstance(pending_ts, datetime):
                pending_ts = int(pending_ts.timestamp())
            return {
                "ok": True,
                "phone": phone_str,
                "phone_masked": mask_phone(phone_str),
                "has_password": bool(getattr(pwd, "has_password", False)),
                "has_recovery": bool(getattr(pwd, "has_recovery", False)),
                "email_hint": _extract_email_hint(pwd),
                "pending_reset_date": int(pending_ts) if pending_ts else None,
                "error_kind": None,
                "error": "",
            }
        except INVALID_EXCEPTIONS as exc:
            return {"ok": False, "phone": phone_str, "phone_masked": mask_phone(phone_str), "error_kind": "revoked", "error": type(exc).__name__}
        except FloodWaitError as fw:
            return {"ok": False, "phone": phone_str, "phone_masked": mask_phone(phone_str), "error_kind": "floodwait", "error": f"FloodWait {fw.seconds}s"}
        except (asyncio.TimeoutError, ConnectionError, OSError) as exc:
            return {"ok": False, "phone": phone_str, "phone_masked": mask_phone(phone_str), "error_kind": "network", "error": type(exc).__name__}
        except Exception as exc:
            err_l = str(exc).lower()
            if "auth_key" in err_l or "unregistered" in err_l or "revoked" in err_l or "deactivated" in err_l:
                return {"ok": False, "phone": phone_str, "phone_masked": mask_phone(phone_str), "error_kind": "revoked", "error": str(exc)}
            return {"ok": False, "phone": phone_str, "phone_masked": mask_phone(phone_str), "error_kind": "error", "error": f"{type(exc).__name__}: {exc}"}
        finally:
            await safe_telethon_disconnect(client)

    return {"ok": False, "phone": phone_str, "phone_masked": mask_phone(phone_str), "error_kind": "unsupported", "error": "Unsupported session format"}


async def request_email_recovery_code(session_path: str) -> Dict[str, Any]:
    """Call Telegram's official auth.RequestPasswordRecovery."""
    from session_core import detect_session_type, make_pyro_client, make_tele_client, safe_sqlite_session

    session_type = detect_session_type(session_path)
    session_name = os.path.basename(session_path).replace(".session", "")
    workdir = os.path.dirname(session_path)

    if session_type == "pyrogram":
        client = None
        try:
            from pyrogram.raw import functions

            client = make_pyro_client(session_name, workdir=workdir)
            await asyncio.wait_for(client.connect(), timeout=CONNECT_TIMEOUT)
            res = await asyncio.wait_for(client.invoke(functions.auth.RequestPasswordRecovery()), timeout=15)
            return {"ok": True, "email_hint": _extract_email_hint(res), "error": ""}
        except Exception as exc:
            return {"ok": False, "email_hint": "", "error": f"{type(exc).__name__}: {exc}"}
        finally:
            await safe_pyrogram_disconnect(client)

    if session_type == "telethon":
        client = None
        try:
            from telethon.tl.functions.auth import RequestPasswordRecoveryRequest

            client = make_tele_client(safe_sqlite_session(session_path))
            await asyncio.wait_for(client.connect(), timeout=CONNECT_TIMEOUT)
            if not await asyncio.wait_for(client.is_user_authorized(), timeout=15):
                return {"ok": False, "email_hint": "", "error": "Session unauthorized"}
            res = await asyncio.wait_for(client(RequestPasswordRecoveryRequest()), timeout=15)
            return {"ok": True, "email_hint": _extract_email_hint(res), "error": ""}
        except Exception as exc:
            return {"ok": False, "email_hint": "", "error": f"{type(exc).__name__}: {exc}"}
        finally:
            await safe_telethon_disconnect(client)

    return {"ok": False, "email_hint": "", "error": "Unsupported session type"}


async def confirm_email_recovery_code(session_path: str, code: str) -> Dict[str, Any]:
    """Verify recovery email code via Telegram's official auth.RecoverPassword."""
    from session_core import detect_session_type, make_pyro_client, make_tele_client, safe_sqlite_session

    clean_code = re.sub(r"\s+", "", str(code or ""))
    if not clean_code or not re.fullmatch(r"\d{4,8}", clean_code):
        return {"ok": False, "error": "Invalid verification code format."}

    session_type = detect_session_type(session_path)
    session_name = os.path.basename(session_path).replace(".session", "")
    workdir = os.path.dirname(session_path)

    if session_type == "pyrogram":
        client = None
        try:
            from pyrogram.raw import functions

            client = make_pyro_client(session_name, workdir=workdir)
            await asyncio.wait_for(client.connect(), timeout=CONNECT_TIMEOUT)
            await asyncio.wait_for(client.invoke(functions.auth.RecoverPassword(code=clean_code)), timeout=15)
            return {"ok": True, "error": ""}
        except Exception as exc:
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
        finally:
            await safe_pyrogram_disconnect(client)

    if session_type == "telethon":
        client = None
        try:
            from telethon.tl.functions.auth import RecoverPasswordRequest

            client = make_tele_client(safe_sqlite_session(session_path))
            await asyncio.wait_for(client.connect(), timeout=CONNECT_TIMEOUT)
            if not await asyncio.wait_for(client.is_user_authorized(), timeout=15):
                return {"ok": False, "error": "Session unauthorized"}
            await asyncio.wait_for(client(RecoverPasswordRequest(code=clean_code)), timeout=15)
            return {"ok": True, "error": ""}
        except Exception as exc:
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
        finally:
            await safe_telethon_disconnect(client)

    return {"ok": False, "error": "Unsupported session type"}


def _interpret_reset_password_result(res: Any) -> Dict[str, Any]:
    """Interpret Telegram account.ResetPassword TL response without fabricating dates."""
    cls_name = type(res).__name__
    if "ResetPasswordOk" in cls_name:
        return {"ok": True, "status": "completed", "eligible_at": int(time.time()), "retry_at": None, "error": ""}
    if "ResetPasswordRequestedWait" in cls_name:
        until_dt = getattr(res, "until_date", None)
        until_ts = int(until_dt.timestamp()) if isinstance(until_dt, datetime) else (int(until_dt) if until_dt else None)
        return {"ok": True, "status": "pending", "eligible_at": until_ts, "retry_at": None, "error": ""}
    if "ResetPasswordFailedWait" in cls_name:
        retry_dt = getattr(res, "retry_date", None)
        retry_ts = int(retry_dt.timestamp()) if isinstance(retry_dt, datetime) else (int(retry_dt) if retry_dt else None)
        return {"ok": False, "status": "failed_wait", "eligible_at": None, "retry_at": retry_ts, "error": "Reset cooldown active"}
    return {"ok": False, "status": "unknown", "eligible_at": None, "retry_at": None, "error": f"Unexpected response: {cls_name}"}


async def request_official_password_reset(session_path: str) -> Dict[str, Any]:
    """Initiate Telegram's official account.ResetPassword workflow (no recovery email)."""
    from session_core import detect_session_type, make_pyro_client, make_tele_client, safe_sqlite_session

    session_type = detect_session_type(session_path)
    session_name = os.path.basename(session_path).replace(".session", "")
    workdir = os.path.dirname(session_path)

    if session_type == "pyrogram":
        client = None
        try:
            from pyrogram.raw import functions

            client = make_pyro_client(session_name, workdir=workdir)
            await asyncio.wait_for(client.connect(), timeout=CONNECT_TIMEOUT)
            res = await asyncio.wait_for(client.invoke(functions.account.ResetPassword()), timeout=15)
            return _interpret_reset_password_result(res)
        except Exception as exc:
            return {"ok": False, "status": "failed", "eligible_at": None, "retry_at": None, "error": f"{type(exc).__name__}: {exc}"}
        finally:
            await safe_pyrogram_disconnect(client)

    if session_type == "telethon":
        client = None
        try:
            from telethon.tl.functions.account import ResetPasswordRequest

            client = make_tele_client(safe_sqlite_session(session_path))
            await asyncio.wait_for(client.connect(), timeout=CONNECT_TIMEOUT)
            if not await asyncio.wait_for(client.is_user_authorized(), timeout=15):
                return {"ok": False, "status": "failed", "eligible_at": None, "retry_at": None, "error": "Session unauthorized"}
            res = await asyncio.wait_for(client(ResetPasswordRequest()), timeout=15)
            return _interpret_reset_password_result(res)
        except Exception as exc:
            return {"ok": False, "status": "failed", "eligible_at": None, "retry_at": None, "error": f"{type(exc).__name__}: {exc}"}
        finally:
            await safe_telethon_disconnect(client)

    return {"ok": False, "status": "failed", "eligible_at": None, "retry_at": None, "error": "Unsupported session type"}


async def record_confirmed_timer(
    user_id: int,
    zip_id: int,
    session_path: str,
    phone_masked: str,
    status: str,
    reset_requested_at: Optional[int],
    eligible_at: Optional[int],
    has_recovery_email: Optional[bool],
    email_hint: str = "",
    last_error: str = "",
) -> Dict[str, Any]:
    """Persist a Telegram-confirmed 2FA timer record in MongoDB with duplicate prevention."""
    fname = os.path.basename(session_path)
    return await db_manager.upsert_twofa_timer(
        {
            "user_id": int(user_id),
            "zip_id": int(zip_id),
            "account_key": fname,
            "session_filename": fname,
            "phone_masked": phone_masked,
            "status": status,
            "reset_requested_at": reset_requested_at,
            "eligible_at": eligible_at,
            "has_recovery_email": has_recovery_email,
            "email_hint": email_hint,
            "last_checked_at": int(time.time()),
            "last_error": last_error,
        }
    )


async def refresh_user_timers(user_id: int, inspect_fn=None) -> Dict[str, Any]:
    """
    Independently inspect each tracked 2FA timer account for `user_id` with bounded
    concurrency and produce a categorized report without ever silently deleting records.
    """
    inspector = inspect_fn or inspect_twofa_recovery_status
    timers = await db_manager.list_twofa_timers(user_id=int(user_id))
    report: Dict[str, List[Dict[str, Any]]] = {
        "pending": [],
        "eligible": [],
        "completed": [],
        "cancelled": [],
        "failed": [],
        "unknown": [],
    }
    now_ts = int(time.time())
    sem = asyncio.Semaphore(max(1, min(SAFE_CONCURRENCY, 2)))

    async def _check_timer(rec: Dict[str, Any]) -> Tuple[str, Dict[str, Any]]:
        timer_id = rec.get("timer_id") or db_manager.make_timer_id(
            rec["user_id"], rec["zip_id"], rec["account_key"]
        )
        prev_status = rec.get("status", "unknown")
        sess_path = _resolve_session_path(rec["zip_id"], rec.get("session_filename") or rec["account_key"])

        if not os.path.isfile(sess_path):
            updated = await db_manager.update_twofa_timer_by_id(
                timer_id,
                {
                    "status": "failed",
                    "last_checked_at": now_ts,
                    "last_error": "Session file missing or deleted",
                },
            )
            return "failed", (updated or rec)

        async with sem:
            try:
                info = await asyncio.wait_for(inspector(sess_path), timeout=max(CONNECT_TIMEOUT + 15, 35))
            except asyncio.TimeoutError:
                info = {"ok": False, "error_kind": "network", "error": "Inspection timed out"}
            except Exception as exc:
                info = {"ok": False, "error_kind": "network", "error": f"{type(exc).__name__}: {exc}"}

        if not info.get("ok"):
            err_kind = info.get("error_kind")
            err_msg = info.get("error", "Unable to check")
            if err_kind in ("revoked", "missing", "unsupported", "bot"):
                new_status = "failed"
            else:
                # FloodWait / transient network error -> never delete; report Unable to Check
                new_status = "unknown"
            updated = await db_manager.update_twofa_timer_by_id(
                timer_id,
                {
                    "status": new_status,
                    "last_checked_at": now_ts,
                    "last_error": err_msg,
                },
            )
            return new_status, (updated or rec)

        has_pwd = info.get("has_password")
        pending_ts = info.get("pending_reset_date")
        updates: Dict[str, Any] = {
            "last_checked_at": now_ts,
            "last_error": "",
            "has_recovery_email": info.get("has_recovery"),
            "email_hint": info.get("email_hint") or rec.get("email_hint", ""),
        }
        if info.get("phone_masked"):
            updates["phone_masked"] = info["phone_masked"]

        if not has_pwd:
            new_status = "completed"
        elif pending_ts:
            updates["eligible_at"] = int(pending_ts)
            new_status = "eligible" if now_ts >= int(pending_ts) else "pending"
        else:
            if prev_status in ("pending", "eligible"):
                new_status = "cancelled"
            elif prev_status == "completed":
                new_status = "completed"
            else:
                new_status = "unknown"

        updates["status"] = new_status
        updated = await db_manager.update_twofa_timer_by_id(timer_id, updates)
        return new_status, (updated or rec)

    if timers:
        checked = await asyncio.gather(*(_check_timer(r) for r in timers))
        for bucket, item in checked:
            report[bucket].append(item)

    return report


def _status_badge(status: str, lang: str) -> str:
    icons = {
        "pending": "⏳",
        "eligible": "🔓",
        "completed": "✅",
        "cancelled": "🚫",
        "failed": "❌",
        "unknown": "❓",
    }
    key = f"timer_state_{status}" if status in icons else "timer_state_unknown"
    return f"{icons.get(status, '❓')} {t(key, lang)}"


async def build_timer_manager_view(
    user_id: int,
    lang: str = "en",
    return_zip_id: Optional[int] = None,
    report: Optional[Dict[str, List[Dict[str, Any]]]] = None,
) -> Tuple[str, InlineKeyboardMarkup]:
    """Render the shared 2FA Reset Timer Manager screen and keyboard."""
    timers = await db_manager.list_twofa_timers(user_id=int(user_id))
    now_ts = int(time.time())

    lines = [
        t("timers_title", lang),
        "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━",
    ]

    if report is not None:
        lines.append(t("timers_report_title", lang))
        lines.append(
            f" ├ ⏳ {t('timer_state_pending', lang)}: `{len(report.get('pending', []))}`\n"
            f" ├ 🔓 {t('timer_state_eligible', lang)}: `{len(report.get('eligible', []))}`\n"
            f" ├ ✅ {t('timer_state_completed', lang)}: `{len(report.get('completed', []))}`\n"
            f" ├ 🚫 {t('timer_state_cancelled', lang)}: `{len(report.get('cancelled', []))}`\n"
            f" ├ ❌ {t('timer_state_failed', lang)}: `{len(report.get('failed', []))}`\n"
            f" └ ❓ {t('timer_state_unknown', lang)}: `{len(report.get('unknown', []))}`"
        )
        lines.append("")

    if not timers:
        lines.append(t("timers_empty", lang))
    else:
        for idx, rec in enumerate(timers[:15], start=1):
            st = rec.get("status", "unknown")
            # Auto-promote locally if confirmed eligible_at has arrived
            elig = rec.get("eligible_at")
            if st == "pending" and elig and now_ts >= int(elig):
                st = "eligible"
            badge = _status_badge(st, lang)
            phone_m = rec.get("phone_masked") or "Unknown"
            req_str = format_ts_utc(rec.get("reset_requested_at"))
            elig_str = format_ts_utc(elig) if elig else t("timer_remaining_unknown", lang)
            rem_str = (
                format_remaining_time(elig, lang=lang, now_ts=now_ts)
                if st in ("pending", "eligible")
                else ("—" if st in ("completed", "cancelled") else t("timer_remaining_unknown", lang))
            )
            err_line = f"\n   └ ⚠️ `{rec['last_error']}`" if rec.get("last_error") else ""
            lines.append(
                f"**{idx}.** `{phone_m}` · Pack `#{rec.get('zip_id')}`\n"
                f"   ├ {badge}\n"
                f"   ├ Req: `{req_str}`\n"
                f"   ├ Eligible: `{elig_str}` · Rem: `{rem_str}`"
                f"{err_line}"
            )
        if len(timers) > 15:
            lines.append(f"\n_...and {len(timers) - 15} more tracked account(s)._")

    back_cb = f"tfa|open|{return_zip_id}" if return_zip_id else "start_menu"
    refresh_cb = f"timers|refresh|{return_zip_id}" if return_zip_id else "timers|refresh"

    keyboard = InlineKeyboardMarkup(
        [
            [InlineKeyboardButton(t("timers_btn_create", lang), callback_data="timers|create")],
            [InlineKeyboardButton(t("timers_btn_mail", lang), callback_data="mail_settings_open")],
            [InlineKeyboardButton(t("timers_btn_packs", lang), callback_data="user_packs:0")],
            [InlineKeyboardButton(t("timers_btn_refresh", lang), callback_data=refresh_cb)],
            [InlineKeyboardButton(t("timers_btn_back", lang), callback_data=back_cb)],
        ]
    )
    return "\n".join(lines), keyboard
