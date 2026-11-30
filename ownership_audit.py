# ==============================================================================
# Private Session Manager — Owner-Only Channel & Group Audit
# ==============================================================================
"""
Strictly verifies Creator/Owner status on channels and groups for authorized
sessions:
  - Verified Owner/Creator -> Included
  - Administrator -> Excluded (counted in excluded_admins)
  - Ordinary Member -> Excluded (counted in excluded_members)
  - Unknown -> Excluded from verified results (never claim ownership)
  - Inaccessible -> Excluded from verified results

Creation date uses Telegram-exposed creation metadata (e.g., message #1
ChannelCreate / ChatCreate service action or verified entity creation date
when reliable); otherwise displays "Not Available".
"""

import asyncio
import logging
import os
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from pyrogram.enums import ChatMemberStatus, ChatType
from pyrogram.types import InlineKeyboardButton, InlineKeyboardMarkup

from config import (
    CONNECT_TIMEOUT,
    INVALID_EXCEPTIONS,
    SAFE_CONCURRENCY,
    safe_pyrogram_disconnect,
    safe_telethon_disconnect,
)
from db import db_manager, mask_phone
from i18n import t

logger = logging.getLogger("newpvt.ownership_audit")


def classify_destination(
    is_creator: Optional[bool] = None,
    is_admin: Optional[bool] = None,
    is_member: Optional[bool] = None,
    is_inaccessible: bool = False,
) -> str:
    """
    Strictly classify an account's role in a destination.
    Returns one of: 'owner', 'administrator', 'member', 'inaccessible', 'unknown'.
    """
    if is_inaccessible:
        return "inaccessible"
    if is_creator is True:
        return "owner"
    if is_admin is True:
        return "administrator"
    if is_member is True:
        return "member"
    return "unknown"


def _format_creation_date(dt_or_ts: Any, lang: str = "en") -> str:
    if not dt_or_ts:
        return t("own_not_available", lang)
    try:
        if isinstance(dt_or_ts, (int, float)):
            if dt_or_ts <= 0:
                return t("own_not_available", lang)
            dt = datetime.fromtimestamp(int(dt_or_ts), tz=timezone.utc)
        elif isinstance(dt_or_ts, datetime):
            dt = dt_or_ts if dt_or_ts.tzinfo else dt_or_ts.replace(tzinfo=timezone.utc)
        else:
            return t("own_not_available", lang)
        if dt.year < 2013:
            return t("own_not_available", lang)
        return dt.strftime("%Y-%m-%d %H:%M UTC")
    except Exception:
        return t("own_not_available", lang)


async def _telethon_creation_date(client: Any, entity: Any) -> Optional[datetime]:
    """Read creation date from service message #1 when exposed by Telegram, else entity.date for creator."""
    try:
        msg1 = await asyncio.wait_for(client.get_messages(entity, ids=1), timeout=6)
        if msg1 and getattr(msg1, "date", None):
            action = getattr(msg1, "action", None)
            if action and any(k in type(action).__name__ for k in ("ChannelCreate", "ChatCreate")):
                return msg1.date
    except Exception:
        pass
    # Only on verified creator objects does Telegram populate entity.date with creation timestamp
    if getattr(entity, "creator", False) is True and getattr(entity, "date", None):
        return entity.date
    return None


async def _pyro_creation_date(client: Any, chat_id: int) -> Optional[datetime]:
    """Read creation date from message #1 if Telegram exposes a creation service message."""
    try:
        msg1 = await asyncio.wait_for(client.get_messages(chat_id, 1), timeout=6)
        if msg1 and (getattr(msg1, "new_chat_title", None) or getattr(msg1, "channel_chat_created", None) or getattr(msg1, "group_chat_created", None)):
            return getattr(msg1, "date", None)
    except Exception:
        pass
    return None


async def audit_session_ownership(session_path: str, filter_type: str = "both") -> Dict[str, Any]:
    """
    Inspect all dialogs of a single session and return strictly verified owned
    channels/groups plus accurate exclusion counts.
    """
    from session_core import detect_session_type, extract_session_phone_and_id, make_pyro_client, make_tele_client, safe_sqlite_session

    if not os.path.isfile(session_path):
        return {"ok": False, "error": "Session file missing"}

    ext_phone, _, _, _ = extract_session_phone_and_id(session_path)
    phone_masked = mask_phone(ext_phone or os.path.splitext(os.path.basename(session_path))[0])
    session_type = detect_session_type(session_path)
    session_name = os.path.basename(session_path).replace(".session", "")
    workdir = os.path.dirname(session_path)

    owned_channels: List[Dict[str, Any]] = []
    owned_groups: List[Dict[str, Any]] = []
    excluded_admins = 0
    excluded_members = 0
    unknown_count = 0
    inaccessible_count = 0

    if session_type == "telethon":
        client = None
        try:
            from telethon.errors import FloodWaitError
            from telethon.tl.functions.channels import GetFullChannelRequest
            from telethon.tl.functions.messages import GetFullChatRequest
            from telethon.tl.types import Channel, ChannelForbidden, Chat, ChatForbidden

            client = make_tele_client(safe_sqlite_session(session_path))
            await asyncio.wait_for(client.connect(), timeout=CONNECT_TIMEOUT)
            if not await asyncio.wait_for(client.is_user_authorized(), timeout=15):
                return {"ok": False, "error": "Session unauthorized / revoked"}
            me = await asyncio.wait_for(client.get_me(), timeout=15)
            if getattr(me, "bot", False):
                return {"ok": False, "error": "Bot session skipped"}
            if getattr(me, "phone", None):
                phone_masked = mask_phone(me.phone)

            async for dialog in client.iter_dialogs():
                ent = getattr(dialog, "entity", None)
                if ent is None:
                    continue
                if isinstance(ent, (ChannelForbidden, ChatForbidden)):
                    inaccessible_count += 1
                    continue
                if not isinstance(ent, (Channel, Chat)):
                    continue

                is_channel = isinstance(ent, Channel) and bool(getattr(ent, "broadcast", False))
                is_group = isinstance(ent, Chat) or (isinstance(ent, Channel) and not bool(getattr(ent, "broadcast", False)))

                is_creator = getattr(ent, "creator", None)
                is_admin = bool(getattr(ent, "admin_rights", None)) or bool(getattr(ent, "admin", False))
                left = bool(getattr(ent, "left", False))

                role = classify_destination(
                    is_creator=True if is_creator is True else False,
                    is_admin=is_admin,
                    is_member=(not left and is_creator is False and not is_admin),
                    is_inaccessible=False,
                )
                if role == "administrator":
                    excluded_admins += 1
                    continue
                if role == "member":
                    excluded_members += 1
                    continue
                if role == "unknown":
                    unknown_count += 1
                    continue
                if role != "owner":
                    continue

                if filter_type == "channels" and not is_channel:
                    continue
                if filter_type == "groups" and not is_group:
                    continue

                member_count = getattr(ent, "participants_count", None)
                if member_count is None:
                    try:
                        if isinstance(ent, Channel):
                            full = await asyncio.wait_for(client(GetFullChannelRequest(ent)), timeout=8)
                            member_count = getattr(full.full_chat, "participants_count", None)
                        elif isinstance(ent, Chat):
                            full = await asyncio.wait_for(client(GetFullChatRequest(ent.id)), timeout=8)
                            member_count = getattr(full.full_chat, "participants_count", None)
                    except FloodWaitError as fw:
                        await asyncio.sleep(min(fw.seconds, 5))
                    except Exception:
                        pass

                username = getattr(ent, "username", None)
                if not username and getattr(ent, "usernames", None):
                    active_unames = [u.username for u in ent.usernames if getattr(u, "active", True)]
                    username = active_unames[0] if active_unames else None

                created_dt = await _telethon_creation_date(client, ent)
                full_id = int(f"-100{ent.id}") if isinstance(ent, Channel) else -int(ent.id)
                item = {
                    "id": full_id,
                    "name": getattr(ent, "title", "Unnamed"),
                    "username": f"@{username}" if username else None,
                    "is_public": bool(username),
                    "member_count": member_count,
                    "verified_owner": True,
                    "creation_date": int(created_dt.timestamp()) if isinstance(created_dt, datetime) else None,
                    "kind": "channel" if is_channel else "group",
                    "account_phone": phone_masked,
                }
                if is_channel:
                    owned_channels.append(item)
                else:
                    owned_groups.append(item)

            return {
                "ok": True,
                "owned_channels": owned_channels,
                "owned_groups": owned_groups,
                "excluded_admins": excluded_admins,
                "excluded_members": excluded_members,
                "unknown_count": unknown_count,
                "inaccessible_count": inaccessible_count,
            }
        except INVALID_EXCEPTIONS as exc:
            return {"ok": False, "error": f"Revoked/Invalid session: {type(exc).__name__}"}
        except Exception as exc:
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
        finally:
            await safe_telethon_disconnect(client)

    if session_type == "pyrogram":
        client = None
        try:
            from pyrogram.errors import FloodWait

            client = make_pyro_client(session_name, workdir=workdir)
            await asyncio.wait_for(client.connect(), timeout=CONNECT_TIMEOUT)
            me = await asyncio.wait_for(client.get_me(), timeout=15)
            if getattr(me, "is_bot", False) or getattr(me, "bot", False):
                return {"ok": False, "error": "Bot session skipped"}
            if getattr(me, "phone_number", None):
                phone_masked = mask_phone(me.phone_number)

            async for dialog in client.get_dialogs():
                chat = getattr(dialog, "chat", None)
                if not chat:
                    continue
                ctype = getattr(chat, "type", None)
                if ctype not in (ChatType.CHANNEL, ChatType.GROUP, ChatType.SUPERGROUP):
                    continue
                is_channel = ctype == ChatType.CHANNEL

                # Strictly verify membership status via Telegram without unnecessary RPCs when chat flags are conclusive
                is_creator_flag = getattr(chat, "is_creator", None)
                has_admin_rights = bool(getattr(chat, "admin_rights", None) or getattr(chat, "is_admin", False))
                role = "unknown"
                if is_creator_flag is True:
                    role = "owner"
                elif is_creator_flag is False and has_admin_rights:
                    role = "administrator"
                else:
                    try:
                        member = await asyncio.wait_for(client.get_chat_member(chat.id, "me"), timeout=8)
                        st = getattr(member, "status", None)
                        role = classify_destination(
                            is_creator=(st == ChatMemberStatus.OWNER),
                            is_admin=(st == ChatMemberStatus.ADMINISTRATOR),
                            is_member=(st in (ChatMemberStatus.MEMBER, ChatMemberStatus.RESTRICTED)),
                            is_inaccessible=(st in (ChatMemberStatus.LEFT, ChatMemberStatus.BANNED)),
                        )
                    except FloodWait as fw:
                        if getattr(fw, "value", 0) <= 30:
                            await asyncio.sleep(fw.value + 1)
                        role = "unknown"
                    except Exception:
                        role = "inaccessible"

                if role == "administrator":
                    excluded_admins += 1
                    continue
                if role == "member":
                    excluded_members += 1
                    continue
                if role == "inaccessible":
                    inaccessible_count += 1
                    continue
                if role != "owner":
                    unknown_count += 1
                    continue

                if filter_type == "channels" and not is_channel:
                    continue
                if filter_type == "groups" and is_channel:
                    continue

                username = getattr(chat, "username", None)
                created_dt = await _pyro_creation_date(client, chat.id)
                item = {
                    "id": int(chat.id),
                    "name": getattr(chat, "title", "Unnamed"),
                    "username": f"@{username}" if username else None,
                    "is_public": bool(username),
                    "member_count": getattr(chat, "members_count", None),
                    "verified_owner": True,
                    "creation_date": int(created_dt.timestamp()) if isinstance(created_dt, datetime) else None,
                    "kind": "channel" if is_channel else "group",
                    "account_phone": phone_masked,
                }
                if is_channel:
                    owned_channels.append(item)
                else:
                    owned_groups.append(item)

            return {
                "ok": True,
                "owned_channels": owned_channels,
                "owned_groups": owned_groups,
                "excluded_admins": excluded_admins,
                "excluded_members": excluded_members,
                "unknown_count": unknown_count,
                "inaccessible_count": inaccessible_count,
            }
        except INVALID_EXCEPTIONS as exc:
            return {"ok": False, "error": f"Revoked/Invalid session: {type(exc).__name__}"}
        except Exception as exc:
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
        finally:
            await safe_pyrogram_disconnect(client)

    return {"ok": False, "error": "Unsupported session format"}


async def run_pack_ownership_audit(
    zip_id: int,
    user_id: int,
    filter_type: str = "both",
    session_auditor=None,
) -> Dict[str, Any]:
    """Run owner-only audit across all sessions in a pack and store report in MongoDB."""
    from session_core import get_session_files

    auditor = session_auditor or audit_session_ownership
    files = get_session_files(zip_id)
    if not files:
        return {"ok": False, "error": "No sessions found"}

    all_channels: Dict[int, Dict[str, Any]] = {}
    all_groups: Dict[int, Dict[str, Any]] = {}
    excluded_admins = 0
    excluded_members = 0
    unknown_count = 0
    inaccessible_count = 0
    session_errors: List[str] = []

    sem = asyncio.Semaphore(max(1, min(SAFE_CONCURRENCY, 2)))

    async def _audit_one(fpath: str):
        async with sem:
            try:
                res = await asyncio.wait_for(auditor(fpath, filter_type=filter_type), timeout=60)
                return fpath, res
            except asyncio.TimeoutError:
                return fpath, {"ok": False, "error": "Audit timed out"}
            except Exception as exc:
                return fpath, {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    audit_results = await asyncio.gather(*(_audit_one(fp) for fp in files))
    for fpath, res in audit_results:
        if not res.get("ok"):
            session_errors.append(f"{os.path.basename(fpath)}: {res.get('error')}")
            inaccessible_count += 1
            continue
        for ch in res.get("owned_channels", []):
            all_channels[int(ch["id"])] = ch
        for gp in res.get("owned_groups", []):
            all_groups[int(gp["id"])] = gp
        excluded_admins += int(res.get("excluded_admins", 0))
        excluded_members += int(res.get("excluded_members", 0))
        unknown_count += int(res.get("unknown_count", 0))
        inaccessible_count += int(res.get("inaccessible_count", 0))

    items: List[Dict[str, Any]] = []
    if filter_type in ("channels", "both"):
        items.extend(sorted(all_channels.values(), key=lambda x: str(x.get("name", "")).lower()))
    if filter_type in ("groups", "both"):
        items.extend(sorted(all_groups.values(), key=lambda x: str(x.get("name", "")).lower()))

    audit_id = f"own_{int(zip_id)}_{int(time.time() * 1000)}"
    record = {
        "audit_id": audit_id,
        "user_id": int(user_id),
        "zip_id": int(zip_id),
        "filter_type": filter_type,
        "verified_owned_channels": len(all_channels),
        "verified_owned_groups": len(all_groups),
        "excluded_admins": excluded_admins,
        "excluded_members": excluded_members,
        "unknown_count": unknown_count,
        "inaccessible_count": inaccessible_count,
        "items": items,
        "session_errors": session_errors,
        "created_at": int(time.time()),
    }
    await db_manager.save_ownership_audit(record)
    record["ok"] = True
    return record


def render_ownership_audit_page(
    record: Dict[str, Any],
    page: int = 0,
    per_page: int = 5,
    lang: str = "en",
) -> Tuple[str, InlineKeyboardMarkup]:
    """Format paginated owner-only audit report."""
    items = record.get("items", [])
    total = len(items)
    total_pages = max(1, (total + per_page - 1) // per_page)
    page = max(0, min(page, total_pages - 1))
    chunk = items[page * per_page : (page + 1) * per_page]

    lines = [
        t("own_report_header", lang),
        f"Verified Owned Channels: {record.get('verified_owned_channels', 0)}",
        f"Verified Owned Groups: {record.get('verified_owned_groups', 0)}",
        f"Administrator Destinations: {record.get('excluded_admins', 0)} (Excluded)",
        f"Member Destinations: {record.get('excluded_members', 0)} (Excluded)",
    ]
    if record.get("unknown_count") or record.get("inaccessible_count"):
        lines.append(
            f"Unknown/Inaccessible: {record.get('unknown_count', 0) + record.get('inaccessible_count', 0)} (Excluded)"
        )

    lines.append("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━")
    if not chunk:
        lines.append("_No verified owner/creator destinations found._")
    else:
        lines.append(f"📄 Page `{page + 1}/{total_pages}` (`{total}` verified owned):\n")
        for idx, it in enumerate(chunk, start=page * per_page + 1):
            kind_icon = "📢" if it.get("kind") == "channel" else "👥"
            vis = t("own_public", lang) if it.get("is_public") else t("own_private", lang)
            uname = it.get("username") or "—"
            members = it.get("member_count")
            members_str = f"{members:,}" if isinstance(members, int) else t("own_not_available", lang)
            cdate = _format_creation_date(it.get("creation_date"), lang=lang)
            lines.append(
                f"**{idx}.** {kind_icon} **{it.get('name')}**\n"
                f" ├ ID: `{it.get('id')}` · Status: `{vis}`\n"
                f" ├ Username: `{uname}` · Members: `{members_str}`\n"
                f" ├ Ownership: `Verified Owner/Creator`\n"
                f" └ Created: `{cdate}`"
            )

    zip_id = record.get("zip_id")
    audit_id = record.get("audit_id")
    nav_row: List[InlineKeyboardButton] = []
    if page > 0:
        nav_row.append(InlineKeyboardButton("◀️ Prev", callback_data=f"own|page|{zip_id}|{audit_id}|{page - 1}"))
    if page < total_pages - 1:
        nav_row.append(InlineKeyboardButton("Next ▶️", callback_data=f"own|page|{zip_id}|{audit_id}|{page + 1}"))

    kb_rows: List[List[InlineKeyboardButton]] = []
    if nav_row:
        kb_rows.append(nav_row)
    kb_rows.append([InlineKeyboardButton(t("btn_back", lang), callback_data=f"own|menu|{zip_id}")])
    return "\n".join(lines), InlineKeyboardMarkup(kb_rows)


def build_ownership_menu(zip_id: int, lang: str = "en") -> Tuple[str, InlineKeyboardMarkup]:
    text = t("own_menu_title", lang, zip_id=zip_id)
    keyboard = InlineKeyboardMarkup(
        [
            [InlineKeyboardButton(t("own_btn_channels", lang), callback_data=f"own|channels|{zip_id}")],
            [InlineKeyboardButton(t("own_btn_groups", lang), callback_data=f"own|groups|{zip_id}")],
            [InlineKeyboardButton(t("own_btn_both", lang), callback_data=f"own|both|{zip_id}")],
            [InlineKeyboardButton(t("btn_back", lang), callback_data=f"zip|open|{zip_id}")],
        ]
    )
    return text, keyboard
