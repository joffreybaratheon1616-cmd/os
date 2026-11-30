# ==============================================================================
# Private Session Manager — Admin Force Join System
# ==============================================================================
"""
Provides:
- MongoDB-persisted Force Join configuration (channels & groups)
- Destination parser & validator (@username, t.me link, invite link, -100 ID)
- Actual Telegram membership verification via app.get_chat_member()
- Translated Force Join prompt with Join Channel / Join Group / I Have Joined ✅
"""

import asyncio
import logging
import re
import time
from typing import Any, Dict, List, Optional, Tuple

from pyrogram.enums import ChatMemberStatus
from pyrogram.types import InlineKeyboardButton, InlineKeyboardMarkup

from db import db_manager
from i18n import t

logger = logging.getLogger("newpvt.force_join")

_JOINED_STATUSES = {
    ChatMemberStatus.MEMBER,
    ChatMemberStatus.ADMINISTRATOR,
    ChatMemberStatus.OWNER,
}

# Short-lived positive membership cache (avoid hammering get_chat_member on every message)
_MEMBERSHIP_CACHE: Dict[Tuple[int, int], float] = {}
_MEMBERSHIP_CACHE_TTL = 60.0
_MEMBERSHIP_CACHE_MAX = 10000


def invalidate_membership_cache(user_id: Optional[int] = None):
    if user_id is None:
        _MEMBERSHIP_CACHE.clear()
        return
    uid = int(user_id)
    for k in [k for k in _MEMBERSHIP_CACHE if k[0] == uid]:
        _MEMBERSHIP_CACHE.pop(k, None)


def parse_destination_input(raw_text: str) -> Tuple[Optional[Any], Optional[str], Optional[str]]:
    """
    Parse admin destination input into (chat_lookup_target, invite_link, error).
    Accepted formats:
      - @username
      - https://t.me/username or t.me/username
      - https://t.me/+invitehash or https://t.me/joinchat/invitehash
      - -1001234567890
      - -1001234567890|https://t.me/+invitehash
    """
    text = str(raw_text or "").strip()
    if not text:
        return None, None, "Empty destination input."

    if "|" in text:
        left, right = [p.strip() for p in text.split("|", 1)]
        if not left or not right:
            return None, None, "Invalid chat_id|invite_link format."
        target, _, err = parse_destination_input(left)
        if err:
            return None, None, err
        if not right.startswith(("http://", "https://", "t.me/")):
            return None, None, "Right side of '|' must be an invite URL."
        link = right if right.startswith("http") else f"https://{right}"
        return target, link, None

    # Numeric chat ID
    if re.fullmatch(r"-?\d{5,20}", text):
        return int(text), None, None

    # @username
    if re.fullmatch(r"@[A-Za-z0-9_]{4,64}", text):
        return text, f"https://t.me/{text[1:]}", None

    # t.me link
    m_invite = re.match(r"^(?:https?://)?(?:t\.me|telegram\.me)/(\+[A-Za-z0-9_-]+|joinchat/[A-Za-z0-9_-]+)/?$", text, re.IGNORECASE)
    if m_invite:
        full_url = f"https://t.me/{m_invite.group(1)}"
        return full_url, full_url, None

    m_pub = re.match(r"^(?:https?://)?(?:t\.me|telegram\.me)/([A-Za-z0-9_]{4,64})(?:/\d+)?/?$", text, re.IGNORECASE)
    if m_pub:
        uname = m_pub.group(1)
        if uname.lower() in ("c", "s", "addstickers", "addemoji", "share"):
            return None, None, "Unsupported Telegram link format."
        return f"@{uname}", f"https://t.me/{uname}", None

    # Bare username without @
    if re.fullmatch(r"[A-Za-z][A-Za-z0-9_]{3,63}", text):
        return f"@{text}", f"https://t.me/{text}", None

    return None, None, "Send a valid @username, t.me link, or -100... chat ID."


async def add_force_join_destination(
    bot_client: Any,
    dest_type: str,
    raw_text: str,
    admin_id: int,
) -> Tuple[bool, Optional[Dict[str, Any]], str]:
    """Validate a channel or group destination and persist it in MongoDB."""
    target, explicit_link, parse_err = parse_destination_input(raw_text)
    if parse_err:
        return False, None, parse_err

    try:
        chat = await bot_client.get_chat(target)
    except Exception as exc:
        return False, None, f"{type(exc).__name__}: {exc}"

    chat_type_str = str(getattr(chat, "type", "")).lower()
    if dest_type == "channel" and "channel" not in chat_type_str:
        return False, None, f"Destination is `{chat_type_str}`, expected a channel."
    if dest_type == "group" and not any(k in chat_type_str for k in ("group", "supergroup")):
        return False, None, f"Destination is `{chat_type_str}`, expected a group or supergroup."

    username = getattr(chat, "username", None)
    invite_link = explicit_link or getattr(chat, "invite_link", None) or (f"https://t.me/{username}" if username else "")
    if not invite_link:
        try:
            invite_link = await bot_client.export_chat_invite_link(chat.id)
        except Exception:
            invite_link = ""

    if not invite_link:
        return False, None, "Destination has no public @username or invite link. Pass `-100chatid|https://t.me/+invite` or make bot admin."

    entry = {
        "id": int(chat.id),
        "title": getattr(chat, "title", None) or (f"@{username}" if username else str(chat.id)),
        "username": username or "",
        "invite_link": invite_link,
        "type": dest_type,
        "added_by": int(admin_id),
        "added_at": int(time.time()),
    }

    cfg = await db_manager.get_force_join_config()
    bucket = "channels" if dest_type == "channel" else "groups"
    items = list(cfg.get(bucket, []))
    items = [it for it in items if int(it.get("id", 0)) != entry["id"]]
    items.append(entry)
    cfg[bucket] = items
    await db_manager.save_force_join_config(cfg)
    invalidate_membership_cache()
    await db_manager.add_audit_log(admin_id, f"force_join_add_{dest_type}", entry)
    return True, entry, ""


async def remove_force_join_destination(dest_type: str, chat_id: int, admin_id: int) -> bool:
    """Remove a channel or group from Force Join configuration."""
    cfg = await db_manager.get_force_join_config()
    bucket = "channels" if dest_type == "channel" else "groups"
    before = list(cfg.get(bucket, []))
    after = [it for it in before if int(it.get("id", 0)) != int(chat_id)]
    if len(after) == len(before):
        return False
    cfg[bucket] = after
    await db_manager.save_force_join_config(cfg)
    invalidate_membership_cache()
    await db_manager.add_audit_log(admin_id, f"force_join_remove_{dest_type}", {"chat_id": int(chat_id)})
    return True


async def set_force_join_enabled(enabled: bool, admin_id: int) -> Dict[str, Any]:
    cfg = await db_manager.get_force_join_config()
    cfg["enabled"] = bool(enabled)
    saved = await db_manager.save_force_join_config(cfg)
    invalidate_membership_cache()
    await db_manager.add_audit_log(admin_id, f"force_join_{'enabled' if enabled else 'disabled'}")
    return saved


async def check_user_membership(
    bot_client: Any,
    user_id: int,
    cfg: Optional[Dict[str, Any]] = None,
    force_refresh: bool = False,
) -> Tuple[bool, List[Dict[str, Any]]]:
    """
    Verify actual membership across all configured channels and groups using
    bounded concurrent checks and a short TTL cache for positive memberships.
    Returns (all_joined, missing_destinations).
    """
    config_data = cfg if cfg is not None else await db_manager.get_force_join_config()
    if not config_data.get("enabled"):
        return True, []

    destinations: List[Dict[str, Any]] = []
    for ch in config_data.get("channels", []):
        item = dict(ch)
        item["type"] = "channel"
        destinations.append(item)
    for gp in config_data.get("groups", []):
        item = dict(gp)
        item["type"] = "group"
        destinations.append(item)

    if not destinations:
        return True, []

    uid = int(user_id)
    now = time.monotonic()
    sem = asyncio.Semaphore(5)

    async def _check_one(dest: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        chat_id = dest.get("id")
        if chat_id is None:
            return None
        cid = int(chat_id)
        cache_key = (uid, cid)
        if not force_refresh:
            exp = _MEMBERSHIP_CACHE.get(cache_key)
            if exp and exp > now:
                return None
        try:
            async with sem:
                member = await asyncio.wait_for(bot_client.get_chat_member(cid, uid), timeout=8.0)
            status = getattr(member, "status", None)
            if status in _JOINED_STATUSES:
                if len(_MEMBERSHIP_CACHE) >= _MEMBERSHIP_CACHE_MAX:
                    _MEMBERSHIP_CACHE.clear()
                _MEMBERSHIP_CACHE[cache_key] = now + _MEMBERSHIP_CACHE_TTL
                return None
            _MEMBERSHIP_CACHE.pop(cache_key, None)
            return dest
        except Exception as exc:
            _MEMBERSHIP_CACHE.pop(cache_key, None)
            logger.debug(f"[ForceJoin] Membership check failed for user={uid} chat={cid}: {exc}")
            return dest

    results = await asyncio.gather(*(_check_one(d) for d in destinations))
    missing = [d for d in results if d is not None]
    return len(missing) == 0, missing


def build_force_join_prompt(missing_destinations: List[Dict[str, Any]], lang: str = "en") -> Tuple[str, InlineKeyboardMarkup]:
    """Build the 🚀 JOIN REQUIRED prompt and URL/verify keyboard."""
    rows: List[List[InlineKeyboardButton]] = []
    dest_lines: List[str] = []

    for dest in missing_destinations:
        dtype = dest.get("type", "channel")
        title = dest.get("title") or str(dest.get("id"))
        url = dest.get("invite_link") or (f"https://t.me/{dest['username']}" if dest.get("username") else "")
        icon = "📢" if dtype == "channel" else "👥"
        dest_lines.append(f" • {icon} **{title}**")
        if url:
            btn_label = t("fj_btn_join_channel", lang) if dtype == "channel" else t("fj_btn_join_group", lang)
            rows.append([InlineKeyboardButton(btn_label, url=url)])

    rows.append([InlineKeyboardButton(t("fj_btn_i_have_joined", lang), callback_data="fj|verify")])
    body = t("fj_required_title", lang)
    if dest_lines:
        body += "\n\n" + "\n".join(dest_lines)
    return body, InlineKeyboardMarkup(rows)


def build_admin_force_join_menu(cfg: Dict[str, Any], lang: str = "en") -> Tuple[str, InlineKeyboardMarkup]:
    enabled = bool(cfg.get("enabled", False))
    status_text = t("fj_status_enabled", lang) if enabled else t("fj_status_disabled", lang)
    channels = cfg.get("channels", [])
    groups = cfg.get("groups", [])

    text = t(
        "fj_menu_title",
        lang,
        status=status_text,
        channel_count=len(channels),
        group_count=len(groups),
    )
    keyboard = InlineKeyboardMarkup(
        [
            [
                InlineKeyboardButton(t("fj_btn_enable", lang), callback_data="fj|enable"),
                InlineKeyboardButton(t("fj_btn_disable", lang), callback_data="fj|disable"),
            ],
            [
                InlineKeyboardButton(t("fj_btn_add_channel", lang), callback_data="fj|add_channel"),
                InlineKeyboardButton(t("fj_btn_remove_channel", lang), callback_data="fj|remove_channel"),
            ],
            [
                InlineKeyboardButton(t("fj_btn_add_group", lang), callback_data="fj|add_group"),
                InlineKeyboardButton(t("fj_btn_remove_group", lang), callback_data="fj|remove_group"),
            ],
            [
                InlineKeyboardButton(t("fj_btn_view_config", lang), callback_data="fj|view"),
            ],
            [
                InlineKeyboardButton(t("btn_back", lang), callback_data="admin_back"),
            ],
        ]
    )
    return text, keyboard


def format_force_join_config_view(cfg: Dict[str, Any], lang: str = "en") -> str:
    enabled = bool(cfg.get("enabled", False))
    status_text = t("fj_status_enabled", lang) if enabled else t("fj_status_disabled", lang)
    lines = [
        f"📋 **Force Join Configuration**",
        "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━",
        f"Status: **{status_text}**\n",
        "📢 **Channels:**",
    ]
    channels = cfg.get("channels", [])
    if not channels:
        lines.append(f"  {t('fj_none_configured', lang)}")
    else:
        for i, ch in enumerate(channels, 1):
            lines.append(f"  {i}. `{ch.get('title')}` (`{ch.get('id')}`) — {ch.get('invite_link')}")

    lines.append("\n👥 **Groups:**")
    groups = cfg.get("groups", [])
    if not groups:
        lines.append(f"  {t('fj_none_configured', lang)}")
    else:
        for i, gp in enumerate(groups, 1):
            lines.append(f"  {i}. `{gp.get('title')}` (`{gp.get('id')}`) — {gp.get('invite_link')}")
    return "\n".join(lines)
