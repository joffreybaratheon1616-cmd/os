# ==============================================================================
# Private Session Manager — Centralized Asynchronous MongoDB Layer
# ==============================================================================
"""
Provides asynchronous MongoDB persistence with:
- Connection initialization & graceful shutdown
- Health checks & automatic reconnection with exponential backoff
- Index creation & duplicate protection
- Safe CRUD operations across all collections:
    users, packs, accounts, twofa_timers, mail_settings,
    force_join, audit_logs, ownership_audits, app_state
- Backward-compatible metadata snapshot sync for registry.json callers
- Pure-Python in-memory fallback when MONGODB_URI is not configured (e.g., tests)
"""

import asyncio
import copy
import logging
import os
import threading
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

try:
    from motor.motor_asyncio import AsyncIOMotorClient
    from pymongo import ASCENDING, DESCENDING, UpdateOne
    from pymongo.errors import (
        AutoReconnect,
        ConnectionFailure,
        DuplicateKeyError,
        NetworkTimeout,
        ServerSelectionTimeoutError,
    )
    MOTOR_AVAILABLE = True
except ImportError:
    AsyncIOMotorClient = None
    ASCENDING = 1
    DESCENDING = -1
    UpdateOne = None
    AutoReconnect = ConnectionFailure = NetworkTimeout = ServerSelectionTimeoutError = OSError
    DuplicateKeyError = ValueError
    MOTOR_AVAILABLE = False

logger = logging.getLogger("newpvt.db")

COLLECTIONS = (
    "users",
    "packs",
    "accounts",
    "twofa_timers",
    "mail_settings",
    "force_join",
    "audit_logs",
    "ownership_audits",
    "app_state",
)


def _utc_now_ts() -> int:
    return int(time.time())


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def mask_phone(phone: Optional[str]) -> str:
    """Mask a phone number while keeping country prefix and last 4 digits visible."""
    raw = str(phone or "").strip()
    if not raw:
        return "Unknown"
    has_plus = raw.startswith("+")
    digits = "".join(ch for ch in raw if ch.isdigit())
    if len(digits) <= 4:
        return ("+" if has_plus else "") + "*" * len(digits)
    if len(digits) <= 6:
        masked = digits[:1] + "*" * (len(digits) - 3) + digits[-2:]
    else:
        masked = digits[:2] + "*" * (len(digits) - 6) + digits[-4:]
    return ("+" if has_plus else "") + masked


def mask_email(email: Optional[str]) -> str:
    """Mask an email address without ever exposing the full local part or domain."""
    raw = str(email or "").strip()
    if not raw or "@" not in raw:
        return ""
    local, domain = raw.split("@", 1)
    if len(local) <= 2:
        m_local = local[0] + "*" * max(1, len(local) - 1)
    else:
        m_local = local[0] + "*" * min(5, len(local) - 2) + local[-1]
    if "." in domain:
        d_name, d_tld = domain.rsplit(".", 1)
        m_domain = (d_name[0] + "***" if d_name else "***") + "." + d_tld
    else:
        m_domain = domain[0] + "***" if domain else "***"
    return f"{m_local}@{m_domain}"


class _InMemoryStore:
    """Thread-safe fallback store when MongoDB is not configured or during unit tests."""

    def __init__(self):
        self._lock = threading.RLock()
        self.collections: Dict[str, Dict[Any, Dict[str, Any]]] = {c: {} for c in COLLECTIONS}
        self.indexes_created = False

    def reset(self):
        with self._lock:
            self.collections = {c: {} for c in COLLECTIONS}
            self.indexes_created = False


class MongoDatabase:
    """Centralized asynchronous MongoDB database manager."""

    def __init__(self):
        self.uri: str = (os.getenv("MONGODB_URI") or "").strip()
        self.database_name: str = (os.getenv("MONGODB_DATABASE") or "newpvt").strip() or "newpvt"
        self.client: Optional[Any] = None
        self.db: Optional[Any] = None
        self._connected: bool = False
        self._connect_lock: Optional[asyncio.Lock] = None
        self._pending_sync_tasks: set = set()
        self._fallback = _InMemoryStore()
        self._lang_cache: Dict[str, str] = {}
        self._force_join_cache: Optional[Dict[str, Any]] = None
        self._snapshot_cache: Optional[Dict[str, Any]] = None
        self._snapshot_lock = threading.RLock()

    def _get_async_lock(self) -> asyncio.Lock:
        if self._connect_lock is None:
            self._connect_lock = asyncio.Lock()
        return self._connect_lock

    @property
    def is_mongo_configured(self) -> bool:
        self.uri = (os.getenv("MONGODB_URI") or self.uri or "").strip()
        self.database_name = (os.getenv("MONGODB_DATABASE") or self.database_name or "newpvt").strip() or "newpvt"
        return bool(self.uri and MOTOR_AVAILABLE)

    @property
    def is_connected(self) -> bool:
        return bool(self._connected and self.db is not None)

    async def init(self, uri: Optional[str] = None, database_name: Optional[str] = None) -> bool:
        """Initialize MongoDB connection, verify health, and create indexes."""
        if uri is not None:
            self.uri = uri.strip()
        else:
            self.uri = (os.getenv("MONGODB_URI") or self.uri or "").strip()

        if database_name is not None:
            self.database_name = database_name.strip() or "newpvt"
        else:
            self.database_name = (os.getenv("MONGODB_DATABASE") or self.database_name or "newpvt").strip() or "newpvt"

        if not self.uri:
            logger.info("[DB] MONGODB_URI not set; running with registry.json / in-memory persistence.")
            self._connected = False
            return False

        if not MOTOR_AVAILABLE:
            logger.warning("[DB] motor/pymongo is not installed; falling back to local persistence.")
            self._connected = False
            return False

        lock = self._get_async_lock()
        async with lock:
            delay = 1.0
            last_err = None
            for attempt in range(1, 4):
                try:
                    self.client = AsyncIOMotorClient(
                        self.uri,
                        serverSelectionTimeoutMS=5000,
                        connectTimeoutMS=5000,
                        socketTimeoutMS=15000,
                        retryWrites=True,
                        maxPoolSize=50,
                    )
                    self.db = self.client[self.database_name]
                    await asyncio.wait_for(self.client.admin.command("ping"), timeout=5.0)
                    self._connected = True
                    await self.ensure_indexes()
                    await self._warm_caches()
                    logger.info(f"[DB] Connected to MongoDB database '{self.database_name}'.")
                    return True
                except Exception as exc:
                    last_err = exc
                    self._connected = False
                    logger.warning(f"[DB] MongoDB connect attempt {attempt}/3 failed: {exc}")
                    if self.client is not None:
                        try:
                            self.client.close()
                        except Exception:
                            pass
                        self.client = None
                        self.db = None
                    if attempt < 3:
                        await asyncio.sleep(delay)
                        delay *= 2
            logger.error(f"[DB] Could not initialize MongoDB after 3 attempts: {last_err}")
            return False

    async def close(self):
        """Gracefully wait for pending sync tasks and close MongoDB connection."""
        if self._pending_sync_tasks:
            try:
                await asyncio.wait_for(
                    asyncio.gather(*list(self._pending_sync_tasks), return_exceptions=True),
                    timeout=5.0,
                )
            except Exception:
                pass
        if self.client is not None:
            try:
                self.client.close()
            except Exception as exc:
                logger.warning(f"[DB] Error closing MongoDB client: {exc}")
        self.client = None
        self.db = None
        self._connected = False
        logger.info("[DB] MongoDB connection closed.")

    async def health_check(self) -> bool:
        """Check MongoDB health and attempt reconnection if disconnected."""
        if not self.is_mongo_configured:
            return False
        if self.client is None or not self._connected:
            return await self.init()
        try:
            await asyncio.wait_for(self.client.admin.command("ping"), timeout=4.0)
            return True
        except Exception as exc:
            logger.warning(f"[DB] Health check failed ({exc}); attempting reconnect...")
            self._connected = False
            return await self.init()

    async def _with_reconnect(self, coro_factory):
        """Execute a MongoDB coroutine with transparent reconnection retry."""
        if not self.is_connected:
            if self.is_mongo_configured:
                await self.init()
        if not self.is_connected:
            return None
        try:
            return await coro_factory()
        except (AutoReconnect, ConnectionFailure, NetworkTimeout, ServerSelectionTimeoutError, OSError) as exc:
            logger.warning(f"[DB] Transient connection error ({exc}); reconnecting and retrying...")
            self._connected = False
            ok = await self.init()
            if not ok:
                raise
            return await coro_factory()

    async def ensure_indexes(self):
        """Create indexes and duplicate-protection constraints across collections."""
        if not self.is_connected:
            self._fallback.indexes_created = True
            return
        db = self.db
        await db["users"].create_index([("user_id", ASCENDING)], unique=True, name="uniq_user_id")
        await db["users"].create_index([("username", ASCENDING)], name="idx_username")
        await db["packs"].create_index([("zip_id", ASCENDING)], unique=True, name="uniq_zip_id")
        await db["packs"].create_index([("owner_id", ASCENDING)], name="idx_pack_owner")
        await db["packs"].create_index([("file_hash", ASCENDING), ("owner_id", ASCENDING)], name="idx_pack_hash_owner")
        await db["accounts"].create_index(
            [("zip_id", ASCENDING), ("filename", ASCENDING)],
            unique=True,
            name="uniq_pack_account_file",
        )
        await db["twofa_timers"].create_index(
            [("user_id", ASCENDING), ("zip_id", ASCENDING), ("account_key", ASCENDING)],
            unique=True,
            name="uniq_user_pack_account_timer",
        )
        await db["twofa_timers"].create_index([("user_id", ASCENDING), ("status", ASCENDING)], name="idx_timer_user_status")
        await db["mail_settings"].create_index([("user_id", ASCENDING)], unique=True, name="uniq_mail_user")
        await db["audit_logs"].create_index([("created_at", DESCENDING)], name="idx_audit_created")
        await db["ownership_audits"].create_index(
            [("user_id", ASCENDING), ("created_at", DESCENDING)],
            name="idx_own_audit_user_created",
        )
        self._fallback.indexes_created = True

    async def _warm_caches(self):
        """Populate in-memory caches from MongoDB on startup."""
        if not self.is_connected:
            return
        try:
            async for doc in self.db["users"].find({}, {"user_id": 1, "language": 1}):
                uid = doc.get("user_id")
                lang = doc.get("language")
                if uid is not None and lang:
                    self._lang_cache[str(uid)] = str(lang)
            fj = await self.db["force_join"].find_one({"_id": "config"})
            if fj:
                fj.pop("_id", None)
                self._force_join_cache = fj
            snap = await self.load_full_registry_snapshot()
            if snap:
                with self._snapshot_lock:
                    self._snapshot_cache = snap
        except Exception as exc:
            logger.warning(f"[DB] Cache warmup warning: {exc}")

    # ------------------------------------------------------------------
    # Users & Per-User Language Preferences
    # ------------------------------------------------------------------
    async def get_user(self, user_id: int) -> Optional[Dict[str, Any]]:
        uid = int(user_id)
        if self.is_connected:
            doc = await self._with_reconnect(lambda: self.db["users"].find_one({"_id": uid}))
            if doc:
                doc.pop("_id", None)
            return doc
        with self._fallback._lock:
            doc = self._fallback.collections["users"].get(uid)
            return copy.deepcopy(doc) if doc else None

    async def upsert_user(self, user_id: int, fields: Dict[str, Any]) -> Dict[str, Any]:
        uid = int(user_id)
        payload = dict(fields)
        payload["user_id"] = uid
        payload["id"] = uid
        payload["updated_at"] = _utc_now_ts()

        if "language" in payload and payload["language"]:
            self._lang_cache[str(uid)] = str(payload["language"])

        if self.is_connected:
            await self._with_reconnect(
                lambda: self.db["users"].update_one(
                    {"_id": uid},
                    {"$set": payload, "$setOnInsert": {"created_at": _utc_now_ts()}},
                    upsert=True,
                )
            )
            doc = await self.get_user(uid)
            return doc or payload

        with self._fallback._lock:
            existing = self._fallback.collections["users"].get(uid, {"created_at": _utc_now_ts()})
            existing.update(payload)
            self._fallback.collections["users"][uid] = existing
            return copy.deepcopy(existing)

    def get_cached_user_language(self, user_id: Optional[int], default: str = "en") -> str:
        if user_id is None:
            return default
        lang = self._lang_cache.get(str(user_id))
        if lang:
            return lang
        with self._fallback._lock:
            doc = self._fallback.collections["users"].get(int(user_id)) if str(user_id).lstrip("-").isdigit() else None
            if doc and doc.get("language"):
                self._lang_cache[str(user_id)] = str(doc["language"])
                return str(doc["language"])
        return default

    async def get_user_language(self, user_id: Optional[int], default: str = "en") -> str:
        if user_id is None:
            return default
        uid = int(user_id)
        doc = await self.get_user(uid)
        if doc and doc.get("language"):
            lang = str(doc["language"])
            self._lang_cache[str(uid)] = lang
            return lang
        return self.get_cached_user_language(uid, default=default)

    async def set_user_language(self, user_id: int, language: str) -> str:
        uid = int(user_id)
        lang = str(language or "en").strip().lower()
        self._lang_cache[str(uid)] = lang
        await self.upsert_user(uid, {"language": lang})
        return lang

    # ------------------------------------------------------------------
    # Packs & Account Metadata (NEVER raw session binaries or auth keys)
    # ------------------------------------------------------------------
    async def upsert_pack(self, zip_id: int, record: Dict[str, Any]) -> Dict[str, Any]:
        zid = int(zip_id)
        payload = {
            "zip_id": zid,
            "owner_id": record.get("owner_id", record.get("owner")),
            "original_name": record.get("original_name", ""),
            "name": record.get("name", ""),
            "created_at": record.get("created_at") or _utc_now_iso(),
            "file_hash": record.get("file_hash"),
            "is_direct": bool(record.get("is_direct", False)),
            "updated_at": _utc_now_ts(),
        }
        if self.is_connected:
            await self._with_reconnect(
                lambda: self.db["packs"].update_one({"_id": str(zid)}, {"$set": payload}, upsert=True)
            )
            return payload
        with self._fallback._lock:
            self._fallback.collections["packs"][str(zid)] = copy.deepcopy(payload)
            return copy.deepcopy(payload)

    async def get_pack(self, zip_id: int) -> Optional[Dict[str, Any]]:
        zid = int(zip_id)
        if self.is_connected:
            doc = await self._with_reconnect(lambda: self.db["packs"].find_one({"_id": str(zid)}))
            if doc:
                doc.pop("_id", None)
            return doc
        with self._fallback._lock:
            doc = self._fallback.collections["packs"].get(str(zid))
            return copy.deepcopy(doc) if doc else None

    async def delete_pack(self, zip_id: int):
        zid = int(zip_id)
        if self.is_connected:
            await self._with_reconnect(lambda: self.db["packs"].delete_one({"_id": str(zid)}))
            await self._with_reconnect(lambda: self.db["accounts"].delete_many({"zip_id": zid}))
            return
        with self._fallback._lock:
            self._fallback.collections["packs"].pop(str(zid), None)
            for k in [k for k, v in self._fallback.collections["accounts"].items() if v.get("zip_id") == zid]:
                self._fallback.collections["accounts"].pop(k, None)

    async def upsert_account(self, zip_id: int, filename: str, fields: Dict[str, Any]) -> Dict[str, Any]:
        """Store sanitized account metadata ONLY (never auth keys or session blobs)."""
        zid = int(zip_id)
        fname = os.path.basename(str(filename))
        key = f"{zid}:{fname}"
        safe_fields = {
            k: v
            for k, v in fields.items()
            if k not in ("auth_key", "session_bytes", "session_string", "password", "current_password", "new_password")
        }
        payload = {
            "zip_id": zid,
            "filename": fname,
            "owner_id": safe_fields.get("owner_id"),
            "phone_masked": safe_fields.get("phone_masked") or mask_phone(safe_fields.get("phone")),
            "session_format": safe_fields.get("session_format", "unknown"),
            "status": safe_fields.get("status", "unknown"),
            "twofa_status": safe_fields.get("twofa_status", "unknown"),
            "updated_at": _utc_now_ts(),
        }
        if self.is_connected:
            await self._with_reconnect(
                lambda: self.db["accounts"].update_one(
                    {"_id": key},
                    {"$set": payload, "$setOnInsert": {"created_at": _utc_now_ts()}},
                    upsert=True,
                )
            )
            return payload
        with self._fallback._lock:
            existing = self._fallback.collections["accounts"].get(key, {"created_at": _utc_now_ts()})
            existing.update(payload)
            self._fallback.collections["accounts"][key] = existing
            return copy.deepcopy(existing)

    # ------------------------------------------------------------------
    # 2FA Reset Timers
    # ------------------------------------------------------------------
    @staticmethod
    def make_timer_id(user_id: int, zip_id: int, account_key: str) -> str:
        return f"{int(user_id)}:{int(zip_id)}:{str(account_key).strip()}"

    async def upsert_twofa_timer(self, record: Dict[str, Any]) -> Dict[str, Any]:
        """Create or update a 2FA reset timer with duplicate protection."""
        user_id = int(record["user_id"])
        zip_id = int(record["zip_id"])
        account_key = str(record["account_key"]).strip()
        timer_id = self.make_timer_id(user_id, zip_id, account_key)
        now = _utc_now_ts()

        payload = {
            "timer_id": timer_id,
            "user_id": user_id,
            "zip_id": zip_id,
            "account_key": account_key,
            "session_filename": str(record.get("session_filename") or account_key),
            "phone_masked": record.get("phone_masked") or mask_phone(record.get("phone")),
            "status": str(record.get("status") or "pending"),
            "reset_requested_at": record.get("reset_requested_at"),
            "eligible_at": record.get("eligible_at"),  # Only Telegram-confirmed timestamp or None
            "has_recovery_email": record.get("has_recovery_email"),
            "email_hint": record.get("email_hint") or "",
            "last_checked_at": record.get("last_checked_at") or now,
            "last_error": record.get("last_error") or "",
            "updated_at": now,
        }

        if self.is_connected:
            await self._with_reconnect(
                lambda: self.db["twofa_timers"].update_one(
                    {"_id": timer_id},
                    {"$set": payload, "$setOnInsert": {"created_at": now}},
                    upsert=True,
                )
            )
            doc = await self.get_twofa_timer(user_id, zip_id, account_key)
            return doc or payload

        with self._fallback._lock:
            existing = self._fallback.collections["twofa_timers"].get(timer_id, {"created_at": now})
            existing.update(payload)
            self._fallback.collections["twofa_timers"][timer_id] = existing
            return copy.deepcopy(existing)

    async def get_twofa_timer(self, user_id: int, zip_id: int, account_key: str) -> Optional[Dict[str, Any]]:
        timer_id = self.make_timer_id(user_id, zip_id, account_key)
        if self.is_connected:
            doc = await self._with_reconnect(lambda: self.db["twofa_timers"].find_one({"_id": timer_id}))
            if doc:
                doc.pop("_id", None)
            return doc
        with self._fallback._lock:
            doc = self._fallback.collections["twofa_timers"].get(timer_id)
            return copy.deepcopy(doc) if doc else None

    async def list_twofa_timers(self, user_id: Optional[int] = None, zip_id: Optional[int] = None) -> List[Dict[str, Any]]:
        query: Dict[str, Any] = {}
        if user_id is not None:
            query["user_id"] = int(user_id)
        if zip_id is not None:
            query["zip_id"] = int(zip_id)

        if self.is_connected:
            async def _fetch():
                cursor = self.db["twofa_timers"].find(query).sort("updated_at", DESCENDING)
                docs = await cursor.to_list(length=500)
                for d in docs:
                    d.pop("_id", None)
                return docs

            res = await self._with_reconnect(_fetch)
            return res or []

        with self._fallback._lock:
            items = []
            for d in self._fallback.collections["twofa_timers"].values():
                if user_id is not None and int(d.get("user_id", -1)) != int(user_id):
                    continue
                if zip_id is not None and int(d.get("zip_id", -1)) != int(zip_id):
                    continue
                items.append(copy.deepcopy(d))
            items.sort(key=lambda x: x.get("updated_at", 0), reverse=True)
            return items

    async def update_twofa_timer_by_id(self, timer_id: str, updates: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        clean = dict(updates)
        clean["updated_at"] = _utc_now_ts()
        if self.is_connected:
            await self._with_reconnect(
                lambda: self.db["twofa_timers"].update_one({"_id": timer_id}, {"$set": clean})
            )
            doc = await self._with_reconnect(lambda: self.db["twofa_timers"].find_one({"_id": timer_id}))
            if doc:
                doc.pop("_id", None)
            return doc
        with self._fallback._lock:
            doc = self._fallback.collections["twofa_timers"].get(timer_id)
            if not doc:
                return None
            doc.update(clean)
            return copy.deepcopy(doc)

    # ------------------------------------------------------------------
    # Mail Settings
    # ------------------------------------------------------------------
    async def get_mail_settings(self, user_id: int) -> Dict[str, Any]:
        uid = int(user_id)
        if self.is_connected:
            doc = await self._with_reconnect(lambda: self.db["mail_settings"].find_one({"_id": uid}))
            if doc:
                doc.pop("_id", None)
                return doc
            return {}
        with self._fallback._lock:
            doc = self._fallback.collections["mail_settings"].get(uid)
            return copy.deepcopy(doc) if doc else {}

    async def set_mail_settings(self, user_id: int, cfg: Dict[str, Any]) -> Dict[str, Any]:
        uid = int(user_id)
        payload = dict(cfg)
        payload["user_id"] = uid
        payload["updated_at"] = payload.get("updated_at") or _utc_now_ts()
        if self.is_connected:
            await self._with_reconnect(
                lambda: self.db["mail_settings"].update_one({"_id": uid}, {"$set": payload}, upsert=True)
            )
            return payload
        with self._fallback._lock:
            self._fallback.collections["mail_settings"][uid] = copy.deepcopy(payload)
            return copy.deepcopy(payload)

    async def delete_mail_settings(self, user_id: int):
        uid = int(user_id)
        if self.is_connected:
            await self._with_reconnect(lambda: self.db["mail_settings"].delete_one({"_id": uid}))
            return
        with self._fallback._lock:
            self._fallback.collections["mail_settings"].pop(uid, None)

    # ------------------------------------------------------------------
    # Force Join Configuration
    # ------------------------------------------------------------------
    @staticmethod
    def default_force_join_config() -> Dict[str, Any]:
        return {
            "enabled": False,
            "channels": [],
            "groups": [],
            "updated_at": 0,
        }

    def get_cached_force_join_config(self) -> Dict[str, Any]:
        if self._force_join_cache is not None:
            return copy.deepcopy(self._force_join_cache)
        with self._fallback._lock:
            doc = self._fallback.collections["force_join"].get("config")
            if doc:
                return copy.deepcopy(doc)
        return self.default_force_join_config()

    async def get_force_join_config(self) -> Dict[str, Any]:
        if self.is_connected:
            doc = await self._with_reconnect(lambda: self.db["force_join"].find_one({"_id": "config"}))
            if doc:
                doc.pop("_id", None)
                merged = self.default_force_join_config()
                merged.update(doc)
                self._force_join_cache = copy.deepcopy(merged)
                return merged
            return self.default_force_join_config()
        return self.get_cached_force_join_config()

    async def save_force_join_config(self, cfg: Dict[str, Any]) -> Dict[str, Any]:
        payload = self.default_force_join_config()
        payload.update(copy.deepcopy(cfg))
        payload["updated_at"] = _utc_now_ts()
        self._force_join_cache = copy.deepcopy(payload)

        if self.is_connected:
            await self._with_reconnect(
                lambda: self.db["force_join"].update_one({"_id": "config"}, {"$set": payload}, upsert=True)
            )
            return payload
        with self._fallback._lock:
            self._fallback.collections["force_join"]["config"] = copy.deepcopy(payload)
            return copy.deepcopy(payload)

    # ------------------------------------------------------------------
    # Audit Logs & Ownership Audits
    # ------------------------------------------------------------------
    async def add_audit_log(self, admin_id: int, action: str, details: Optional[Dict[str, Any]] = None):
        entry = {
            "admin_id": int(admin_id),
            "action": str(action),
            "details": details or {},
            "created_at": _utc_now_ts(),
            "created_at_iso": _utc_now_iso(),
        }
        if self.is_connected:
            await self._with_reconnect(lambda: self.db["audit_logs"].insert_one(entry))
            return
        with self._fallback._lock:
            idx = len(self._fallback.collections["audit_logs"]) + 1
            self._fallback.collections["audit_logs"][idx] = entry

    async def save_ownership_audit(self, record: Dict[str, Any]) -> str:
        audit_id = str(record.get("audit_id") or f"own_{int(time.time() * 1000)}")
        payload = copy.deepcopy(record)
        payload["audit_id"] = audit_id
        payload["created_at"] = payload.get("created_at") or _utc_now_ts()
        if self.is_connected:
            await self._with_reconnect(
                lambda: self.db["ownership_audits"].update_one(
                    {"_id": audit_id}, {"$set": payload}, upsert=True
                )
            )
            return audit_id
        with self._fallback._lock:
            self._fallback.collections["ownership_audits"][audit_id] = payload
            return audit_id

    async def get_ownership_audit(self, audit_id: str) -> Optional[Dict[str, Any]]:
        if self.is_connected:
            doc = await self._with_reconnect(lambda: self.db["ownership_audits"].find_one({"_id": str(audit_id)}))
            if doc:
                doc.pop("_id", None)
            return doc
        with self._fallback._lock:
            doc = self._fallback.collections["ownership_audits"].get(str(audit_id))
            return copy.deepcopy(doc) if doc else None

    # ------------------------------------------------------------------
    # Registry Snapshot Bridge (backward compatibility with load_meta / save_meta)
    # ------------------------------------------------------------------
    async def _bulk_upsert(self, collection_name: str, operations: List[Any], chunk_size: int = 500):
        """Execute batched UpdateOne bulk_write operations safely."""
        if not operations or not self.is_connected:
            return
        coll = self.db[collection_name]
        for idx in range(0, len(operations), chunk_size):
            batch = operations[idx : idx + chunk_size]
            await self._with_reconnect(lambda b=batch: coll.bulk_write(b, ordered=False))

    async def sync_from_meta(self, meta: Dict[str, Any]):
        """Persist legacy registry dictionary structure cleanly via batched MongoDB bulk_write."""
        if not isinstance(meta, dict):
            return
        with self._snapshot_lock:
            self._snapshot_cache = copy.deepcopy(meta)

        # Update language cache from user_settings
        for uid_str, uset in (meta.get("user_settings") or {}).items():
            if isinstance(uset, dict) and uset.get("language"):
                self._lang_cache[str(uid_str)] = str(uset["language"])

        if not self.is_connected:
            return

        try:
            now_ts = _utc_now_ts()
            app_state = {
                "next_zip_id": int(meta.get("next_zip_id", 1)),
                "announcement": meta.get("announcement", ""),
                "maintenance": bool(meta.get("maintenance", False)),
                "whitelist": bool(meta.get("whitelist", False)),
                "admins": list(meta.get("admins", [])),
                "banned_users": list(meta.get("banned_users", [])),
                "whitelisted_users": list(meta.get("whitelisted_users", [])),
                "updated_at": now_ts,
            }
            await self._with_reconnect(
                lambda: self.db["app_state"].update_one({"_id": "global"}, {"$set": app_state}, upsert=True)
            )

            users = meta.get("users") or {}
            user_settings = meta.get("user_settings") or {}
            user_ops = []
            seen_uids = set()
            if isinstance(users, dict):
                for uid_str, uinfo in users.items():
                    if not str(uid_str).lstrip("-").isdigit():
                        continue
                    uid = int(uid_str)
                    seen_uids.add(uid_str)
                    u_doc = dict(uinfo) if isinstance(uinfo, dict) else {"id": uid}
                    u_doc["user_id"] = uid
                    u_doc["id"] = uid
                    u_doc["updated_at"] = now_ts
                    uset = user_settings.get(uid_str, {}) if isinstance(user_settings.get(uid_str), dict) else {}
                    if "protected_devices" in uset:
                        u_doc["protected_devices"] = uset["protected_devices"]
                    if "language" in uset:
                        u_doc["language"] = uset["language"]
                    if UpdateOne is not None:
                        user_ops.append(UpdateOne({"_id": uid}, {"$set": u_doc, "$setOnInsert": {"created_at": now_ts}}, upsert=True))
                    else:
                        await self.upsert_user(uid, u_doc)

            for uid_str, uset in user_settings.items():
                if not str(uid_str).lstrip("-").isdigit() or not isinstance(uset, dict):
                    continue
                if uid_str not in seen_uids:
                    uid = int(uid_str)
                    u_doc = {
                        "user_id": uid,
                        "id": uid,
                        "protected_devices": uset.get("protected_devices", []),
                        "language": uset.get("language", "en"),
                        "updated_at": now_ts,
                    }
                    if UpdateOne is not None:
                        user_ops.append(UpdateOne({"_id": uid}, {"$set": u_doc, "$setOnInsert": {"created_at": now_ts}}, upsert=True))
                    else:
                        await self.upsert_user(uid, u_doc)
            if user_ops:
                await self._bulk_upsert("users", user_ops)

            zips = meta.get("zips") or {}
            if isinstance(zips, dict):
                pack_ops = []
                for zid_str, zrec in zips.items():
                    if str(zid_str).isdigit() and isinstance(zrec, dict):
                        zid = int(zid_str)
                        p_doc = {
                            "zip_id": zid,
                            "owner_id": zrec.get("owner_id", zrec.get("owner")),
                            "original_name": zrec.get("original_name", ""),
                            "name": zrec.get("name", ""),
                            "created_at": zrec.get("created_at") or _utc_now_iso(),
                            "file_hash": zrec.get("file_hash"),
                            "is_direct": bool(zrec.get("is_direct", False)),
                            "updated_at": now_ts,
                        }
                        if UpdateOne is not None:
                            pack_ops.append(UpdateOne({"_id": str(zid)}, {"$set": p_doc}, upsert=True))
                        else:
                            await self.upsert_pack(zid, zrec)
                if pack_ops:
                    await self._bulk_upsert("packs", pack_ops)

            vault = meta.get("user_mail_vault") or {}
            if isinstance(vault, dict):
                mail_ops = []
                for uid_str, mcfg in vault.items():
                    if str(uid_str).lstrip("-").isdigit() and isinstance(mcfg, dict):
                        uid = int(uid_str)
                        m_doc = dict(mcfg)
                        m_doc["user_id"] = uid
                        m_doc["updated_at"] = m_doc.get("updated_at") or now_ts
                        if UpdateOne is not None:
                            mail_ops.append(UpdateOne({"_id": uid}, {"$set": m_doc}, upsert=True))
                        else:
                            await self.set_mail_settings(uid, mcfg)
                if mail_ops:
                    await self._bulk_upsert("mail_settings", mail_ops)

            if "force_join" in meta and isinstance(meta["force_join"], dict):
                await self.save_force_join_config(meta["force_join"])
        except Exception as exc:
            logger.warning(f"[DB] sync_from_meta error: {exc}")

    async def load_full_registry_snapshot(self) -> Optional[Dict[str, Any]]:
        """Reconstruct a registry-compatible dict from MongoDB collections."""
        if not self.is_connected:
            with self._snapshot_lock:
                return copy.deepcopy(self._snapshot_cache) if self._snapshot_cache else None

        state_doc = await self._with_reconnect(lambda: self.db["app_state"].find_one({"_id": "global"}))
        users_docs = await self._with_reconnect(lambda: self.db["users"].find({}).to_list(length=50000))
        packs_docs = await self._with_reconnect(lambda: self.db["packs"].find({}).to_list(length=50000))
        mail_docs = await self._with_reconnect(lambda: self.db["mail_settings"].find({}).to_list(length=50000))
        fj_doc = await self.get_force_join_config()

        if not state_doc and not users_docs and not packs_docs and not mail_docs:
            return None

        meta: Dict[str, Any] = {
            "next_zip_id": int((state_doc or {}).get("next_zip_id", 1)),
            "zips": {},
            "user_settings": {},
            "users": {},
            "user_mail_vault": {},
            "announcement": (state_doc or {}).get("announcement", ""),
            "maintenance": bool((state_doc or {}).get("maintenance", False)),
            "whitelist": bool((state_doc or {}).get("whitelist", False)),
            "admins": list((state_doc or {}).get("admins", [])),
            "banned_users": list((state_doc or {}).get("banned_users", [])),
            "whitelisted_users": list((state_doc or {}).get("whitelisted_users", [])),
            "force_join": fj_doc,
        }

        for u in (users_docs or []):
            uid = u.get("user_id", u.get("id", u.get("_id")))
            if uid is None:
                continue
            uid_str = str(uid)
            u_clean = {k: v for k, v in u.items() if k not in ("_id", "protected_devices", "language")}
            u_clean["id"] = int(uid)
            meta["users"][uid_str] = u_clean
            uset = {}
            if "protected_devices" in u:
                uset["protected_devices"] = u["protected_devices"]
            if "language" in u:
                uset["language"] = u["language"]
                self._lang_cache[uid_str] = str(u["language"])
            if uset:
                meta["user_settings"][uid_str] = uset

        for p in (packs_docs or []):
            zid = p.get("zip_id", p.get("_id"))
            if zid is None:
                continue
            p_clean = {k: v for k, v in p.items() if k not in ("_id", "zip_id")}
            meta["zips"][str(zid)] = p_clean

        for m in (mail_docs or []):
            uid = m.get("user_id", m.get("_id"))
            if uid is None:
                continue
            m_clean = {k: v for k, v in m.items() if k not in ("_id", "user_id")}
            meta["user_mail_vault"][str(uid)] = m_clean

        with self._snapshot_lock:
            self._snapshot_cache = copy.deepcopy(meta)
        return meta

    def schedule_sync_from_meta(self, meta: Dict[str, Any]):
        """Schedule non-blocking MongoDB sync when save_meta() is called synchronously."""
        with self._snapshot_lock:
            self._snapshot_cache = copy.deepcopy(meta)
        for uid_str, uset in (meta.get("user_settings") or {}).items():
            if isinstance(uset, dict) and uset.get("language"):
                self._lang_cache[str(uid_str)] = str(uset["language"])

        if not self.is_connected:
            return
        try:
            loop = asyncio.get_running_loop()
            task = loop.create_task(self.sync_from_meta(copy.deepcopy(meta)))
            self._pending_sync_tasks.add(task)
            task.add_done_callback(lambda t: self._pending_sync_tasks.discard(t))
        except RuntimeError:
            pass


db_manager = MongoDatabase()
