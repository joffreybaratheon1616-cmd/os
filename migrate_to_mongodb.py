#!/usr/bin/env python3
# ==============================================================================
# Idempotent Migration Script: registry.json -> MongoDB
# ==============================================================================
"""
Migrates persistent metadata from accstore_data/registry.json into MongoDB while
keeping raw .session files on disk under accstore_data/packs/.

Features:
- Creates a timestamped backup of registry.json before writing anything
- Idempotent upsert across users, packs, accounts, twofa_timers, mail_settings,
  force_join, and app_state collections
- Verifies document counts, user ownership, pack references, settings, timers,
  and language preferences
- Supports rollback to backup if migration verification fails
- Never deletes registry.json unless --delete-original is passed AND verification passes
"""

import argparse
import asyncio
import hashlib
import json
import os
import shutil
import sys
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from dotenv import load_dotenv

load_dotenv()

from db import MongoDatabase, db_manager, mask_phone


def _sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def backup_registry(registry_path: str, backup_dir: Optional[str] = None) -> Tuple[str, str]:
    """Create a timestamped backup of registry.json and return (backup_path, sha256)."""
    if not os.path.isfile(registry_path):
        raise FileNotFoundError(f"Registry file not found: {registry_path}")
    target_dir = backup_dir or os.path.join(os.path.dirname(registry_path), "backups")
    os.makedirs(target_dir, exist_ok=True)
    ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    backup_path = os.path.join(target_dir, f"registry.json.bak.{ts}")
    shutil.copy2(registry_path, backup_path)
    return backup_path, _sha256_file(backup_path)


def rollback_registry(backup_path: str, registry_path: str) -> bool:
    """Restore registry.json from backup_path."""
    if not os.path.isfile(backup_path):
        return False
    os.makedirs(os.path.dirname(registry_path) or ".", exist_ok=True)
    shutil.copy2(backup_path, registry_path)
    return True


def _collect_pack_session_files(packs_dir: str, zip_id: str) -> List[str]:
    sessions_dir = os.path.join(packs_dir, f"zip_{zip_id}", "sessions")
    if not os.path.isdir(sessions_dir):
        return []
    return sorted(
        os.path.join(sessions_dir, f)
        for f in os.listdir(sessions_dir)
        if f.endswith(".session") and os.path.isfile(os.path.join(sessions_dir, f))
    )


async def migrate_registry_to_mongodb(
    registry_path: str = os.path.join("accstore_data", "registry.json"),
    packs_dir: str = os.path.join("accstore_data", "packs"),
    backup_dir: Optional[str] = None,
    delete_original: bool = False,
    db: Optional[MongoDatabase] = None,
) -> Dict[str, Any]:
    """Run idempotent migration and full verification."""
    target_db = db or db_manager
    if not target_db.is_connected:
        connected = await target_db.init()
        if not connected and not target_db.is_mongo_configured:
            raise RuntimeError("MONGODB_URI is not configured or motor is unavailable.")

    if not os.path.isfile(registry_path):
        raise FileNotFoundError(f"Registry file does not exist: {registry_path}")

    backup_path, backup_sha = backup_registry(registry_path, backup_dir=backup_dir)
    with open(registry_path, "r", encoding="utf-8") as fh:
        meta = json.load(fh)

    if not isinstance(meta, dict):
        raise ValueError("Invalid registry.json structure: expected JSON object.")

    users_raw = meta.get("users") or {}
    user_settings = meta.get("user_settings") or {}
    zips = meta.get("zips") or {}
    mail_vault = meta.get("user_mail_vault") or {}
    force_join_cfg = meta.get("force_join") or target_db.default_force_join_config()
    timers_raw = meta.get("twofa_timers") or []

    # 1. Migrate global app_state + users + packs + mail_settings + force_join
    await target_db.sync_from_meta(meta)
    if isinstance(force_join_cfg, dict):
        await target_db.save_force_join_config(force_join_cfg)

    # 2. Migrate account file metadata (ONLY metadata, never auth keys or .session blobs)
    account_count = 0
    for zid_str, zrec in zips.items():
        if not str(zid_str).isdigit() or not isinstance(zrec, dict):
            continue
        owner_id = zrec.get("owner_id", zrec.get("owner"))
        for fpath in _collect_pack_session_files(packs_dir, str(zid_str)):
            fname = os.path.basename(fpath)
            stem = os.path.splitext(fname)[0]
            await target_db.upsert_account(
                int(zid_str),
                fname,
                {
                    "owner_id": owner_id,
                    "phone_masked": mask_phone(stem) if stem.lstrip("+").isdigit() else stem[:4] + "***",
                    "session_format": "file",
                    "status": "migrated",
                },
            )
            account_count += 1

    # 3. Migrate any persisted timers in registry
    migrated_timers = 0
    if isinstance(timers_raw, list):
        for rec in timers_raw:
            if isinstance(rec, dict) and rec.get("user_id") is not None and rec.get("zip_id") is not None:
                await target_db.upsert_twofa_timer(rec)
                migrated_timers += 1
    elif isinstance(timers_raw, dict):
        for rec in timers_raw.values():
            if isinstance(rec, dict) and rec.get("user_id") is not None and rec.get("zip_id") is not None:
                await target_db.upsert_twofa_timer(rec)
                migrated_timers += 1

    # 4. Verify migration integrity
    verification = await verify_migration(meta, packs_dir=packs_dir, db=target_db)
    if not verification["ok"]:
        raise RuntimeError(f"Migration verification failed: {verification['errors']}")

    await target_db.add_audit_log(
        0,
        "registry_migrated_to_mongodb",
        {
            "backup_path": backup_path,
            "backup_sha256": backup_sha,
            "counts": verification["counts"],
            "accounts_indexed": account_count,
            "timers_migrated": migrated_timers,
        },
    )

    deleted_original = False
    if delete_original and verification["ok"]:
        os.remove(registry_path)
        deleted_original = True

    return {
        "ok": True,
        "backup_path": backup_path,
        "backup_sha256": backup_sha,
        "deleted_original": deleted_original,
        "verification": verification,
        "accounts_indexed": account_count,
        "timers_migrated": migrated_timers,
    }


async def verify_migration(
    source_meta: Dict[str, Any],
    packs_dir: str = os.path.join("accstore_data", "packs"),
    db: Optional[MongoDatabase] = None,
) -> Dict[str, Any]:
    """Verify document counts, ownership, pack refs, settings, timers, and languages."""
    target_db = db or db_manager
    errors: List[str] = []

    snap = await target_db.load_full_registry_snapshot()
    if snap is None:
        return {"ok": False, "errors": ["Could not load snapshot from database"], "counts": {}}

    src_users = source_meta.get("users") or {}
    src_settings = source_meta.get("user_settings") or {}
    expected_user_ids = {
        str(k) for k in set(list(src_users.keys()) + list(src_settings.keys())) if str(k).lstrip("-").isdigit()
    }
    actual_user_ids = set((snap.get("users") or {}).keys())
    if not expected_user_ids.issubset(actual_user_ids):
        missing = sorted(expected_user_ids - actual_user_ids)
        errors.append(f"Missing migrated users: {missing[:10]}")

    # Verify language preferences
    for uid_str, uset in src_settings.items():
        if isinstance(uset, dict) and uset.get("language"):
            actual_lang = snap.get("user_settings", {}).get(str(uid_str), {}).get("language")
            if actual_lang != uset["language"]:
                errors.append(f"Language mismatch for user {uid_str}: {actual_lang} != {uset['language']}")

    # Verify packs and ownership
    src_zips = {str(k): v for k, v in (source_meta.get("zips") or {}).items() if str(k).isdigit()}
    actual_zips = snap.get("zips") or {}
    for zid_str, zrec in src_zips.items():
        if zid_str not in actual_zips:
            errors.append(f"Missing pack #{zid_str}")
            continue
        expected_owner = zrec.get("owner_id", zrec.get("owner"))
        actual_owner = actual_zips[zid_str].get("owner_id")
        if expected_owner != actual_owner:
            errors.append(f"Owner mismatch for pack #{zid_str}: {actual_owner} != {expected_owner}")

    # Verify next_zip_id & global settings
    if int(snap.get("next_zip_id", 0)) != int(source_meta.get("next_zip_id", 1)):
        errors.append(f"next_zip_id mismatch: {snap.get('next_zip_id')} != {source_meta.get('next_zip_id')}")
    if bool(snap.get("maintenance", False)) != bool(source_meta.get("maintenance", False)):
        errors.append("maintenance flag mismatch")
    if bool(snap.get("whitelist", False)) != bool(source_meta.get("whitelist", False)):
        errors.append("whitelist flag mismatch")
    if (snap.get("announcement") or "") != (source_meta.get("announcement") or ""):
        errors.append("announcement mismatch")

    # Verify mail vault counts
    src_vault = source_meta.get("user_mail_vault") or {}
    actual_vault = snap.get("user_mail_vault") or {}
    for uid_str in src_vault:
        if str(uid_str) not in actual_vault:
            errors.append(f"Missing mail_settings for user {uid_str}")

    # Verify timers if present in source
    src_timers = source_meta.get("twofa_timers") or []
    src_timer_list = list(src_timers.values()) if isinstance(src_timers, dict) else list(src_timers)
    for t in src_timer_list:
        if isinstance(t, dict) and t.get("user_id") is not None and t.get("zip_id") is not None:
            found = await target_db.get_twofa_timer(int(t["user_id"]), int(t["zip_id"]), str(t["account_key"]))
            if not found:
                errors.append(f"Missing timer for {t.get('user_id')}:{t.get('zip_id')}:{t.get('account_key')}")

    return {
        "ok": len(errors) == 0,
        "errors": errors,
        "counts": {
            "users": len(actual_user_ids),
            "packs": len(actual_zips),
            "mail_settings": len(actual_vault),
            "next_zip_id": snap.get("next_zip_id", 1),
        },
    }


def main():
    parser = argparse.ArgumentParser(description="Migrate registry.json metadata to MongoDB.")
    parser.add_argument("--registry", default=os.path.join("accstore_data", "registry.json"))
    parser.add_argument("--packs-dir", default=os.path.join("accstore_data", "packs"))
    parser.add_argument("--backup-dir", default=None)
    parser.add_argument(
        "--delete-original",
        action="store_true",
        help="Delete original registry.json ONLY after backup and full verification succeed.",
    )
    args = parser.parse_args()

    async def _run():
        try:
            res = await migrate_registry_to_mongodb(
                registry_path=args.registry,
                packs_dir=args.packs_dir,
                backup_dir=args.backup_dir,
                delete_original=args.delete_original,
            )
            print(json.dumps(res, indent=2))
        finally:
            await db_manager.close()

    asyncio.run(_run())


if __name__ == "__main__":
    main()
