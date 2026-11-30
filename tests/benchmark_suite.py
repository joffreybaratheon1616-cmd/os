#!/usr/bin/env python3
# ==============================================================================
# NewPVT Performance Benchmark Suite (Before/After Microbenchmarks)
# ==============================================================================
"""
Measures local CPU/memory/async bottleneck improvements without touching live
Telegram or MongoDB servers:
1. Metadata reads: disk JSON parse vs cached load_meta() + is_user_banned_fast()
2. Session type detection: uncached SQLite PRAGMA inspection vs stat-cached lookup
3. Force Join membership checks: sequential simulated RPCs vs bounded concurrent + TTL cache
"""

import asyncio
import json
import os
import shutil
import sqlite3
import tempfile
import time
import types
from unittest.mock import AsyncMock, MagicMock

os.environ.setdefault("API_ID", "123456")
os.environ.setdefault("API_HASH", "0123456789abcdef0123456789abcdef")
os.environ.setdefault("BOT_TOKEN", "1234567890:ABCdefGHIjklMNOpqrSTUvwxYZ_test_token")

import sys
PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

import config
import force_join
import session_core


def bench_meta_reads(iterations: int = 500):
    meta = {
        "next_zip_id": 500,
        "zips": {str(i): {"owner_id": 1000 + i} for i in range(1, 500)},
        "user_settings": {str(1000 + i): {"language": "en"} for i in range(500)},
        "users": {str(1000 + i): {"id": 1000 + i} for i in range(500)},
        "banned_users": [9999, 8888],
    }
    config.save_meta(meta)

    t0 = time.perf_counter()
    for _ in range(iterations):
        with open(config.META_FILE, "r", encoding="utf-8") as fh:
            d = json.load(fh)
        _ = 12345 in d.get("banned_users", [])
    uncached_s = time.perf_counter() - t0

    t1 = time.perf_counter()
    for _ in range(iterations):
        _ = config.is_user_banned_fast(12345)
    cached_s = time.perf_counter() - t1

    print(f"[Meta/Ban Check x{iterations}] Uncached JSON disk read: {uncached_s*1000:.2f} ms | Cached O(1): {cached_s*1000:.2f} ms | Speedup: {uncached_s / max(cached_s, 1e-9):.1f}x")


def bench_session_type_detection(num_sessions: int = 100, rounds: int = 5):
    td = tempfile.mkdtemp(prefix="bench_sess_")
    try:
        paths = []
        for i in range(num_sessions):
            p = os.path.join(td, f"{1000000 + i}.session")
            conn = sqlite3.connect(p)
            conn.execute("CREATE TABLE sessions (dc_id INTEGER PRIMARY KEY, server_address TEXT, port INTEGER, auth_key BLOB, takeout_id INTEGER)")
            conn.execute("INSERT INTO sessions VALUES (2, '149.154.167.50', 443, ?, NULL)", (b"a" * 256,))
            conn.commit()
            conn.close()
            paths.append(p)

        # Uncached baseline: clear cache each round
        t0 = time.perf_counter()
        for _ in range(rounds):
            session_core._SESSION_TYPE_CACHE.clear()
            for p in paths:
                session_core.detect_session_type(p)
        uncached_s = time.perf_counter() - t0

        # Cached steady-state
        session_core._SESSION_TYPE_CACHE.clear()
        for p in paths:
            session_core.detect_session_type(p)
        t1 = time.perf_counter()
        for _ in range(rounds):
            for p in paths:
                session_core.detect_session_type(p)
        cached_s = time.perf_counter() - t1

        print(f"[Session Type Detect {num_sessions}x{rounds}] Uncached SQLite: {uncached_s*1000:.2f} ms | Stat-Cached: {cached_s*1000:.2f} ms | Speedup: {uncached_s / max(cached_s, 1e-9):.1f}x")
    finally:
        shutil.rmtree(td, ignore_errors=True)


async def bench_force_join_checks():
    from pyrogram.enums import ChatMemberStatus

    cfg = {
        "enabled": True,
        "channels": [{"id": -1001, "title": "C1"}, {"id": -1002, "title": "C2"}, {"id": -1003, "title": "C3"}],
        "groups": [{"id": -1004, "title": "G1"}, {"id": -1005, "title": "G2"}],
    }

    async def slow_get_member(cid, uid):
        await asyncio.sleep(0.02)
        return types.SimpleNamespace(status=ChatMemberStatus.MEMBER)

    bot = MagicMock()
    bot.get_chat_member = AsyncMock(side_effect=slow_get_member)

    # Sequential uncached baseline (simulated 5 destinations * 10 messages)
    t0 = time.perf_counter()
    for _ in range(10):
        for ch in cfg["channels"] + cfg["groups"]:
            await slow_get_member(ch["id"], 777)
    seq_s = time.perf_counter() - t0

    # Concurrent + TTL-cached check_user_membership (10 messages)
    force_join.invalidate_membership_cache()
    t1 = time.perf_counter()
    for _ in range(10):
        ok, _ = await force_join.check_user_membership(bot, 777, cfg=cfg)
        assert ok
    opt_s = time.perf_counter() - t1

    print(f"[ForceJoin 5 dest x 10 updates] Sequential RPCs: {seq_s*1000:.2f} ms | Concurrent + 60s TTL Cache: {opt_s*1000:.2f} ms | Speedup: {seq_s / max(opt_s, 1e-9):.1f}x")


if __name__ == "__main__":
    bench_meta_reads()
    bench_session_type_detection()
    asyncio.run(bench_force_join_checks())
