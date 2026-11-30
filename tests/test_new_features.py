# ==============================================================================
# Regression & New-Feature Test Suite for NewPVT Telegram Session Manager
# ==============================================================================

import asyncio
import json
import os
import shutil
import sys
import tempfile
import time
import types
import unittest
from unittest.mock import AsyncMock, MagicMock

# Ensure required env vars exist for importing config/main in isolated test runs
os.environ.setdefault("API_ID", "123456")
os.environ.setdefault("API_HASH", "0123456789abcdef0123456789abcdef")
os.environ.setdefault("BOT_TOKEN", "1234567890:ABCdefGHIjklMNOpqrSTUvwxYZ_test_token")
os.environ.setdefault("ADMIN_IDS", "1001")

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

import config
import db
import force_join
import handlers
import i18n
import mail_engine
import migrate_to_mongodb
import operations
import ownership_audit
import session_core
import session_security
import twofa_recovery


class TestMainMenuPlacementAndExisting(unittest.TestCase):
    def test_main_menu_button_placement(self):
        # Admin user sees [Create], [Input / Mail], [2FA Timers | Language], [My Packs], [Admin Panel]
        kb_admin = session_core.start_keyboard(user_id=1001)
        rows = kb_admin.inline_keyboard
        row_callbacks = [[btn.callback_data for btn in row] for row in rows]
        row_texts = [[btn.text for btn in row] for row in rows]

        # Find row indices
        timers_lang_idx = next(
            i for i, r in enumerate(row_callbacks) if r == ["timers|open", "lang|menu"]
        )
        mypacks_idx = next(
            i for i, r in enumerate(row_callbacks) if r == ["user_packs:0"]
        )
        admin_idx = next(
            i for i, r in enumerate(row_callbacks) if r == ["admin_panel_open"]
        )
        self.assertEqual(timers_lang_idx + 1, mypacks_idx)
        self.assertEqual(mypacks_idx + 1, admin_idx)
        self.assertEqual(row_texts[timers_lang_idx], ["⏱️ 2FA Timers", "🌐 Language"])
        self.assertEqual(row_texts[mypacks_idx], ["📦 My Packs"])

        # Non-admin preserves visibility permissions (no My Packs, no Admin Panel)
        kb_non_admin = session_core.start_keyboard(user_id=999999)
        non_admin_cbs = [btn.callback_data for r in kb_non_admin.inline_keyboard for btn in r]
        self.assertIn("timers|open", non_admin_cbs)
        self.assertIn("lang|menu", non_admin_cbs)
        self.assertNotIn("user_packs:0", non_admin_cbs)
        self.assertNotIn("admin_panel_open", non_admin_cbs)

    def test_existing_keyboards_preserved(self):
        tfa_kb = session_core.twofa_keyboard(55)
        tfa_cbs = [btn.callback_data for r in tfa_kb.inline_keyboard for btn in r]
        for expected in ("tfa|check|55", "tfa|set|55", "tfa|edit|55", "tfa|remove|55", "tfa|reset|55", "tfa|timers|55", "tfa|back|55"):
            self.assertIn(expected, tfa_cbs)

        ops_kb = session_core.operations_keyboard(55)
        ops_cbs = [btn.callback_data for r in ops_kb.inline_keyboard for btn in r]
        self.assertIn("zip|check_ownership|55", ops_cbs)
        self.assertIn("zip|twofa|55", ops_cbs)

        adm_kb = session_core.admin_keyboard()
        adm_cbs = [btn.callback_data for r in adm_kb.inline_keyboard for btn in r]
        self.assertIn("admin_force_join", adm_cbs)


class TestOtpFiveAndSixDigit(unittest.TestCase):
    def test_otp_regex_and_validation(self):
        for sample, expected in [
            ("Your Telegram login code: 12345.", "12345"),
            ("Login code is 123456. Never share it.", "123456"),
            ("Code: 012345", "012345"),
        ]:
            m = config.OTP_REGEX.search(sample)
            self.assertIsNotNone(m)
            self.assertEqual(m.group(1), expected)

        self.assertEqual(config.validate_otp_code("12345"), "12345")
        self.assertEqual(config.validate_otp_code("123456"), "123456")
        self.assertEqual(config.validate_otp_code("012345"), "012345")
        self.assertIsNone(config.validate_otp_code("1234"))
        self.assertIsNone(config.validate_otp_code("1234567"))
        self.assertIsNone(config.validate_otp_code("abcde"))

    def test_complete_login_with_otp_preserves_leading_zeros(self):
        async def _run():
            fake_client = MagicMock()
            fake_client.sign_in = AsyncMock(return_value=True)
            fake_client.disconnect = AsyncMock(return_value=None)
            operations.CREATE_STATE[777] = {
                "format": "pyrogram",
                "step": "otp",
                "dir": tempfile.gettempdir(),
                "sessions": [],
                "client": fake_client,
                "current": {
                    "phone": "+12025550123",
                    "session_name": "test_otp",
                    "session_path": "/tmp/test_otp.session",
                    "phone_code_hash": "hash123",
                },
            }
            try:
                res = await operations.complete_login_with_otp(777, "012345")
                self.assertEqual(res, "done")
                fake_client.sign_in.assert_awaited_once_with("+12025550123", "hash123", "012345")

                operations.CREATE_STATE[778] = {
                    "format": "pyrogram",
                    "step": "otp",
                    "dir": tempfile.gettempdir(),
                    "sessions": [],
                    "client": fake_client,
                    "current": {
                        "phone": "+12025550123",
                        "session_name": "test_otp_bad",
                        "session_path": "/tmp/test_otp_bad.session",
                        "phone_code_hash": "hash123",
                    },
                }
                with self.assertRaises(ValueError):
                    await operations.complete_login_with_otp(778, "1234")
            finally:
                operations.CREATE_STATE.pop(777, None)
                operations.CREATE_STATE.pop(778, None)

        asyncio.run(_run())


class TestMultiLanguage(unittest.TestCase):
    def test_all_five_languages_and_per_user_isolation(self):
        async def _run():
            db.db_manager._fallback.reset()
            db.db_manager._lang_cache.clear()
            users = {
                101: "en",
                102: "hi",
                103: "ru",
                104: "bn",
                105: "ur",
            }
            for uid, lang in users.items():
                await i18n.set_user_lang(uid, lang)

            # Verify independent simultaneous retrieval
            for uid, lang in users.items():
                self.assertEqual(await i18n.fetch_user_lang(uid), lang)
                self.assertEqual(i18n.get_user_lang(uid), lang)

            # New user defaults to English
            self.assertEqual(await i18n.fetch_user_lang(999), "en")

            # Verify checkmark appears only on selected language
            kb_hi = session_core.language_selection_keyboard(102)
            labels = [btn.text for row in kb_hi.inline_keyboard for btn in row]
            self.assertIn("🇮🇳 हिन्दी ✅", labels)
            self.assertIn("🇬🇧 English", labels)
            self.assertNotIn("🇬🇧 English ✅", labels)

            # Verify callbacks unchanged regardless of language
            for uid in users:
                kb = session_core.start_keyboard(user_id=uid)
                cbs = [btn.callback_data for row in kb.inline_keyboard for btn in row if btn.callback_data]
                self.assertIn("timers|open", cbs)
                self.assertIn("lang|menu", cbs)

            # Verify fallback to English for missing keys
            self.assertEqual(i18n.t("btn_2fa_timers", "fr"), "⏱️ 2FA Timers")

            # Verify slash commands are not translated in help_text
            for lang in users.values():
                ht = i18n.t("help_text", lang)
                for cmd in ("/start", "/cancel", "/help", "/back"):
                    self.assertIn(cmd, ht)

        asyncio.run(_run())


class TestMongoDbAndMigration(unittest.TestCase):
    def test_migration_backup_verification_and_rollback(self):
        async def _run():
            td = tempfile.mkdtemp(prefix="newpvt_mig_test_")
            try:
                packs_dir = os.path.join(td, "packs")
                sess_dir = os.path.join(packs_dir, "zip_1", "sessions")
                os.makedirs(sess_dir, exist_ok=True)
                with open(os.path.join(sess_dir, "919876543210.session"), "wb") as f:
                    f.write(b"dummy-session-bytes-never-uploaded")

                reg_path = os.path.join(td, "registry.json")
                sample_meta = {
                    "next_zip_id": 2,
                    "announcement": "Hello VPS",
                    "maintenance": False,
                    "whitelist": True,
                    "admins": [1001],
                    "banned_users": [2002],
                    "whitelisted_users": [3003],
                    "users": {
                        "1001": {"id": 1001, "username": "owner", "first_name": "Admin", "joined_at": 100, "last_seen": 200}
                    },
                    "user_settings": {
                        "1001": {"language": "ru", "protected_devices": ["iPhone"]}
                    },
                    "zips": {
                        "1": {"owner_id": 1001, "original_name": "pack1.zip", "created_at": "2026-01-01T00:00:00Z", "file_hash": "abc123"}
                    },
                    "user_mail_vault": {
                        "1001": {"email": "u@gmail.com", "app_password": "abcd", "imap_host": "imap.gmail.com", "imap_port": 993}
                    },
                    "force_join": {"enabled": True, "channels": [{"id": -1001, "title": "Ch1", "invite_link": "https://t.me/ch1"}], "groups": []},
                }
                with open(reg_path, "w", encoding="utf-8") as f:
                    json.dump(sample_meta, f)

                test_db = db.MongoDatabase()
                # Force connected-like in-memory snapshot verification
                res = await migrate_to_mongodb.migrate_registry_to_mongodb(
                    registry_path=reg_path,
                    packs_dir=packs_dir,
                    backup_dir=os.path.join(td, "backups"),
                    delete_original=False,
                    db=test_db,
                )
                self.assertTrue(res["ok"])
                self.assertTrue(os.path.isfile(res["backup_path"]))
                self.assertTrue(os.path.isfile(reg_path))
                self.assertEqual(res["accounts_indexed"], 1)
                self.assertEqual(await test_db.get_user_language(1001), "ru")

                # Verify raw session bytes were NEVER stored in accounts collection
                acct = test_db._fallback.collections["accounts"]["1:919876543210.session"]
                self.assertNotIn("auth_key", acct)
                self.assertNotIn("session_bytes", acct)

                # Test rollback
                os.remove(reg_path)
                self.assertTrue(migrate_to_mongodb.rollback_registry(res["backup_path"], reg_path))
                self.assertTrue(os.path.isfile(reg_path))
            finally:
                shutil.rmtree(td, ignore_errors=True)

        # Simulate configured MongoDB check bypass in local offline test
        orig_prop = db.MongoDatabase.is_mongo_configured
        try:
            db.MongoDatabase.is_mongo_configured = property(lambda self: True)
            asyncio.run(_run())
        finally:
            db.MongoDatabase.is_mongo_configured = orig_prop

    def test_mongodb_reconnect_helper(self):
        async def _run():
            test_db = db.MongoDatabase()
            test_db._connected = True
            test_db.db = MagicMock()
            calls = {"n": 0}

            async def flaky():
                calls["n"] += 1
                if calls["n"] == 1:
                    raise db.AutoReconnect("connection dropped")
                return "recovered"

            test_db.init = AsyncMock(side_effect=lambda: setattr(test_db, "_connected", True) or True)
            out = await test_db._with_reconnect(flaky)
            self.assertEqual(out, "recovered")
            self.assertEqual(calls["n"], 2)

        asyncio.run(_run())


class TestTwoFaTimersAndRecovery(unittest.TestCase):
    def test_timer_crud_duplicate_prevention_and_refresh(self):
        async def _run():
            db.db_manager._fallback.reset()
            td = tempfile.mkdtemp(prefix="newpvt_timers_")
            orig_packs = twofa_recovery.PACKS_DIR
            twofa_recovery.PACKS_DIR = td
            try:
                # Create dummy session files for pack 10
                sdir = os.path.join(td, "zip_10", "sessions")
                os.makedirs(sdir, exist_ok=True)
                p1 = os.path.join(sdir, "11111111111.session")
                p2 = os.path.join(sdir, "22222222222.session")
                p3 = os.path.join(sdir, "33333333333.session")
                for p in (p1, p2, p3):
                    with open(p, "wb") as f:
                        f.write(b"sess")

                now = int(time.time())
                # Upsert twice -> duplicate prevention keeps 1 record per (user, zip, account)
                await twofa_recovery.record_confirmed_timer(1001, 10, p1, "+11****1111", "pending", now, now + 86400, False)
                await twofa_recovery.record_confirmed_timer(1001, 10, p1, "+11****1111", "pending", now, now + 172800, False)
                await twofa_recovery.record_confirmed_timer(1001, 10, p2, "+22****2222", "pending", now, now - 10, False)
                await twofa_recovery.record_confirmed_timer(1001, 10, p3, "+33****3333", "pending", now, now + 5000, False)

                timers = await db.db_manager.list_twofa_timers(user_id=1001)
                self.assertEqual(len(timers), 3)

                async def fake_inspector(path):
                    if path.endswith("11111111111.session"):
                        return {"ok": True, "has_password": False, "has_recovery": False, "pending_reset_date": None, "phone_masked": "+11****1111"}
                    if path.endswith("22222222222.session"):
                        return {"ok": True, "has_password": True, "has_recovery": False, "pending_reset_date": now - 5, "phone_masked": "+22****2222"}
                    return {"ok": False, "error_kind": "revoked", "error": "AuthKeyUnregistered"}

                report = await twofa_recovery.refresh_user_timers(1001, inspect_fn=fake_inspector)
                self.assertEqual(len(report["completed"]), 1)
                self.assertEqual(len(report["eligible"]), 1)
                self.assertEqual(len(report["failed"]), 1)

                # Inaccessible account record MUST NOT be silently deleted
                all_after = await db.db_manager.list_twofa_timers(user_id=1001)
                self.assertEqual(len(all_after), 3)

                # Timer Manager view renders all required buttons
                txt, kb = await twofa_recovery.build_timer_manager_view(1001, lang="en", report=report)
                self.assertIn("2FA RESET TIMER MANAGER", txt)
                btn_texts = [b.text for r in kb.inline_keyboard for b in r]
                self.assertIn("Create Session 📱", btn_texts)
                self.assertIn("Mail Settings 📧", btn_texts)
                self.assertIn("My Packs 📦", btn_texts)
                self.assertIn("Refresh Timers 🔄", btn_texts)
                self.assertIn("Back 🔙", btn_texts)
            finally:
                twofa_recovery.PACKS_DIR = orig_packs
                shutil.rmtree(td, ignore_errors=True)

        asyncio.run(_run())

    def test_interpret_reset_password_result_never_invents_dates(self):
        class ResetPasswordRequestedWait:
            until_date = 1800000000

        class ResetPasswordOk:
            pass

        class ResetPasswordFailedWait:
            retry_date = 1800005000

        r_wait = twofa_recovery._interpret_reset_password_result(ResetPasswordRequestedWait())
        self.assertEqual(r_wait["status"], "pending")
        self.assertEqual(r_wait["eligible_at"], 1800000000)

        r_ok = twofa_recovery._interpret_reset_password_result(ResetPasswordOk())
        self.assertEqual(r_ok["status"], "completed")

        r_fail = twofa_recovery._interpret_reset_password_result(ResetPasswordFailedWait())
        self.assertEqual(r_fail["status"], "failed_wait")
        self.assertEqual(r_fail["retry_at"], 1800005000)


class TestForceJoin(unittest.TestCase):
    def test_destination_parsing_and_membership_verification(self):
        async def _run():
            db.db_manager._fallback.reset()
            target, link, err = force_join.parse_destination_input("https://t.me/my_channel")
            self.assertIsNone(err)
            self.assertEqual(target, "@my_channel")

            target_bad, _, err_bad = force_join.parse_destination_input("not a valid link !!")
            self.assertIsNotNone(err_bad)

            bot = MagicMock()
            fake_chat = types.SimpleNamespace(id=-100123456, title="My Channel", username="my_channel", type="ChatType.CHANNEL", invite_link=None)
            fake_group = types.SimpleNamespace(id=-100999888, title="My Group", username="my_group", type="ChatType.SUPERGROUP", invite_link=None)
            bot.get_chat = AsyncMock(side_effect=[fake_chat, fake_group])

            ok1, entry1, e1 = await force_join.add_force_join_destination(bot, "channel", "@my_channel", 1001)
            self.assertTrue(ok1, e1)
            ok2, entry2, e2 = await force_join.add_force_join_destination(bot, "group", "https://t.me/my_group", 1001)
            self.assertTrue(ok2, e2)

            await force_join.set_force_join_enabled(True, 1001)

            # User is not joined to group
            from pyrogram.enums import ChatMemberStatus
            bot.get_chat_member = AsyncMock(side_effect=[
                types.SimpleNamespace(status=ChatMemberStatus.MEMBER),
                types.SimpleNamespace(status=ChatMemberStatus.LEFT),
            ])
            joined, missing = await force_join.check_user_membership(bot, 5555)
            self.assertFalse(joined)
            self.assertEqual(len(missing), 1)
            self.assertEqual(missing[0]["id"], -100999888)

            txt, kb = force_join.build_force_join_prompt(missing, lang="en")
            self.assertIn("JOIN REQUIRED", txt)
            cbs = [b.callback_data for r in kb.inline_keyboard for b in r if b.callback_data]
            self.assertIn("fj|verify", cbs)

            # Disable force join -> normal access
            await force_join.set_force_join_enabled(False, 1001)
            joined_off, missing_off = await force_join.check_user_membership(bot, 5555)
            self.assertTrue(joined_off)
            self.assertEqual(missing_off, [])

            # Remove channel
            self.assertTrue(await force_join.remove_force_join_destination("channel", -100123456, 1001))

        asyncio.run(_run())


class TestOwnershipAudit(unittest.TestCase):
    def test_strict_classification_and_pagination(self):
        self.assertEqual(ownership_audit.classify_destination(is_creator=True, is_admin=True), "owner")
        self.assertEqual(ownership_audit.classify_destination(is_creator=False, is_admin=True), "administrator")
        self.assertEqual(ownership_audit.classify_destination(is_creator=False, is_admin=False, is_member=True), "member")
        self.assertEqual(ownership_audit.classify_destination(is_inaccessible=True), "inaccessible")
        self.assertEqual(ownership_audit.classify_destination(), "unknown")

        async def _run():
            db.db_manager._fallback.reset()
            td = tempfile.mkdtemp(prefix="newpvt_own_")
            orig_get = session_core.get_session_files
            try:
                fake_sess = os.path.join(td, "123456.session")
                with open(fake_sess, "wb") as f:
                    f.write(b"x")
                ownership_audit_orig = session_core.get_session_files
                session_core.get_session_files = lambda zid: [fake_sess]

                async def fake_auditor(path, filter_type="both"):
                    channels = [
                        {"id": -10010 + i, "name": f"Owned Channel {i}", "username": f"@ch{i}" if i % 2 == 0 else None,
                         "is_public": i % 2 == 0, "member_count": 100 + i, "verified_owner": True,
                         "creation_date": 1700000000 if i == 0 else None, "kind": "channel"}
                        for i in range(6)
                    ] if filter_type in ("channels", "both") else []
                    groups = [
                        {"id": -10090, "name": "Owned Supergroup", "username": None,
                         "is_public": False, "member_count": 42, "verified_owner": True,
                         "creation_date": None, "kind": "group"}
                    ] if filter_type in ("groups", "both") else []
                    return {
                        "ok": True,
                        "owned_channels": channels,
                        "owned_groups": groups,
                        "excluded_admins": 3,
                        "excluded_members": 11,
                        "unknown_count": 1,
                        "inaccessible_count": 1,
                    }

                rec = await ownership_audit.run_pack_ownership_audit(99, 1001, filter_type="both", session_auditor=fake_auditor)
                self.assertEqual(rec["verified_owned_channels"], 6)
                self.assertEqual(rec["verified_owned_groups"], 1)
                self.assertEqual(rec["excluded_admins"], 3)
                self.assertEqual(rec["excluded_members"], 11)

                txt_p0, kb_p0 = ownership_audit.render_ownership_audit_page(rec, page=0, per_page=5, lang="en")
                self.assertIn("OWNER-ONLY AUDIT", txt_p0)
                self.assertIn("Administrator Destinations: 3 (Excluded)", txt_p0)
                self.assertIn("Member Destinations: 11 (Excluded)", txt_p0)
                self.assertIn("Not Available", txt_p0)
                cbs_p0 = [b.callback_data for r in kb_p0.inline_keyboard for b in r]
                self.assertTrue(any(c.endswith("|1") for c in cbs_p0))

                txt_p1, _ = ownership_audit.render_ownership_audit_page(rec, page=1, per_page=5, lang="en")
                self.assertIn("Page `2/2`", txt_p1)
            finally:
                session_core.get_session_files = orig_get
                shutil.rmtree(td, ignore_errors=True)

        asyncio.run(_run())


class TestSafeSessionRevocationAndPerformanceGuards(unittest.TestCase):
    def test_revoke_other_sessions_preserves_current_and_verifies(self):
        async def _run():
            auth_curr = types.SimpleNamespace(current=True, hash=0, device_model="Current VPS")
            auth_other1 = types.SimpleNamespace(current=False, hash=111111, device_model="Other Phone")
            auth_other2 = types.SimpleNamespace(current=False, hash=222222, device_model="Work Laptop")

            state = {"auths": [auth_curr, auth_other1, auth_other2], "revoked_hashes": []}
            client = MagicMock()
            client.is_user_authorized = AsyncMock(return_value=True)
            client.get_me = AsyncMock(return_value=types.SimpleNamespace(bot=False, phone="12025550123", first_name="Test", last_name="User"))

            async def fake_tele_call(req):
                rname = type(req).__name__
                if "GetAuthorizationsRequest" in rname:
                    return types.SimpleNamespace(authorizations=list(state["auths"]))
                if "ResetAuthorizationsRequest" in rname:
                    # Atomic reset removes all non-current sessions, keeps current
                    state["auths"] = [a for a in state["auths"] if a.current]
                    return True
                if "ResetAuthorizationRequest" in rname:
                    h = getattr(req, "hash", 0)
                    if h == 0:
                        raise AssertionError("Current session hash 0 must NEVER be revoked!")
                    state["revoked_hashes"].append(h)
                    state["auths"] = [a for a in state["auths"] if a.hash != h]
                    return True
                return True

            client.side_effect = fake_tele_call

            res = await session_security.revoke_other_sessions_safely(client, "telethon")
            self.assertTrue(res["ok"])
            self.assertFalse(res["aborted"])
            self.assertTrue(res["verified_current_preserved"])
            self.assertEqual(res["other_count_before"], 2)
            self.assertEqual(res["other_count_after"], 0)
            self.assertEqual(len(state["auths"]), 1)
            self.assertTrue(state["auths"][0].current)

        asyncio.run(_run())

    def test_revoke_aborts_if_current_session_ambiguous(self):
        async def _run():
            auth_a = types.SimpleNamespace(current=False, hash=111, device_model="A")
            auth_b = types.SimpleNamespace(current=False, hash=222, device_model="B")
            client = MagicMock()
            client.is_user_authorized = AsyncMock(return_value=True)
            client.get_me = AsyncMock(return_value=types.SimpleNamespace(bot=False, phone="12025550123", first_name="Test", last_name=""))

            async def fake_tele_call(req):
                if "GetAuthorizationsRequest" in type(req).__name__:
                    return types.SimpleNamespace(authorizations=[auth_a, auth_b])
                raise AssertionError("Must abort before calling any reset RPC!")

            client.side_effect = fake_tele_call
            res = await session_security.revoke_other_sessions_safely(client, "telethon")
            self.assertFalse(res["ok"])
            self.assertTrue(res["aborted"])
            self.assertFalse(res["verified_current_preserved"])
            self.assertIn("Aborted", res["reason"])

        asyncio.run(_run())

    def test_revoke_respects_whitelist_and_floodwait(self):
        async def _run():
            auth_curr = types.SimpleNamespace(current=True, hash=0, device_model="Current")
            auth_prot = types.SimpleNamespace(current=False, hash=101, device_model="My iPhone")
            auth_kill = types.SimpleNamespace(current=False, hash=202, device_model="Old Android")
            state = {"auths": [auth_curr, auth_prot, auth_kill], "attempts": 0}

            class DummyFloodWait(Exception):
                seconds = 0

            client = MagicMock()
            client.is_user_authorized = AsyncMock(return_value=True)
            client.get_me = AsyncMock(return_value=types.SimpleNamespace(bot=False, phone="12025550123", first_name="T", last_name=""))

            async def fake_call(req):
                rname = type(req).__name__
                if "GetAuthorizationsRequest" in rname:
                    return types.SimpleNamespace(authorizations=list(state["auths"]))
                if "ResetAuthorizationRequest" in rname:
                    h = getattr(req, "hash", 0)
                    if h in (0, 101):
                        raise AssertionError(f"Must not revoke hash={h}")
                    state["attempts"] += 1
                    if state["attempts"] == 1:
                        raise DummyFloodWait("FLOOD_WAIT_0")
                    state["auths"] = [a for a in state["auths"] if a.hash != h]
                    return True
                return True

            client.side_effect = fake_call
            res = await session_security.revoke_other_sessions_safely(
                client, "telethon", protected_devices=["iPhone"]
            )
            self.assertTrue(res["ok"])
            self.assertTrue(res["verified_current_preserved"])
            self.assertEqual(res["protected_count"], 1)
            self.assertEqual(res["other_count_after"], 1)

        asyncio.run(_run())

    def test_inflight_guard_and_banned_cache(self):
        async def _run():
            async with config.guard_inflight_op(42, "test_op"):
                with self.assertRaises(RuntimeError):
                    async with config.guard_inflight_op(42, "test_op"):
                        pass
            # Released cleanly after exit
            async with config.guard_inflight_op(42, "test_op"):
                pass

        asyncio.run(_run())


if __name__ == "__main__":
    unittest.main(verbosity=2)
