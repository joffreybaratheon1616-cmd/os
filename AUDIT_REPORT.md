# Maintenance and safety audit

## Changes made

- Changed `config.is_authorized()` to fail closed: an empty `ADMIN_IDS` now denies access instead of granting access to everyone.
- Kept the legacy standalone mailbox utility filenames for deployment compatibility, but deactivated their mailbox-claiming, credential-harvesting, and authentication-code forwarding behavior. These utilities are not imported by the main bot.
- Added `.gitignore` rules for `.env`, Telegram session files, registry data, logs, bytecode, and local virtual environments.

## Validation performed

- Python bytecode compilation / syntax validation across the project.
- JSON parsing of all translation files.
- ZIP archive integrity validation.

## Not verified in this environment

The live Telegram bot, Telegram login flows, MongoDB connectivity, provider mail access, and external proxy behavior require valid operator-owned credentials and live services. The project dependencies could not be installed because this environment has no package-index/network access; therefore the pytest suite could not be executed here.

## Deployment checklist

1. Install dependencies with `python -m pip install -r requirements.txt`.
2. Copy `.env.example` to `.env` and set real Telegram API credentials, bot token, and at least one numeric `ADMIN_IDS` entry.
3. Configure a private MongoDB database and verify network allowlisting.
4. Run `python -m compileall -q .`.
5. Run `pytest -q` in the deployment environment.
6. Start the bot and verify `/start`, an admin-only command, database persistence, and graceful restart using test accounts.

Do not upload `.env`, session files, or live authentication codes into source control or support chats.
