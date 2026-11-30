# Ubuntu VPS Deployment Guide — NewPVT Telegram Session Manager

This guide covers deploying **NewPVT** on **Ubuntu 22.04 / 24.04 LTS** with **MongoDB**, **systemd** auto-restart, and secure session permissions.

---

## 1. System Prerequisites

```bash
sudo apt update && sudo apt upgrade -y
sudo apt install -y python3 python3-venv python3-pip gnupg curl unzip
```

---

## 2. Install & Configure MongoDB

Install MongoDB Community Edition (or configure a remote MongoDB Atlas / self-hosted URI):

```bash
# Example for Ubuntu 22.04/24.04 (check MongoDB official repo for your exact codename)
curl -fsSL https://www.mongodb.org/static/pgp/server-7.0.asc | \
  sudo gpg -o /usr/share/keyrings/mongodb-server-7.0.gpg --dearmor

echo "deb [ arch=amd64,arm64 signed-by=/usr/share/keyrings/mongodb-server-7.0.gpg ] https://repo.mongodb.org/apt/ubuntu $(lsb_release -cs)/mongodb-org/7.0 multiverse" | \
  sudo tee /etc/apt/sources.list.d/mongodb-org-7.0.list

sudo apt update
sudo apt install -y mongodb-org
sudo systemctl enable --now mongod
sudo systemctl status mongod --no-pager
```

Verify MongoDB is listening:
```bash
mongosh --eval "db.adminCommand('ping')"
```

---

## 3. Application Setup

```bash
sudo mkdir -p /opt/newpvt
sudo chown -R $USER:$USER /opt/newpvt
cd /opt/newpvt

# Unzip the project here, then:
python3 -m venv venv
source venv/bin/activate
pip install --upgrade pip
pip install -r requirements.txt
```

Configure environment variables:
```bash
cp .env.example .env
nano .env
chmod 600 .env
```

Required variables in `.env`:
- `API_ID`
- `API_HASH`
- `BOT_TOKEN`
- `ADMIN_IDS`
- `MONGODB_URI` (e.g. `mongodb://127.0.0.1:27017`)
- `MONGODB_DATABASE` (e.g. `newpvt`)

Secure session storage permissions:
```bash
mkdir -p /opt/newpvt/accstore_data/packs
chmod 700 /opt/newpvt/accstore_data /opt/newpvt/accstore_data/packs
```

---

## 4. Migrate Existing `registry.json` to MongoDB (Idempotent)

If you have existing data in `accstore_data/registry.json`:
```bash
cd /opt/newpvt
source venv/bin/activate
python migrate_to_mongodb.py --registry accstore_data/registry.json --packs-dir accstore_data/packs
```
This backs up `registry.json` to `accstore_data/backups/` first, migrates all metadata into MongoDB, and verifies counts and relationships without deleting `registry.json`. Raw `.session` files remain on disk under `accstore_data/packs/`.

---

## 5. Run with `systemd` (Crash Recovery, Reboot Startup & SSH-Disconnect Safe)

1. Edit `deploy/newpvt-bot.service` if your user or path differs from `ubuntu` / `/opt/newpvt`.
2. Install and start the service:
```bash
sudo cp deploy/newpvt-bot.service /etc/systemd/system/newpvt-bot.service
sudo systemctl daemon-reload
sudo systemctl enable newpvt-bot
sudo systemctl start newpvt-bot
```

---

## 6. Service Management & Log Inspection

- **Check status:**
  ```bash
  sudo systemctl status newpvt-bot
  ```
- **Restart service:**
  ```bash
  sudo systemctl restart newpvt-bot
  ```
- **Stop service:**
  ```bash
  sudo systemctl stop newpvt-bot
  ```
- **Live log inspection:**
  ```bash
  sudo journalctl -u newpvt-bot -f
  ```
- **Recent 200 log lines:**
  ```bash
  sudo journalctl -u newpvt-bot -n 200 --no-pager
  ```
