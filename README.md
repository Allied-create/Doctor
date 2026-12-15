# Doctor & Clinic Portfolio Template (Security-Hardened)

A lightweight, reusable, production-ready Doctor / Clinic portfolio website with a completely separate, hardened admin panel. Designed to run smoothly on modest hardware (e.g., Intel i3 / 8GB RAM laptops and low-cost VPS instances) with zero heavy frontend frameworks or build pipelines.

## Tech Stack
- **Backend:** Node.js + Express
- **Database:** SQLite via `better-sqlite3` (WAL mode, parameterized queries only)
- **Templating:** EJS (server-rendered, output-escaped)
- **Frontend:** HTML5, CSS3 (light/dark CSS variables), minimal vanilla JavaScript
- **Security:** `argon2` (`argon2id`), `express-session` (SQLite store), `helmet` (strict CSP), `express-rate-limit`, `express-validator`, `hpp`, `cors`, `multer` (magic-byte verified uploads), `otpauth` + `qrcode` (optional TOTP 2FA)

---

## Project Structure

```text
doctor-clinic-portfolio/
├── admin/                  # Separate admin panel (routes, auth middleware, views, assets)
├── public-site/            # Visitor-facing website (routes, views, css/js/images)
├── config/                 # Environment loader & structured file logger
├── db/                     # SQLite schema, DB connection, SQLite session store
├── middleware/             # Security headers, CSRF, upload validation, error handler
├── utils/                  # WhatsApp URL builder, Open/Closed calculator, CSV/URL helpers
├── scripts/                # seed.js, backup-db.js, test-suite.js
├── uploads/                # Non-executable image upload storage (outside code folders)
├── logs/                   # App, security, and error logs
├── backups/                # Automated SQLite backups
├── create-admin.js         # One-time CLI admin creator & password reset tool
├── server.js               # Express entry point
├── CUSTOMIZE.md            # Client onboarding & customization guide
└── .env.example            # Environment template (copy to .env)
```

---

## Quick Setup (Local Development)

1. **Install dependencies:**
   ```bash
   npm install
   ```

2. **Create `.env` from `.env.example`:**
   Generate strong 64-char hex secrets for `SESSION_SECRET` and `CSRF_SECRET`:
   ```bash
   node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"
   ```
   Update `ADMIN_PATH` (e.g., `/secure-panel-9x4m7q` — never `/admin`) and `WHATSAPP_NUMBER` (e.g., `918320644059`).

3. **Seed demo data ("Dr. Sharma Dental Clinic"):**
   ```bash
   npm run seed
   ```

4. **Create the first admin user via CLI (no public signup exists):**
   ```bash
   npm run create-admin
   ```
   *(To reset an admin password later via CLI: `node create-admin.js --reset`)*

5. **Run the server:**
   ```bash
   npm start
   ```
   Visit `http://localhost:3000` for the public website and `http://localhost:3000<ADMIN_PATH>` for the admin panel.

6. **Run the automated security & functional test suite:**
   ```bash
   npm test
   ```

---

## Daily Automated SQLite Backup

Run a live WAL-safe backup manually anytime:
```bash
npm run backup
```
It creates a timestamped snapshot in `./backups/` and retains the latest 30 backups.

- **Linux (cron at 02:00 AM daily):**
  ```cron
  0 2 * * * cd /var/www/clinic-portfolio && /usr/bin/node scripts/backup-db.js >> logs/backup.log 2>&1
  ```
- **Windows Task Scheduler:**
  Create a daily task running `node.exe` with argument `scripts\backup-db.js` and "Start in" set to the project directory.

---

## Deployment Guide

### Option A: Ubuntu VPS (Nginx + PM2 + Let's Encrypt HTTPS)
1. Provision a 1 vCPU / 1GB+ RAM VPS with Node.js 20+ LTS.
2. Clone your repo, run `npm ci --omit=dev`.
3. Create `.env` with `NODE_ENV=production`, `TRUST_PROXY=1`, `FORCE_HTTPS=true`, `SITE_URL=https://clinicdomain.com`, `ALLOWED_ORIGINS=https://clinicdomain.com`, and a unique `ADMIN_PATH`.
4. Run `npm run seed` (or configure via admin) and `npm run create-admin`.
5. Start with PM2:
   ```bash
   pm2 start server.js --name clinic-portfolio
   pm2 save
   ```
6. Configure Nginx as a reverse proxy to `127.0.0.1:3000` with `proxy_set_header X-Forwarded-Proto $scheme;` and `proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;`, and enable TLS via Certbot (`certbot --nginx`).

### Option B: Render or Railway
1. Attach a **Persistent Disk** mounted at `/data` (required so SQLite DB, `/uploads`, `/logs`, and `/backups` survive redeploys!).
2. Set `DB_PATH=/data/clinic.sqlite`, `UPLOAD_DIR=/data/uploads`, `LOG_DIR=/data/logs`, `BACKUP_DIR=/data/backups`.
3. Set `NODE_ENV=production`, `TRUST_PROXY=1`, `FORCE_HTTPS=true`, `SITE_URL`, `ALLOWED_ORIGINS`, `ADMIN_PATH`, `SESSION_SECRET`, `CSRF_SECRET`, and `WHATSAPP_NUMBER`.
4. Build command: `npm ci --omit=dev` | Start command: `node server.js`.
5. Open the platform shell once after deploy to run `npm run seed` and `npm run create-admin`.

---

## Security Implementation Checklist

| Requirement | Implementation | File(s) |
|---|---|---|
| Argon2id password hashing | `argon2.argon2id` (64 MiB memory, timeCost 3) | `create-admin.js`, `admin/routes/adminRoutes.js` |
| CLI-only admin creation & reset | Interactive CLI `create-admin.js`; zero public signup/email reset routes | `create-admin.js` |
| Hardened SQLite sessions | `express-session` with `httpOnly`, `sameSite=strict`, `secure` in prod, `regenerate()` on login/2FA/pw change | `server.js`, `db/sqliteSessionStore.js`, `admin/routes/adminRoutes.js` |
| Deny-by-default admin auth + 30m idle timeout | `requireAdminAuth` middleware applied before all admin routes | `admin/middleware/adminAuth.js` |
| Non-obvious admin path + `/admin` block | Configurable `ADMIN_PATH` in `.env`; `/admin` returns 404 | `config/env.js`, `middleware/security.js` |
| Login brute-force protection | 5 attempts / 15 min IP rate limit + DB account lockout (`failed_attempts`, `locked_until`) + generic `"Invalid credentials"` + dummy hash timing protection | `middleware/security.js`, `admin/routes/adminRoutes.js` |
| Optional TOTP 2FA | Google Authenticator TOTP (`otpauth` + `qrcode`) setup & login verification | `admin/routes/adminRoutes.js`, `admin/views/security.ejs` |
| Optional Admin IP Allowlist | `ADMIN_IP_ALLOWLIST` env checked by `adminIpAllowlist` middleware | `middleware/security.js` |
| Strict CSP & Security Headers | `helmet` with strict `default-src 'self'`, `script-src 'self'`, `style-src 'self'`, `frame-ancestors 'none'`, `wa.me` & Google Maps embed whitelisted | `middleware/security.js` |
| CSRF protection | Session synchronizer token on admin forms; HMAC-signed double-submit cookie on public forms (`crypto.timingSafeEqual`) | `middleware/csrf.js` |
| Input validation & XSS prevention | `express-validator` on every route, EJS `<%= ... %>` escaping, safe static SVG map, validated map embed URLs | `public-site/routes/publicRoutes.js`, `admin/routes/adminRoutes.js`, `utils/clinicHelpers.js` |
| SQL Injection prevention | Parameterized `?` queries exclusively in `better-sqlite3` | `db/index.js`, all routes |
| Rate limiting, Honeypot & CAPTCHA | Global + strict public form rate limiters, hidden honeypot field, optional reCAPTCHA/hCaptcha | `middleware/security.js`, `utils/clinicHelpers.js` |
| Body limits, CORS, HPP | `64kb`/`32kb` body caps, exact-origin CORS allowlist, `hpp` | `server.js`, `middleware/security.js` |
| Safe file uploads | Memory buffer max 2MB, MIME + binary magic-byte inspection (`jpg`/`png`/`webp`), 40-hex random filename in `/uploads` with `nosniff` | `middleware/upload.js`, `server.js` |
| Privacy & DPDP Act compliance | Minimal patient fields only (no medical history), required consent checkbox, Privacy Policy & Medical Disclaimer pages | `public-site/views/*`, `db/schema.sql` |
| Error handling & Audit logs | Centralized error handler (no stack traces sent to users), `/logs/*.log`, `audit_logs` table, CSV formula injection protection | `middleware/errorHandler.js`, `config/logger.js`, `db/index.js`, `utils/clinicHelpers.js` |

---

## Suggested Future Improvements
1. **Multi-language Support (English / Hindi / Gujarati):** Add a lightweight JSON dictionary loader (`locales/en.json`, `hi.json`, `gu.json`) with a `?lang=` / cookie switcher so regional clinics can serve patients in their preferred language without changing templates.
2. **Online Consultation Fee / Token Payment:** Integrate Razorpay Payment Links or UPI intent confirmation after slot approval (keeping PCI scope off the clinic server).
3. **Appointment Slot Conflict Prevention:** Let doctors define slot durations (e.g., 15-minute intervals) and automatically grey out already-confirmed slots in the booking picker.
4. **Automated Patient Reminders:** Use the optional WhatsApp Business Cloud API flag to send 24-hour appointment reminders via a scheduled job.
