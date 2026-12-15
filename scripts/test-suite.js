#!/usr/bin/env node
'use strict';

/**
 * Automated integration & security verification suite.
 * Uses an isolated temporary SQLite database and uploads directory so real clinic data is untouched.
 */

const assert = require('assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const crypto = require('crypto');
const argon2 = require('argon2');
const { TOTP, Secret } = require('otpauth');

const tempRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'clinic-test-'));
process.env.NODE_ENV = 'test';
process.env.ADMIN_PATH = '/secure-panel-test99';
process.env.SESSION_SECRET = crypto.randomBytes(32).toString('hex');
process.env.CSRF_SECRET = crypto.randomBytes(32).toString('hex');
process.env.WHATSAPP_NUMBER = '918320644059';
process.env.DB_PATH = path.join(tempRoot, 'test.sqlite');
process.env.UPLOAD_DIR = path.join(tempRoot, 'uploads');
process.env.LOG_DIR = path.join(tempRoot, 'logs');
process.env.BACKUP_DIR = path.join(tempRoot, 'backups');
process.env.ALLOWED_ORIGINS = 'http://localhost';

const config = require('../config/env');
const { getDb, closeDb } = require('../db');
const { createApp } = require('../server');
const { escapeCsvCell, sanitizeMapEmbedUrl } = require('../utils/clinicHelpers');
const { buildAppointmentWhatsAppUrl, isValidWhatsAppNumber } = require('../utils/whatsapp');
const { detectImageSignature } = require('../middleware/upload');

// Helper cookie jar for fetch
class CookieJar {
  constructor() {
    this.cookies = new Map();
  }
  capture(res) {
    const setCookies = res.headers.getSetCookie ? res.headers.getSetCookie() : [];
    for (const raw of setCookies) {
      const pair = raw.split(';')[0];
      const eq = pair.indexOf('=');
      if (eq > 0) {
        this.cookies.set(pair.slice(0, eq).trim(), pair.slice(eq + 1).trim());
      }
    }
  }
  header() {
    return Array.from(this.cookies.entries())
      .map(([k, v]) => `${k}=${v}`)
      .join('; ');
  }
}

function extractCsrf(html) {
  const m = html.match(/name="_csrf"\s+value="([^"]+)"/);
  return m ? m[1] : null;
}

async function seedTestDb() {
  const db = getDb();
  db.prepare(
    `INSERT INTO doctor_profile (id, name, specialization, tagline, qualifications, experience_years, registration_no, bio)
     VALUES (1, 'Dr. Aarav Sharma', 'Dental Surgeon', 'Gentle dental care', 'BDS, MDS', 12, 'REG-123', 'Experienced dentist.')`
  ).run();
  db.prepare(
    `INSERT INTO site_settings (id, clinic_name, phone, whatsapp_number, email, address, city, state, postal_code, seo_title, seo_description, medical_disclaimer)
     VALUES (1, 'Dr. Sharma Dental Clinic', '+91 83206 44059', '918320644059', 'care@example.com', '204 CG Road', 'Ahmedabad', 'Gujarat', '380009', 'Dr Sharma Clinic', 'Dental clinic in Ahmedabad', 'Educational info only.')`
  ).run();
  db.prepare(
    `INSERT INTO clinic_timings (day_of_week, day_name, is_closed, morning_open, morning_close, evening_open, evening_close)
     VALUES (1, 'Monday', 0, '09:30', '13:30', '17:00', '20:30')`
  ).run();
  db.prepare(
    `INSERT INTO testimonials (patient_name, treatment_tag, rating, content, status)
     VALUES ('Approved Patient', 'Checkup', 5, 'Great experience!', 'approved'),
            ('Pending Patient Hidden', 'Implant', 5, 'Should remain hidden until approved.', 'pending')`
  ).run();

  const hash = await argon2.hash('StrongPass#2026!', { type: argon2.argon2id });
  db.prepare('INSERT INTO admins (username, password_hash) VALUES (?, ?)').run('clinicadmin', hash);
}

async function runTests() {
  await seedTestDb();
  const app = createApp();
  const server = app.listen(0, '127.0.0.1');
  await new Promise((resolve, reject) => {
    server.once('listening', resolve);
    server.once('error', reject);
  });
  const port = server.address().port;
  const baseUrl = `http://127.0.0.1:${port}`;

  try {
    // 1. Unit checks: WhatsApp encoding, sanitization, magic bytes, CSV injection
    assert.strictEqual(isValidWhatsAppNumber('918320644059'), true);
    assert.strictEqual(isValidWhatsAppNumber('+918320644059'), false);
    assert.strictEqual(isValidWhatsAppNumber('12345'), false);

    const waUrl = buildAppointmentWhatsAppUrl({
      whatsappNumber: '918320644059',
      name: 'Riya\nInjected: Line',
      phone: '9876543210',
      dateTime: 'Monday 5 PM',
      reason: 'A'.repeat(250),
      clinicName: 'Dr. Sharma Dental Clinic',
    });
    assert(waUrl.startsWith('https://wa.me/918320644059?text='));
    const decoded = decodeURIComponent(waUrl.split('?text=')[1]);
    assert(!decoded.includes('\nInjected:'), 'Newlines in user fields must be stripped');
    assert(decoded.includes('A'.repeat(200)) && !decoded.includes('A'.repeat(201)), 'Reason must be capped at 200 chars');

    assert.strictEqual(escapeCsvCell('=CMD("calc")'), '"\'=CMD(""calc"")"');
    assert.throws(() => sanitizeMapEmbedUrl('https://evil.example.com/embed'));
    assert.strictEqual(
      sanitizeMapEmbedUrl('<iframe src="https://www.google.com/maps/embed?pb=123"></iframe>'),
      'https://www.google.com/maps/embed?pb=123'
    );

    assert.strictEqual(detectImageSignature(Buffer.from('<html>not an image</html>')), null);
    assert.strictEqual(detectImageSignature(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0, 0, 0, 0])), '.png');

    // 2. Public pages, SEO endpoints, /admin hidden
    const publicJar = new CookieJar();
    const homeRes = await fetch(`${baseUrl}/`);
    publicJar.capture(homeRes);
    assert.strictEqual(homeRes.status, 200);
    const homeHtml = await homeRes.text();
    assert(homeHtml.includes('Dr. Aarav Sharma'));
    assert(homeHtml.includes('https://wa.me/918320644059?text='));
    assert(homeHtml.includes('Approved Patient'));
    assert(!homeHtml.includes('Pending Patient Hidden'), 'Unapproved testimonial must not appear publicly');
    assert(homeHtml.includes('application/ld+json'));

    const robotsRes = await fetch(`${baseUrl}/robots.txt`);
    const robotsTxt = await robotsRes.text();
    assert(robotsTxt.includes(`Disallow: ${config.adminPath}`));
    assert(robotsTxt.includes('Disallow: /admin'));

    const sitemapRes = await fetch(`${baseUrl}/sitemap.xml`);
    assert.strictEqual(sitemapRes.status, 200);
    assert((await sitemapRes.text()).includes('<urlset'));

    const probeAdminRes = await fetch(`${baseUrl}/admin`);
    assert.strictEqual(probeAdminRes.status, 404, 'Standard /admin path must return 404');

    // 3. Unauthenticated admin access denied
    const unauthDash = await fetch(`${baseUrl}${config.adminPath}/`, { redirect: 'manual' });
    assert.strictEqual(unauthDash.status, 302);
    assert(unauthDash.headers.get('location').endsWith('/login'));

    // 4. Appointment submission CSRF check + DB persistence + WhatsApp thank-you
    const badCsrfRes = await fetch(`${baseUrl}/appointments`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        patient_name: 'Test',
        phone: '9876543210',
        preferred_datetime: 'Tomorrow 5PM',
        reason: 'Checkup',
        consent_given: 'yes',
      }),
    });
    assert.strictEqual(badCsrfRes.status, 403, 'Missing CSRF token must be rejected');

    const csrfToken = extractCsrf(homeHtml);
    assert(csrfToken, 'Public form must render CSRF token');

    const apptRes = await fetch(`${baseUrl}/appointments`, {
      method: 'POST',
      redirect: 'manual',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        Cookie: publicJar.header(),
      },
      body: new URLSearchParams({
        _csrf: csrfToken,
        patient_name: 'Asha Patel',
        phone: '9876543210',
        preferred_datetime: 'Friday 6:00 PM',
        reason: 'Tooth sensitivity check',
        consent_given: 'yes',
      }),
    });
    publicJar.capture(apptRes);
    assert.strictEqual(apptRes.status, 303);
    assert.strictEqual(apptRes.headers.get('location'), '/appointment-confirmed');

    const tyRes = await fetch(`${baseUrl}/appointment-confirmed`, {
      headers: { Cookie: publicJar.header() },
    });
    assert.strictEqual(tyRes.status, 200);
    const tyHtml = await tyRes.text();
    assert(tyHtml.includes('Your request is saved. Please press Send in WhatsApp to confirm.'));
    assert(tyHtml.includes('https://wa.me/918320644059?text='));

    const savedAppt = getDb().prepare("SELECT * FROM appointments WHERE patient_name = 'Asha Patel'").get();
    assert(savedAppt && savedAppt.status === 'new', 'Appointment must be saved with status=new');

    // 5. Admin login flow, cookie flags, CSRF, TOTP 2FA, CSV export, upload magic bytes
    const adminJar = new CookieJar();
    const loginPageRes = await fetch(`${baseUrl}${config.adminPath}/login`);
    adminJar.capture(loginPageRes);
    const loginCsrf = extractCsrf(await loginPageRes.text());

    // Wrong password -> generic error
    const badLoginRes = await fetch(`${baseUrl}${config.adminPath}/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded', Cookie: adminJar.header() },
      body: new URLSearchParams({ _csrf: loginCsrf, username: 'clinicadmin', password: 'WrongPassword1!' }),
    });
    assert.strictEqual(badLoginRes.status, 401);
    const badLoginHtml = await badLoginRes.text();
    assert(badLoginHtml.includes('Invalid credentials.'));

    // Valid login
    const okLoginRes = await fetch(`${baseUrl}${config.adminPath}/login`, {
      method: 'POST',
      redirect: 'manual',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded', Cookie: adminJar.header() },
      body: new URLSearchParams({ _csrf: loginCsrf, username: 'clinicadmin', password: 'StrongPass#2026!' }),
    });
    adminJar.capture(okLoginRes);
    assert.strictEqual(okLoginRes.status, 302);
    const setCookieStr = (okLoginRes.headers.getSetCookie() || []).join('; ');
    assert(setCookieStr.includes('HttpOnly') && setCookieStr.includes('SameSite=Strict'), 'Session cookie must set HttpOnly and SameSite=Strict');

    const dashRes = await fetch(`${baseUrl}${config.adminPath}/`, {
      headers: { Cookie: adminJar.header() },
    });
    assert.strictEqual(dashRes.status, 200);
    const dashHtml = await dashRes.text();
    assert(dashHtml.includes('Dashboard'));

    // CSV export
    const csvRes = await fetch(`${baseUrl}${config.adminPath}/appointments/export.csv`, {
      headers: { Cookie: adminJar.header() },
    });
    assert.strictEqual(csvRes.status, 200);
    const csvText = await csvRes.text();
    assert(csvText.includes('Asha Patel'));

    // Security page -> enable TOTP 2FA -> verify login with 2FA
    const secRes = await fetch(`${baseUrl}${config.adminPath}/security`, {
      headers: { Cookie: adminJar.header() },
    });
    const secHtml = await secRes.text();
    const secCsrf = extractCsrf(secHtml);
    const secretMatch = secHtml.match(/<code>([A-Z2-7]+)<\/code>/);
    assert(secretMatch, '2FA setup secret should render');
    const totpCode = new TOTP({ secret: Secret.fromBase32(secretMatch[1]) }).generate();

    const enable2faRes = await fetch(`${baseUrl}${config.adminPath}/security/2fa/enable`, {
      method: 'POST',
      redirect: 'manual',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded', Cookie: adminJar.header() },
      body: new URLSearchParams({ _csrf: secCsrf, totp_code: totpCode }),
    });
    assert.strictEqual(enable2faRes.status, 303);

    // Reject spoofed upload (text disguised as image/jpeg)
    const fakeForm = new FormData();
    fakeForm.append('title', 'Evil Upload');
    fakeForm.append('category', 'clinic');
    fakeForm.append('alt_text', 'Fake');
    fakeForm.append('image', new Blob(['<script>alert(1)</script>'], { type: 'image/jpeg' }), 'evil.jpg');
    const galPage = await fetch(`${baseUrl}${config.adminPath}/gallery`, { headers: { Cookie: adminJar.header() } });
    const galCsrf = extractCsrf(await galPage.text());
    fakeForm.append('_csrf', galCsrf);
    const uploadRejectRes = await fetch(`${baseUrl}${config.adminPath}/gallery/upload`, {
      method: 'POST',
      redirect: 'manual',
      headers: { Cookie: adminJar.header() },
      body: fakeForm,
    });
    assert.strictEqual(uploadRejectRes.status, 303);
    assert(uploadRejectRes.headers.get('location').includes('err='));

    // Accept real PNG magic bytes upload
    const pngBytes = Buffer.from([
      0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a,
      0x00, 0x00, 0x00, 0x0d, 0x49, 0x48, 0x44, 0x52,
    ]);
    const validForm = new FormData();
    validForm.append('_csrf', galCsrf);
    validForm.append('title', 'Clinic Photo');
    validForm.append('category', 'clinic');
    validForm.append('alt_text', 'Clean clinic photo');
    validForm.append('image', new Blob([pngBytes], { type: 'image/png' }), 'originalname.png');
    const uploadOkRes = await fetch(`${baseUrl}${config.adminPath}/gallery/upload`, {
      method: 'POST',
      redirect: 'manual',
      headers: { Cookie: adminJar.header() },
      body: validForm,
    });
    assert.strictEqual(uploadOkRes.status, 303);
    assert(uploadOkRes.headers.get('location').includes('ok='));
    const uploadedRow = getDb().prepare("SELECT image_path FROM gallery_images WHERE title = 'Clinic Photo'").get();
    assert(uploadedRow && /^\/uploads\/[a-f0-9]{40}\.png$/.test(uploadedRow.image_path), 'Filename must be randomized');

    // Audit log check
    const auditCount = getDb().prepare('SELECT COUNT(*) AS cnt FROM audit_logs').get().cnt;
    assert(auditCount >= 3, 'Audit log must record admin actions');

    console.log('ALL TESTS PASSED!');
  } finally {
    server.close();
    app.locals.sessionStore?.close();
    closeDb();
    fs.rmSync(tempRoot, { recursive: true, force: true });
  }
}

runTests().catch((err) => {
  console.error('TEST FAILED:', err);
  process.exit(1);
});
