'use strict';

const crypto = require('crypto');
const express = require('express');
const argon2 = require('argon2');
const { TOTP, Secret } = require('otpauth');
const QRCode = require('qrcode');
const { body, validationResult } = require('express-validator');

const config = require('../../config/env');
const logger = require('../../config/logger');
const { getDb, logAudit, getSiteSettings, getDoctorProfile } = require('../../db');
const { adminLoginRateLimiter, getClientIp } = require('../../middleware/security');
const { attachAdminCsrf, verifyAdminCsrf } = require('../../middleware/csrf');
const { uploadMemory, persistValidatedImage, deleteUploadedFileIfLocal } = require('../../middleware/upload');
const { requireAdminAuth } = require('../middleware/adminAuth');
const { SERVICE_ICONS, getAllowedIconKeys } = require('../../utils/icons');
const { isValidWhatsAppNumber } = require('../../utils/whatsapp');
const {
  sanitizeMapEmbedUrl,
  sanitizeHttpUrl,
  sanitizeHexColor,
  escapeCsvCell,
} = require('../../utils/clinicHelpers');

const router = express.Router();

const ARGON2_OPTIONS = {
  type: argon2.argon2id,
  memoryCost: 65536,
  timeCost: 3,
  parallelism: 1,
};

// Precomputed dummy argon2id hash used when username does not exist to prevent timing enumeration
const DUMMY_HASH =
  '$argon2id$v=19$m=65536,t=3,p=1$c29tZXNhbHR2YWx1ZTEyMw$8cQ3mO5cF9W7w4J3x6kY7N2pQ1R5tU9vW3yZ0aB4cD8';

const MAX_FAILED_ATTEMPTS = 5;
const LOCKOUT_MS = 15 * 60 * 1000;

function renderAdmin(res, viewName, data = {}) {
  return res.render(viewName, {
    adminPath: config.adminPath,
    activeNav: '',
    flashOk: res.req.query.ok || null,
    flashErr: res.req.query.err || null,
    ...data,
  });
}

function redirectWithMsg(res, subPath, type, msg) {
  const sep = subPath.includes('?') ? '&' : '?';
  return res.redirect(303, `${config.adminPath}${subPath}${sep}${type}=${encodeURIComponent(msg)}`);
}

// ============================================================================
// PUBLIC-TO-ADMIN-PATH AUTH ROUTES (Login & 2FA)
// ============================================================================

router.get('/login', attachAdminCsrf, (req, res) => {
  if (req.session && req.session.adminId) {
    return res.redirect(`${config.adminPath}/`);
  }
  return renderAdmin(res, 'login', {
    errorMsg: req.query.expired ? 'Session expired due to 30 minutes of inactivity. Please log in again.' : null,
  });
});

router.post(
  '/login',
  adminLoginRateLimiter,
  attachAdminCsrf,
  verifyAdminCsrf,
  [
    body('username').trim().isLength({ min: 1, max: 64 }),
    body('password').isLength({ min: 1, max: 200 }),
  ],
  async (req, res, next) => {
    try {
      const errors = validationResult(req);
      if (!errors.isEmpty()) {
        return renderAdmin(res, 'login', { errorMsg: 'Invalid credentials.' });
      }

      const username = String(req.body.username || '').trim();
      const password = String(req.body.password || '');
      const clientIp = getClientIp(req);
      const userAgent = req.get('user-agent') || '';
      const db = getDb();

      const admin = db.prepare('SELECT * FROM admins WHERE username = ?').get(username);

      // Always verify against a hash so response timing does not reveal username existence
      const hashToVerify = admin ? admin.password_hash : DUMMY_HASH;
      let passwordOk = false;
      try {
        passwordOk = await argon2.verify(hashToVerify, password);
      } catch (_err) {
        passwordOk = false;
      }

      if (!admin) {
        logger.security('Failed admin login (unknown username)', { ip: clientIp });
        return res.status(401).render('login', {
          adminPath: config.adminPath,
          csrfToken: res.locals.csrfToken,
          errorMsg: 'Invalid credentials.',
        });
      }

      // Enforce temporary account lockout after repeated failures
      if (admin.locked_until && Number(admin.locked_until) > Date.now()) {
        logger.security('Login attempt on temporarily locked admin account', {
          admin: admin.username,
          ip: clientIp,
        });
        return res.status(401).render('login', {
          adminPath: config.adminPath,
          csrfToken: res.locals.csrfToken,
          errorMsg: 'Invalid credentials.',
        });
      }

      if (!passwordOk) {
        const nextFailed = Number(admin.failed_attempts || 0) + 1;
        const lockUntil = nextFailed >= MAX_FAILED_ATTEMPTS ? Date.now() + LOCKOUT_MS : null;
        db.prepare('UPDATE admins SET failed_attempts = ?, locked_until = ? WHERE id = ?').run(
          nextFailed,
          lockUntil,
          admin.id
        );
        logAudit({
          adminId: admin.id,
          adminUsername: admin.username,
          action: lockUntil ? 'ADMIN_LOCKED_OUT' : 'ADMIN_LOGIN_FAILED',
          entityType: 'admin',
          entityId: String(admin.id),
          details: lockUntil ? `Account locked for 15 min after ${nextFailed} failed attempts` : 'Wrong password',
          ipAddress: clientIp,
          userAgent,
        });
        logger.security('Failed admin password check', { admin: admin.username, ip: clientIp });

        return res.status(401).render('login', {
          adminPath: config.adminPath,
          csrfToken: res.locals.csrfToken,
          errorMsg: 'Invalid credentials.',
        });
      }

      // Reset failure counter on valid password
      db.prepare('UPDATE admins SET failed_attempts = 0, locked_until = NULL WHERE id = ?').run(admin.id);

      // Regenerate session ID to prevent session fixation
      return req.session.regenerate((regenErr) => {
        if (regenErr) return next(regenErr);

        req.session.csrfToken = crypto.randomBytes(32).toString('hex');

        if (admin.totp_enabled && admin.totp_secret) {
          req.session.pendingAdminId = admin.id;
          req.session.pendingExpiresAt = Date.now() + 5 * 60 * 1000;
          return req.session.save((saveErr) => {
            if (saveErr) return next(saveErr);
            return res.redirect(`${config.adminPath}/login/2fa`);
          });
        }

        req.session.adminId = admin.id;
        req.session.adminUsername = admin.username;
        req.session.lastActivityAt = Date.now();

        db.prepare(
          "UPDATE admins SET last_login_at = datetime('now'), last_login_ip = ? WHERE id = ?"
        ).run(clientIp, admin.id);

        logAudit({
          adminId: admin.id,
          adminUsername: admin.username,
          action: 'ADMIN_LOGIN',
          entityType: 'admin',
          entityId: String(admin.id),
          details: 'Successful password login',
          ipAddress: clientIp,
          userAgent,
        });

        return req.session.save((saveErr) => {
          if (saveErr) return next(saveErr);
          return res.redirect(`${config.adminPath}/`);
        });
      });
    } catch (err) {
      return next(err);
    }
  }
);

router.get('/login/2fa', attachAdminCsrf, (req, res) => {
  if (!req.session?.pendingAdminId || Date.now() > Number(req.session.pendingExpiresAt || 0)) {
    return res.redirect(`${config.adminPath}/login`);
  }
  return renderAdmin(res, 'login-2fa', { errorMsg: null });
});

router.post(
  '/login/2fa',
  adminLoginRateLimiter,
  attachAdminCsrf,
  verifyAdminCsrf,
  [body('totp_code').trim().matches(/^\d{6}$/).withMessage('Enter a 6-digit authenticator code.')],
  (req, res, next) => {
    try {
      if (!req.session?.pendingAdminId || Date.now() > Number(req.session.pendingExpiresAt || 0)) {
        return res.redirect(`${config.adminPath}/login`);
      }

      const errors = validationResult(req);
      if (!errors.isEmpty()) {
        return renderAdmin(res, 'login-2fa', { errorMsg: 'Invalid authenticator code.' });
      }

      const db = getDb();
      const admin = db.prepare('SELECT * FROM admins WHERE id = ?').get(req.session.pendingAdminId);
      if (!admin || !admin.totp_enabled || !admin.totp_secret) {
        return res.redirect(`${config.adminPath}/login`);
      }

      const totp = new TOTP({
        secret: Secret.fromBase32(admin.totp_secret),
        digits: 6,
        period: 30,
      });

      const delta = totp.validate({ token: req.body.totp_code, window: 1 });
      const clientIp = getClientIp(req);
      const userAgent = req.get('user-agent') || '';

      if (delta === null) {
        logAudit({
          adminId: admin.id,
          adminUsername: admin.username,
          action: 'ADMIN_2FA_FAILED',
          entityType: 'admin',
          entityId: String(admin.id),
          details: 'Invalid TOTP verification code',
          ipAddress: clientIp,
          userAgent,
        });
        return res.status(401).render('login-2fa', {
          adminPath: config.adminPath,
          csrfToken: res.locals.csrfToken,
          errorMsg: 'Invalid authenticator code.',
        });
      }

      return req.session.regenerate((regenErr) => {
        if (regenErr) return next(regenErr);

        req.session.csrfToken = crypto.randomBytes(32).toString('hex');
        req.session.adminId = admin.id;
        req.session.adminUsername = admin.username;
        req.session.lastActivityAt = Date.now();

        db.prepare(
          "UPDATE admins SET last_login_at = datetime('now'), last_login_ip = ? WHERE id = ?"
        ).run(clientIp, admin.id);

        logAudit({
          adminId: admin.id,
          adminUsername: admin.username,
          action: 'ADMIN_LOGIN_2FA',
          entityType: 'admin',
          entityId: String(admin.id),
          details: 'Successful password + TOTP 2FA login',
          ipAddress: clientIp,
          userAgent,
        });

        return req.session.save((saveErr) => {
          if (saveErr) return next(saveErr);
          return res.redirect(`${config.adminPath}/`);
        });
      });
    } catch (err) {
      return next(err);
    }
  }
);

// ============================================================================
// DENY-BY-DEFAULT AUTH GATE FOR ALL REMAINING ADMIN ROUTES
// ============================================================================
router.use(requireAdminAuth);
router.use(attachAdminCsrf);

router.post('/logout', verifyAdminCsrf, (req, res) => {
  const adminId = req.admin.id;
  const adminUsername = req.admin.username;
  logAudit({
    adminId,
    adminUsername,
    action: 'ADMIN_LOGOUT',
    entityType: 'admin',
    entityId: String(adminId),
    details: 'Explicit admin logout',
    ipAddress: getClientIp(req),
    userAgent: req.get('user-agent') || '',
  });
  req.session.destroy(() => {
    res.clearCookie('clinic_admin_sid');
    return res.redirect(`${config.adminPath}/login`);
  });
});

// ============================================================================
// DASHBOARD
// ============================================================================
router.get('/', (req, res) => {
  const db = getDb();
  const counts = {
    newAppointments: db.prepare("SELECT COUNT(*) AS cnt FROM appointments WHERE status = 'new'").get().cnt,
    unreadMessages: db.prepare('SELECT COUNT(*) AS cnt FROM contact_messages WHERE is_read = 0').get().cnt,
    pendingTestimonials: db.prepare("SELECT COUNT(*) AS cnt FROM testimonials WHERE status = 'pending'").get().cnt,
    totalServices: db.prepare('SELECT COUNT(*) AS cnt FROM services').get().cnt,
  };
  const recentAppointments = db
    .prepare('SELECT * FROM appointments ORDER BY id DESC LIMIT 5')
    .all();
  const recentAudits = db
    .prepare('SELECT * FROM audit_logs ORDER BY id DESC LIMIT 8')
    .all();

  return renderAdmin(res, 'dashboard', {
    activeNav: 'dashboard',
    counts,
    recentAppointments,
    recentAudits,
  });
});

// ============================================================================
// DOCTOR PROFILE
// ============================================================================
router.get('/profile', (_req, res) => {
  const doctor = getDoctorProfile();
  return renderAdmin(res, 'profile', { activeNav: 'profile', doctor });
});

router.post(
  '/profile',
  uploadMemory.single('photo'),
  verifyAdminCsrf,
  [
    body('name').trim().isLength({ min: 2, max: 100 }).withMessage('Doctor name is required.'),
    body('specialization').trim().isLength({ min: 2, max: 120 }).withMessage('Specialization is required.'),
    body('tagline').trim().isLength({ min: 2, max: 200 }).withMessage('Tagline is required.'),
    body('qualifications').trim().isLength({ min: 2, max: 250 }).withMessage('Qualifications are required.'),
    body('experience_years').isInt({ min: 0, max: 80 }).withMessage('Experience years must be 0-80.'),
    body('registration_no').trim().isLength({ min: 2, max: 80 }).withMessage('Registration number is required.'),
    body('bio').trim().isLength({ min: 10, max: 2500 }).withMessage('Bio must be 10-2500 characters.'),
  ],
  (req, res) => {
    const errors = validationResult(req);
    if (!errors.isEmpty()) {
      return redirectWithMsg(res, '/profile', 'err', errors.array().map((e) => e.msg).join(' '));
    }

    const db = getDb();
    const existing = getDoctorProfile();
    let nextPhotoPath = existing.photo_path;

    try {
      if (req.file) {
        nextPhotoPath = persistValidatedImage(req.file);
        if (existing.photo_path) {
          deleteUploadedFileIfLocal(existing.photo_path);
        }
      }
    } catch (uploadErr) {
      return redirectWithMsg(res, '/profile', 'err', uploadErr.message);
    }

    db.prepare(
      `INSERT INTO doctor_profile (id, name, specialization, tagline, qualifications, experience_years, registration_no, bio, photo_path, updated_at)
       VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?, datetime('now'))
       ON CONFLICT(id) DO UPDATE SET
         name = excluded.name,
         specialization = excluded.specialization,
         tagline = excluded.tagline,
         qualifications = excluded.qualifications,
         experience_years = excluded.experience_years,
         registration_no = excluded.registration_no,
         bio = excluded.bio,
         photo_path = excluded.photo_path,
         updated_at = datetime('now')`
    ).run(
      req.body.name,
      req.body.specialization,
      req.body.tagline,
      req.body.qualifications,
      Number(req.body.experience_years),
      req.body.registration_no,
      req.body.bio,
      nextPhotoPath
    );

    logAudit({
      adminId: req.admin.id,
      adminUsername: req.admin.username,
      action: 'UPDATE_DOCTOR_PROFILE',
      entityType: 'doctor_profile',
      entityId: '1',
      details: req.file ? 'Updated profile and photo' : 'Updated profile details',
      ipAddress: getClientIp(req),
      userAgent: req.get('user-agent') || '',
    });

    return redirectWithMsg(res, '/profile', 'ok', 'Doctor profile saved.');
  }
);

// ============================================================================
// SERVICES CRUD
// ============================================================================
router.get('/services', (_req, res) => {
  const db = getDb();
  const services = db.prepare('SELECT * FROM services ORDER BY sort_order ASC, id ASC').all();
  return renderAdmin(res, 'services', {
    activeNav: 'services',
    services,
    icons: SERVICE_ICONS,
  });
});

router.post(
  '/services/create',
  verifyAdminCsrf,
  [
    body('title').trim().isLength({ min: 2, max: 100 }),
    body('description').trim().isLength({ min: 5, max: 500 }),
    body('icon').isIn(getAllowedIconKeys()),
    body('fee').optional({ checkFalsy: true }).trim().isLength({ max: 40 }),
    body('sort_order').optional({ checkFalsy: true }).isInt({ min: 0, max: 999 }),
  ],
  (req, res) => {
    const errors = validationResult(req);
    if (!errors.isEmpty()) {
      return redirectWithMsg(res, '/services', 'err', 'Please check service fields.');
    }

    const db = getDb();
    const info = db
      .prepare('INSERT INTO services (title, description, icon, fee, sort_order, is_active) VALUES (?, ?, ?, ?, ?, 1)')
      .run(
        req.body.title,
        req.body.description,
        req.body.icon,
        req.body.fee || '',
        Number(req.body.sort_order || 0)
      );

    logAudit({
      adminId: req.admin.id,
      adminUsername: req.admin.username,
      action: 'CREATE_SERVICE',
      entityType: 'service',
      entityId: String(info.lastInsertRowid),
      details: req.body.title,
      ipAddress: getClientIp(req),
      userAgent: req.get('user-agent') || '',
    });

    return redirectWithMsg(res, '/services', 'ok', 'Service added.');
  }
);

router.post(
  '/services/:id/update',
  verifyAdminCsrf,
  [
    body('title').trim().isLength({ min: 2, max: 100 }),
    body('description').trim().isLength({ min: 5, max: 500 }),
    body('icon').isIn(getAllowedIconKeys()),
    body('fee').optional({ checkFalsy: true }).trim().isLength({ max: 40 }),
    body('sort_order').optional({ checkFalsy: true }).isInt({ min: 0, max: 999 }),
  ],
  (req, res) => {
    const id = Number(req.params.id);
    if (!Number.isInteger(id) || id <= 0) return redirectWithMsg(res, '/services', 'err', 'Invalid service ID.');

    const errors = validationResult(req);
    if (!errors.isEmpty()) {
      return redirectWithMsg(res, '/services', 'err', 'Invalid service input.');
    }

    const db = getDb();
    db.prepare(
      'UPDATE services SET title = ?, description = ?, icon = ?, fee = ?, sort_order = ?, is_active = ? WHERE id = ?'
    ).run(
      req.body.title,
      req.body.description,
      req.body.icon,
      req.body.fee || '',
      Number(req.body.sort_order || 0),
      req.body.is_active === '1' ? 1 : 0,
      id
    );

    logAudit({
      adminId: req.admin.id,
      adminUsername: req.admin.username,
      action: 'UPDATE_SERVICE',
      entityType: 'service',
      entityId: String(id),
      details: req.body.title,
      ipAddress: getClientIp(req),
      userAgent: req.get('user-agent') || '',
    });

    return redirectWithMsg(res, '/services', 'ok', 'Service updated.');
  }
);

router.post('/services/:id/delete', verifyAdminCsrf, (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isInteger(id) || id <= 0) return redirectWithMsg(res, '/services', 'err', 'Invalid service ID.');

  const db = getDb();
  db.prepare('DELETE FROM services WHERE id = ?').run(id);
  logAudit({
    adminId: req.admin.id,
    adminUsername: req.admin.username,
    action: 'DELETE_SERVICE',
    entityType: 'service',
    entityId: String(id),
    ipAddress: getClientIp(req),
    userAgent: req.get('user-agent') || '',
  });
  return redirectWithMsg(res, '/services', 'ok', 'Service deleted.');
});

// ============================================================================
// CLINIC TIMINGS
// ============================================================================
router.get('/timings', (_req, res) => {
  const db = getDb();
  const timings = db
    .prepare('SELECT * FROM clinic_timings ORDER BY CASE WHEN day_of_week = 0 THEN 7 ELSE day_of_week END ASC')
    .all();
  return renderAdmin(res, 'timings', { activeNav: 'timings', timings });
});

router.post('/timings', verifyAdminCsrf, (req, res) => {
  const db = getDb();
  const timePattern = /^(\d{2}:\d{2})?$/;

  const updateStmt = db.prepare(
    `UPDATE clinic_timings
     SET is_closed = ?, morning_open = ?, morning_close = ?, evening_open = ?, evening_close = ?, note = ?
     WHERE day_of_week = ?`
  );

  const tx = db.transaction(() => {
    for (let day = 0; day <= 6; day += 1) {
      const isClosed = req.body[`closed_${day}`] === '1' ? 1 : 0;
      const mOpen = String(req.body[`m_open_${day}`] || '').trim();
      const mClose = String(req.body[`m_close_${day}`] || '').trim();
      const eOpen = String(req.body[`e_open_${day}`] || '').trim();
      const eClose = String(req.body[`e_close_${day}`] || '').trim();
      const note = String(req.body[`note_${day}`] || '').trim().slice(0, 80);

      if (!timePattern.test(mOpen) || !timePattern.test(mClose) || !timePattern.test(eOpen) || !timePattern.test(eClose)) {
        throw new Error('Times must be in HH:MM 24-hour format (e.g. 09:30).');
      }
      updateStmt.run(isClosed, mOpen, mClose, eOpen, eClose, note, day);
    }
  });

  try {
    tx();
    logAudit({
      adminId: req.admin.id,
      adminUsername: req.admin.username,
      action: 'UPDATE_CLINIC_TIMINGS',
      entityType: 'clinic_timings',
      ipAddress: getClientIp(req),
      userAgent: req.get('user-agent') || '',
    });
    return redirectWithMsg(res, '/timings', 'ok', 'Clinic timings updated.');
  } catch (err) {
    return redirectWithMsg(res, '/timings', 'err', err.message);
  }
});

// ============================================================================
// APPOINTMENTS (Search, Filter, Status Update, CSV Export)
// ============================================================================
router.get('/appointments', (req, res) => {
  const db = getDb();
  const statusFilter = ['new', 'confirmed', 'completed', 'cancelled'].includes(req.query.status)
    ? req.query.status
    : 'all';
  const q = String(req.query.q || '').trim().slice(0, 80);

  let sql = 'SELECT * FROM appointments WHERE 1=1';
  const params = [];

  if (statusFilter !== 'all') {
    sql += ' AND status = ?';
    params.push(statusFilter);
  }
  if (q) {
    sql += ' AND (patient_name LIKE ? OR phone LIKE ? OR reason LIKE ?)';
    const like = `%${q}%`;
    params.push(like, like, like);
  }
  sql += ' ORDER BY id DESC LIMIT 250';

  const appointments = db.prepare(sql).all(...params);
  return renderAdmin(res, 'appointments', {
    activeNav: 'appointments',
    appointments,
    statusFilter,
    searchQuery: q,
  });
});

router.get('/appointments/export.csv', (req, res) => {
  const db = getDb();
  const statusFilter = ['new', 'confirmed', 'completed', 'cancelled'].includes(req.query.status)
    ? req.query.status
    : 'all';

  const rows =
    statusFilter === 'all'
      ? db.prepare('SELECT * FROM appointments ORDER BY id DESC').all()
      : db.prepare('SELECT * FROM appointments WHERE status = ? ORDER BY id DESC').all(statusFilter);

  const header = ['ID', 'Patient Name', 'Phone', 'Preferred Date/Time', 'Reason', 'Status', 'Admin Notes', 'Created At'];
  const lines = [header.map(escapeCsvCell).join(',')];
  for (const r of rows) {
    lines.push(
      [
        r.id,
        r.patient_name,
        r.phone,
        r.preferred_datetime,
        r.reason,
        r.status,
        r.admin_notes,
        r.created_at,
      ]
        .map(escapeCsvCell)
        .join(',')
    );
  }

  logAudit({
    adminId: req.admin.id,
    adminUsername: req.admin.username,
    action: 'EXPORT_APPOINTMENTS_CSV',
    entityType: 'appointments',
    details: `Exported ${rows.length} rows (filter=${statusFilter})`,
    ipAddress: getClientIp(req),
    userAgent: req.get('user-agent') || '',
  });

  res.setHeader('Content-Type', 'text/csv; charset=utf-8');
  res.setHeader('Content-Disposition', 'attachment; filename="clinic-appointments.csv"');
  return res.send(lines.join('\r\n'));
});

router.post(
  '/appointments/:id/status',
  verifyAdminCsrf,
  [
    body('status').isIn(['new', 'confirmed', 'completed', 'cancelled']),
    body('admin_notes').optional({ checkFalsy: true }).trim().isLength({ max: 300 }),
  ],
  (req, res) => {
    const id = Number(req.params.id);
    if (!Number.isInteger(id) || id <= 0) return redirectWithMsg(res, '/appointments', 'err', 'Invalid ID.');

    const errors = validationResult(req);
    if (!errors.isEmpty()) return redirectWithMsg(res, '/appointments', 'err', 'Invalid appointment status.');

    const db = getDb();
    db.prepare(
      "UPDATE appointments SET status = ?, admin_notes = ?, updated_at = datetime('now') WHERE id = ?"
    ).run(req.body.status, req.body.admin_notes || '', id);

    logAudit({
      adminId: req.admin.id,
      adminUsername: req.admin.username,
      action: 'UPDATE_APPOINTMENT_STATUS',
      entityType: 'appointment',
      entityId: String(id),
      details: `status=${req.body.status}`,
      ipAddress: getClientIp(req),
      userAgent: req.get('user-agent') || '',
    });

    return redirectWithMsg(res, '/appointments', 'ok', `Appointment #${id} updated.`);
  }
);

router.post('/appointments/:id/delete', verifyAdminCsrf, (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isInteger(id) || id <= 0) return redirectWithMsg(res, '/appointments', 'err', 'Invalid ID.');
  const db = getDb();
  db.prepare('DELETE FROM appointments WHERE id = ?').run(id);
  logAudit({
    adminId: req.admin.id,
    adminUsername: req.admin.username,
    action: 'DELETE_APPOINTMENT',
    entityType: 'appointment',
    entityId: String(id),
    ipAddress: getClientIp(req),
    userAgent: req.get('user-agent') || '',
  });
  return redirectWithMsg(res, '/appointments', 'ok', 'Appointment deleted.');
});

// ============================================================================
// CONTACT MESSAGES
// ============================================================================
router.get('/messages', (_req, res) => {
  const db = getDb();
  const messages = db.prepare('SELECT * FROM contact_messages ORDER BY id DESC LIMIT 200').all();
  return renderAdmin(res, 'messages', { activeNav: 'messages', messages });
});

router.post('/messages/:id/toggle-read', verifyAdminCsrf, (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isInteger(id) || id <= 0) return redirectWithMsg(res, '/messages', 'err', 'Invalid ID.');
  const db = getDb();
  db.prepare('UPDATE contact_messages SET is_read = CASE WHEN is_read = 1 THEN 0 ELSE 1 END WHERE id = ?').run(id);
  return redirectWithMsg(res, '/messages', 'ok', 'Message status updated.');
});

router.post('/messages/:id/delete', verifyAdminCsrf, (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isInteger(id) || id <= 0) return redirectWithMsg(res, '/messages', 'err', 'Invalid ID.');
  const db = getDb();
  db.prepare('DELETE FROM contact_messages WHERE id = ?').run(id);
  logAudit({
    adminId: req.admin.id,
    adminUsername: req.admin.username,
    action: 'DELETE_MESSAGE',
    entityType: 'contact_message',
    entityId: String(id),
    ipAddress: getClientIp(req),
    userAgent: req.get('user-agent') || '',
  });
  return redirectWithMsg(res, '/messages', 'ok', 'Message deleted.');
});

// ============================================================================
// TESTIMONIALS (Approve / Reject / Delete / Add)
// ============================================================================
router.get('/testimonials', (_req, res) => {
  const db = getDb();
  const testimonials = db.prepare('SELECT * FROM testimonials ORDER BY id DESC').all();
  return renderAdmin(res, 'testimonials', { activeNav: 'testimonials', testimonials });
});

router.post(
  '/testimonials/:id/moderate',
  verifyAdminCsrf,
  [body('status').isIn(['approved', 'rejected', 'pending'])],
  (req, res) => {
    const id = Number(req.params.id);
    if (!Number.isInteger(id) || id <= 0) return redirectWithMsg(res, '/testimonials', 'err', 'Invalid ID.');
    const errors = validationResult(req);
    if (!errors.isEmpty()) return redirectWithMsg(res, '/testimonials', 'err', 'Invalid status.');

    const db = getDb();
    db.prepare('UPDATE testimonials SET status = ? WHERE id = ?').run(req.body.status, id);
    logAudit({
      adminId: req.admin.id,
      adminUsername: req.admin.username,
      action: 'MODERATE_TESTIMONIAL',
      entityType: 'testimonial',
      entityId: String(id),
      details: `status=${req.body.status}`,
      ipAddress: getClientIp(req),
      userAgent: req.get('user-agent') || '',
    });
    return redirectWithMsg(res, '/testimonials', 'ok', `Testimonial marked ${req.body.status}.`);
  }
);

router.post('/testimonials/:id/delete', verifyAdminCsrf, (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isInteger(id) || id <= 0) return redirectWithMsg(res, '/testimonials', 'err', 'Invalid ID.');
  const db = getDb();
  db.prepare('DELETE FROM testimonials WHERE id = ?').run(id);
  logAudit({
    adminId: req.admin.id,
    adminUsername: req.admin.username,
    action: 'DELETE_TESTIMONIAL',
    entityType: 'testimonial',
    entityId: String(id),
    ipAddress: getClientIp(req),
    userAgent: req.get('user-agent') || '',
  });
  return redirectWithMsg(res, '/testimonials', 'ok', 'Testimonial deleted.');
});

// ============================================================================
// GALLERY CRUD (Strict Image Upload Validation)
// ============================================================================
router.get('/gallery', (_req, res) => {
  const db = getDb();
  const images = db.prepare('SELECT * FROM gallery_images ORDER BY sort_order ASC, id DESC').all();
  return renderAdmin(res, 'gallery', { activeNav: 'gallery', images });
});

router.post(
  '/gallery/upload',
  uploadMemory.single('image'),
  verifyAdminCsrf,
  [
    body('title').trim().isLength({ min: 2, max: 100 }).withMessage('Image title is required.'),
    body('category').isIn(['clinic', 'certificate', 'equipment']).withMessage('Invalid category.'),
    body('alt_text').trim().isLength({ min: 2, max: 150 }).withMessage('Alt text is required.'),
    body('sort_order').optional({ checkFalsy: true }).isInt({ min: 0, max: 999 }),
  ],
  (req, res) => {
    const errors = validationResult(req);
    if (!errors.isEmpty()) {
      return redirectWithMsg(res, '/gallery', 'err', errors.array().map((e) => e.msg).join(' '));
    }

    let imagePath;
    try {
      imagePath = persistValidatedImage(req.file);
    } catch (uploadErr) {
      return redirectWithMsg(res, '/gallery', 'err', uploadErr.message);
    }

    const db = getDb();
    const info = db
      .prepare('INSERT INTO gallery_images (title, category, image_path, alt_text, sort_order) VALUES (?, ?, ?, ?, ?)')
      .run(
        req.body.title,
        req.body.category,
        imagePath,
        req.body.alt_text,
        Number(req.body.sort_order || 0)
      );

    logAudit({
      adminId: req.admin.id,
      adminUsername: req.admin.username,
      action: 'UPLOAD_GALLERY_IMAGE',
      entityType: 'gallery_image',
      entityId: String(info.lastInsertRowid),
      details: `${req.body.category}: ${req.body.title}`,
      ipAddress: getClientIp(req),
      userAgent: req.get('user-agent') || '',
    });

    return redirectWithMsg(res, '/gallery', 'ok', 'Gallery image uploaded.');
  }
);

router.post('/gallery/:id/delete', verifyAdminCsrf, (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isInteger(id) || id <= 0) return redirectWithMsg(res, '/gallery', 'err', 'Invalid ID.');

  const db = getDb();
  const row = db.prepare('SELECT image_path FROM gallery_images WHERE id = ?').get(id);
  if (row) {
    deleteUploadedFileIfLocal(row.image_path);
    db.prepare('DELETE FROM gallery_images WHERE id = ?').run(id);
    logAudit({
      adminId: req.admin.id,
      adminUsername: req.admin.username,
      action: 'DELETE_GALLERY_IMAGE',
      entityType: 'gallery_image',
      entityId: String(id),
      ipAddress: getClientIp(req),
      userAgent: req.get('user-agent') || '',
    });
  }
  return redirectWithMsg(res, '/gallery', 'ok', 'Gallery image removed.');
});

// ============================================================================
// FAQS CRUD
// ============================================================================
router.get('/faqs', (_req, res) => {
  const db = getDb();
  const faqs = db.prepare('SELECT * FROM faqs ORDER BY sort_order ASC, id ASC').all();
  return renderAdmin(res, 'faqs', { activeNav: 'faqs', faqs });
});

router.post(
  '/faqs/create',
  verifyAdminCsrf,
  [
    body('question').trim().isLength({ min: 5, max: 200 }),
    body('answer').trim().isLength({ min: 5, max: 1000 }),
    body('sort_order').optional({ checkFalsy: true }).isInt({ min: 0, max: 999 }),
  ],
  (req, res) => {
    const errors = validationResult(req);
    if (!errors.isEmpty()) return redirectWithMsg(res, '/faqs', 'err', 'Check FAQ fields.');
    const db = getDb();
    const info = db
      .prepare('INSERT INTO faqs (question, answer, sort_order, is_active) VALUES (?, ?, ?, 1)')
      .run(req.body.question, req.body.answer, Number(req.body.sort_order || 0));
    logAudit({
      adminId: req.admin.id,
      adminUsername: req.admin.username,
      action: 'CREATE_FAQ',
      entityType: 'faq',
      entityId: String(info.lastInsertRowid),
      ipAddress: getClientIp(req),
      userAgent: req.get('user-agent') || '',
    });
    return redirectWithMsg(res, '/faqs', 'ok', 'FAQ created.');
  }
);

router.post(
  '/faqs/:id/update',
  verifyAdminCsrf,
  [
    body('question').trim().isLength({ min: 5, max: 200 }),
    body('answer').trim().isLength({ min: 5, max: 1000 }),
    body('sort_order').optional({ checkFalsy: true }).isInt({ min: 0, max: 999 }),
  ],
  (req, res) => {
    const id = Number(req.params.id);
    if (!Number.isInteger(id) || id <= 0) return redirectWithMsg(res, '/faqs', 'err', 'Invalid ID.');
    const errors = validationResult(req);
    if (!errors.isEmpty()) return redirectWithMsg(res, '/faqs', 'err', 'Invalid FAQ fields.');
    const db = getDb();
    db.prepare('UPDATE faqs SET question = ?, answer = ?, sort_order = ?, is_active = ? WHERE id = ?').run(
      req.body.question,
      req.body.answer,
      Number(req.body.sort_order || 0),
      req.body.is_active === '1' ? 1 : 0,
      id
    );
    logAudit({
      adminId: req.admin.id,
      adminUsername: req.admin.username,
      action: 'UPDATE_FAQ',
      entityType: 'faq',
      entityId: String(id),
      ipAddress: getClientIp(req),
      userAgent: req.get('user-agent') || '',
    });
    return redirectWithMsg(res, '/faqs', 'ok', 'FAQ updated.');
  }
);

router.post('/faqs/:id/delete', verifyAdminCsrf, (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isInteger(id) || id <= 0) return redirectWithMsg(res, '/faqs', 'err', 'Invalid ID.');
  const db = getDb();
  db.prepare('DELETE FROM faqs WHERE id = ?').run(id);
  logAudit({
    adminId: req.admin.id,
    adminUsername: req.admin.username,
    action: 'DELETE_FAQ',
    entityType: 'faq',
    entityId: String(id),
    ipAddress: getClientIp(req),
    userAgent: req.get('user-agent') || '',
  });
  return redirectWithMsg(res, '/faqs', 'ok', 'FAQ deleted.');
});

// ============================================================================
// SITE SETTINGS (WhatsApp number validated, Map embed sanitized, Theme & SEO)
// ============================================================================
router.get('/settings', (_req, res) => {
  const settings = getSiteSettings();
  return renderAdmin(res, 'settings', { activeNav: 'settings', settings });
});

router.post(
  '/settings',
  verifyAdminCsrf,
  [
    body('clinic_name').trim().isLength({ min: 2, max: 120 }).withMessage('Clinic name is required.'),
    body('phone').trim().isLength({ min: 6, max: 30 }).withMessage('Clinic phone is required.'),
    body('whatsapp_number')
      .trim()
      .custom((val) => {
        if (!isValidWhatsAppNumber(val)) {
          throw new Error('WhatsApp number must be digits only with country code + 10 digits (e.g. 918320644059).');
        }
        return true;
      }),
    body('email').optional({ checkFalsy: true }).trim().isEmail().isLength({ max: 120 }),
    body('address').trim().isLength({ min: 4, max: 250 }),
    body('city').trim().isLength({ min: 2, max: 80 }),
    body('state').trim().isLength({ min: 2, max: 80 }),
    body('postal_code').trim().isLength({ min: 3, max: 20 }),
    body('default_theme').isIn(['light', 'dark']),
    body('seo_title').trim().isLength({ min: 5, max: 140 }),
    body('seo_description').trim().isLength({ min: 10, max: 300 }),
    body('medical_disclaimer').trim().isLength({ min: 10, max: 1000 }),
  ],
  (req, res) => {
    const errors = validationResult(req);
    if (!errors.isEmpty()) {
      return redirectWithMsg(res, '/settings', 'err', errors.array().map((e) => e.msg).join(' '));
    }

    let safeMapUrl = '';
    let safeFb = '';
    let safeIg = '';
    let safeLi = '';
    let safeYt = '';
    try {
      safeMapUrl = sanitizeMapEmbedUrl(req.body.map_embed_url);
      safeFb = sanitizeHttpUrl(req.body.social_facebook);
      safeIg = sanitizeHttpUrl(req.body.social_instagram);
      safeLi = sanitizeHttpUrl(req.body.social_linkedin);
      safeYt = sanitizeHttpUrl(req.body.social_youtube);
    } catch (urlErr) {
      return redirectWithMsg(res, '/settings', 'err', urlErr.message);
    }

    const themePrimary = sanitizeHexColor(req.body.theme_primary, '#0f766e');
    const themeAccent = sanitizeHexColor(req.body.theme_accent, '#0284c7');

    const db = getDb();
    db.prepare(
      `INSERT INTO site_settings (
         id, clinic_name, phone, whatsapp_number, email, address, city, state, postal_code, country,
         map_embed_url, social_facebook, social_instagram, social_linkedin, social_youtube,
         theme_primary, theme_accent, default_theme, seo_title, seo_description, seo_keywords,
         medical_disclaimer, privacy_policy_extra, updated_at
       ) VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, datetime('now'))
       ON CONFLICT(id) DO UPDATE SET
         clinic_name = excluded.clinic_name,
         phone = excluded.phone,
         whatsapp_number = excluded.whatsapp_number,
         email = excluded.email,
         address = excluded.address,
         city = excluded.city,
         state = excluded.state,
         postal_code = excluded.postal_code,
         country = excluded.country,
         map_embed_url = excluded.map_embed_url,
         social_facebook = excluded.social_facebook,
         social_instagram = excluded.social_instagram,
         social_linkedin = excluded.social_linkedin,
         social_youtube = excluded.social_youtube,
         theme_primary = excluded.theme_primary,
         theme_accent = excluded.theme_accent,
         default_theme = excluded.default_theme,
         seo_title = excluded.seo_title,
         seo_description = excluded.seo_description,
         seo_keywords = excluded.seo_keywords,
         medical_disclaimer = excluded.medical_disclaimer,
         privacy_policy_extra = excluded.privacy_policy_extra,
         updated_at = datetime('now')`
    ).run(
      req.body.clinic_name,
      req.body.phone,
      req.body.whatsapp_number.trim(),
      req.body.email || '',
      req.body.address,
      req.body.city,
      req.body.state,
      req.body.postal_code,
      (req.body.country || 'IN').trim().slice(0, 5),
      safeMapUrl,
      safeFb,
      safeIg,
      safeLi,
      safeYt,
      themePrimary,
      themeAccent,
      req.body.default_theme,
      req.body.seo_title,
      req.body.seo_description,
      (req.body.seo_keywords || '').trim().slice(0, 300),
      req.body.medical_disclaimer,
      (req.body.privacy_policy_extra || '').trim().slice(0, 1500)
    );

    logAudit({
      adminId: req.admin.id,
      adminUsername: req.admin.username,
      action: 'UPDATE_SITE_SETTINGS',
      entityType: 'site_settings',
      entityId: '1',
      ipAddress: getClientIp(req),
      userAgent: req.get('user-agent') || '',
    });

    return redirectWithMsg(res, '/settings', 'ok', 'Site settings saved.');
  }
);

// ============================================================================
// ACCOUNT SECURITY (Change Password, Optional TOTP 2FA, Audit Log)
// ============================================================================
router.get('/security', async (req, res, next) => {
  try {
    const db = getDb();
    const admin = db.prepare('SELECT id, username, totp_enabled, last_login_at, last_login_ip FROM admins WHERE id = ?').get(req.admin.id);
    const auditLogs = db.prepare('SELECT * FROM audit_logs ORDER BY id DESC LIMIT 100').all();

    let setupQrDataUrl = null;
    let setupSecret = null;

    if (!admin.totp_enabled) {
      if (!req.session.pendingTotpSecret) {
        const secret = new Secret({ size: 20 });
        req.session.pendingTotpSecret = secret.base32;
      }
      setupSecret = req.session.pendingTotpSecret;
      const totp = new TOTP({
        issuer: 'ClinicAdminPanel',
        label: admin.username,
        secret: Secret.fromBase32(setupSecret),
        digits: 6,
        period: 30,
      });
      setupQrDataUrl = await QRCode.toDataURL(totp.toString());
    }

    return renderAdmin(res, 'security', {
      activeNav: 'security',
      admin,
      auditLogs,
      setupQrDataUrl,
      setupSecret,
    });
  } catch (err) {
    return next(err);
  }
});

router.post(
  '/security/password',
  verifyAdminCsrf,
  [
    body('current_password').isLength({ min: 1 }),
    body('new_password')
      .isLength({ min: 12, max: 128 })
      .matches(/[A-Z]/)
      .matches(/[a-z]/)
      .matches(/[0-9]/)
      .matches(/[^A-Za-z0-9]/)
      .withMessage('New password must be 12+ chars with upper, lower, digit, and symbol.'),
    body('confirm_password').custom((val, { req }) => val === req.body.new_password).withMessage('Passwords do not match.'),
  ],
  async (req, res, next) => {
    try {
      const errors = validationResult(req);
      if (!errors.isEmpty()) {
        return redirectWithMsg(res, '/security', 'err', errors.array().map((e) => e.msg).join(' '));
      }

      const db = getDb();
      const admin = db.prepare('SELECT * FROM admins WHERE id = ?').get(req.admin.id);
      const ok = await argon2.verify(admin.password_hash, req.body.current_password);
      if (!ok) {
        return redirectWithMsg(res, '/security', 'err', 'Current password is incorrect.');
      }

      const nextHash = await argon2.hash(req.body.new_password, ARGON2_OPTIONS);
      db.prepare("UPDATE admins SET password_hash = ?, updated_at = datetime('now') WHERE id = ?").run(
        nextHash,
        admin.id
      );

      logAudit({
        adminId: admin.id,
        adminUsername: admin.username,
        action: 'CHANGE_PASSWORD',
        entityType: 'admin',
        entityId: String(admin.id),
        ipAddress: getClientIp(req),
        userAgent: req.get('user-agent') || '',
      });

      return req.session.regenerate((regenErr) => {
        if (regenErr) return next(regenErr);
        req.session.adminId = admin.id;
        req.session.adminUsername = admin.username;
        req.session.lastActivityAt = Date.now();
        req.session.csrfToken = crypto.randomBytes(32).toString('hex');
        return req.session.save(() => redirectWithMsg(res, '/security', 'ok', 'Password changed successfully.'));
      });
    } catch (err) {
      return next(err);
    }
  }
);

router.post(
  '/security/2fa/enable',
  verifyAdminCsrf,
  [body('totp_code').trim().matches(/^\d{6}$/).withMessage('Enter 6-digit code from Authenticator app.')],
  (req, res) => {
    const errors = validationResult(req);
    if (!errors.isEmpty()) return redirectWithMsg(res, '/security', 'err', 'Enter a valid 6-digit code.');

    const pendingSecret = req.session.pendingTotpSecret;
    if (!pendingSecret) {
      return redirectWithMsg(res, '/security', 'err', '2FA setup session expired. Refresh and try again.');
    }

    const totp = new TOTP({
      secret: Secret.fromBase32(pendingSecret),
      digits: 6,
      period: 30,
    });
    if (totp.validate({ token: req.body.totp_code, window: 1 }) === null) {
      return redirectWithMsg(res, '/security', 'err', 'Verification code did not match.');
    }

    const db = getDb();
    db.prepare("UPDATE admins SET totp_secret = ?, totp_enabled = 1, updated_at = datetime('now') WHERE id = ?").run(
      pendingSecret,
      req.admin.id
    );
    delete req.session.pendingTotpSecret;

    logAudit({
      adminId: req.admin.id,
      adminUsername: req.admin.username,
      action: 'ENABLE_2FA',
      entityType: 'admin',
      entityId: String(req.admin.id),
      ipAddress: getClientIp(req),
      userAgent: req.get('user-agent') || '',
    });

    return redirectWithMsg(res, '/security', 'ok', 'Two-factor authentication enabled.');
  }
);

router.post(
  '/security/2fa/disable',
  verifyAdminCsrf,
  [body('current_password').isLength({ min: 1 })],
  async (req, res, next) => {
    try {
      const db = getDb();
      const admin = db.prepare('SELECT * FROM admins WHERE id = ?').get(req.admin.id);
      const ok = await argon2.verify(admin.password_hash, req.body.current_password || '');
      if (!ok) return redirectWithMsg(res, '/security', 'err', 'Current password incorrect.');

      db.prepare("UPDATE admins SET totp_secret = NULL, totp_enabled = 0, updated_at = datetime('now') WHERE id = ?").run(
        admin.id
      );

      logAudit({
        adminId: admin.id,
        adminUsername: admin.username,
        action: 'DISABLE_2FA',
        entityType: 'admin',
        entityId: String(admin.id),
        ipAddress: getClientIp(req),
        userAgent: req.get('user-agent') || '',
      });

      return redirectWithMsg(res, '/security', 'ok', 'Two-factor authentication disabled.');
    } catch (err) {
      return next(err);
    }
  }
);

module.exports = router;
