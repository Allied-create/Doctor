'use strict';

const config = require('../../config/env');
const { getDb, logAudit } = require('../../db');
const { getClientIp } = require('../../middleware/security');

/**
 * Deny-by-default authentication & 30-minute inactivity timeout middleware
 * applied to all protected admin routes.
 */
function requireAdminAuth(req, res, next) {
  if (!req.session || !req.session.adminId) {
    return res.redirect(`${config.adminPath}/login`);
  }

  const now = Date.now();
  const lastActivity = Number(req.session.lastActivityAt || 0);

  if (lastActivity && now - lastActivity > config.sessionIdleTimeoutMs) {
    const expiredUsername = req.session.adminUsername || 'unknown';
    const expiredAdminId = req.session.adminId;
    logAudit({
      adminId: expiredAdminId,
      adminUsername: expiredUsername,
      action: 'SESSION_IDLE_EXPIRED',
      entityType: 'session',
      details: 'Admin session auto-expired after inactivity timeout',
      ipAddress: getClientIp(req),
      userAgent: req.get('user-agent') || '',
    });

    return req.session.destroy(() => {
      res.clearCookie('clinic_admin_sid');
      return res.redirect(`${config.adminPath}/login?expired=1`);
    });
  }

  // Verify admin record still exists
  const db = getDb();
  const admin = db
    .prepare('SELECT id, username, totp_enabled FROM admins WHERE id = ?')
    .get(req.session.adminId);

  if (!admin) {
    return req.session.destroy(() => {
      res.clearCookie('clinic_admin_sid');
      return res.redirect(`${config.adminPath}/login`);
    });
  }

  req.session.lastActivityAt = now;
  req.admin = admin;
  res.locals.adminUser = admin;
  res.locals.adminPath = config.adminPath;
  return next();
}

module.exports = {
  requireAdminAuth,
};
