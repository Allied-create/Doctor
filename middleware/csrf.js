'use strict';

const crypto = require('crypto');
const config = require('../config/env');
const logger = require('../config/logger');
const { getClientIp } = require('./security');

const PUBLIC_CSRF_COOKIE = 'clinic_csrf';

function signValue(nonce) {
  return crypto.createHmac('sha256', config.csrfSecret).update(nonce).digest('hex');
}

function timingSafeEqualStr(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

function isValidSignedToken(token) {
  if (typeof token !== 'string') return false;
  const parts = token.split('.');
  if (parts.length !== 2) return false;
  const [nonce, sig] = parts;
  if (!/^[a-f0-9]{32}$/.test(nonce) || !/^[a-f0-9]{64}$/.test(sig)) return false;
  return timingSafeEqualStr(sig, signValue(nonce));
}

/**
 * Signed Double-Submit Cookie CSRF for public forms.
 * Avoids writing anonymous visitor rows to the SQLite session table on every GET /.
 */
function attachPublicCsrf(req, res, next) {
  let token = req.cookies?.[PUBLIC_CSRF_COOKIE];
  if (!isValidSignedToken(token)) {
    const nonce = crypto.randomBytes(16).toString('hex');
    token = `${nonce}.${signValue(nonce)}`;
    res.cookie(PUBLIC_CSRF_COOKIE, token, {
      httpOnly: true,
      sameSite: 'strict',
      secure: config.isProd || config.forceHttps,
      maxAge: 4 * 60 * 60 * 1000,
      path: '/',
    });
  }
  res.locals.csrfToken = token;
  next();
}

function verifyPublicCsrf(req, res, next) {
  const cookieToken = req.cookies?.[PUBLIC_CSRF_COOKIE];
  const bodyToken = req.body?._csrf || req.get('x-csrf-token');

  if (
    !isValidSignedToken(cookieToken) ||
    !isValidSignedToken(bodyToken) ||
    !timingSafeEqualStr(cookieToken, bodyToken)
  ) {
    logger.security('Public CSRF validation failed', {
      ip: getClientIp(req),
      path: req.originalUrl,
    });
    return res.status(403).render('public-error', {
      statusCode: 403,
      title: 'Session Expired',
      message: 'Your form security token expired or was invalid. Please go back, refresh the page, and try again.',
    });
  }
  return next();
}

/**
 * Session-backed Synchronizer Token CSRF for authenticated/admin routes.
 */
function attachAdminCsrf(req, res, next) {
  if (!req.session) return next(new Error('Session middleware required before admin CSRF'));
  if (!req.session.csrfToken) {
    req.session.csrfToken = crypto.randomBytes(32).toString('hex');
  }
  res.locals.csrfToken = req.session.csrfToken;
  next();
}

function verifyAdminCsrf(req, res, next) {
  const sessionToken = req.session?.csrfToken;
  const submitted = req.body?._csrf || req.get('x-csrf-token');

  if (!sessionToken || !submitted || !timingSafeEqualStr(sessionToken, String(submitted))) {
    logger.security('Admin CSRF validation failed', {
      ip: getClientIp(req),
      path: req.originalUrl,
      admin: req.session?.adminUsername || 'anonymous',
    });
    return res.status(403).send('Invalid or missing CSRF token. Refresh the page and try again.');
  }
  return next();
}

module.exports = {
  attachPublicCsrf,
  verifyPublicCsrf,
  attachAdminCsrf,
  verifyAdminCsrf,
};
