'use strict';

const helmet = require('helmet');
const cors = require('cors');
const hpp = require('hpp');
const { rateLimit } = require('express-rate-limit');
const config = require('../config/env');
const logger = require('../config/logger');

function normalizeIp(rawIp) {
  if (!rawIp) return '';
  return String(rawIp).replace(/^::ffff:/, '').trim();
}

function getClientIp(req) {
  return normalizeIp(req.ip || req.socket?.remoteAddress || '');
}

/**
 * Enforce HTTPS in production when FORCE_HTTPS=true.
 * Relies on Express 'trust proxy' setting when deployed behind Render/Railway/Nginx.
 */
function forceHttps(req, res, next) {
  if (!config.forceHttps) return next();
  const isHttps = req.secure || req.get('x-forwarded-proto') === 'https';
  if (isHttps) return next();
  const host = req.get('host');
  if (!host) return res.status(400).send('Bad Request');
  return res.redirect(301, `https://${host}${req.originalUrl}`);
}

/**
 * Strict Content-Security-Policy and security headers via Helmet.
 * Whitelists wa.me for WhatsApp booking redirects/links and Google Maps embeds.
 */
function buildHelmetMiddleware() {
  const scriptSrc = ["'self'"];
  const frameSrc = ["'self'", 'https://www.google.com', 'https://maps.google.com'];
  const connectSrc = ["'self'", 'https://wa.me', 'https://api.whatsapp.com'];

  if (config.captcha.provider === 'recaptcha') {
    scriptSrc.push('https://www.google.com', 'https://www.gstatic.com');
    frameSrc.push('https://www.google.com');
    connectSrc.push('https://www.google.com');
  } else if (config.captcha.provider === 'hcaptcha') {
    scriptSrc.push('https://js.hcaptcha.com');
    frameSrc.push('https://newassets.hcaptcha.com');
    connectSrc.push('https://hcaptcha.com', 'https://*.hcaptcha.com');
  }

  return helmet({
    contentSecurityPolicy: {
      useDefaults: false,
      directives: {
        defaultSrc: ["'self'"],
        baseUri: ["'self'"],
        objectSrc: ["'none'"],
        frameAncestors: ["'none'"],
        scriptSrc,
        scriptSrcAttr: ["'none'"],
        styleSrc: ["'self'"],
        imgSrc: ["'self'", 'data:'],
        fontSrc: ["'self'"],
        connectSrc,
        frameSrc,
        formAction: ["'self'", 'https://wa.me', 'https://api.whatsapp.com'],
        upgradeInsecureRequests: config.forceHttps ? [] : null,
      },
    },
    crossOriginEmbedderPolicy: false,
    crossOriginResourcePolicy: { policy: 'same-origin' },
    referrerPolicy: { policy: 'strict-origin-when-cross-origin' },
    hsts: config.isProd || config.forceHttps ? { maxAge: 31536000, includeSubDomains: true } : false,
  });
}

/**
 * Locked-down CORS: rejects cross-origin browser requests unless explicitly listed in ALLOWED_ORIGINS.
 */
function buildCorsMiddleware() {
  return cors({
    origin(origin, callback) {
      // Allow same-origin / non-browser requests (no Origin header)
      if (!origin) return callback(null, true);
      const normalized = origin.replace(/\/+$/, '');
      if (config.allowedOrigins.includes(normalized)) {
        return callback(null, true);
      }
      logger.security('Blocked disallowed CORS origin', { origin: normalized });
      return callback(new Error('CORS_ORIGIN_BLOCKED'));
    },
    credentials: true,
    methods: ['GET', 'POST', 'PUT', 'DELETE'],
    allowedHeaders: ['Content-Type', 'X-CSRF-Token'],
    maxAge: 600,
  });
}

/**
 * Optional IP allowlist for the admin path via ADMIN_IP_ALLOWLIST in .env.
 */
function adminIpAllowlist(req, res, next) {
  if (!config.adminIpAllowlist.length) return next();
  const clientIp = getClientIp(req);
  const allowed = config.adminIpAllowlist.map(normalizeIp);
  if (allowed.includes(clientIp)) return next();

  logger.security('Admin access denied by IP allowlist', { ip: clientIp, path: req.originalUrl });
  return res.status(403).render('public-error', {
    statusCode: 403,
    title: 'Access Denied',
    message: 'You are not authorized to access this resource.',
  });
}

/**
 * Hide standard /admin path so scanners probing /admin get a clean 404.
 */
function blockDefaultAdminPath(req, res, next) {
  if (req.path === '/admin' || req.path.startsWith('/admin/')) {
    return res.status(404).render('public-error', {
      statusCode: 404,
      title: 'Page Not Found',
      message: 'The page you are looking for could not be found.',
    });
  }
  return next();
}

const globalRateLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 300,
  standardHeaders: true,
  legacyHeaders: false,
  message: 'Too many requests from this IP. Please try again shortly.',
});

const publicFormRateLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 12,
  standardHeaders: true,
  legacyHeaders: false,
  handler(req, res) {
    logger.security('Public form rate limit exceeded', { ip: getClientIp(req), path: req.originalUrl });
    return res.status(429).render('public-error', {
      statusCode: 429,
      title: 'Too Many Submissions',
      message: 'You have submitted too many requests in a short period. Please wait 15 minutes and try again.',
    });
  },
});

const adminLoginRateLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 5,
  skipSuccessfulRequests: true,
  standardHeaders: true,
  legacyHeaders: false,
  handler(req, res) {
    logger.security('Admin login rate limit exceeded', { ip: getClientIp(req) });
    return res.status(429).send('Too many login attempts. Please wait 15 minutes before trying again.');
  },
});

module.exports = {
  getClientIp,
  forceHttps,
  buildHelmetMiddleware,
  buildCorsMiddleware,
  hppMiddleware: hpp(),
  adminIpAllowlist,
  blockDefaultAdminPath,
  globalRateLimiter,
  publicFormRateLimiter,
  adminLoginRateLimiter,
};
