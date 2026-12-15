'use strict';

const path = require('path');
const crypto = require('crypto');
require('dotenv').config({ path: path.resolve(__dirname, '..', '.env') });

const ROOT_DIR = path.resolve(__dirname, '..');

function parseBool(val, defaultVal = false) {
  if (val === undefined || val === null || val === '') return defaultVal;
  return String(val).trim().toLowerCase() === 'true';
}

function parseTrustProxy(val) {
  if (val === undefined || val === null || val === '') return false;
  const trimmed = String(val).trim().toLowerCase();
  if (trimmed === 'true') return true;
  if (trimmed === 'false') return false;
  const num = Number(trimmed);
  return Number.isFinite(num) ? num : trimmed;
}

function normalizeAdminPath(raw) {
  const candidate = (raw || '').trim().replace(/\/+$/, '');
  if (!candidate || !candidate.startsWith('/')) {
    throw new Error('ADMIN_PATH must be set in .env and start with "/" (e.g. /secure-panel-9x4m7q).');
  }
  if (candidate.toLowerCase() === '/admin' || candidate.toLowerCase().startsWith('/admin/')) {
    throw new Error('SECURITY ERROR: ADMIN_PATH must NOT be "/admin". Use a non-obvious path in .env.');
  }
  if (!/^\/[a-zA-Z0-9_-]+$/.test(candidate)) {
    throw new Error('ADMIN_PATH may only contain letters, numbers, hyphens, and underscores after "/".');
  }
  return candidate;
}

const NODE_ENV = (process.env.NODE_ENV || 'development').trim();
const isProd = NODE_ENV === 'production';

const SESSION_SECRET = (process.env.SESSION_SECRET || '').trim();
if (!SESSION_SECRET || SESSION_SECRET.length < 32 || SESSION_SECRET.includes('replace_with')) {
  if (isProd) {
    throw new Error('SESSION_SECRET must be set to a strong random value (>= 32 chars) in production.');
  }
}
const effectiveSessionSecret =
  SESSION_SECRET && SESSION_SECRET.length >= 32
    ? SESSION_SECRET
    : crypto.createHash('sha256').update(`dev-only-fallback-${ROOT_DIR}`).digest('hex');

const rawCsrfSecret = (process.env.CSRF_SECRET || '').trim();
const CSRF_SECRET =
  rawCsrfSecret && rawCsrfSecret.length >= 32 && !rawCsrfSecret.includes('replace_with')
    ? rawCsrfSecret
    : crypto.createHmac('sha256', effectiveSessionSecret).update('csrf-subkey-v1').digest('hex');

const ADMIN_PATH = normalizeAdminPath(process.env.ADMIN_PATH || '/secure-panel-9x4m7q');

const ADMIN_IP_ALLOWLIST = (process.env.ADMIN_IP_ALLOWLIST || '')
  .split(',')
  .map((ip) => ip.trim())
  .filter(Boolean);

const ALLOWED_ORIGINS = (process.env.ALLOWED_ORIGINS || 'http://localhost:3000')
  .split(',')
  .map((o) => o.trim().replace(/\/+$/, ''))
  .filter(Boolean);

const idleMinutes = Math.max(5, Math.min(240, Number(process.env.SESSION_IDLE_TIMEOUT_MINUTES) || 30));

function resolveProjectPath(envPath, fallbackRel) {
  const target = (envPath || fallbackRel).trim();
  return path.isAbsolute(target) ? target : path.resolve(ROOT_DIR, target);
}

const config = {
  rootDir: ROOT_DIR,
  nodeEnv: NODE_ENV,
  isProd,
  port: Number(process.env.PORT) || 3000,
  siteUrl: (process.env.SITE_URL || `http://localhost:${Number(process.env.PORT) || 3000}`).replace(/\/+$/, ''),
  trustProxy: parseTrustProxy(process.env.TRUST_PROXY),
  forceHttps: parseBool(process.env.FORCE_HTTPS, false),
  allowedOrigins: ALLOWED_ORIGINS,
  adminPath: ADMIN_PATH,
  adminIpAllowlist: ADMIN_IP_ALLOWLIST,
  sessionSecret: effectiveSessionSecret,
  csrfSecret: CSRF_SECRET,
  sessionIdleTimeoutMs: idleMinutes * 60 * 1000,
  whatsappDefaultNumber: (process.env.WHATSAPP_NUMBER || '918320644059').replace(/\D/g, ''),
  waCloudApi: {
    enabled: parseBool(process.env.WA_CLOUD_API_ENABLED, false),
    token: (process.env.WA_CLOUD_API_TOKEN || '').trim(),
    phoneNumberId: (process.env.WA_CLOUD_PHONE_NUMBER_ID || '').trim(),
    version: (process.env.WA_CLOUD_API_VERSION || 'v20.0').trim(),
  },
  captcha: {
    provider: (process.env.CAPTCHA_PROVIDER || '').trim().toLowerCase(),
    siteKey: (process.env.CAPTCHA_SITE_KEY || '').trim(),
    secretKey: (process.env.CAPTCHA_SECRET_KEY || '').trim(),
  },
  paths: {
    db: resolveProjectPath(process.env.DB_PATH, './db/clinic.sqlite'),
    uploads: resolveProjectPath(process.env.UPLOAD_DIR, './uploads'),
    logs: resolveProjectPath(process.env.LOG_DIR, './logs'),
    backups: resolveProjectPath(process.env.BACKUP_DIR, './backups'),
  },
};

module.exports = config;
