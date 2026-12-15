'use strict';

const fs = require('fs');
const path = require('path');
const Database = require('better-sqlite3');
const config = require('../config/env');

let dbInstance = null;

function getDb() {
  if (dbInstance) return dbInstance;

  fs.mkdirSync(path.dirname(config.paths.db), { recursive: true });
  const db = new Database(config.paths.db);

  // Performance and integrity pragmas suitable for single-node SQLite on low-RAM hosts
  db.pragma('journal_mode = WAL');
  db.pragma('synchronous = NORMAL');
  db.pragma('foreign_keys = ON');
  db.pragma('busy_timeout = 5000');

  const schemaSql = fs.readFileSync(path.join(__dirname, 'schema.sql'), 'utf8');
  db.exec(schemaSql);

  dbInstance = db;
  return dbInstance;
}

function closeDb() {
  if (dbInstance) {
    dbInstance.close();
    dbInstance = null;
  }
}

/**
 * Record an administrative or security-relevant event in audit_logs.
 * Uses parameterized query only.
 */
function logAudit({
  adminId = null,
  adminUsername = 'system',
  action,
  entityType = '',
  entityId = '',
  details = '',
  ipAddress = '',
  userAgent = '',
}) {
  try {
    const db = getDb();
    db.prepare(
      `INSERT INTO audit_logs
       (admin_id, admin_username, action, entity_type, entity_id, details, ip_address, user_agent)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
    ).run(
      adminId,
      String(adminUsername || 'system').slice(0, 100),
      String(action || '').slice(0, 100),
      String(entityType || '').slice(0, 60),
      String(entityId || '').slice(0, 60),
      String(details || '').slice(0, 500),
      String(ipAddress || '').slice(0, 64),
      String(userAgent || '').slice(0, 250)
    );
  } catch (err) {
    // Avoid crashing request flow if audit logging fails, but record to stderr
    process.stderr.write(`AUDIT_LOG_ERROR: ${err.message}\n`);
  }
}

/**
 * Fetch clinic settings with safe fallback defaults if DB has not been seeded yet.
 */
function getSiteSettings() {
  const db = getDb();
  const row = db.prepare('SELECT * FROM site_settings WHERE id = 1').get();
  if (row) return row;

  return {
    id: 1,
    clinic_name: 'Clinic Portfolio',
    phone: '',
    whatsapp_number: config.whatsappDefaultNumber,
    email: '',
    address: '',
    city: '',
    state: '',
    postal_code: '',
    country: 'IN',
    map_embed_url: '',
    social_facebook: '',
    social_instagram: '',
    social_linkedin: '',
    social_youtube: '',
    theme_primary: '#0f766e',
    theme_accent: '#0284c7',
    default_theme: 'light',
    seo_title: 'Doctor & Clinic Portfolio',
    seo_description: 'Book an appointment online or via WhatsApp.',
    seo_keywords: '',
    og_image_path: null,
    medical_disclaimer:
      'Information on this website is for general educational purposes and does not constitute medical advice. Please consult a qualified doctor for diagnosis and treatment.',
    privacy_policy_extra: '',
  };
}

function getDoctorProfile() {
  const db = getDb();
  const row = db.prepare('SELECT * FROM doctor_profile WHERE id = 1').get();
  if (row) return row;

  return {
    id: 1,
    name: 'Doctor Name',
    specialization: 'Medical Specialist',
    tagline: 'Compassionate, evidence-based care',
    qualifications: '',
    experience_years: 0,
    registration_no: '',
    bio: 'Profile not configured yet. Run the seed script or update from the admin panel.',
    photo_path: null,
  };
}

module.exports = {
  getDb,
  closeDb,
  logAudit,
  getSiteSettings,
  getDoctorProfile,
};
