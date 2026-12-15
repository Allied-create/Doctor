'use strict';

const crypto = require('crypto');
const express = require('express');
const { body, validationResult } = require('express-validator');
const config = require('../../config/env');
const logger = require('../../config/logger');
const { getDb, getSiteSettings, getDoctorProfile } = require('../../db');
const { publicFormRateLimiter, getClientIp } = require('../../middleware/security');
const { attachPublicCsrf, verifyPublicCsrf } = require('../../middleware/csrf');
const { getServiceIconSvg } = require('../../utils/icons');
const {
  buildAppointmentWhatsAppUrl,
  buildGenericWhatsAppUrl,
  sendWhatsAppCloudNotification,
} = require('../../utils/whatsapp');
const {
  computeClinicOpenStatus,
  sanitizeHexColor,
  verifyCaptcha,
} = require('../../utils/clinicHelpers');

const router = express.Router();

const APPT_RECEIPT_COOKIE = 'appt_receipt';

function signReceipt(payloadObj) {
  const data = Buffer.from(JSON.stringify(payloadObj), 'utf8').toString('base64url');
  const sig = crypto.createHmac('sha256', config.csrfSecret).update(data).digest('hex');
  return `${data}.${sig}`;
}

function verifyReceipt(cookieVal) {
  if (!cookieVal || typeof cookieVal !== 'string') return null;
  const parts = cookieVal.split('.');
  if (parts.length !== 2) return null;
  const [data, sig] = parts;
  const expectedSig = crypto.createHmac('sha256', config.csrfSecret).update(data).digest('hex');
  const bufA = Buffer.from(sig, 'utf8');
  const bufB = Buffer.from(expectedSig, 'utf8');
  if (bufA.length !== bufB.length || !crypto.timingSafeEqual(bufA, bufB)) return null;
  try {
    const parsed = JSON.parse(Buffer.from(data, 'base64url').toString('utf8'));
    if (!parsed || !parsed.exp || Date.now() > parsed.exp) return null;
    return parsed;
  } catch (_err) {
    return null;
  }
}

function getCommonPublicData() {
  const db = getDb();
  const settings = getSiteSettings();
  const doctor = getDoctorProfile();
  const timings = db
    .prepare('SELECT * FROM clinic_timings ORDER BY CASE WHEN day_of_week = 0 THEN 7 ELSE day_of_week END ASC')
    .all();

  const openStatus = computeClinicOpenStatus(timings);
  const genericWhatsappUrl = buildGenericWhatsAppUrl(settings.whatsapp_number);

  return {
    settings,
    doctor,
    timings,
    openStatus,
    genericWhatsappUrl,
    captchaConfig: {
      enabled: Boolean(config.captcha.provider && config.captcha.siteKey),
      provider: config.captcha.provider,
      siteKey: config.captcha.siteKey,
    },
  };
}

/**
 * Dynamic CSS variables from DB settings (served as same-origin stylesheet for strict CSP).
 */
router.get('/theme.css', (_req, res) => {
  const settings = getSiteSettings();
  const primary = sanitizeHexColor(settings.theme_primary, '#0f766e');
  const accent = sanitizeHexColor(settings.theme_accent, '#0284c7');

  res.setHeader('Content-Type', 'text/css; charset=utf-8');
  res.setHeader('Cache-Control', 'no-cache');
  res.send(
    `:root {\n  --color-primary: ${primary};\n  --color-accent: ${accent};\n}\n`
  );
});

/**
 * robots.txt — disallows configured admin path and standard /admin probe path.
 */
router.get('/robots.txt', (_req, res) => {
  res.type('text/plain; charset=utf-8');
  res.send(
    `User-agent: *\nAllow: /\nDisallow: ${config.adminPath}\nDisallow: /admin\nDisallow: /appointment-confirmed\n\nSitemap: ${config.siteUrl}/sitemap.xml\n`
  );
});

/**
 * sitemap.xml — dynamic XML sitemap for public pages.
 */
router.get('/sitemap.xml', (_req, res) => {
  const urls = [
    { loc: `${config.siteUrl}/`, changefreq: 'weekly', priority: '1.0' },
    { loc: `${config.siteUrl}/privacy-policy`, changefreq: 'monthly', priority: '0.4' },
    { loc: `${config.siteUrl}/medical-disclaimer`, changefreq: 'monthly', priority: '0.4' },
  ];

  const items = urls
    .map(
      (u) =>
        `  <url>\n    <loc>${u.loc}</loc>\n    <changefreq>${u.changefreq}</changefreq>\n    <priority>${u.priority}</priority>\n  </url>`
    )
    .join('\n');

  res.type('application/xml; charset=utf-8');
  res.send(`<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n${items}\n</urlset>\n`);
});

/**
 * Home / Portfolio page
 */
router.get('/', attachPublicCsrf, (req, res) => {
  const db = getDb();
  const common = getCommonPublicData();

  const services = db
    .prepare('SELECT * FROM services WHERE is_active = 1 ORDER BY sort_order ASC, id ASC')
    .all()
    .map((s) => ({ ...s, iconSvg: getServiceIconSvg(s.icon) }));

  const testimonials = db
    .prepare("SELECT id, patient_name, treatment_tag, rating, content, created_at FROM testimonials WHERE status = 'approved' ORDER BY id DESC")
    .all();

  const gallery = db
    .prepare('SELECT * FROM gallery_images ORDER BY sort_order ASC, id ASC')
    .all();

  const faqs = db
    .prepare('SELECT * FROM faqs WHERE is_active = 1 ORDER BY sort_order ASC, id ASC')
    .all();

  const schemaJsonLd = {
    '@context': 'https://schema.org',
    '@type': ['Physician', 'MedicalBusiness'],
    name: common.settings.clinic_name,
    description: common.settings.seo_description,
    url: config.siteUrl,
    telephone: common.settings.phone,
    email: common.settings.email,
    medicalSpecialty: common.doctor.specialization,
    address: {
      '@type': 'PostalAddress',
      streetAddress: common.settings.address,
      addressLocality: common.settings.city,
      addressRegion: common.settings.state,
      postalCode: common.settings.postal_code,
      addressCountry: common.settings.country || 'IN',
    },
    employee: {
      '@type': 'Person',
      name: common.doctor.name,
      jobTitle: common.doctor.specialization,
    },
  };

  res.render('index', {
    ...common,
    services,
    testimonials,
    gallery,
    faqs,
    schemaJsonLdString: JSON.stringify(schemaJsonLd).replace(/</g, '\\u003c'),
    canonicalUrl: `${config.siteUrl}/`,
    flashSuccess: req.query.status === 'contact_sent' ? 'Thank you! Your message has been received.' : req.query.status === 'review_sent' ? 'Thank you! Your testimonial has been submitted for review.' : null,
    flashError: null,
  });
});

/**
 * Appointment submission -> DB save (status='new') -> server-built WhatsApp link -> thank-you page
 */
router.post(
  '/appointments',
  publicFormRateLimiter,
  attachPublicCsrf,
  verifyPublicCsrf,
  [
    body('patient_name')
      .trim()
      .isLength({ min: 2, max: 80 })
      .withMessage('Please enter your full name (2-80 characters).'),
    body('phone')
      .trim()
      .matches(/^[0-9+\-\s()]{8,20}$/)
      .withMessage('Please enter a valid phone number (8-20 digits).'),
    body('preferred_datetime')
      .trim()
      .isLength({ min: 3, max: 60 })
      .withMessage('Please select or enter a preferred date and time.'),
    body('reason')
      .trim()
      .isLength({ min: 3, max: 200 })
      .withMessage('Please describe your reason briefly (3-200 characters).'),
    body('consent_given')
      .equals('yes')
      .withMessage('Please accept the privacy consent checkbox to proceed.'),
  ],
  async (req, res, next) => {
    try {
      // Honeypot bot check (hidden field should always stay blank)
      if (req.body.website_url && String(req.body.website_url).trim() !== '') {
        logger.security('Honeypot triggered on appointment form', { ip: getClientIp(req) });
        return res.redirect(303, '/');
      }

      const clientIp = getClientIp(req);

      // Optional CAPTCHA check
      const captchaToken = req.body['g-recaptcha-response'] || req.body['h-captcha-response'] || '';
      const captchaOk = await verifyCaptcha(captchaToken, clientIp);
      if (!captchaOk) {
        return res.status(400).render('public-error', {
          statusCode: 400,
          title: 'Verification Failed',
          message: 'CAPTCHA verification failed. Please go back and try again.',
        });
      }

      const errors = validationResult(req);
      if (!errors.isEmpty()) {
        return res.status(400).render('public-error', {
          statusCode: 400,
          title: 'Check Appointment Details',
          message: errors.array().map((e) => e.msg).join(' '),
        });
      }

      const { patient_name, phone, preferred_datetime, reason } = req.body;
      const db = getDb();
      const settings = getSiteSettings();

      // Save in DB first with status 'new' so no inquiry is ever lost
      const insertInfo = db
        .prepare(
          `INSERT INTO appointments (patient_name, phone, preferred_datetime, reason, consent_given, status, ip_address)
           VALUES (?, ?, ?, ?, 1, 'new', ?)`
        )
        .run(patient_name, phone, preferred_datetime, reason, clientIp);

      // Server-side WhatsApp URL generation with strict encoding and sanitization
      const whatsappUrl = buildAppointmentWhatsAppUrl({
        whatsappNumber: settings.whatsapp_number,
        name: patient_name,
        phone,
        dateTime: preferred_datetime,
        reason,
        clinicName: settings.clinic_name,
      });

      // Optional WhatsApp Cloud API notification (non-blocking best-effort)
      sendWhatsAppCloudNotification({
        recipientNumber: settings.whatsapp_number,
        patientName: patient_name,
        patientPhone: phone,
        preferredDatetime: preferred_datetime,
        reason,
        clinicName: settings.clinic_name,
      }).catch(() => {});

      const receiptCookie = signReceipt({
        id: insertInfo.lastInsertRowid,
        patientName: patient_name,
        preferredDatetime: preferred_datetime,
        whatsappUrl,
        exp: Date.now() + 10 * 60 * 1000,
      });

      res.cookie(APPT_RECEIPT_COOKIE, receiptCookie, {
        httpOnly: true,
        sameSite: 'strict',
        secure: config.isProd || config.forceHttps,
        maxAge: 10 * 60 * 1000,
        path: '/',
      });

      return res.redirect(303, '/appointment-confirmed');
    } catch (err) {
      return next(err);
    }
  }
);

/**
 * Thank-you page after appointment submission with server-built WhatsApp link
 */
router.get('/appointment-confirmed', (req, res) => {
  const common = getCommonPublicData();
  const receipt = verifyReceipt(req.cookies?.[APPT_RECEIPT_COOKIE]);

  if (!receipt) {
    return res.redirect(302, '/#book-appointment');
  }

  return res.render('appointment-thank-you', {
    ...common,
    receipt,
    canonicalUrl: `${config.siteUrl}/appointment-confirmed`,
  });
});

/**
 * Public Contact Message form
 */
router.post(
  '/contact',
  publicFormRateLimiter,
  attachPublicCsrf,
  verifyPublicCsrf,
  [
    body('sender_name').trim().isLength({ min: 2, max: 80 }).withMessage('Name must be 2-80 characters.'),
    body('phone').trim().matches(/^[0-9+\-\s()]{8,20}$/).withMessage('Valid phone number is required.'),
    body('email').optional({ checkFalsy: true }).trim().isEmail().isLength({ max: 120 }).withMessage('Enter a valid email address.'),
    body('message').trim().isLength({ min: 5, max: 500 }).withMessage('Message must be 5-500 characters.'),
    body('consent_given').equals('yes').withMessage('Privacy consent is required.'),
  ],
  async (req, res, next) => {
    try {
      if (req.body.website_url && String(req.body.website_url).trim() !== '') {
        logger.security('Honeypot triggered on contact form', { ip: getClientIp(req) });
        return res.redirect(303, '/');
      }

      const clientIp = getClientIp(req);
      const captchaToken = req.body['g-recaptcha-response'] || req.body['h-captcha-response'] || '';
      if (!(await verifyCaptcha(captchaToken, clientIp))) {
        return res.status(400).render('public-error', {
          statusCode: 400,
          title: 'Verification Failed',
          message: 'CAPTCHA verification failed. Please go back and try again.',
        });
      }

      const errors = validationResult(req);
      if (!errors.isEmpty()) {
        return res.status(400).render('public-error', {
          statusCode: 400,
          title: 'Invalid Contact Form',
          message: errors.array().map((e) => e.msg).join(' '),
        });
      }

      const db = getDb();
      db.prepare(
        `INSERT INTO contact_messages (sender_name, phone, email, message, consent_given, ip_address)
         VALUES (?, ?, ?, ?, 1, ?)`
      ).run(
        req.body.sender_name,
        req.body.phone,
        req.body.email || '',
        req.body.message,
        clientIp
      );

      return res.redirect(303, '/?status=contact_sent#contact');
    } catch (err) {
      return next(err);
    }
  }
);

/**
 * Public Patient Testimonial submission (saved as 'pending', shown only after admin approval)
 */
router.post(
  '/testimonials',
  publicFormRateLimiter,
  attachPublicCsrf,
  verifyPublicCsrf,
  [
    body('patient_name').trim().isLength({ min: 2, max: 60 }).withMessage('Name must be 2-60 characters.'),
    body('treatment_tag').optional({ checkFalsy: true }).trim().isLength({ max: 60 }),
    body('rating').isInt({ min: 1, max: 5 }).withMessage('Rating must be between 1 and 5.'),
    body('content').trim().isLength({ min: 10, max: 400 }).withMessage('Feedback must be 10-400 characters.'),
    body('consent_given').equals('yes').withMessage('Consent checkbox is required.'),
  ],
  (req, res, next) => {
    try {
      if (req.body.website_url && String(req.body.website_url).trim() !== '') {
        logger.security('Honeypot triggered on testimonial form', { ip: getClientIp(req) });
        return res.redirect(303, '/');
      }

      const errors = validationResult(req);
      if (!errors.isEmpty()) {
        return res.status(400).render('public-error', {
          statusCode: 400,
          title: 'Invalid Feedback Submission',
          message: errors.array().map((e) => e.msg).join(' '),
        });
      }

      const db = getDb();
      db.prepare(
        `INSERT INTO testimonials (patient_name, treatment_tag, rating, content, status, consent_given, ip_address)
         VALUES (?, ?, ?, ?, 'pending', 1, ?)`
      ).run(
        req.body.patient_name,
        req.body.treatment_tag || '',
        Number(req.body.rating),
        req.body.content,
        getClientIp(req)
      );

      return res.redirect(303, '/?status=review_sent#testimonials');
    } catch (err) {
      return next(err);
    }
  }
);

router.get('/privacy-policy', (_req, res) => {
  const common = getCommonPublicData();
  res.render('privacy-policy', {
    ...common,
    canonicalUrl: `${config.siteUrl}/privacy-policy`,
  });
});

router.get('/medical-disclaimer', (_req, res) => {
  const common = getCommonPublicData();
  res.render('medical-disclaimer', {
    ...common,
    canonicalUrl: `${config.siteUrl}/medical-disclaimer`,
  });
});

module.exports = router;
