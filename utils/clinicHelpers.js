'use strict';

const config = require('../config/env');
const logger = require('../config/logger');

function timeToMinutes(hhmm) {
  if (!hhmm || !/^\d{2}:\d{2}$/.test(hhmm)) return null;
  const [h, m] = hhmm.split(':').map(Number);
  if (h < 0 || h > 23 || m < 0 || m > 59) return null;
  return h * 60 + m;
}

/**
 * Compute whether the clinic is currently open based on Asia/Kolkata (or clinic TZ) time.
 */
function computeClinicOpenStatus(timings = [], timeZone = 'Asia/Kolkata') {
  const now = new Date();
  let weekday = now.getDay();
  let currentMinutes = now.getHours() * 60 + now.getMinutes();

  try {
    const parts = new Intl.DateTimeFormat('en-US', {
      timeZone,
      weekday: 'short',
      hour: '2-digit',
      minute: '2-digit',
      hour12: false,
    }).formatToParts(now);

    const map = {};
    for (const p of parts) map[p.type] = p.value;
    const dayMap = { Sun: 0, Mon: 1, Tue: 2, Wed: 3, Thu: 4, Fri: 5, Sat: 6 };
    if (dayMap[map.weekday] !== undefined) weekday = dayMap[map.weekday];
    const hour = Number(map.hour) % 24;
    const minute = Number(map.minute);
    if (Number.isFinite(hour) && Number.isFinite(minute)) {
      currentMinutes = hour * 60 + minute;
    }
  } catch (_err) {
    // Fallback to server local time
  }

  const today = timings.find((t) => Number(t.day_of_week) === weekday);
  if (!today || today.is_closed) {
    return {
      isOpen: false,
      label: 'Closed Now',
      detail: today && today.note ? today.note : 'Closed today',
      todayDayOfWeek: weekday,
    };
  }

  const mOpen = timeToMinutes(today.morning_open);
  const mClose = timeToMinutes(today.morning_close);
  const eOpen = timeToMinutes(today.evening_open);
  const eClose = timeToMinutes(today.evening_close);

  if (mOpen !== null && mClose !== null && currentMinutes >= mOpen && currentMinutes < mClose) {
    return {
      isOpen: true,
      label: 'Open Now',
      detail: `Morning shift until ${today.morning_close}`,
      todayDayOfWeek: weekday,
    };
  }

  if (eOpen !== null && eClose !== null && currentMinutes >= eOpen && currentMinutes < eClose) {
    return {
      isOpen: true,
      label: 'Open Now',
      detail: `Evening shift until ${today.evening_close}`,
      todayDayOfWeek: weekday,
    };
  }

  if (mOpen !== null && currentMinutes < mOpen) {
    return {
      isOpen: false,
      label: 'Closed Now',
      detail: `Opens at ${today.morning_open}`,
      todayDayOfWeek: weekday,
    };
  }

  if (eOpen !== null && currentMinutes < eOpen) {
    return {
      isOpen: false,
      label: 'Closed Now',
      detail: `Evening shift opens at ${today.evening_open}`,
      todayDayOfWeek: weekday,
    };
  }

  return {
    isOpen: false,
    label: 'Closed Now',
    detail: 'Hours ended for today',
    todayDayOfWeek: weekday,
  };
}

/**
 * Validate and normalize a Google Maps embed URL.
 * Accepts either a raw embed URL or an <iframe> snippet pasted from Google Maps Share > Embed.
 * Rejects non-HTTPS or non-Google-Maps hosts to prevent XSS / clickjacking / open frames.
 */
function sanitizeMapEmbedUrl(rawInput) {
  const input = String(rawInput || '').trim();
  if (!input) return '';

  let candidate = input;
  const iframeSrcMatch = input.match(/<iframe[^>]+src=["']([^"']+)["']/i);
  if (iframeSrcMatch) {
    candidate = iframeSrcMatch[1];
  }

  let parsed;
  try {
    parsed = new URL(candidate);
  } catch (_err) {
    throw new Error('Map embed must be a valid Google Maps embed URL.');
  }

  const allowedHosts = new Set(['www.google.com', 'google.com', 'maps.google.com']);
  if (parsed.protocol !== 'https:' || !allowedHosts.has(parsed.hostname.toLowerCase())) {
    throw new Error('Map embed URL must use https://www.google.com/maps/embed...');
  }

  if (!parsed.pathname.startsWith('/maps/embed') && parsed.searchParams.get('output') !== 'embed') {
    throw new Error('Map embed URL must be an official Google Maps embed link.');
  }

  return parsed.toString();
}

/**
 * Validate optional external social link URLs (http/https only).
 */
function sanitizeHttpUrl(rawInput) {
  const input = String(rawInput || '').trim();
  if (!input) return '';
  let parsed;
  try {
    parsed = new URL(input);
  } catch (_err) {
    throw new Error('Social links must be valid URLs starting with https:// or http://.');
  }
  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    throw new Error('Social links must use http:// or https://.');
  }
  return parsed.toString();
}

/**
 * Validate hex color for CSS theming (#RRGGBB).
 */
function sanitizeHexColor(rawInput, fallback = '#0f766e') {
  const input = String(rawInput || '').trim();
  if (/^#[0-9a-fA-F]{6}$/.test(input)) return input.toLowerCase();
  return fallback;
}

/**
 * Verify optional reCAPTCHA or hCaptcha token server-side.
 */
async function verifyCaptcha(token, remoteIp) {
  const { provider, secretKey } = config.captcha;
  if (!provider || !secretKey) return true;

  if (!token || typeof token !== 'string') return false;

  const verifyUrl =
    provider === 'hcaptcha'
      ? 'https://hcaptcha.com/siteverify'
      : 'https://www.google.com/recaptcha/api/siteverify';

  try {
    const params = new URLSearchParams({
      secret: secretKey,
      response: token,
    });
    if (remoteIp) params.append('remoteip', remoteIp);

    const resp = await fetch(verifyUrl, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: params.toString(),
      signal: AbortSignal.timeout(5000),
    });
    if (!resp.ok) return false;
    const data = await resp.json();
    return Boolean(data && data.success);
  } catch (err) {
    logger.error('CAPTCHA verification request failed', err);
    return false;
  }
}

/**
 * Neutralize CSV formula injection (OWASP CSV Injection prevention)
 * by prefixing leading =, +, -, @, \t, or \r with a single quote.
 */
function escapeCsvCell(value) {
  let str = String(value === null || value === undefined ? '' : value);
  if (/^[=+\-@\t\r]/.test(str)) {
    str = `'${str}`;
  }
  return `"${str.replace(/"/g, '""')}"`;
}

module.exports = {
  computeClinicOpenStatus,
  sanitizeMapEmbedUrl,
  sanitizeHttpUrl,
  sanitizeHexColor,
  verifyCaptcha,
  escapeCsvCell,
};
