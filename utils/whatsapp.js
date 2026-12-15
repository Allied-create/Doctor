'use strict';

const config = require('../config/env');
const logger = require('../config/logger');

/**
 * Validate WhatsApp number format: digits only, country code + 10 digits (11-15 digits total).
 * Example for India (+91 8320644059): "918320644059".
 */
function isValidWhatsAppNumber(num) {
  if (typeof num !== 'string') return false;
  return /^[1-9]\d{10,14}$/.test(num.trim());
}

/**
 * Strip control characters, newlines, and collapse whitespace so user input
 * cannot forge extra lines or manipulate the WhatsApp message structure.
 */
function sanitizeMessageField(value, maxLen) {
  return String(value || '')
    .replace(/[\r\n\t\x00-\x1f\x7f]+/g, ' ')
    .replace(/\s{2,}/g, ' ')
    .trim()
    .slice(0, maxLen);
}

/**
 * Build the server-side WhatsApp deep link for a booked appointment.
 */
function buildAppointmentWhatsAppUrl({
  whatsappNumber,
  name,
  phone,
  dateTime,
  reason,
  clinicName,
}) {
  const cleanNumber = String(whatsappNumber || config.whatsappDefaultNumber || '').replace(/\D/g, '');
  if (!isValidWhatsAppNumber(cleanNumber)) {
    throw new Error('Invalid clinic WhatsApp number configuration.');
  }

  const safeName = sanitizeMessageField(name, 80);
  const safePhone = sanitizeMessageField(phone, 20);
  const safeDateTime = sanitizeMessageField(dateTime, 60);
  const safeReason = sanitizeMessageField(reason, 200);
  const safeClinic = sanitizeMessageField(clinicName, 80) || 'Clinic';

  const message =
    `Hello, I would like to book an appointment.\n` +
    `Name: ${safeName}\n` +
    `Phone: ${safePhone}\n` +
    `Preferred date/time: ${safeDateTime}\n` +
    `Reason: ${safeReason}\n` +
    `(Sent via ${safeClinic} website)`;

  return `https://wa.me/${cleanNumber}?text=${encodeURIComponent(message)}`;
}

/**
 * Build the generic WhatsApp booking link used in floating button, Hero, and Contact sections.
 */
function buildGenericWhatsAppUrl(whatsappNumber) {
  const cleanNumber = String(whatsappNumber || config.whatsappDefaultNumber || '').replace(/\D/g, '');
  const fallback = isValidWhatsAppNumber(cleanNumber) ? cleanNumber : '918320644059';
  const message = 'Hello, I want to book an appointment.';
  return `https://wa.me/${fallback}?text=${encodeURIComponent(message)}`;
}

/**
 * Optional WhatsApp Business Cloud API notification behind WA_CLOUD_API_ENABLED feature flag.
 * Token is read strictly from .env (never stored in DB or exposed to clients).
 */
async function sendWhatsAppCloudNotification({
  recipientNumber,
  patientName,
  patientPhone,
  preferredDatetime,
  reason,
  clinicName,
}) {
  if (!config.waCloudApi.enabled) return { sent: false, skipped: true };

  if (!config.waCloudApi.token || !config.waCloudApi.phoneNumberId) {
    logger.warn('WA_CLOUD_API_ENABLED is true but token or phoneNumberId is missing.');
    return { sent: false, reason: 'missing_credentials' };
  }

  const cleanRecipient = String(recipientNumber || '').replace(/\D/g, '');
  if (!isValidWhatsAppNumber(cleanRecipient)) {
    return { sent: false, reason: 'invalid_recipient' };
  }

  const bodyText =
    `New Appointment Request (${sanitizeMessageField(clinicName, 60)}):\n` +
    `Name: ${sanitizeMessageField(patientName, 80)}\n` +
    `Phone: ${sanitizeMessageField(patientPhone, 20)}\n` +
    `Slot: ${sanitizeMessageField(preferredDatetime, 60)}\n` +
    `Reason: ${sanitizeMessageField(reason, 200)}`;

  const endpoint = `https://graph.facebook.com/${config.waCloudApi.version}/${config.waCloudApi.phoneNumberId}/messages`;

  try {
    const response = await fetch(endpoint, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${config.waCloudApi.token}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        messaging_product: 'whatsapp',
        to: cleanRecipient,
        type: 'text',
        text: { body: bodyText },
      }),
      signal: AbortSignal.timeout(5000),
    });

    if (!response.ok) {
      const errBody = await response.text();
      logger.warn('WhatsApp Cloud API returned non-2xx status', {
        status: response.status,
        body: errBody.slice(0, 300),
      });
      return { sent: false, status: response.status };
    }

    return { sent: true };
  } catch (err) {
    logger.error('WhatsApp Cloud API notification failed', err);
    return { sent: false, reason: 'network_error' };
  }
}

module.exports = {
  isValidWhatsAppNumber,
  sanitizeMessageField,
  buildAppointmentWhatsAppUrl,
  buildGenericWhatsAppUrl,
  sendWhatsAppCloudNotification,
};
