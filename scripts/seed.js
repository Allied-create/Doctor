#!/usr/bin/env node
'use strict';

/**
 * Seeds the SQLite database with realistic demo content for "Dr. Sharma Dental Clinic".
 * Safe to run multiple times (idempotent if tables already populated, unless --force is passed).
 */

const fs = require('fs');
const path = require('path');
const config = require('../config/env');
const { getDb, closeDb } = require('../db');

function ensureDemoSvgs() {
  const imgDir = path.join(config.rootDir, 'public-site', 'public', 'images');
  fs.mkdirSync(imgDir, { recursive: true });

  const doctorSvg = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 400 460" width="400" height="460" role="img" aria-label="Dr. Aarav Sharma portrait illustration">
  <defs>
    <linearGradient id="bg" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0%" stop-color="#ccfbf1"/>
      <stop offset="100%" stop-color="#e0f2fe"/>
    </linearGradient>
  </defs>
  <rect width="400" height="460" rx="24" fill="url(#bg)"/>
  <circle cx="200" cy="155" r="72" fill="#0f766e" opacity="0.14"/>
  <circle cx="200" cy="145" r="56" fill="#f3c6a5"/>
  <path d="M145 130 C150 85, 250 85, 255 130 C245 108, 155 108, 145 130 Z" fill="#1e293b"/>
  <path d="M105 420 C108 305, 145 255, 200 255 C255 255, 292 305, 295 420 Z" fill="#ffffff"/>
  <path d="M170 255 L200 320 L230 255" fill="#0f766e"/>
  <path d="M155 280 C155 340, 245 340, 245 280" fill="none" stroke="#334155" stroke-width="5" stroke-linecap="round"/>
  <circle cx="200" cy="345" r="11" fill="#0284c7"/>
  <text x="200" y="438" text-anchor="middle" font-family="system-ui, sans-serif" font-size="16" font-weight="600" fill="#0f172a">Dr. Aarav Sharma, MDS</text>
</svg>`;

  const clinicSvg = (title, accent, iconPath) => `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 640 420" width="640" height="420" role="img" aria-label="${title}">
  <defs>
    <linearGradient id="g" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0%" stop-color="#f0fdfa"/>
      <stop offset="100%" stop-color="#eff6ff"/>
    </linearGradient>
  </defs>
  <rect width="640" height="420" rx="18" fill="url(#g)"/>
  <rect x="32" y="32" width="576" height="356" rx="14" fill="#ffffff" stroke="#cbd5e1" stroke-width="2"/>
  <circle cx="320" cy="175" r="56" fill="${accent}" opacity="0.12"/>
  ${iconPath}
  <text x="320" y="290" text-anchor="middle" font-family="system-ui, sans-serif" font-size="22" font-weight="700" fill="#0f172a">${title}</text>
  <text x="320" y="324" text-anchor="middle" font-family="system-ui, sans-serif" font-size="14" fill="#64748b">Dr. Sharma Dental Clinic — Demo Asset (Replace via Admin Gallery)</text>
</svg>`;

  fs.writeFileSync(path.join(imgDir, 'demo-doctor.svg'), doctorSvg, 'utf8');
  fs.writeFileSync(
    path.join(imgDir, 'demo-clinic-operatory.svg'),
    clinicSvg(
      'Modern Sterile Dental Operatory',
      '#0f766e',
      '<rect x="292" y="145" width="56" height="60" rx="10" fill="none" stroke="#0f766e" stroke-width="4"/><path d="M320 158 v34 M303 175 h34" stroke="#0f766e" stroke-width="4" stroke-linecap="round"/>'
    ),
    'utf8'
  );
  fs.writeFileSync(
    path.join(imgDir, 'demo-clinic-reception.svg'),
    clinicSvg(
      'Calm & Hygienic Patient Lounge',
      '#0284c7',
      '<path d="M292 195 v-35 a28 28 0 0 1 56 0 v35" fill="none" stroke="#0284c7" stroke-width="4"/><line x1="280" y1="195" x2="360" y2="195" stroke="#0284c7" stroke-width="4" stroke-linecap="round"/>'
    ),
    'utf8'
  );
  fs.writeFileSync(
    path.join(imgDir, 'demo-certificate-ida.svg'),
    clinicSvg(
      'MDS Prosthodontics & IDA Registration',
      '#0f766e',
      '<circle cx="320" cy="170" r="28" fill="none" stroke="#0f766e" stroke-width="4"/><path d="M308 195 l-8 25 l20 -10 l20 10 l-8 -25" fill="none" stroke="#0f766e" stroke-width="3"/>'
    ),
    'utf8'
  );
}

function seed() {
  const force = process.argv.includes('--force');
  const db = getDb();
  ensureDemoSvgs();

  const existingProfile = db.prepare('SELECT id FROM doctor_profile WHERE id = 1').get();
  if (existingProfile && !force) {
    console.log('Database already contains clinic data. Run with --force to reset demo content (preserves admins and appointments).');
    closeDb();
    return;
  }

  const runSeed = db.transaction(() => {
    db.prepare(
      `INSERT INTO doctor_profile (id, name, specialization, tagline, qualifications, experience_years, registration_no, bio, photo_path)
       VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?)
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
      'Dr. Aarav Sharma',
      'Dental Surgeon & Implantologist',
      'Gentle, modern dental care for confident, pain-free smiles.',
      'BDS, MDS (Prosthodontics & Crown Bridge), Fellow in Oral Implantology',
      12,
      'GDC-REG-A14892',
      'Dr. Aarav Sharma brings over 12 years of clinical experience in painless root canal therapy, ceramic crowns, dental implants, and preventive family dentistry. He believes in transparent treatment planning, strict Class-B autoclave sterilization, and taking time to explain every option clearly before starting care.',
      '/public/images/demo-doctor.svg'
    );

    db.prepare(
      `INSERT INTO site_settings (
         id, clinic_name, phone, whatsapp_number, email, address, city, state, postal_code, country,
         map_embed_url, social_facebook, social_instagram, social_linkedin, social_youtube,
         theme_primary, theme_accent, default_theme, seo_title, seo_description, seo_keywords,
         medical_disclaimer, privacy_policy_extra
       ) VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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
      'Dr. Sharma Dental Clinic',
      '+91 83206 44059',
      config.whatsappDefaultNumber || '918320644059',
      'care@sharmadentaldemo.example',
      '204 Titanium Health Plaza, C.G. Road, Navrangpura',
      'Ahmedabad',
      'Gujarat',
      '380009',
      'IN',
      'https://www.google.com/maps/embed?pb=!1m18!1m12!1m3!1d3671.902!2d72.556!3d23.033!2m3!1f0!2f0!3f0!3m2!1i1024!2i768!4f13.1!3m3!1m2!1s0x0%3A0x0!2zMjPCsDAxJzU4LjgiTiA3MsKwMzMnMjEuNiJF!5e0!3m2!1sen!2sin!4v1700000000000',
      'https://facebook.com',
      'https://instagram.com',
      'https://linkedin.com',
      '',
      '#0f766e',
      '#0284c7',
      'light',
      'Dr. Sharma Dental Clinic | Dentist & Implantologist in Ahmedabad',
      'Comprehensive dental care by Dr. Aarav Sharma (BDS, MDS) — painless root canals, dental implants, aligners, and family dentistry. Book easily via WhatsApp.',
      'dentist ahmedabad, dental clinic, root canal, dental implants, Dr Sharma Dental Clinic',
      'All clinical information on this website is intended for general patient awareness only and is not a substitute for an in-person dental examination, diagnosis, or individualized treatment plan.',
      'Appointment requests collect only your name, phone number, preferred slot, and brief reason for visit in alignment with India DPDP Act data minimization principles.'
    );

    if (force) {
      db.prepare('DELETE FROM services').run();
      db.prepare('DELETE FROM clinic_timings').run();
      db.prepare('DELETE FROM faqs').run();
      db.prepare('DELETE FROM gallery_images').run();
      db.prepare('DELETE FROM testimonials').run();
    }

    const insertService = db.prepare(
      'INSERT INTO services (title, description, icon, fee, sort_order, is_active) VALUES (?, ?, ?, ?, ?, 1)'
    );
    const services = [
      ['Dental Consultation & Digital X-Ray', 'Thorough oral exam, digital RVG imaging, and a clear, written treatment estimate.', 'stethoscope', '₹400', 1],
      ['Painless Root Canal Treatment', 'Single-sitting rotary endodontics under local anesthesia to save infected teeth comfortably.', 'tooth', '₹3,500 onwards', 2],
      ['Dental Implants & Zirconia Crowns', 'Biocompatible titanium implants and CAD/CAM metal-free crowns for natural aesthetics.', 'sparkles', '₹18,000 onwards', 3],
      ['Ultrasonic Scaling & Polishing', 'Gentle removal of plaque, tartar, and coffee stains for healthier gums and fresh breath.', 'shield', '₹800', 4],
      ['Clear Aligners & Smile Design', 'Discreet orthodontic aligners and cosmetic composite bonding tailored to your facial profile.', 'smile', 'Consultation', 5],
      ['Pediatric & Preventive Care', 'Friendly cavity-free visits, fluoride varnish, and pit-and-fissure sealants for children.', 'heart', '₹500 onwards', 6],
    ];
    for (const s of services) insertService.run(...s);

    const insertTiming = db.prepare(
      `INSERT INTO clinic_timings (day_of_week, day_name, is_closed, morning_open, morning_close, evening_open, evening_close, note)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)
       ON CONFLICT(day_of_week) DO UPDATE SET
         day_name = excluded.day_name,
         is_closed = excluded.is_closed,
         morning_open = excluded.morning_open,
         morning_close = excluded.morning_close,
         evening_open = excluded.evening_open,
         evening_close = excluded.evening_close,
         note = excluded.note`
    );
    const timings = [
      [1, 'Monday', 0, '09:30', '13:30', '17:00', '20:30', ''],
      [2, 'Tuesday', 0, '09:30', '13:30', '17:00', '20:30', ''],
      [3, 'Wednesday', 0, '09:30', '13:30', '17:00', '20:30', ''],
      [4, 'Thursday', 0, '09:30', '13:30', '17:00', '20:30', ''],
      [5, 'Friday', 0, '09:30', '13:30', '17:00', '20:30', ''],
      [6, 'Saturday', 0, '09:30', '14:00', '17:00', '19:30', 'Extended morning'],
      [0, 'Sunday', 1, '', '', '', '', 'Emergency calls on WhatsApp'],
    ];
    for (const t of timings) insertTiming.run(...t);

    const insertFaq = db.prepare(
      'INSERT INTO faqs (question, answer, sort_order, is_active) VALUES (?, ?, ?, 1)'
    );
    const faqs = [
      ['How do I book or reschedule an appointment?', 'Submit the short appointment form on this page or tap the WhatsApp button. Your request is saved immediately and opens a pre-filled WhatsApp message to our front desk.', 1],
      ['Is root canal treatment painful?', 'We use topical numbing gel followed by buffered local anesthesia and modern rotary instruments, making the procedure virtually painless for almost all patients.', 2],
      ['What sterilization standards does the clinic follow?', 'Every handpiece and surgical instrument goes through ultrasonic cleaning, sealed pouching, and a Class-B vacuum autoclave cycle between patients.', 3],
      ['Do you accept UPI, cards, or digital payments?', 'Yes. We accept UPI, debit/credit cards, and cash at the clinic reception, and provide itemized receipts for all visits.', 4],
    ];
    for (const f of faqs) insertFaq.run(...f);

    const insertGallery = db.prepare(
      'INSERT INTO gallery_images (title, category, image_path, alt_text, sort_order) VALUES (?, ?, ?, ?, ?)'
    );
    insertGallery.run('Main Dental Operatory', 'clinic', '/public/images/demo-clinic-operatory.svg', 'Sterile dental treatment chair and digital X-ray unit', 1);
    insertGallery.run('Patient Reception Lounge', 'clinic', '/public/images/demo-clinic-reception.svg', 'Clean and calm waiting area at Dr. Sharma Dental Clinic', 2);
    insertGallery.run('MDS & IDA Registration Certificate', 'certificate', '/public/images/demo-certificate-ida.svg', 'MDS Prosthodontics qualification and registration certificate', 3);

    const insertTestimonial = db.prepare(
      'INSERT INTO testimonials (patient_name, treatment_tag, rating, content, status, consent_given) VALUES (?, ?, ?, ?, ?, 1)'
    );
    insertTestimonial.run('Rohan Patel', 'Root Canal & Crown', 5, 'Dr. Sharma explained every step on the X-ray before starting. The root canal was completely painless and the crown fits naturally.', 'approved');
    insertTestimonial.run('Meera Desai', 'Dental Implant', 5, 'Very clean clinic and punctual appointments. My mother is comfortable chewing again after her implant procedure.', 'approved');
    insertTestimonial.run('Karan Joshi', 'Scaling & Checkup', 5, 'Honest advice without unnecessary procedures. Booking on WhatsApp took less than a minute.', 'approved');
    insertTestimonial.run('Neha Verma', 'Aligner Consultation', 4, 'Submitted a review awaiting admin moderation — should not appear publicly until approved.', 'pending');
  });

  runSeed();
  console.log('Seeded demo data for Dr. Sharma Dental Clinic successfully.');
  closeDb();
}

seed();
