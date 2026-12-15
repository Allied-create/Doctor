# Client Customization Guide (`CUSTOMIZE.md`)

Follow this checklist whenever setting up this template for a new doctor or clinic client.

## 1. Environment Configuration (`.env`)
Copy `.env.example` to `.env` and customize:
- **`ADMIN_PATH`**: Pick a unique, hard-to-guess path per client (e.g., `/clinic-desk-7p2m9x`). Never use `/admin`.
- **`SESSION_SECRET` & `CSRF_SECRET`**: Generate fresh random 64-hex-character strings for every client deployment.
- **`WHATSAPP_NUMBER`**: Enter the clinic's WhatsApp number in digits-only international format (e.g., `918320644059` for India `+91 8320644059`).
- **`SITE_URL` & `ALLOWED_ORIGINS`**: Set to the client's production HTTPS domain (e.g., `https://drmehtaclinic.in`).
- **`ADMIN_IP_ALLOWLIST`** *(optional)*: Restrict admin access to the clinic's static IP if available.

## 2. Database & Admin Account
1. Run `npm run seed` to populate initial structure (services, timings, disclaimer).
2. Run `npm run create-admin` to create the doctor's admin login.
3. Log in at `<SITE_URL><ADMIN_PATH>` and immediately enable **Two-Factor Authentication (2FA)** under **Security & Audit Log**.

## 3. Customize Content via the Admin Panel (No Code Edits Needed)
Once logged into the Admin Panel:
- **Doctor Profile**: Upload the doctor's portrait photo (JPG/PNG/WEBP, max 2 MB), set name, specialization, tagline, qualifications, years of experience, registration number, and bio.
- **Site Settings**:
  - Update **Clinic Name**, **Display Phone**, **WhatsApp Number**, **Email**, and **Address**.
  - Paste the clinic's **Google Maps Embed URL** (from Google Maps -> Share -> Embed a map -> copy the `https://www.google.com/maps/embed...` URL).
  - Set **Primary** and **Accent** brand colors and choose the **Default Theme** (`light` or `dark`).
  - Update **SEO Title**, **Meta Description**, **Keywords**, **Social Links**, and **Medical Disclaimer**.
- **Services, Clinic Timings, FAQs & Gallery**: Replace demo items with the doctor's real services, fees, weekly schedule, clinic photos, and degree/registration certificates.
- **Testimonials**: Moderate or remove demo testimonials.

## 4. Advanced CSS / Typography Customization
All theme colors, light/dark surface tokens, fonts, and border radii live in one file:
- `public-site/public/css/variables.css`

Edit `--font-sans`, `--font-display`, `--radius-*`, or dark-mode surface colors there if a client requests custom typography or custom dark palette shades.
