'use strict';

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const multer = require('multer');
const config = require('../config/env');

const MAX_UPLOAD_BYTES = 2 * 1024 * 1024; // 2 MB strict limit

const ALLOWED_MIME_TYPES = new Set(['image/jpeg', 'image/png', 'image/webp']);

/**
 * Inspect file magic bytes (signature) in memory.
 * Never trust file extensions or client-supplied MIME types alone.
 * Returns canonical safe extension ('.jpg' | '.png' | '.webp') or null.
 */
function detectImageSignature(buffer) {
  if (!Buffer.isBuffer(buffer) || buffer.length < 12) return null;

  // JPEG: FF D8 FF
  if (buffer[0] === 0xff && buffer[1] === 0xd8 && buffer[2] === 0xff) {
    return '.jpg';
  }

  // PNG: 89 50 4E 47 0D 0A 1A 0A
  if (
    buffer[0] === 0x89 &&
    buffer[1] === 0x50 &&
    buffer[2] === 0x4e &&
    buffer[3] === 0x47 &&
    buffer[4] === 0x0d &&
    buffer[5] === 0x0a &&
    buffer[6] === 0x1a &&
    buffer[7] === 0x0a
  ) {
    return '.png';
  }

  // WEBP: "RIFF" + 4 bytes + "WEBP"
  if (
    buffer.subarray(0, 4).toString('ascii') === 'RIFF' &&
    buffer.subarray(8, 12).toString('ascii') === 'WEBP'
  ) {
    return '.webp';
  }

  return null;
}

const uploadMemory = multer({
  storage: multer.memoryStorage(),
  limits: {
    fileSize: MAX_UPLOAD_BYTES,
    files: 1,
    fields: 30,
  },
  fileFilter(_req, file, cb) {
    if (!ALLOWED_MIME_TYPES.has(file.mimetype)) {
      return cb(new Error('Only JPG, PNG, and WEBP images are allowed.'));
    }
    return cb(null, true);
  },
});

/**
 * Validate magic bytes and write uploaded image with a random cryptographically-generated filename
 * into the configured uploads directory (outside executable code directories).
 */
function persistValidatedImage(file) {
  if (!file || !file.buffer) {
    throw new Error('No image file provided.');
  }
  if (!ALLOWED_MIME_TYPES.has(file.mimetype)) {
    throw new Error('Unsupported image MIME type.');
  }
  if (file.size > MAX_UPLOAD_BYTES || file.buffer.length > MAX_UPLOAD_BYTES) {
    throw new Error('Image exceeds maximum allowed size of 2 MB.');
  }

  const ext = detectImageSignature(file.buffer);
  if (!ext) {
    throw new Error('Invalid image file signature. Upload a valid JPG, PNG, or WEBP file.');
  }

  // Also ensure declared MIME aligns with detected magic bytes
  const mimeMatches =
    (ext === '.jpg' && file.mimetype === 'image/jpeg') ||
    (ext === '.png' && file.mimetype === 'image/png') ||
    (ext === '.webp' && file.mimetype === 'image/webp');

  if (!mimeMatches) {
    throw new Error('Image file extension/MIME does not match its binary content.');
  }

  fs.mkdirSync(config.paths.uploads, { recursive: true });
  const randomName = `${crypto.randomBytes(20).toString('hex')}${ext}`;
  const targetPath = path.join(config.paths.uploads, randomName);

  // Path traversal defense-in-depth
  const resolvedBase = path.resolve(config.paths.uploads);
  const resolvedTarget = path.resolve(targetPath);
  if (!resolvedTarget.startsWith(resolvedBase + path.sep)) {
    throw new Error('Invalid upload target path.');
  }

  fs.writeFileSync(resolvedTarget, file.buffer, { mode: 0o644 });
  return `/uploads/${randomName}`;
}

/**
 * Safely delete an existing uploaded file under /uploads/ (ignores built-in /public/images/ assets).
 */
function deleteUploadedFileIfLocal(publicPath) {
  if (!publicPath || typeof publicPath !== 'string') return;
  if (!publicPath.startsWith('/uploads/')) return;
  const filename = path.basename(publicPath);
  if (!/^[a-f0-9]{40}\.(jpg|png|webp)$/.test(filename)) return;
  const fullPath = path.resolve(config.paths.uploads, filename);
  const resolvedBase = path.resolve(config.paths.uploads);
  if (fullPath.startsWith(resolvedBase + path.sep) && fs.existsSync(fullPath)) {
    fs.unlinkSync(fullPath);
  }
}

module.exports = {
  uploadMemory,
  persistValidatedImage,
  deleteUploadedFileIfLocal,
  detectImageSignature,
};
