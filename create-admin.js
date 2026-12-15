#!/usr/bin/env node
'use strict';

/**
 * One-time CLI script to create the first admin account or reset an admin password.
 * There is intentionally NO public signup or email password-reset route.
 *
 * Usage:
 *   node create-admin.js
 *   node create-admin.js --reset --username <user>
 */

const readline = require('readline');
const argon2 = require('argon2');
const { getDb, closeDb, logAudit } = require('./db');

const ARGON2_OPTIONS = {
  type: argon2.argon2id,
  memoryCost: 65536, // 64 MiB (safe for 8GB RAM laptops while strong against GPU cracking)
  timeCost: 3,
  parallelism: 1,
};

function createInterface() {
  return readline.createInterface({
    input: process.stdin,
    output: process.stdout,
  });
}

function ask(rl, question) {
  return new Promise((resolve) => {
    rl.question(question, (answer) => resolve(answer.trim()));
  });
}

/**
 * Masked password input on TTY; falls back to normal readline if piped.
 */
function askHidden(question) {
  return new Promise((resolve) => {
    if (!process.stdin.isTTY) {
      const rl = createInterface();
      rl.question(question, (ans) => {
        rl.close();
        resolve(ans);
      });
      return;
    }

    process.stdout.write(question);
    const stdin = process.stdin;
    stdin.setRawMode(true);
    stdin.resume();
    stdin.setEncoding('utf8');

    let password = '';
    function onData(ch) {
      if (ch === '\n' || ch === '\r' || ch === '\u0004') {
        stdin.setRawMode(false);
        stdin.pause();
        stdin.removeListener('data', onData);
        process.stdout.write('\n');
        resolve(password);
      } else if (ch === '\u0003') {
        process.stdout.write('\n');
        process.exit(1);
      } else if (ch === '\u007f' || ch === '\b') {
        if (password.length > 0) {
          password = password.slice(0, -1);
          process.stdout.write('\b \b');
        }
      } else {
        password += ch;
        process.stdout.write('*');
      }
    }
    stdin.on('data', onData);
  });
}

function validatePassword(pw) {
  if (!pw || pw.length < 12) return 'Password must be at least 12 characters long.';
  if (!/[A-Z]/.test(pw)) return 'Password must include at least one uppercase letter.';
  if (!/[a-z]/.test(pw)) return 'Password must include at least one lowercase letter.';
  if (!/[0-9]/.test(pw)) return 'Password must include at least one digit.';
  if (!/[^A-Za-z0-9]/.test(pw)) return 'Password must include at least one special character.';
  return null;
}

async function main() {
  const args = process.argv.slice(2);
  const isReset = args.includes('--reset');
  const resetTotp = args.includes('--reset-2fa');

  const db = getDb();
  const existingCount = db.prepare('SELECT COUNT(*) AS cnt FROM admins').get().cnt;

  if (existingCount > 0 && !isReset) {
    console.error('An admin account already exists.');
    console.error('To reset an admin password via CLI, run: node create-admin.js --reset');
    console.error('Add --reset-2fa to also disable TOTP 2FA during the reset.');
    closeDb();
    process.exit(1);
  }

  const rl = createInterface();
  let username = '';
  try {
    const promptLabel = isReset ? 'Existing admin username: ' : 'New admin username (min 4 chars, a-z0-9_-): ';
    username = await ask(rl, promptLabel);
  } finally {
    rl.close();
  }

  if (!/^[a-zA-Z0-9_-]{4,32}$/.test(username)) {
    console.error('Invalid username. Use 4-32 characters: letters, numbers, "-" or "_".');
    closeDb();
    process.exit(1);
  }

  if (isReset) {
    const existing = db.prepare('SELECT id FROM admins WHERE username = ?').get(username);
    if (!existing) {
      console.error(`Admin user "${username}" not found.`);
      closeDb();
      process.exit(1);
    }
  }

  const password = await askHidden('Enter strong password (min 12 chars, upper/lower/digit/symbol): ');
  const pwErr = validatePassword(password);
  if (pwErr) {
    console.error(`Error: ${pwErr}`);
    closeDb();
    process.exit(1);
  }

  const confirm = await askHidden('Confirm password: ');
  if (password !== confirm) {
    console.error('Error: Passwords do not match.');
    closeDb();
    process.exit(1);
  }

  const hash = await argon2.hash(password, ARGON2_OPTIONS);

  if (isReset) {
    if (resetTotp) {
      db.prepare(
        `UPDATE admins
         SET password_hash = ?, totp_secret = NULL, totp_enabled = 0,
             failed_attempts = 0, locked_until = NULL, updated_at = datetime('now')
         WHERE username = ?`
      ).run(hash, username);
    } else {
      db.prepare(
        `UPDATE admins
         SET password_hash = ?, failed_attempts = 0, locked_until = NULL, updated_at = datetime('now')
         WHERE username = ?`
      ).run(hash, username);
    }
    logAudit({
      adminUsername: username,
      action: 'CLI_PASSWORD_RESET',
      entityType: 'admin',
      details: resetTotp ? 'Password and 2FA reset via CLI' : 'Password reset via CLI',
      ipAddress: 'localhost-cli',
    });
    console.log(`Password updated for admin "${username}".`);
  } else {
    const info = db
      .prepare('INSERT INTO admins (username, password_hash) VALUES (?, ?)')
      .run(username, hash);
    logAudit({
      adminId: info.lastInsertRowid,
      adminUsername: username,
      action: 'CLI_ADMIN_CREATED',
      entityType: 'admin',
      entityId: String(info.lastInsertRowid),
      details: 'Initial admin account created via CLI',
      ipAddress: 'localhost-cli',
    });
    console.log(`Admin account "${username}" created successfully.`);
  }

  closeDb();
}

main().catch((err) => {
  console.error('Failed:', err.message);
  closeDb();
  process.exit(1);
});
