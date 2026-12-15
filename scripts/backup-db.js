#!/usr/bin/env node
'use strict';

/**
 * Atomic SQLite backup script using better-sqlite3's online backup API.
 * Safe to run daily via cron / Task Scheduler while the server is live.
 * Automatically retains the 30 most recent backups and removes older ones.
 */

const fs = require('fs');
const path = require('path');
const config = require('../config/env');
const { getDb, closeDb } = require('../db');

const RETENTION_COUNT = 30;

async function runBackup() {
  fs.mkdirSync(config.paths.backups, { recursive: true });
  const stamp = new Date().toISOString().replace(/[:.]/g, '-');
  const destPath = path.join(config.paths.backups, `clinic-backup-${stamp}.sqlite`);

  const db = getDb();
  await db.backup(destPath);
  console.log(`SQLite backup written to: ${destPath}`);

  // Prune older backups beyond RETENTION_COUNT
  const files = fs
    .readdirSync(config.paths.backups)
    .filter((name) => name.startsWith('clinic-backup-') && name.endsWith('.sqlite'))
    .map((name) => ({
      name,
      fullPath: path.join(config.paths.backups, name),
      mtimeMs: fs.statSync(path.join(config.paths.backups, name)).mtimeMs,
    }))
    .sort((a, b) => b.mtimeMs - a.mtimeMs);

  for (const old of files.slice(RETENTION_COUNT)) {
    fs.unlinkSync(old.fullPath);
    console.log(`Pruned old backup: ${old.name}`);
  }

  closeDb();
}

runBackup().catch((err) => {
  console.error('Backup failed:', err.message);
  closeDb();
  process.exit(1);
});
