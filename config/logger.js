'use strict';

const fs = require('fs');
const path = require('path');
const config = require('./env');

fs.mkdirSync(config.paths.logs, { recursive: true });

const errorLogPath = path.join(config.paths.logs, 'error.log');
const appLogPath = path.join(config.paths.logs, 'app.log');
const securityLogPath = path.join(config.paths.logs, 'security.log');

function formatEntry(level, message, meta = {}) {
  return JSON.stringify({
    ts: new Date().toISOString(),
    level,
    message,
    ...meta,
  }) + '\n';
}

function appendSafe(filePath, line) {
  try {
    fs.appendFileSync(filePath, line, { encoding: 'utf8', mode: 0o600 });
  } catch (err) {
    // Fallback to stderr if log file cannot be written
    process.stderr.write(`LOG_WRITE_FAIL: ${err.message}\n`);
  }
}

const logger = {
  info(message, meta = {}) {
    const line = formatEntry('INFO', message, meta);
    appendSafe(appLogPath, line);
    if (!config.isProd) {
      process.stdout.write(`[INFO] ${message}\n`);
    }
  },

  warn(message, meta = {}) {
    const line = formatEntry('WARN', message, meta);
    appendSafe(appLogPath, line);
    appendSafe(securityLogPath, line);
    process.stderr.write(`[WARN] ${message}\n`);
  },

  security(message, meta = {}) {
    const line = formatEntry('SECURITY', message, meta);
    appendSafe(securityLogPath, line);
    appendSafe(appLogPath, line);
  },

  error(message, err = null, meta = {}) {
    const payload = {
      ...meta,
      ...(err
        ? {
            errorName: err.name,
            errorMessage: err.message,
            stack: err.stack,
          }
        : {}),
    };
    const line = formatEntry('ERROR', message, payload);
    appendSafe(errorLogPath, line);
    process.stderr.write(`[ERROR] ${message}${err ? `: ${err.message}` : ''}\n`);
  },
};

module.exports = logger;
