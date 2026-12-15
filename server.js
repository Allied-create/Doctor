'use strict';

const fs = require('fs');
const path = require('path');
const express = require('express');
const session = require('express-session');
const cookieParser = require('cookie-parser');

const config = require('./config/env');
const logger = require('./config/logger');
const { getDb, closeDb } = require('./db');
const SqliteSessionStore = require('./db/sqliteSessionStore');
const {
  forceHttps,
  buildHelmetMiddleware,
  buildCorsMiddleware,
  hppMiddleware,
  adminIpAllowlist,
  blockDefaultAdminPath,
  globalRateLimiter,
} = require('./middleware/security');
const { notFoundHandler, centralizedErrorHandler } = require('./middleware/errorHandler');
const publicRoutes = require('./public-site/routes/publicRoutes');
const adminRoutes = require('./admin/routes/adminRoutes');

function createApp() {
  const app = express();
  const db = getDb();

  fs.mkdirSync(config.paths.uploads, { recursive: true });
  fs.mkdirSync(config.paths.logs, { recursive: true });

  // Proxy & TLS settings for Render/Railway/Nginx deployments
  if (config.trustProxy !== false) {
    app.set('trust proxy', config.trustProxy);
  }
  app.disable('x-powered-by');

  // View engine setup (separate view directories for public site and admin panel)
  app.set('view engine', 'ejs');
  app.set('views', [
    path.join(__dirname, 'public-site', 'views'),
    path.join(__dirname, 'admin', 'views'),
  ]);

  // Core security & request-hardening pipeline
  app.use(forceHttps);
  app.use(buildHelmetMiddleware());
  app.use(buildCorsMiddleware());
  app.use(globalRateLimiter);
  app.use(cookieParser());
  app.use(express.urlencoded({ extended: false, limit: '64kb' }));
  app.use(express.json({ limit: '32kb' }));
  app.use(hppMiddleware);

  // Explicitly return 404 on /admin probes
  app.use(blockDefaultAdminPath);

  // Public static assets (compressed/cached by reverse proxy or browser)
  app.use(
    '/public',
    express.static(path.join(__dirname, 'public-site', 'public'), {
      maxAge: config.isProd ? '7d' : 0,
      dotfiles: 'deny',
      index: false,
    })
  );

  // Uploaded images served from non-executable directory with strict headers
  app.use(
    '/uploads',
    express.static(config.paths.uploads, {
      maxAge: config.isProd ? '7d' : 0,
      dotfiles: 'deny',
      index: false,
      setHeaders(res) {
        res.setHeader('X-Content-Type-Options', 'nosniff');
        res.setHeader('Content-Security-Policy', "default-src 'none'");
      },
    })
  );

  // Admin panel static assets under configurable admin path
  app.use(
    `${config.adminPath}/assets`,
    adminIpAllowlist,
    express.static(path.join(__dirname, 'admin', 'public'), {
      maxAge: config.isProd ? '1d' : 0,
      dotfiles: 'deny',
      index: false,
    })
  );

  // Public website routes
  app.use('/', publicRoutes);

  // Admin session store (mounted ONLY on adminPath to keep public pages stateless)
  const sessionStore = new SqliteSessionStore({
    db,
    ttlMs: config.sessionIdleTimeoutMs,
  });

  const adminSessionMiddleware = session({
    name: 'clinic_admin_sid',
    secret: config.sessionSecret,
    store: sessionStore,
    resave: false,
    saveUninitialized: false,
    rolling: true,
    cookie: {
      httpOnly: true,
      sameSite: 'strict',
      secure: config.isProd || config.forceHttps,
      maxAge: config.sessionIdleTimeoutMs,
      path: config.adminPath,
    },
  });

  // Protected Admin Panel mounted under non-obvious .env path
  app.use(config.adminPath, adminIpAllowlist, adminSessionMiddleware, adminRoutes);

  // 404 & centralized error handler (never leaks stack traces)
  app.use(notFoundHandler);
  app.use(centralizedErrorHandler);

  app.locals.sessionStore = sessionStore;
  return app;
}

if (require.main === module) {
  const app = createApp();
  const server = app.listen(config.port, () => {
    logger.info(`Clinic portfolio server started on ${config.siteUrl} (env=${config.nodeEnv})`);
    console.log(`Public website: ${config.siteUrl}`);
    console.log(`Admin panel:    ${config.siteUrl}${config.adminPath}`);
  });

  const shutdown = () => {
    logger.info('Shutting down gracefully...');
    server.close(() => {
      app.locals.sessionStore?.close();
      closeDb();
      process.exit(0);
    });
  };
  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
}

module.exports = { createApp };
