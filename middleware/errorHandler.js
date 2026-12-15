'use strict';

const config = require('../config/env');
const logger = require('../config/logger');
const { getClientIp } = require('./security');

function notFoundHandler(req, res) {
  if (req.originalUrl.startsWith(config.adminPath)) {
    return res.status(404).send('Not Found');
  }
  return res.status(404).render('public-error', {
    statusCode: 404,
    title: 'Page Not Found',
    message: 'The page you requested could not be found.',
  });
}

// eslint-disable-next-line no-unused-vars
function centralizedErrorHandler(err, req, res, _next) {
  const status = err.statusCode || err.status || (err.message === 'CORS_ORIGIN_BLOCKED' ? 403 : 500);

  logger.error('Unhandled request error', err, {
    method: req.method,
    path: req.originalUrl,
    ip: getClientIp(req),
    status,
  });

  if (res.headersSent) return;

  // Handle Multer upload errors gracefully with user-friendly messages
  if (err.name === 'MulterError') {
    const msg =
      err.code === 'LIMIT_FILE_SIZE'
        ? 'Uploaded file exceeds the 2 MB size limit.'
        : 'Invalid file upload request.';
    return res.status(400).send(msg);
  }

  if (err.message === 'CORS_ORIGIN_BLOCKED') {
    return res.status(403).send('Origin not permitted.');
  }

  // Never expose stack traces or internal DB details to users
  if (req.originalUrl.startsWith(config.adminPath)) {
    return res.status(status >= 400 && status < 500 ? status : 500).send(
      status >= 400 && status < 500 ? err.message : 'An unexpected server error occurred. Check /logs/error.log.'
    );
  }

  return res.status(500).render('public-error', {
    statusCode: 500,
    title: 'Something Went Wrong',
    message: 'We could not complete your request right now. Please try again or contact the clinic directly.',
  });
}

module.exports = {
  notFoundHandler,
  centralizedErrorHandler,
};
