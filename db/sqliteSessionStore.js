'use strict';

const session = require('express-session');

/**
 * Lightweight SQLite-backed express-session store using better-sqlite3.
 * Avoids extra native packages and runs fast in-process with WAL mode.
 */
class SqliteSessionStore extends session.Store {
  constructor(options = {}) {
    super();
    this.db = options.db;
    this.ttlMs = options.ttlMs || 30 * 60 * 1000;
    this.cleanupIntervalMs = options.cleanupIntervalMs || 15 * 60 * 1000;

    this._getStmt = this.db.prepare(
      'SELECT sess, expired FROM sessions WHERE sid = ?'
    );
    this._setStmt = this.db.prepare(
      `INSERT INTO sessions (sid, sess, expired) VALUES (?, ?, ?)
       ON CONFLICT(sid) DO UPDATE SET sess = excluded.sess, expired = excluded.expired`
    );
    this._touchStmt = this.db.prepare(
      'UPDATE sessions SET expired = ? WHERE sid = ?'
    );
    this._destroyStmt = this.db.prepare(
      'DELETE FROM sessions WHERE sid = ?'
    );
    this._cleanupStmt = this.db.prepare(
      'DELETE FROM sessions WHERE expired <= ?'
    );

    this._timer = setInterval(() => {
      try {
        this._cleanupStmt.run(Date.now());
      } catch (_err) {
        // Ignore transient cleanup error
      }
    }, this.cleanupIntervalMs);
    if (this._timer.unref) this._timer.unref();
  }

  _getExpireTime(sess) {
    if (sess && sess.cookie && sess.cookie.expires) {
      return new Date(sess.cookie.expires).getTime();
    }
    const maxAge = sess && sess.cookie && sess.cookie.maxAge ? Number(sess.cookie.maxAge) : this.ttlMs;
    return Date.now() + maxAge;
  }

  get(sid, callback) {
    try {
      const row = this._getStmt.get(sid);
      if (!row) return callback(null, null);
      if (row.expired <= Date.now()) {
        this._destroyStmt.run(sid);
        return callback(null, null);
      }
      return callback(null, JSON.parse(row.sess));
    } catch (err) {
      return callback(err);
    }
  }

  set(sid, sess, callback) {
    try {
      const expired = this._getExpireTime(sess);
      this._setStmt.run(sid, JSON.stringify(sess), expired);
      callback && callback(null);
    } catch (err) {
      callback && callback(err);
    }
  }

  touch(sid, sess, callback) {
    try {
      const expired = this._getExpireTime(sess);
      this._touchStmt.run(expired, sid);
      callback && callback(null);
    } catch (err) {
      callback && callback(err);
    }
  }

  destroy(sid, callback) {
    try {
      this._destroyStmt.run(sid);
      callback && callback(null);
    } catch (err) {
      callback && callback(err);
    }
  }

  close() {
    if (this._timer) clearInterval(this._timer);
  }
}

module.exports = SqliteSessionStore;
