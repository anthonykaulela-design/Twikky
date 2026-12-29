const db = require('../db');

let cachedPostAuthorCol = null;

async function getPostAuthorColumn() {
  if (cachedPostAuthorCol) return cachedPostAuthorCol;
  const [cols] = await db.query('SHOW COLUMNS FROM posts');
  const names = new Set(cols.map((c) => c.Field));
  if (names.has('author_id')) {
    cachedPostAuthorCol = 'author_id';
  } else if (names.has('user_id')) {
    cachedPostAuthorCol = 'user_id';
  } else {
    throw new Error('posts table is missing both author_id and user_id columns.');
  }
  return cachedPostAuthorCol;
}

function normalizePhone(raw = '') {
  return String(raw || '').replace(/[^\d+]/g, '').trim();
}

module.exports = {
  getPostAuthorColumn,
  normalizePhone,
};