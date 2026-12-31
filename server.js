/**
 * server.js — Twikky Backend (Node.js + Express + TiDB/MySQL)
 * Designed for Render hosting with non-blocking DB startup & retry logic.
 */

require('dotenv').config();
const express = require('express');
const mysql = require('mysql2/promise');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const helmet = require('helmet');
const morgan = require('morgan');

const app = express();

const PORT = Number(process.env.PORT || 10000);
const JWT_SECRET = process.env.JWT_SECRET || 'change-this-in-render-env';
const ALLOWED_ORIGINS = (process.env.CORS_ORIGINS || '')
  .split(',')
  .map((s) => s.trim())
  .filter(Boolean);

// ---------------------------------------------------------------------------
// Middleware & Explicit CORS
// ---------------------------------------------------------------------------
app.use(helmet({ crossOriginResourcePolicy: false }));
app.use(morgan('combined'));
app.use(express.json({ limit: '25mb' }));
app.use(express.urlencoded({ extended: true, limit: '25mb' }));

app.use((req, res, next) => {
  const origin = req.headers.origin;
  if (!origin || ALLOWED_ORIGINS.length === 0 || ALLOWED_ORIGINS.includes(origin)) {
    res.setHeader('Access-Control-Allow-Origin', origin || '*');
  }
  res.setHeader('Vary', 'Origin');
  res.setHeader('Access-Control-Allow-Credentials', 'true');
  res.setHeader('Access-Control-Allow-Methods', 'GET,POST,PUT,PATCH,DELETE,OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type,Authorization,X-Requested-With');

  if (req.method === 'OPTIONS') {
    return res.status(204).end();
  }
  next();
});

// ---------------------------------------------------------------------------
// Database Pool & Background Retry
// ---------------------------------------------------------------------------
let pool = null;
let dbReady = false;
let lastDbError = null;

function buildPoolConfig() {
  const sslEnabled =
    String(process.env.DB_SSL || 'true').toLowerCase() !== 'false';

  return {
    host: process.env.DB_HOST,
    port: Number(process.env.DB_PORT || 4000),
    user: process.env.DB_USER,
    password: process.env.DB_PASSWORD,
    database: process.env.DB_NAME || 'twikky',
    waitForConnections: true,
    connectionLimit: Number(process.env.DB_POOL_LIMIT || 10),
    queueLimit: 0,
    connectTimeout: 20000,
    enableKeepAlive: true,
    keepAliveInitialDelay: 10000,
    charset: 'utf8mb4',
    ...(sslEnabled
      ? {
          ssl: {
            minVersion: 'TLSv1.2',
            rejectUnauthorized:
              String(process.env.DB_SSL_REJECT_UNAUTHORIZED || 'true').toLowerCase() === 'true',
          },
        }
      : {}),
  };
}

async function initDatabase(conn) {
  await conn.query(`
    CREATE TABLE IF NOT EXISTS users (
      id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
      first_name VARCHAR(100) NOT NULL,
      last_name VARCHAR(100) NOT NULL,
      email VARCHAR(190) NOT NULL UNIQUE,
      password_hash VARCHAR(255) NOT NULL,
      bio TEXT NULL,
      avatar_url LONGTEXT NULL,
      cover_url LONGTEXT NULL,
      created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
  `);

  await conn.query(`
    CREATE TABLE IF NOT EXISTS groups_table (
      id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
      name VARCHAR(160) NOT NULL,
      description TEXT NULL,
      owner_id BIGINT UNSIGNED NOT NULL,
      created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
      INDEX idx_groups_owner (owner_id)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
  `);

  await conn.query(`
    CREATE TABLE IF NOT EXISTS pages_table (
      id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
      name VARCHAR(160) NOT NULL,
      category VARCHAR(100) DEFAULT 'Community',
      description TEXT NULL,
      owner_id BIGINT UNSIGNED NOT NULL,
      created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
      INDEX idx_pages_owner (owner_id)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
  `);

  await conn.query(`
    CREATE TABLE IF NOT EXISTS posts (
      id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
      author_id BIGINT UNSIGNED NOT NULL,
      group_id BIGINT UNSIGNED NULL,
      page_id BIGINT UNSIGNED NULL,
      shared_post_id BIGINT UNSIGNED NULL,
      content MEDIUMTEXT NULL,
      media_url LONGTEXT NULL,
      media_type VARCHAR(32) NULL,
      created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
      INDEX idx_posts_author (author_id),
      INDEX idx_posts_group (group_id),
      INDEX idx_posts_created (created_at)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
  `);

  await conn.query(`
    CREATE TABLE IF NOT EXISTS post_reactions (
      id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
      post_id BIGINT UNSIGNED NOT NULL,
      user_id BIGINT UNSIGNED NOT NULL,
      reaction VARCHAR(32) NOT NULL,
      updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
      UNIQUE KEY uq_post_user_reaction (post_id, user_id)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
  `);

  await conn.query(`
    CREATE TABLE IF NOT EXISTS post_comments (
      id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
      post_id BIGINT UNSIGNED NOT NULL,
      author_id BIGINT UNSIGNED NOT NULL,
      parent_id BIGINT UNSIGNED NULL,
      content TEXT NOT NULL,
      created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
      INDEX idx_comments_post (post_id)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
  `);

  await conn.query(`
    CREATE TABLE IF NOT EXISTS stories (
      id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
      author_id BIGINT UNSIGNED NOT NULL,
      media_url LONGTEXT NOT NULL,
      caption VARCHAR(255) NULL,
      created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
      expires_at TIMESTAMP NULL,
      INDEX idx_stories_author (author_id)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
  `);

  await conn.query(`
    CREATE TABLE IF NOT EXISTS marketplace_items (
      id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
      seller_id BIGINT UNSIGNED NOT NULL,
      title VARCHAR(180) NOT NULL,
      price_zar DECIMAL(12,2) NOT NULL DEFAULT 0.00,
      description TEXT NULL,
      image_url LONGTEXT NULL,
      created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
      INDEX idx_market_seller (seller_id)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
  `);

  await conn.query(`
    CREATE TABLE IF NOT EXISTS messages (
      id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
      sender_id BIGINT UNSIGNED NOT NULL,
      recipient_id BIGINT UNSIGNED NOT NULL,
      body TEXT NULL,
      media_url LONGTEXT NULL,
      reaction VARCHAR(32) NULL,
      created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
      INDEX idx_msg_pair (sender_id, recipient_id)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
  `);
}

async function connectDatabaseWithRetry(attempt = 1) {
  const delayMs = Math.min(30000, 1500 * Math.pow(1.5, Math.min(attempt, 8)));

  try {
    if (!pool) {
      pool = mysql.createPool(buildPoolConfig());
    }
    const conn = await pool.getConnection();
    try {
      await conn.ping();
      await initDatabase(conn);
      dbReady = true;
      lastDbError = null;
      console.log('[DB] Connected and schema verified.');
    } finally {
      conn.release();
    }
  } catch (err) {
    dbReady = false;
    lastDbError = err.message || String(err);
    console.error(`[DB] Connection attempt ${attempt} failed (${lastDbError}). Retrying in ${Math.round(delayMs)}ms...`);
    setTimeout(() => connectDatabaseWithRetry(attempt + 1), delayMs);
  }
}

function requireDb(req, res, next) {
  if (!dbReady || !pool) {
    return res.status(503).json({
      error: 'Database is waking up or temporarily unreachable. Please retry shortly.',
      detail: lastDbError || undefined,
    });
  }
  next();
}

// ---------------------------------------------------------------------------
// Auth Helpers
// ---------------------------------------------------------------------------
function signToken(user) {
  return jwt.sign(
    {
      sub: user.id,
      first_name: user.first_name,
      last_name: user.last_name,
      email: user.email,
    },
    JWT_SECRET,
    { expiresIn: '7d' }
  );
}

function authMiddleware(req, res, next) {
  const header = req.headers.authorization || '';
  const match = header.match(/^Bearer\s+(.+)$/i);
  if (!match) {
    return res.status(401).json({ error: 'Missing or invalid Authorization header.' });
  }
  try {
    req.user = jwt.verify(match[1], JWT_SECRET);
    next();
  } catch {
    return res.status(401).json({ error: 'Session expired or invalid token.' });
  }
}

function formatUserRow(row) {
  if (!row) return null;
  const firstName = row.first_name || '';
  const lastName = row.last_name || '';
  return {
    id: row.id,
    first_name: firstName,
    last_name: lastName,
    display_name: `${firstName} ${lastName}`.trim(),
    email: row.email,
    bio: row.bio || '',
    avatar_url: row.avatar_url || '',
    cover_url: row.cover_url || '',
    created_at: row.created_at,
  };
}

// ---------------------------------------------------------------------------
// Health Check
// ---------------------------------------------------------------------------
app.get('/health', (req, res) => {
  res.status(200).json({
    ok: true,
    service: 'twikky-api',
    dbReady,
    timestamp: new Date().toISOString(),
  });
});

// ---------------------------------------------------------------------------
// Auth Routes
// ---------------------------------------------------------------------------
app.post('/api/auth/register', requireDb, async (req, res, next) => {
  try {
    const firstName = String(req.body.first_name || '').trim();
    const lastName = String(req.body.last_name || '').trim();
    const email = String(req.body.email || '').trim().toLowerCase();
    const password = String(req.body.password || '');

    if (!firstName || !lastName || !email || password.length < 6) {
      return res.status(400).json({
        error: 'first_name, last_name, valid email, and password (6+ chars) are required.',
      });
    }

    const [existing] = await pool.query('SELECT id FROM users WHERE email = ? LIMIT 1', [email]);
    if (existing.length > 0) {
      return res.status(409).json({ error: 'An account with that email already exists.' });
    }

    const passwordHash = await bcrypt.hash(password, 12);
    const [result] = await pool.query(
      'INSERT INTO users (first_name, last_name, email, password_hash) VALUES (?, ?, ?, ?)',
      [firstName, lastName, email, passwordHash]
    );

    const [rows] = await pool.query(
      'SELECT id, first_name, last_name, email, bio, avatar_url, cover_url, created_at FROM users WHERE id = ?',
      [result.insertId]
    );
    const user = formatUserRow(rows[0]);
    const token = signToken(user);
    res.status(201).json({ token, user });
  } catch (err) {
    next(err);
  }
});

app.post('/api/auth/login', requireDb, async (req, res, next) => {
  try {
    const email = String(req.body.email || '').trim().toLowerCase();
    const password = String(req.body.password || '');

    const [rows] = await pool.query('SELECT * FROM users WHERE email = ? LIMIT 1', [email]);
    if (!rows.length) {
      return res.status(401).json({ error: 'Invalid email or password.' });
    }

    const valid = await bcrypt.compare(password, rows[0].password_hash);
    if (!valid) {
      return res.status(401).json({ error: 'Invalid email or password.' });
    }

    const user = formatUserRow(rows[0]);
    const token = signToken(user);
    res.json({ token, user });
  } catch (err) {
    next(err);
  }
});

app.get('/api/me', requireDb, authMiddleware, async (req, res, next) => {
  try {
    const [rows] = await pool.query(
      'SELECT id, first_name, last_name, email, bio, avatar_url, cover_url, created_at FROM users WHERE id = ? LIMIT 1',
      [req.user.sub]
    );
    if (!rows.length) return res.status(404).json({ error: 'User not found.' });
    res.json({ user: formatUserRow(rows[0]) });
  } catch (err) {
    next(err);
  }
});

app.patch('/api/me', requireDb, authMiddleware, async (req, res, next) => {
  try {
    const updates = [];
    const params = [];

    for (const field of ['first_name', 'last_name', 'bio', 'avatar_url', 'cover_url']) {
      if (Object.prototype.hasOwnProperty.call(req.body, field)) {
        updates.push(`${field} = ?`);
        params.push(req.body[field]);
      }
    }

    if (updates.length > 0) {
      params.push(req.user.sub);
      await pool.query(`UPDATE users SET ${updates.join(', ')} WHERE id = ?`, params);
    }

    const [rows] = await pool.query(
      'SELECT id, first_name, last_name, email, bio, avatar_url, cover_url, created_at FROM users WHERE id = ?',
      [req.user.sub]
    );
    res.json({ user: formatUserRow(rows[0]) });
  } catch (err) {
    next(err);
  }
});

// ---------------------------------------------------------------------------
// Users & Search
// ---------------------------------------------------------------------------
app.get('/api/users', requireDb, authMiddleware, async (req, res, next) => {
  try {
    const q = String(req.query.q || '').trim();
    let rows;
    if (q) {
      const like = `%${q}%`;
      [rows] = await pool.query(
        `SELECT id, first_name, last_name, email, bio, avatar_url, cover_url, created_at
         FROM users
         WHERE first_name LIKE ? OR last_name LIKE ? OR CONCAT(first_name, ' ', last_name) LIKE ? OR email LIKE ?
         ORDER BY id DESC LIMIT 50`,
        [like, like, like, like]
      );
    } else {
      [rows] = await pool.query(
        `SELECT id, first_name, last_name, email, bio, avatar_url, cover_url, created_at
         FROM users ORDER BY id DESC LIMIT 50`
      );
    }
    res.json({ users: rows.map(formatUserRow) });
  } catch (err) {
    next(err);
  }
});

// ---------------------------------------------------------------------------
// Posts, Reactions, Comments & Shares
// ---------------------------------------------------------------------------
app.get('/api/posts', requireDb, authMiddleware, async (req, res, next) => {
  try {
    const groupId = req.query.group_id ? Number(req.query.group_id) : null;
    const authorId = req.query.author_id ? Number(req.query.author_id) : null;

    let sql = `
      SELECT p.*, u.first_name, u.last_name, u.avatar_url
      FROM posts p
      JOIN users u ON u.id = p.author_id
    `;
    const where = [];
    const params = [];

    if (groupId) {
      where.push('p.group_id = ?');
      params.push(groupId);
    } else if (!authorId) {
      where.push('p.group_id IS NULL');
    }

    if (authorId) {
      where.push('p.author_id = ?');
      params.push(authorId);
    }

    if (where.length) sql += ` WHERE ${where.join(' AND ')}`;
    sql += ' ORDER BY p.created_at DESC, p.id DESC LIMIT 100';

    const [posts] = await pool.query(sql, params);
    const postIds = posts.map((p) => p.id);

    let reactionsByPost = {};
    let commentsByPost = {};

    if (postIds.length > 0) {
      const placeholders = postIds.map(() => '?').join(',');
      const [reactions] = await pool.query(
        `SELECT post_id, user_id, reaction FROM post_reactions WHERE post_id IN (${placeholders})`,
        postIds
      );
      for (const r of reactions) {
        reactionsByPost[r.post_id] = reactionsByPost[r.post_id] || [];
        reactionsByPost[r.post_id].push(r);
      }

      const [comments] = await pool.query(
        `SELECT c.*, u.first_name, u.last_name, u.avatar_url
         FROM post_comments c
         JOIN users u ON u.id = c.author_id
         WHERE c.post_id IN (${placeholders})
         ORDER BY c.created_at ASC, c.id ASC`,
        postIds
      );
      for (const c of comments) {
        commentsByPost[c.post_id] = commentsByPost[c.post_id] || [];
        commentsByPost[c.post_id].push({
          ...c,
          author_name: `${c.first_name} ${c.last_name}`.trim(),
        });
      }
    }

    res.json({
      posts: posts.map((p) => ({
        ...p,
        author_name: `${p.first_name} ${p.last_name}`.trim(),
        reactions: reactionsByPost[p.id] || [],
        comments: commentsByPost[p.id] || [],
      })),
    });
  } catch (err) {
    next(err);
  }
});

app.post('/api/posts', requireDb, authMiddleware, async (req, res, next) => {
  try {
    const content = String(req.body.content || '').trim();
    const mediaUrl = req.body.media_url || null;
    const mediaType = req.body.media_type || null;
    const groupId = req.body.group_id ? Number(req.body.group_id) : null;
    const pageId = req.body.page_id ? Number(req.body.page_id) : null;
    const sharedPostId = req.body.shared_post_id ? Number(req.body.shared_post_id) : null;

    if (!content && !mediaUrl && !sharedPostId) {
      return res.status(400).json({ error: 'Post cannot be empty.' });
    }

    const [result] = await pool.query(
      `INSERT INTO posts (author_id, group_id, page_id, shared_post_id, content, media_url, media_type)
       VALUES (?, ?, ?, ?, ?, ?, ?)`,
      [req.user.sub, groupId, pageId, sharedPostId, content, mediaUrl, mediaType]
    );

    const [rows] = await pool.query(
      `SELECT p.*, u.first_name, u.last_name, u.avatar_url
       FROM posts p JOIN users u ON u.id = p.author_id WHERE p.id = ?`,
      [result.insertId]
    );

    const post = rows[0];
    res.status(201).json({
      post: {
        ...post,
        author_name: `${post.first_name} ${post.last_name}`.trim(),
        reactions: [],
        comments: [],
      },
    });
  } catch (err) {
    next(err);
  }
});

app.post('/api/posts/:id/react', requireDb, authMiddleware, async (req, res, next) => {
  try {
    const postId = Number(req.params.id);
    const reaction = String(req.body.reaction || '').trim();

    if (!reaction) {
      await pool.query('DELETE FROM post_reactions WHERE post_id = ? AND user_id = ?', [postId, req.user.sub]);
      return res.json({ post_id: postId, reaction: null });
    }

    await pool.query(
      `INSERT INTO post_reactions (post_id, user_id, reaction) VALUES (?, ?, ?)
       ON DUPLICATE KEY UPDATE reaction = VALUES(reaction)`,
      [postId, req.user.sub, reaction]
    );
    res.json({ post_id: postId, reaction });
  } catch (err) {
    next(err);
  }
});

app.post('/api/posts/:id/comments', requireDb, authMiddleware, async (req, res, next) => {
  try {
    const postId = Number(req.params.id);
    const content = String(req.body.content || '').trim();
    const parentId = req.body.parent_id ? Number(req.body.parent_id) : null;

    if (!content) {
      return res.status(400).json({ error: 'Comment text is required.' });
    }

    const [result] = await pool.query(
      'INSERT INTO post_comments (post_id, author_id, parent_id, content) VALUES (?, ?, ?, ?)',
      [postId, req.user.sub, parentId, content]
    );

    const [rows] = await pool.query(
      `SELECT c.*, u.first_name, u.last_name, u.avatar_url
       FROM post_comments c JOIN users u ON u.id = c.author_id WHERE c.id = ?`,
      [result.insertId]
    );
    const c = rows[0];
    res.status(201).json({
      comment: { ...c, author_name: `${c.first_name} ${c.last_name}`.trim() },
    });
  } catch (err) {
    next(err);
  }
});

// ---------------------------------------------------------------------------
// Stories, Groups, Pages, Marketplace & Messages
// ---------------------------------------------------------------------------
app.get('/api/stories', requireDb, authMiddleware, async (req, res, next) => {
  try {
    const [rows] = await pool.query(
      `SELECT s.*, u.first_name, u.last_name, u.avatar_url
       FROM stories s JOIN users u ON u.id = s.author_id
       WHERE s.expires_at IS NULL OR s.expires_at > NOW()
       ORDER BY s.created_at DESC LIMIT 50`
    );
    res.json({
      stories: rows.map((s) => ({ ...s, author_name: `${s.first_name} ${s.last_name}`.trim() })),
    });
  } catch (err) {
    next(err);
  }
});

app.post('/api/stories', requireDb, authMiddleware, async (req, res, next) => {
  try {
    const mediaUrl = String(req.body.media_url || '').trim();
    const caption = req.body.caption ? String(req.body.caption).trim() : null;
    if (!mediaUrl) return res.status(400).json({ error: 'media_url is required.' });

    const [result] = await pool.query(
      `INSERT INTO stories (author_id, media_url, caption, expires_at)
       VALUES (?, ?, ?, DATE_ADD(NOW(), INTERVAL 24 HOUR))`,
      [req.user.sub, mediaUrl, caption]
    );
    res.status(201).json({ id: result.insertId });
  } catch (err) {
    next(err);
  }
});

app.get('/api/groups', requireDb, authMiddleware, async (req, res, next) => {
  try {
    const [rows] = await pool.query('SELECT * FROM groups_table ORDER BY created_at DESC LIMIT 100');
    res.json({ groups: rows });
  } catch (err) {
    next(err);
  }
});

app.post('/api/groups', requireDb, authMiddleware, async (req, res, next) => {
  try {
    const name = String(req.body.name || '').trim();
    const description = String(req.body.description || '').trim();
    if (!name) return res.status(400).json({ error: 'Group name is required.' });

    const [result] = await pool.query(
      'INSERT INTO groups_table (name, description, owner_id) VALUES (?, ?, ?)',
      [name, description, req.user.sub]
    );
    res.status(201).json({ id: result.insertId, name, description, owner_id: req.user.sub });
  } catch (err) {
    next(err);
  }
});

app.get('/api/pages', requireDb, authMiddleware, async (req, res, next) => {
  try {
    const [rows] = await pool.query('SELECT * FROM pages_table ORDER BY created_at DESC LIMIT 100');
    res.json({ pages: rows });
  } catch (err) {
    next(err);
  }
});

app.post('/api/pages', requireDb, authMiddleware, async (req, res, next) => {
  try {
    const name = String(req.body.name || '').trim();
    const category = String(req.body.category || 'Community').trim();
    const description = String(req.body.description || '').trim();
    if (!name) return res.status(400).json({ error: 'Page name is required.' });

    const [result] = await pool.query(
      'INSERT INTO pages_table (name, category, description, owner_id) VALUES (?, ?, ?, ?)',
      [name, category, description, req.user.sub]
    );
    res.status(201).json({ id: result.insertId, name, category, description, owner_id: req.user.sub });
  } catch (err) {
    next(err);
  }
});

app.get('/api/marketplace', requireDb, authMiddleware, async (req, res, next) => {
  try {
    const [rows] = await pool.query(
      `SELECT m.*, u.first_name, u.last_name
       FROM marketplace_items m JOIN users u ON u.id = m.seller_id
       ORDER BY m.created_at DESC LIMIT 100`
    );
    res.json({
      items: rows.map((m) => ({ ...m, seller_name: `${m.first_name} ${m.last_name}`.trim() })),
    });
  } catch (err) {
    next(err);
  }
});

app.post('/api/marketplace', requireDb, authMiddleware, async (req, res, next) => {
  try {
    const title = String(req.body.title || '').trim();
    const priceZar = Number(req.body.price_zar || 0);
    const description = String(req.body.description || '').trim();
    const imageUrl = req.body.image_url || null;
    if (!title) return res.status(400).json({ error: 'Title is required.' });

    const [result] = await pool.query(
      'INSERT INTO marketplace_items (seller_id, title, price_zar, description, image_url) VALUES (?, ?, ?, ?, ?)',
      [req.user.sub, title, priceZar, description, imageUrl]
    );
    res.status(201).json({ id: result.insertId });
  } catch (err) {
    next(err);
  }
});

app.get('/api/messages/:peerId', requireDb, authMiddleware, async (req, res, next) => {
  try {
    const peerId = Number(req.params.peerId);
    const meId = Number(req.user.sub);
    const [rows] = await pool.query(
      `SELECT * FROM messages
       WHERE (sender_id = ? AND recipient_id = ?) OR (sender_id = ? AND recipient_id = ?)
       ORDER BY created_at ASC, id ASC LIMIT 200`,
      [meId, peerId, peerId, meId]
    );
    res.json({ messages: rows });
  } catch (err) {
    next(err);
  }
});

app.post('/api/messages', requireDb, authMiddleware, async (req, res, next) => {
  try {
    const recipientId = Number(req.body.recipient_id);
    const body = req.body.body ? String(req.body.body).trim() : null;
    const mediaUrl = req.body.media_url || null;
    if (!recipientId || (!body && !mediaUrl)) {
      return res.status(400).json({ error: 'recipient_id and body or media_url are required.' });
    }

    const [result] = await pool.query(
      'INSERT INTO messages (sender_id, recipient_id, body, media_url) VALUES (?, ?, ?, ?)',
      [req.user.sub, recipientId, body, mediaUrl]
    );
    const [rows] = await pool.query('SELECT * FROM messages WHERE id = ?', [result.insertId]);
    res.status(201).json({ message: rows[0] });
  } catch (err) {
    next(err);
  }
});

// ---------------------------------------------------------------------------
// Global Error Handler
// ---------------------------------------------------------------------------
app.use((err, req, res, next) => {
  console.error('[API ERROR]', err);
  if (res.headersSent) return next(err);
  res.status(err.status || 500).json({
    error: err.message || 'Internal server error.',
  });
});

// ---------------------------------------------------------------------------
// Bind Immediately for Render Health Checks, Retry DB in Background
// ---------------------------------------------------------------------------
app.listen(PORT, '0.0.0.0', () => {
  console.log(`[SERVER] Listening on 0.0.0.0:${PORT}`);
  connectDatabaseWithRetry();
});