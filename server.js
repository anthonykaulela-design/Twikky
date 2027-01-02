/**
 * server.js — Twikky Backend (Node.js + Express 5 + Socket.IO + TiDB/MySQL + Firebase Admin)
 * Designed for Render hosting with non-blocking DB startup, safe auto-migrations,
 * real-time messaging/presence/WebRTC call signaling, Adsenta free ads, and full Facebook-style features.
 */

require('dotenv').config();
const http = require('http');
const path = require('path');
const fs = require('fs');
const express = require('express');
const mysql = require('mysql2/promise');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const helmet = require('helmet');
const morgan = require('morgan');
const multer = require('multer');
const { Server } = require('socket.io');

let admin = null;
try {
  admin = require('firebase-admin');
} catch (_) {
  admin = null;
}

const app = express();
const server = http.createServer(app);

const PORT = Number(process.env.PORT || 10000);
const JWT_SECRET = process.env.JWT_SECRET || 'change-this-in-render-env';
const ALLOWED_ORIGINS = (process.env.CORS_ORIGINS || '')
  .split(',')
  .map((s) => s.trim())
  .filter(Boolean);

const UPLOADS_DIR = path.join(__dirname, 'uploads');
try {
  if (!fs.existsSync(UPLOADS_DIR)) fs.mkdirSync(UPLOADS_DIR, { recursive: true });
} catch (_) {
  // Read-only fallback handled gracefully
}

// ---------------------------------------------------------------------------
// Firebase Admin Initialization (Optional until env vars are configured)
// ---------------------------------------------------------------------------
let firebaseReady = false;
function initFirebaseAdmin() {
  if (!admin) return;
  try {
    if (admin.apps && admin.apps.length > 0) {
      firebaseReady = true;
      return;
    }
    if (process.env.FIREBASE_SERVICE_ACCOUNT_JSON) {
      const sa = JSON.parse(process.env.FIREBASE_SERVICE_ACCOUNT_JSON);
      admin.initializeApp({ credential: admin.credential.cert(sa) });
      firebaseReady = true;
      console.log('[FIREBASE] Admin SDK initialized from FIREBASE_SERVICE_ACCOUNT_JSON.');
    } else if (
      process.env.FIREBASE_PROJECT_ID &&
      process.env.FIREBASE_CLIENT_EMAIL &&
      process.env.FIREBASE_PRIVATE_KEY
    ) {
      admin.initializeApp({
        credential: admin.credential.cert({
          projectId: process.env.FIREBASE_PROJECT_ID,
          clientEmail: process.env.FIREBASE_CLIENT_EMAIL,
          privateKey: process.env.FIREBASE_PRIVATE_KEY.replace(/\\n/g, '\n'),
        }),
      });
      firebaseReady = true;
      console.log('[FIREBASE] Admin SDK initialized from individual env vars.');
    } else {
      console.log('[FIREBASE] Not configured yet (set FIREBASE_SERVICE_ACCOUNT_JSON or project env vars).');
    }
  } catch (err) {
    firebaseReady = false;
    console.error('[FIREBASE] Init error:', err.message);
  }
}
initFirebaseAdmin();

// ---------------------------------------------------------------------------
// CORS helper & Socket.IO setup
// ---------------------------------------------------------------------------
function isOriginAllowed(origin) {
  if (!origin) return true;
  if (ALLOWED_ORIGINS.length === 0) return true;
  return ALLOWED_ORIGINS.includes(origin);
}

const io = new Server(server, {
  cors: {
    origin: (origin, cb) => cb(null, isOriginAllowed(origin)),
    credentials: true,
    methods: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'],
  },
  transports: ['websocket', 'polling'],
  maxHttpBufferSize: 25 * 1024 * 1024,
});

// Track online users: userId -> Set<socketId>
const onlineUsers = new Map();

function isUserOnline(userId) {
  const s = onlineUsers.get(Number(userId));
  return Boolean(s && s.size > 0);
}

function emitToUser(userId, event, payload) {
  io.to(`user:${Number(userId)}`).emit(event, payload);
}

// ---------------------------------------------------------------------------
// Middleware & Explicit CORS (Express 5 safe — no wildcard string routes)
// ---------------------------------------------------------------------------
app.use(helmet({ crossOriginResourcePolicy: false, contentSecurityPolicy: false }));
app.use(morgan('combined'));
app.use(express.json({ limit: '30mb' }));
app.use(express.urlencoded({ extended: true, limit: '30mb' }));

app.use((req, res, next) => {
  const origin = req.headers.origin;
  if (isOriginAllowed(origin)) {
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

const CHUNKS_DIR = path.join(UPLOADS_DIR, '.chunks');
try {
  if (!fs.existsSync(CHUNKS_DIR)) fs.mkdirSync(CHUNKS_DIR, { recursive: true });
} catch (_) {
  // Read-only fallback handled gracefully
}

app.use('/uploads', express.static(UPLOADS_DIR, {
  acceptRanges: true,
  setHeaders: (res, filePath) => {
    if (/\.pdf$/i.test(filePath)) {
      res.setHeader('Content-Type', 'application/pdf');
      res.setHeader('Content-Disposition', 'inline');
    }
  },
}));

// Persistent DB fallback for /uploads/:filename (preserves profile pictures, PDFs, media on ephemeral hosts like Render)
app.get('/uploads/:filename', async (req, res, next) => {
  try {
    if (!dbReady || !pool) return res.status(404).end();
    const safeName = path.basename(String(req.params.filename || ''));
    if (!safeName) return res.status(404).end();
    const [rows] = await pool.query(
      'SELECT mime_type, original_name, data FROM media_blobs WHERE filename = ? LIMIT 1',
      [safeName]
    );
    if (!rows.length || !rows[0].data) return res.status(404).end();
    const mime = rows[0].mime_type || 'application/octet-stream';
    res.setHeader('Content-Type', mime);
    res.setHeader('Cache-Control', 'public, max-age=31536000, immutable');
    if (mime === 'application/pdf' || /\.pdf$/i.test(safeName)) {
      res.setHeader('Content-Disposition', `inline; filename="${encodeURIComponent(rows[0].original_name || safeName)}"`);
    }
    return res.send(rows[0].data);
  } catch (err) {
    return next(err);
  }
});

// Multer config (disk storage, 1GB limit so long videos are never excluded)
const storage = multer.diskStorage({
  destination: (req, file, cb) => cb(null, UPLOADS_DIR),
  filename: (req, file, cb) => {
    const ext = path.extname(file.originalname || '').slice(0, 12) || '';
    const safeExt = ext.replace(/[^a-zA-Z0-9.]/g, '');
    cb(null, `${Date.now()}-${Math.round(Math.random() * 1e9)}${safeExt}`);
  },
});
const upload = multer({
  storage,
  limits: { fileSize: 1024 * 1024 * 1024 },
});
const chunkUpload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 50 * 1024 * 1024 },
});

// ---------------------------------------------------------------------------
// Database Pool & Background Retry
// ---------------------------------------------------------------------------
let pool = null;
let dbReady = false;
let lastDbError = null;

function buildPoolConfig() {
  const sslEnabled = String(process.env.DB_SSL || 'true').toLowerCase() !== 'false';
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

async function ensureColumn(conn, tableName, columnName, columnDef) {
  const [rows] = await conn.query(
    `SELECT COUNT(*) AS cnt
     FROM INFORMATION_SCHEMA.COLUMNS
     WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ? AND COLUMN_NAME = ?`,
    [tableName, columnName]
  );
  if (!Number(rows[0]?.cnt || 0)) {
    await conn.query(`ALTER TABLE \`${tableName}\` ADD COLUMN \`${columnName}\` ${columnDef}`);
    console.log(`[DB] Added column ${tableName}.${columnName}`);
  }
}

async function ensureIndex(conn, tableName, indexName, createSql) {
  try {
    const [rows] = await conn.query(
      `SELECT COUNT(*) AS cnt
       FROM INFORMATION_SCHEMA.STATISTICS
       WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ? AND INDEX_NAME = ?`,
      [tableName, indexName]
    );
    if (!Number(rows[0]?.cnt || 0)) {
      await conn.query(createSql);
    }
  } catch (err) {
    console.warn(`[DB] Index ${tableName}.${indexName} check skipped: ${err.message}`);
  }
}

function slugifyUsername(base) {
  const cleaned = String(base || 'user')
    .toLowerCase()
    .replace(/[^a-z0-9._-]+/g, '.')
    .replace(/\.{2,}/g, '.')
    .replace(/^[._-]+|[._-]+$/g, '');
  return (cleaned || 'user').slice(0, 60);
}

async function generateUniqueUsername(conn, firstName, lastName, excludeId = null) {
  const base = slugifyUsername(`${firstName || ''}.${lastName || ''}`.trim() || 'member');
  let candidate = base;
  for (let i = 0; i < 20; i++) {
    const [rows] = excludeId
      ? await conn.query('SELECT id FROM users WHERE username = ? AND id <> ? LIMIT 1', [candidate, excludeId])
      : await conn.query('SELECT id FROM users WHERE username = ? LIMIT 1', [candidate]);
    if (!rows.length) return candidate;
    candidate = `${base}${Math.floor(10 + Math.random() * 9990)}`;
  }
  return `${base}${Date.now().toString().slice(-5)}`;
}

async function initDatabase(conn) {
  // Core tables (preserve existing data)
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

  // Safe user profile migrations
  await ensureColumn(conn, 'users', 'username', 'VARCHAR(80) NULL');
  await ensureColumn(conn, 'users', 'phone', 'VARCHAR(40) NULL');
  await ensureColumn(conn, 'users', 'place_of_birth', 'VARCHAR(160) NULL');
  await ensureColumn(conn, 'users', 'current_city', 'VARCHAR(160) NULL');
  await ensureColumn(conn, 'users', 'relationship_status', 'VARCHAR(80) NULL');
  await ensureColumn(conn, 'users', 'relationship_partner_id', 'BIGINT UNSIGNED NULL');
  await ensureColumn(conn, 'users', 'relationship_partner_name', 'VARCHAR(160) NULL');
  await ensureColumn(conn, 'users', 'university', 'VARCHAR(190) NULL');
  await ensureColumn(conn, 'users', 'school_attended', 'VARCHAR(190) NULL');
  await ensureColumn(conn, 'users', 'current_school', 'VARCHAR(190) NULL');
  await ensureColumn(conn, 'users', 'firebase_uid', 'VARCHAR(190) NULL');
  await ensureColumn(conn, 'users', 'is_online', 'TINYINT(1) DEFAULT 0');
  await ensureColumn(conn, 'users', 'last_seen', 'TIMESTAMP NULL');
  await ensureIndex(conn, 'users', 'uq_users_username', 'ALTER TABLE users ADD UNIQUE KEY uq_users_username (username)');

  // Backfill usernames for existing users who don't have one
  const [noUsername] = await conn.query("SELECT id, first_name, last_name FROM users WHERE username IS NULL OR username = ''");
  for (const u of noUsername) {
    const uname = await generateUniqueUsername(conn, u.first_name, u.last_name, u.id);
    await conn.query('UPDATE users SET username = ? WHERE id = ?', [uname, u.id]);
  }

  await conn.query(`
    CREATE TABLE IF NOT EXISTS friendships (
      id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
      requester_id BIGINT UNSIGNED NOT NULL,
      recipient_id BIGINT UNSIGNED NOT NULL,
      status ENUM('pending', 'accepted', 'declined') NOT NULL DEFAULT 'pending',
      created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
      updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
      UNIQUE KEY uq_friendship_pair (requester_id, recipient_id),
      INDEX idx_friend_req (requester_id, status),
      INDEX idx_friend_rec (recipient_id, status)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
  `);

  await conn.query(`
    CREATE TABLE IF NOT EXISTS follows (
      id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
      follower_id BIGINT UNSIGNED NOT NULL,
      following_id BIGINT UNSIGNED NOT NULL,
      created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
      UNIQUE KEY uq_follow_pair (follower_id, following_id),
      INDEX idx_follows_follower (follower_id),
      INDEX idx_follows_following (following_id)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
  `);

  await conn.query(`
    CREATE TABLE IF NOT EXISTS dismissed_suggestions (
      id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
      user_id BIGINT UNSIGNED NOT NULL,
      suggested_user_id BIGINT UNSIGNED NOT NULL,
      created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
      UNIQUE KEY uq_dismiss_pair (user_id, suggested_user_id)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
  `);

  await conn.query(`
    CREATE TABLE IF NOT EXISTS user_contacts (
      id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
      user_id BIGINT UNSIGNED NOT NULL,
      contact_phone VARCHAR(40) NULL,
      contact_email VARCHAR(190) NULL,
      contact_name VARCHAR(160) NULL,
      created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
      INDEX idx_uc_user (user_id),
      INDEX idx_uc_phone (contact_phone),
      INDEX idx_uc_email (contact_email)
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
  await ensureColumn(conn, 'groups_table', 'privacy', "VARCHAR(20) DEFAULT 'public'");
  await ensureColumn(conn, 'groups_table', 'avatar_url', 'LONGTEXT NULL');
  await ensureColumn(conn, 'groups_table', 'cover_url', 'LONGTEXT NULL');

  await conn.query(`
    CREATE TABLE IF NOT EXISTS group_members (
      id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
      group_id BIGINT UNSIGNED NOT NULL,
      user_id BIGINT UNSIGNED NOT NULL,
      role ENUM('admin', 'moderator', 'member') NOT NULL DEFAULT 'member',
      joined_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
      UNIQUE KEY uq_group_member (group_id, user_id),
      INDEX idx_gm_group (group_id),
      INDEX idx_gm_user (user_id)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
  `);

  // Backfill group owners into group_members as admin
  await conn.query(`
    INSERT IGNORE INTO group_members (group_id, user_id, role)
    SELECT id, owner_id, 'admin' FROM groups_table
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
  await ensureColumn(conn, 'pages_table', 'avatar_url', 'LONGTEXT NULL');
  await ensureColumn(conn, 'pages_table', 'cover_url', 'LONGTEXT NULL');
  await ensureColumn(conn, 'pages_table', 'phone', 'VARCHAR(60) NULL');
  await ensureColumn(conn, 'pages_table', 'email', 'VARCHAR(190) NULL');
  await ensureColumn(conn, 'pages_table', 'website', 'VARCHAR(255) NULL');
  await ensureColumn(conn, 'pages_table', 'location', 'VARCHAR(190) NULL');

  await conn.query(`
    CREATE TABLE IF NOT EXISTS page_followers (
      id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
      page_id BIGINT UNSIGNED NOT NULL,
      user_id BIGINT UNSIGNED NOT NULL,
      created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
      UNIQUE KEY uq_page_follower (page_id, user_id),
      INDEX idx_pf_page (page_id),
      INDEX idx_pf_user (user_id)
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
      INDEX idx_posts_page (page_id),
      INDEX idx_posts_created (created_at)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
  `);
  await ensureIndex(conn, 'posts', 'idx_posts_page', 'ALTER TABLE posts ADD INDEX idx_posts_page (page_id)');
  await ensureColumn(conn, 'posts', 'privacy', "VARCHAR(20) NOT NULL DEFAULT 'public'");
  await ensureColumn(conn, 'posts', 'updated_at', 'TIMESTAMP NULL DEFAULT NULL');
  await ensureColumn(conn, 'posts', 'file_name', 'VARCHAR(255) NULL');
  await ensureColumn(conn, 'posts', 'file_size', 'BIGINT UNSIGNED NULL');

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
  await ensureColumn(conn, 'post_comments', 'page_id', 'BIGINT UNSIGNED NULL');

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
  await ensureColumn(conn, 'stories', 'media_type', "VARCHAR(32) DEFAULT 'image'");
  await ensureColumn(conn, 'stories', 'page_id', 'BIGINT UNSIGNED NULL');

  await conn.query(`
    CREATE TABLE IF NOT EXISTS story_reactions (
      id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
      story_id BIGINT UNSIGNED NOT NULL,
      user_id BIGINT UNSIGNED NOT NULL,
      reaction VARCHAR(32) NOT NULL,
      updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
      UNIQUE KEY uq_story_user_reaction (story_id, user_id),
      INDEX idx_sr_story (story_id)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
  `);

  await conn.query(`
    CREATE TABLE IF NOT EXISTS story_views (
      id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
      story_id BIGINT UNSIGNED NOT NULL,
      user_id BIGINT UNSIGNED NOT NULL,
      viewed_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
      UNIQUE KEY uq_story_view (story_id, user_id),
      INDEX idx_sv_story (story_id)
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
  await ensureColumn(conn, 'marketplace_items', 'contact_phone', 'VARCHAR(80) NULL');
  await ensureColumn(conn, 'marketplace_items', 'contact_email', 'VARCHAR(190) NULL');
  await ensureColumn(conn, 'marketplace_items', 'contact_info', 'VARCHAR(255) NULL');
  await ensureColumn(conn, 'marketplace_items', 'location', 'VARCHAR(160) NULL');
  await ensureColumn(conn, 'marketplace_items', 'category', "VARCHAR(100) DEFAULT 'General'");
  await ensureColumn(conn, 'marketplace_items', 'item_condition', "VARCHAR(60) DEFAULT 'Used'");
  await ensureColumn(conn, 'marketplace_items', 'status', "VARCHAR(32) DEFAULT 'available'");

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
  await ensureColumn(conn, 'messages', 'media_type', 'VARCHAR(32) NULL');
  await ensureColumn(conn, 'messages', 'duration_sec', 'DECIMAL(8,2) NULL');
  await ensureColumn(conn, 'messages', 'is_read', 'TINYINT(1) DEFAULT 0');
  await ensureColumn(conn, 'messages', 'read_at', 'TIMESTAMP NULL');
  await ensureColumn(conn, 'messages', 'marketplace_item_id', 'BIGINT UNSIGNED NULL');
  await ensureColumn(conn, 'messages', 'page_id', 'BIGINT UNSIGNED NULL');
  await ensureColumn(conn, 'messages', 'file_name', 'VARCHAR(255) NULL');
  await ensureColumn(conn, 'messages', 'file_size', 'BIGINT UNSIGNED NULL');
  await ensureColumn(conn, 'messages', 'reply_to_id', 'BIGINT UNSIGNED NULL');

  await conn.query(`
    CREATE TABLE IF NOT EXISTS group_messages (
      id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
      group_id BIGINT UNSIGNED NOT NULL,
      sender_id BIGINT UNSIGNED NOT NULL,
      body TEXT NULL,
      media_url LONGTEXT NULL,
      media_type VARCHAR(32) NULL,
      file_name VARCHAR(255) NULL,
      file_size BIGINT UNSIGNED NULL,
      duration_sec DECIMAL(8,2) NULL,
      reply_to_id BIGINT UNSIGNED NULL,
      created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
      INDEX idx_gmsg_group (group_id, created_at),
      INDEX idx_gmsg_sender (sender_id)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
  `);

  await conn.query(`
    CREATE TABLE IF NOT EXISTS media_blobs (
      id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
      filename VARCHAR(190) NOT NULL UNIQUE,
      original_name VARCHAR(255) NULL,
      mime_type VARCHAR(160) NULL,
      data LONGBLOB NOT NULL,
      created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
  `);

  await conn.query(`
    CREATE TABLE IF NOT EXISTS notifications (
      id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
      user_id BIGINT UNSIGNED NOT NULL,
      actor_id BIGINT UNSIGNED NULL,
      notif_type VARCHAR(40) NOT NULL,
      post_id BIGINT UNSIGNED NULL,
      story_id BIGINT UNSIGNED NULL,
      group_id BIGINT UNSIGNED NULL,
      page_id BIGINT UNSIGNED NULL,
      message VARCHAR(255) NOT NULL,
      is_read TINYINT(1) DEFAULT 0,
      created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
      INDEX idx_notif_user (user_id, is_read)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
  `);

  await conn.query(`
    CREATE TABLE IF NOT EXISTS ads (
      id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
      page_id BIGINT UNSIGNED NOT NULL,
      owner_id BIGINT UNSIGNED NOT NULL,
      post_id BIGINT UNSIGNED NULL,
      title VARCHAR(180) NOT NULL,
      content TEXT NULL,
      media_url LONGTEXT NULL,
      media_type VARCHAR(32) NULL,
      cta_label VARCHAR(60) DEFAULT 'Learn More',
      cta_url VARCHAR(500) NULL,
      is_active TINYINT(1) DEFAULT 1,
      impressions INT UNSIGNED DEFAULT 0,
      clicks INT UNSIGNED DEFAULT 0,
      created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
      INDEX idx_ads_page (page_id),
      INDEX idx_ads_active (is_active)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
  `);
  await ensureColumn(conn, 'ads', 'expires_at', 'TIMESTAMP NULL DEFAULT NULL');
  // Standalone free ads last 3 days; boosted posts from pages (post_id IS NOT NULL) do not expire
  await conn.query('UPDATE ads SET expires_at = DATE_ADD(created_at, INTERVAL 3 DAY) WHERE post_id IS NULL AND expires_at IS NULL');
  await conn.query('UPDATE ads SET expires_at = NULL WHERE post_id IS NOT NULL AND expires_at IS NOT NULL');
  await conn.query('DELETE FROM ads WHERE post_id IS NULL AND expires_at IS NOT NULL AND expires_at <= NOW()');

  await conn.query(`
    CREATE TABLE IF NOT EXISTS call_logs (
      id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
      caller_id BIGINT UNSIGNED NOT NULL,
      callee_id BIGINT UNSIGNED NOT NULL,
      call_type VARCHAR(16) NOT NULL DEFAULT 'audio',
      status VARCHAR(24) NOT NULL DEFAULT 'missed',
      duration_sec INT UNSIGNED NOT NULL DEFAULT 0,
      started_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
      answered_at TIMESTAMP NULL DEFAULT NULL,
      ended_at TIMESTAMP NULL DEFAULT NULL,
      INDEX idx_cl_caller (caller_id),
      INDEX idx_cl_callee (callee_id),
      INDEX idx_cl_started (started_at)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
  `);
}

async function cleanupExpiredFreeAds() {
  if (!dbReady || !pool) return;
  try {
    await pool.query('DELETE FROM ads WHERE post_id IS NULL AND expires_at IS NOT NULL AND expires_at <= NOW()');
  } catch (err) {
    console.warn('[ADS] cleanup failed:', err.message);
  }
}
setInterval(cleanupExpiredFreeAds, 10 * 60 * 1000);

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
// Auth & Formatting Helpers
// ---------------------------------------------------------------------------
const USER_PUBLIC_COLS = `
  id, first_name, last_name, username, email, phone, bio, avatar_url, cover_url,
  place_of_birth, current_city, relationship_status, relationship_partner_id,
  relationship_partner_name, university, school_attended, current_school,
  is_online, last_seen, created_at
`;

function signToken(user) {
  return jwt.sign(
    {
      sub: user.id,
      first_name: user.first_name,
      last_name: user.last_name,
      username: user.username || '',
      email: user.email,
    },
    JWT_SECRET,
    { expiresIn: '14d' }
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
  const online = isUserOnline(row.id) || Boolean(row.is_online);
  return {
    id: Number(row.id),
    first_name: firstName,
    last_name: lastName,
    username: row.username || '',
    display_name: `${firstName} ${lastName}`.trim(),
    email: row.email || '',
    phone: row.phone || '',
    bio: row.bio || '',
    avatar_url: row.avatar_url || '',
    cover_url: row.cover_url || '',
    place_of_birth: row.place_of_birth || '',
    current_city: row.current_city || '',
    relationship_status: row.relationship_status || '',
    relationship_partner_id: row.relationship_partner_id ? Number(row.relationship_partner_id) : null,
    relationship_partner_name: row.relationship_partner_name || '',
    university: row.university || '',
    school_attended: row.school_attended || '',
    current_school: row.current_school || '',
    is_online: online,
    last_seen: row.last_seen || null,
    created_at: row.created_at,
  };
}

function normalizePhone(raw) {
  return String(raw || '').replace(/[^\d+]/g, '');
}

async function createNotification({ userId, actorId, type, postId = null, storyId = null, groupId = null, pageId = null, message }) {
  try {
    const uid = Number(userId);
    const aid = actorId ? Number(actorId) : null;
    if (!uid || (aid && uid === aid)) return;
    const [result] = await pool.query(
      `INSERT INTO notifications (user_id, actor_id, notif_type, post_id, story_id, group_id, page_id, message)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
      [uid, aid, type, postId, storyId, groupId, pageId, String(message || '').slice(0, 250)]
    );
    const [rows] = await pool.query('SELECT * FROM notifications WHERE id = ?', [result.insertId]);
    if (rows[0]) {
      emitToUser(uid, 'notification:new', rows[0]);
    }
  } catch (err) {
    console.warn('[NOTIF] create failed:', err.message);
  }
}

async function notifyMentionsInText({ text, actorId, actorName, postId = null, groupId = null, pageId = null }) {
  if (!text) return;
  const matches = [...String(text).matchAll(/@([A-Za-z0-9._-]+)/g)].map((m) => m[1].toLowerCase());
  const unique = [...new Set(matches)].slice(0, 10);
  if (!unique.length) return;

  for (const handle of unique) {
    const plain = handle.replace(/[._-]+/g, ' ');
    const [rows] = await pool.query(
      `SELECT id FROM users
       WHERE LOWER(username) = ?
          OR LOWER(CONCAT(first_name, '_', last_name)) = ?
          OR LOWER(CONCAT(first_name, '.', last_name)) = ?
          OR LOWER(CONCAT(first_name, ' ', last_name)) = ?
          OR LOWER(first_name) = ?
       LIMIT 1`,
      [handle, handle, handle, plain, handle]
    );
    if (rows.length && Number(rows[0].id) !== Number(actorId)) {
      await createNotification({
        userId: rows[0].id,
        actorId,
        type: 'mention',
        postId,
        groupId,
        pageId,
        message: `${actorName} mentioned you in a post or comment.`,
      });
    }
  }
}

const VALID_POST_PRIVACY = new Set(['public', 'friends', 'only_me']);
function normalizePostPrivacy(raw) {
  const val = String(raw || 'public').toLowerCase().trim();
  if (val === 'private' || val === 'self' || val === 'me' || val === 'onlyme' || val === 'only_me') return 'only_me';
  if (val === 'friends' || val === 'friend') return 'friends';
  return VALID_POST_PRIVACY.has(val) ? val : 'public';
}

function buildPostPrivacyClause(alias, meId) {
  return {
    sql: `(
      ${alias}.author_id = ?
      OR ${alias}.privacy = 'public'
      OR ${alias}.privacy IS NULL
      OR (
        ${alias}.privacy = 'friends'
        AND ${alias}.author_id IN (
          SELECT IF(requester_id = ?, recipient_id, requester_id)
          FROM friendships
          WHERE status = 'accepted' AND (requester_id = ? OR recipient_id = ?)
        )
      )
    )`,
    params: [meId, meId, meId, meId],
  };
}

async function hydratePosts(posts, viewerId = null) {
  if (!posts || !posts.length) return [];
  const postIds = posts.map((p) => Number(p.id));
  const sharedIds = [...new Set(posts.map((p) => p.shared_post_id).filter(Boolean).map(Number))];

  const placeholders = postIds.map(() => '?').join(',');

  const [reactions] = await pool.query(
    `SELECT pr.post_id, pr.user_id, pr.reaction, u.first_name, u.last_name, u.username, u.avatar_url
     FROM post_reactions pr
     JOIN users u ON u.id = pr.user_id
     WHERE pr.post_id IN (${placeholders})`,
    postIds
  );
  const reactionsByPost = {};
  for (const r of reactions) {
    const pid = Number(r.post_id);
    reactionsByPost[pid] = reactionsByPost[pid] || [];
    reactionsByPost[pid].push({
      post_id: pid,
      user_id: Number(r.user_id),
      reaction: r.reaction,
      user_name: `${r.first_name} ${r.last_name}`.trim(),
      username: r.username || '',
      avatar_url: r.avatar_url || '',
    });
  }

  const [comments] = await pool.query(
    `SELECT c.*, u.first_name, u.last_name, u.username, u.avatar_url,
            pg.name AS page_name, pg.avatar_url AS page_avatar_url
     FROM post_comments c
     JOIN users u ON u.id = c.author_id
     LEFT JOIN pages_table pg ON pg.id = c.page_id
     WHERE c.post_id IN (${placeholders})
     ORDER BY c.created_at ASC, c.id ASC`,
    postIds
  );
  const commentsByPost = {};
  for (const c of comments) {
    const pid = Number(c.post_id);
    commentsByPost[pid] = commentsByPost[pid] || [];
    commentsByPost[pid].push({
      ...c,
      id: Number(c.id),
      post_id: pid,
      author_id: Number(c.author_id),
      page_id: c.page_id ? Number(c.page_id) : null,
      author_username: c.username || '',
      author_name: `${c.first_name} ${c.last_name}`.trim(),
    });
  }

  const sharedMap = {};
  if (sharedIds.length > 0) {
    const sp = sharedIds.map(() => '?').join(',');
    const sharedParams = [...sharedIds];
    let sharedPrivacyWhere = '';
    if (viewerId) {
      const pc = buildPostPrivacyClause('p', Number(viewerId));
      sharedPrivacyWhere = ` AND ${pc.sql}`;
      sharedParams.push(...pc.params);
    }
    const [sharedRows] = await pool.query(
      `SELECT p.*, u.first_name, u.last_name, u.username, u.avatar_url,
              pg.name AS page_name, pg.avatar_url AS page_avatar_url,
              g.name AS group_name
       FROM posts p
       JOIN users u ON u.id = p.author_id
       LEFT JOIN pages_table pg ON pg.id = p.page_id
       LEFT JOIN groups_table g ON g.id = p.group_id
       WHERE p.id IN (${sp})${sharedPrivacyWhere}`,
      sharedParams
    );
    for (const s of sharedRows) {
      sharedMap[Number(s.id)] = {
        ...s,
        id: Number(s.id),
        author_id: Number(s.author_id),
        page_id: s.page_id ? Number(s.page_id) : null,
        group_id: s.group_id ? Number(s.group_id) : null,
        privacy: normalizePostPrivacy(s.privacy),
        updated_at: s.updated_at || null,
        author_username: s.username || '',
        author_name: `${s.first_name} ${s.last_name}`.trim(),
      };
    }
  }

  return posts.map((p) => {
    const pid = Number(p.id);
    return {
      ...p,
      id: pid,
      author_id: Number(p.author_id),
      page_id: p.page_id ? Number(p.page_id) : null,
      group_id: p.group_id ? Number(p.group_id) : null,
      shared_post_id: p.shared_post_id ? Number(p.shared_post_id) : null,
      privacy: normalizePostPrivacy(p.privacy),
      updated_at: p.updated_at || null,
      author_username: p.username || '',
      author_name: `${p.first_name} ${p.last_name}`.trim(),
      shared_post: p.shared_post_id ? sharedMap[Number(p.shared_post_id)] || null : null,
      reactions: reactionsByPost[pid] || [],
      comments: commentsByPost[pid] || [],
    };
  });
}

// Track active WebRTC calls so every call (answered, missed, declined, dropped) is logged in Inbox
const activeCalls = new Map();
function callPairKey(a, b) {
  const x = Number(a);
  const y = Number(b);
  return x < y ? `${x}:${y}` : `${y}:${x}`;
}

async function persistCallMessageAndEmit({ callLogId = null, callerId, calleeId, callType, status, durationSec = 0, callerName = 'Twikky Member' }) {
  if (!dbReady || !pool) return;
  try {
    const safeType = callType === 'video' ? 'video' : 'audio';
    const safeStatus = ['completed', 'missed', 'declined', 'cancelled'].includes(status) ? status : 'missed';
    const safeDur = Math.max(0, Math.round(Number(durationSec) || 0));

    let finalLogId = callLogId;
    if (finalLogId) {
      await pool.query(
        'UPDATE call_logs SET status = ?, duration_sec = ?, ended_at = NOW() WHERE id = ?',
        [safeStatus, safeDur, finalLogId]
      );
    } else {
      const [logRes] = await pool.query(
        `INSERT INTO call_logs (caller_id, callee_id, call_type, status, duration_sec, ended_at)
         VALUES (?, ?, ?, ?, ?, NOW())`,
        [callerId, calleeId, safeType, safeStatus, safeDur]
      );
      finalLogId = logRes.insertId;
    }

    const payloadJson = JSON.stringify({
      call_id: Number(finalLogId),
      call_type: safeType,
      status: safeStatus,
      duration_sec: safeDur,
      caller_id: Number(callerId),
      callee_id: Number(calleeId),
    });

    const isUnreadForCallee = safeStatus === 'missed' ? 0 : 1;
    const [msgRes] = await pool.query(
      `INSERT INTO messages (sender_id, recipient_id, body, media_type, duration_sec, is_read)
       VALUES (?, ?, ?, 'call', ?, ?)`,
      [callerId, calleeId, payloadJson, safeDur, isUnreadForCallee]
    );
    const [msgRows] = await pool.query(
      `SELECT m.*,
              mi.title AS product_title, mi.price_zar AS product_price, mi.image_url AS product_image
       FROM messages m
       LEFT JOIN marketplace_items mi ON mi.id = m.marketplace_item_id
       WHERE m.id = ?`,
      [msgRes.insertId]
    );
    if (msgRows[0]) {
      emitToUser(callerId, 'message:new', msgRows[0]);
      emitToUser(calleeId, 'message:new', msgRows[0]);
    }

    const callEventPayload = {
      id: Number(finalLogId),
      caller_id: Number(callerId),
      callee_id: Number(calleeId),
      call_type: safeType,
      status: safeStatus,
      duration_sec: safeDur,
    };
    emitToUser(callerId, 'call:logged', callEventPayload);
    emitToUser(calleeId, 'call:logged', callEventPayload);

    if (safeStatus === 'missed') {
      await createNotification({
        userId: calleeId,
        actorId: callerId,
        type: 'missed_call',
        message: `Missed ${safeType === 'video' ? 'video' : 'voice'} call from ${callerName}.`,
      });
    }
  } catch (err) {
    console.warn('[CALL LOG] persist failed:', err.message);
  }
}

async function finalizeActiveCall(key, forcedStatus = null) {
  const entry = activeCalls.get(key);
  if (!entry || entry.finalized) return;
  entry.finalized = true;
  activeCalls.delete(key);

  let status = forcedStatus;
  let durationSec = 0;
  if (!status) {
    if (entry.answeredAt) {
      status = 'completed';
      durationSec = Math.max(1, Math.round((Date.now() - entry.answeredAt) / 1000));
    } else {
      status = 'missed';
    }
  }
  await persistCallMessageAndEmit({
    callLogId: entry.callLogId,
    callerId: entry.callerId,
    calleeId: entry.calleeId,
    callType: entry.callType,
    status,
    durationSec,
    callerName: entry.callerName,
  });
}

// ---------------------------------------------------------------------------
// Socket.IO Real-time Authentication & Events
// ---------------------------------------------------------------------------
io.use((socket, next) => {
  const token = socket.handshake.auth?.token || socket.handshake.query?.token || '';
  if (!token) return next(new Error('Authentication required'));
  try {
    socket.user = jwt.verify(String(token), JWT_SECRET);
    next();
  } catch {
    next(new Error('Invalid token'));
  }
});

io.on('connection', (socket) => {
  const userId = Number(socket.user.sub);
  socket.join(`user:${userId}`);

  // Join all group chat rooms this user belongs to
  if (dbReady && pool) {
    pool.query('SELECT group_id FROM group_members WHERE user_id = ?', [userId])
      .then(([gRows]) => {
        for (const row of gRows) socket.join(`group:${Number(row.group_id)}`);
      })
      .catch(() => {});
    pool.query('UPDATE users SET is_online = 1, last_seen = NOW() WHERE id = ?', [userId]).catch(() => {});
  }
  io.emit('presence:update', { user_id: userId, is_online: true });

  if (!onlineUsers.has(userId)) onlineUsers.set(userId, new Set());
  onlineUsers.get(userId).add(socket.id);

  socket.on('group:join', async ({ groupId }) => {
    const gid = Number(groupId);
    if (!gid || !dbReady || !pool) return;
    try {
      const [mem] = await pool.query('SELECT id FROM group_members WHERE group_id = ? AND user_id = ? LIMIT 1', [gid, userId]);
      if (mem.length) socket.join(`group:${gid}`);
    } catch (_) {}
  });

  socket.on('group:typing', ({ groupId, isTyping }) => {
    const gid = Number(groupId);
    if (!gid) return;
    socket.to(`group:${gid}`).emit('group:typing', {
      group_id: gid,
      from: userId,
      name: `${socket.user.first_name || ''} ${socket.user.last_name || ''}`.trim() || 'Member',
      isTyping: Boolean(isTyping),
    });
  });

  socket.on('message:typing', ({ to, isTyping }) => {
    if (!to) return;
    emitToUser(to, 'message:typing', { from: userId, isTyping: Boolean(isTyping) });
  });

  // WebRTC Calling with Ringing for Both Users & Automatic Inbox Logging
  socket.on('call:offer', async ({ to, offer, callType }) => {
    const targetId = Number(to);
    if (!targetId || !offer) return;
    const safeType = callType === 'video' ? 'video' : 'audio';
    let caller = {
      id: userId,
      first_name: socket.user.first_name || '',
      last_name: socket.user.last_name || '',
      display_name: `${socket.user.first_name || ''} ${socket.user.last_name || ''}`.trim() || 'Twikky Member',
      avatar_url: '',
    };
    if (dbReady && pool) {
      try {
        const [rows] = await pool.query(
          'SELECT id, first_name, last_name, username, avatar_url FROM users WHERE id = ? LIMIT 1',
          [userId]
        );
        if (rows[0]) {
          caller = {
            id: Number(rows[0].id),
            first_name: rows[0].first_name || '',
            last_name: rows[0].last_name || '',
            username: rows[0].username || '',
            display_name: `${rows[0].first_name || ''} ${rows[0].last_name || ''}`.trim(),
            avatar_url: rows[0].avatar_url || '',
          };
        }
      } catch (_) {}
    }

    if (!isUserOnline(targetId)) {
      await persistCallMessageAndEmit({
        callerId: userId,
        calleeId: targetId,
        callType: safeType,
        status: 'missed',
        durationSec: 0,
        callerName: caller.display_name,
      });
      socket.emit('call:unavailable', { to: targetId, reason: 'offline' });
      return;
    }

    const key = callPairKey(userId, targetId);
    if (activeCalls.has(key)) {
      await finalizeActiveCall(key, 'missed');
    }

    let callLogId = null;
    if (dbReady && pool) {
      try {
        const [logRes] = await pool.query(
          `INSERT INTO call_logs (caller_id, callee_id, call_type, status, duration_sec)
           VALUES (?, ?, ?, 'ringing', 0)`,
          [userId, targetId, safeType]
        );
        callLogId = logRes.insertId;
      } catch (err) {
        console.warn('[CALL LOG] insert ringing failed:', err.message);
      }
    }

    activeCalls.set(key, {
      callLogId,
      callerId: userId,
      calleeId: targetId,
      callerName: caller.display_name,
      callType: safeType,
      startedAt: Date.now(),
      answeredAt: null,
      finalized: false,
    });

    socket.emit('call:initiated', { to: targetId, callLogId, callType: safeType });
    emitToUser(targetId, 'call:offer', {
      from: userId,
      caller,
      offer,
      callType: safeType,
      callLogId,
    });
  });

  socket.on('call:ringing', ({ to }) => {
    if (!to) return;
    emitToUser(to, 'call:ringing', { from: userId });
  });

  socket.on('call:answer', ({ to, answer }) => {
    if (!to || !answer) return;
    const key = callPairKey(userId, to);
    const entry = activeCalls.get(key);
    if (entry && !entry.answeredAt) {
      entry.answeredAt = Date.now();
      if (entry.callLogId && dbReady && pool) {
        pool.query("UPDATE call_logs SET status = 'answered', answered_at = NOW() WHERE id = ?", [entry.callLogId]).catch(() => {});
      }
    }
    emitToUser(to, 'call:answer', { from: userId, answer });
  });

  socket.on('call:renegotiate', ({ to, offer }) => {
    if (!to || !offer) return;
    emitToUser(to, 'call:renegotiate', { from: userId, offer });
  });

  socket.on('call:renegotiate-answer', ({ to, answer }) => {
    if (!to || !answer) return;
    emitToUser(to, 'call:renegotiate-answer', { from: userId, answer });
  });

  socket.on('call:reject', async ({ to, reason }) => {
    if (!to) return;
    const key = callPairKey(userId, to);
    await finalizeActiveCall(key, 'declined');
    emitToUser(to, 'call:reject', { from: userId, reason: reason || 'declined' });
  });

  socket.on('call:ice-candidate', ({ to, candidate }) => {
    if (!to || !candidate) return;
    emitToUser(to, 'call:ice-candidate', { from: userId, candidate });
  });

  socket.on('call:end', async ({ to }) => {
    if (!to) return;
    const key = callPairKey(userId, to);
    await finalizeActiveCall(key, null);
    emitToUser(to, 'call:end', { from: userId });
  });

  socket.on('disconnect', () => {
    const set = onlineUsers.get(userId);
    if (set) {
      set.delete(socket.id);
      if (set.size === 0) {
        onlineUsers.delete(userId);
        // Finalize any active call if the user's last socket disconnects
        for (const [key, entry] of activeCalls.entries()) {
          if (entry.callerId === userId || entry.calleeId === userId) {
            const otherId = entry.callerId === userId ? entry.calleeId : entry.callerId;
            finalizeActiveCall(key, null).catch(() => {});
            emitToUser(otherId, 'call:end', { from: userId, reason: 'disconnected' });
          }
        }
        if (dbReady && pool) {
          pool.query('UPDATE users SET is_online = 0, last_seen = NOW() WHERE id = ?', [userId]).catch(() => {});
        }
        io.emit('presence:update', { user_id: userId, is_online: false, last_seen: new Date().toISOString() });
      }
    }
  });
});

// ---------------------------------------------------------------------------
// Health Check & Serve Web App
// ---------------------------------------------------------------------------
app.get('/health', (req, res) => {
  res.status(200).json({
    ok: true,
    service: 'twikky-api',
    dbReady,
    firebaseReady,
    onlineCount: onlineUsers.size,
    timestamp: new Date().toISOString(),
  });
});

app.get('/', (req, res, next) => {
  const candidates = [
    path.join(__dirname, 'index.html'),
    path.join(__dirname, 'public', 'index.html'),
  ];
  for (const fp of candidates) {
    if (fs.existsSync(fp)) return res.sendFile(fp);
  }
  res.json({ ok: true, service: 'twikky-api' });
});

// WebRTC ICE Server Config (STUN + optional TURN from env)
app.get('/api/rtc/config', authMiddleware, (req, res) => {
  let iceServers = [
    { urls: 'stun:stun.l.google.com:19302' },
    { urls: 'stun:stun1.l.google.com:19302' },
    { urls: 'stun:stun2.l.google.com:19302' },
    { urls: 'stun:stun.cloudflare.com:3478' },
  ];
  if (process.env.ICE_SERVERS_JSON) {
    try {
      const parsed = JSON.parse(process.env.ICE_SERVERS_JSON);
      if (Array.isArray(parsed) && parsed.length) iceServers = parsed;
    } catch (_) {}
  } else if (process.env.TURN_URL) {
    iceServers.push({
      urls: process.env.TURN_URL.split(',').map((s) => s.trim()).filter(Boolean),
      username: process.env.TURN_USERNAME || undefined,
      credential: process.env.TURN_CREDENTIAL || undefined,
    });
  }
  res.json({ iceServers });
});

// ---------------------------------------------------------------------------
// Media Upload Routes (/api/upload + Chunked Upload for Unlimited Video Length)
// ---------------------------------------------------------------------------
function detectMediaType(mime, originalName) {
  const m = String(mime || '').toLowerCase();
  const n = String(originalName || '').toLowerCase();
  if (m === 'application/pdf' || n.endsWith('.pdf')) return 'pdf';
  if (m.startsWith('video/') || /\.(mp4|webm|ogg|mov|m4v|mkv|3gp)(\?|$)/i.test(n)) return 'video';
  if (m.startsWith('audio/') || /\.(mp3|wav|ogg|m4a|aac|opus)(\?|$)/i.test(n)) return 'audio';
  return 'image';
}

async function persistBlobIfSmall(filename, originalName, mimeType, filePath, sizeBytes) {
  if (!dbReady || !pool || !filePath || sizeBytes > 5 * 1024 * 1024) return;
  try {
    const buf = await fs.promises.readFile(filePath);
    await pool.query(
      `INSERT INTO media_blobs (filename, original_name, mime_type, data)
       VALUES (?, ?, ?, ?)
       ON DUPLICATE KEY UPDATE original_name = VALUES(original_name), mime_type = VALUES(mime_type), data = VALUES(data)`,
      [filename, originalName || filename, mimeType || 'application/octet-stream', buf]
    );
  } catch (err) {
    console.warn('[UPLOAD] media_blobs persist skipped:', err.message);
  }
}

app.post('/api/upload', authMiddleware, upload.single('file'), async (req, res, next) => {
  try {
    if (!req.file) {
      return res.status(400).json({ error: 'No file uploaded.' });
    }
    const mime = req.file.mimetype || 'application/octet-stream';
    const mediaType = detectMediaType(mime, req.file.originalname);
    const url = `/uploads/${req.file.filename}`;
    await persistBlobIfSmall(req.file.filename, req.file.originalname, mime, req.file.path, req.file.size);
    res.status(201).json({
      url,
      media_url: url,
      media_type: mediaType,
      mime_type: mime,
      file_name: req.file.originalname || req.file.filename,
      file_size: Number(req.file.size || 0),
    });
  } catch (err) {
    next(err);
  }
});

// Chunked upload for long/large videos of any duration
app.post('/api/upload/chunk', authMiddleware, chunkUpload.single('chunk'), async (req, res, next) => {
  try {
    const uploadId = String(req.body.upload_id || '').replace(/[^a-zA-Z0-9_-]/g, '');
    const index = Number(req.body.index);
    if (!uploadId || !Number.isInteger(index) || index < 0 || !req.file) {
      return res.status(400).json({ error: 'upload_id, index, and chunk are required.' });
    }
    const dir = path.join(CHUNKS_DIR, uploadId);
    await fs.promises.mkdir(dir, { recursive: true });
    await fs.promises.writeFile(path.join(dir, String(index).padStart(6, '0')), req.file.buffer);
    res.json({ ok: true, index });
  } catch (err) {
    next(err);
  }
});

app.post('/api/upload/complete', authMiddleware, async (req, res, next) => {
  try {
    const uploadId = String(req.body.upload_id || '').replace(/[^a-zA-Z0-9_-]/g, '');
    const totalChunks = Number(req.body.total_chunks);
    const originalName = String(req.body.file_name || 'media.mp4').slice(0, 240);
    const mime = String(req.body.mime_type || 'application/octet-stream');
    if (!uploadId || !Number.isInteger(totalChunks) || totalChunks < 1) {
      return res.status(400).json({ error: 'Invalid upload_id or total_chunks.' });
    }
    const ext = path.extname(originalName).slice(0, 12).replace(/[^a-zA-Z0-9.]/g, '') || '.mp4';
    const finalName = `${Date.now()}-${Math.round(Math.random() * 1e9)}${ext}`;
    const finalPath = path.join(UPLOADS_DIR, finalName);
    const chunkDir = path.join(CHUNKS_DIR, uploadId);

    const writeStream = fs.createWriteStream(finalPath);
    let totalSize = 0;
    for (let i = 0; i < totalChunks; i++) {
      const partPath = path.join(chunkDir, String(i).padStart(6, '0'));
      const buf = await fs.promises.readFile(partPath);
      totalSize += buf.length;
      if (!writeStream.write(buf)) {
        await new Promise((r) => writeStream.once('drain', r));
      }
    }
    await new Promise((resolve, reject) => {
      writeStream.end(resolve);
      writeStream.on('error', reject);
    });
    fs.promises.rm(chunkDir, { recursive: true, force: true }).catch(() => {});

    const mediaType = detectMediaType(mime, originalName);
    await persistBlobIfSmall(finalName, originalName, mime, finalPath, totalSize);
    const url = `/uploads/${finalName}`;
    res.status(201).json({
      url,
      media_url: url,
      media_type: mediaType,
      mime_type: mime,
      file_name: originalName,
      file_size: totalSize,
    });
  } catch (err) {
    next(err);
  }
});

// ---------------------------------------------------------------------------
// Auth Routes (Standard + Firebase Password Reset Sync)
// ---------------------------------------------------------------------------
app.post('/api/auth/register', requireDb, async (req, res, next) => {
  try {
    const firstName = String(req.body.first_name || '').trim();
    const lastName = String(req.body.last_name || '').trim();
    const email = String(req.body.email || '').trim().toLowerCase();
    const password = String(req.body.password || '');
    const phone = normalizePhone(req.body.phone || '');
    const currentCity = String(req.body.current_city || '').trim() || null;

    if (!firstName || !lastName || !email || password.length < 6) {
      return res.status(400).json({
        error: 'first_name, last_name, valid email, and password (6+ chars) are required.',
      });
    }

    const [existing] = await pool.query('SELECT id FROM users WHERE email = ? LIMIT 1', [email]);
    if (existing.length > 0) {
      return res.status(409).json({ error: 'An account with that email already exists.' });
    }

    const requestedUsername = req.body.username ? slugifyUsername(req.body.username) : '';
    let username;
    if (requestedUsername) {
      const [taken] = await pool.query('SELECT id FROM users WHERE username = ? LIMIT 1', [requestedUsername]);
      username = taken.length ? await generateUniqueUsername(pool, firstName, lastName) : requestedUsername;
    } else {
      username = await generateUniqueUsername(pool, firstName, lastName);
    }

    const passwordHash = await bcrypt.hash(password, 12);
    const [result] = await pool.query(
      `INSERT INTO users (first_name, last_name, username, email, phone, current_city, password_hash)
       VALUES (?, ?, ?, ?, ?, ?, ?)`,
      [firstName, lastName, username, email, phone || null, currentCity, passwordHash]
    );

    const [rows] = await pool.query(`SELECT ${USER_PUBLIC_COLS} FROM users WHERE id = ?`, [result.insertId]);
    const user = formatUserRow(rows[0]);
    const token = signToken(user);
    res.status(201).json({ token, user });
  } catch (err) {
    next(err);
  }
});

app.post('/api/auth/login', requireDb, async (req, res, next) => {
  try {
    const identifier = String(req.body.email || req.body.identifier || '').trim().toLowerCase();
    const password = String(req.body.password || '');

    const [rows] = await pool.query(
      'SELECT * FROM users WHERE LOWER(email) = ? OR LOWER(username) = ? LIMIT 1',
      [identifier, identifier.replace(/^@/, '')]
    );
    if (!rows.length) {
      return res.status(401).json({ error: 'Invalid email/username or password.' });
    }

    const valid = await bcrypt.compare(password, rows[0].password_hash);
    if (!valid) {
      return res.status(401).json({ error: 'Invalid email/username or password.' });
    }

    const user = formatUserRow(rows[0]);
    const token = signToken(user);
    res.json({ token, user });
  } catch (err) {
    next(err);
  }
});

/**
 * Firebase Password Reset Sync:
 * After a user resets their password using Firebase's sendPasswordResetEmail link
 * and signs in with Firebase client SDK, the frontend sends the Firebase ID token here.
 * We verify it via firebase-admin and issue a Twikky JWT session (and optionally update password hash).
 */
app.post('/api/auth/firebase-login', requireDb, async (req, res, next) => {
  try {
    if (!firebaseReady || !admin) {
      return res.status(503).json({
        error: 'Firebase Admin is not configured on the server yet. Set FIREBASE_SERVICE_ACCOUNT_JSON in environment variables.',
      });
    }
    const idToken = String(req.body.id_token || req.body.idToken || '').trim();
    if (!idToken) return res.status(400).json({ error: 'Firebase id_token is required.' });

    const decoded = await admin.auth().verifyIdToken(idToken);
    const email = String(decoded.email || '').trim().toLowerCase();
    if (!email) return res.status(400).json({ error: 'Firebase token has no email.' });

    const [rows] = await pool.query('SELECT * FROM users WHERE LOWER(email) = ? LIMIT 1', [email]);
    if (!rows.length) {
      return res.status(404).json({ error: 'No Twikky account found for this Firebase email.' });
    }

    await pool.query('UPDATE users SET firebase_uid = ? WHERE id = ?', [decoded.uid, rows[0].id]);

    // Optional: if user supplied a new local password during reset sync
    if (req.body.new_password && String(req.body.new_password).length >= 6) {
      const hash = await bcrypt.hash(String(req.body.new_password), 12);
      await pool.query('UPDATE users SET password_hash = ? WHERE id = ?', [hash, rows[0].id]);
    }

    const [updated] = await pool.query(`SELECT ${USER_PUBLIC_COLS} FROM users WHERE id = ?`, [rows[0].id]);
    const user = formatUserRow(updated[0]);
    const token = signToken(user);
    res.json({ token, user });
  } catch (err) {
    console.error('[FIREBASE] verifyIdToken failed:', err.message);
    return res.status(401).json({ error: 'Invalid or expired Firebase verification token.' });
  }
});

// Check if an email exists for forgot-password UX (optional helper; generates Firebase reset link if Admin configured)
app.post('/api/auth/forgot-password', requireDb, async (req, res, next) => {
  try {
    const email = String(req.body.email || '').trim().toLowerCase();
    if (!email) return res.status(400).json({ error: 'Email address is required.' });

    let firebaseUserExists = false;
    if (firebaseReady && admin) {
      try {
        await admin.auth().getUserByEmail(email);
        firebaseUserExists = true;
      } catch (e) {
        // If user exists in TiDB but not yet in Firebase, create a matching Firebase Auth record so reset email works!
        if (e.code === 'auth/user-not-found') {
          const [rows] = await pool.query('SELECT first_name, last_name FROM users WHERE LOWER(email) = ? LIMIT 1', [email]);
          if (rows.length) {
            await admin.auth().createUser({
              email,
              displayName: `${rows[0].first_name} ${rows[0].last_name}`.trim(),
            });
            firebaseUserExists = true;
          }
        }
      }
    }

    res.json({
      ok: true,
      firebaseReady,
      firebaseUserSynced: firebaseUserExists,
      message: 'If an account exists for that email, Firebase will send a password reset link.',
    });
  } catch (err) {
    next(err);
  }
});

// Me routes (support both /api/me and /api/auth/me)
async function getMeHandler(req, res, next) {
  try {
    const [rows] = await pool.query(`SELECT ${USER_PUBLIC_COLS} FROM users WHERE id = ? LIMIT 1`, [req.user.sub]);
    if (!rows.length) return res.status(404).json({ error: 'User not found.' });
    res.json({ user: formatUserRow(rows[0]) });
  } catch (err) {
    next(err);
  }
}
app.get('/api/me', requireDb, authMiddleware, getMeHandler);
app.get('/api/auth/me', requireDb, authMiddleware, getMeHandler);

app.patch('/api/me', requireDb, authMiddleware, async (req, res, next) => {
  try {
    const allowedFields = [
      'first_name',
      'last_name',
      'username',
      'phone',
      'bio',
      'avatar_url',
      'cover_url',
      'place_of_birth',
      'current_city',
      'relationship_status',
      'relationship_partner_id',
      'relationship_partner_name',
      'university',
      'school_attended',
      'current_school',
    ];
    const updates = [];
    const params = [];

    for (const field of allowedFields) {
      if (Object.prototype.hasOwnProperty.call(req.body, field)) {
        let val = req.body[field];
        if (field === 'username') {
          val = slugifyUsername(val);
          const [taken] = await pool.query('SELECT id FROM users WHERE username = ? AND id <> ? LIMIT 1', [val, req.user.sub]);
          if (taken.length) {
            return res.status(409).json({ error: 'That username is already taken.' });
          }
        } else if (field === 'phone') {
          val = val ? normalizePhone(val) : null;
        } else if (field === 'relationship_partner_id') {
          val = val ? Number(val) : null;
        } else if (val === '') {
          val = null;
        }
        updates.push(`${field} = ?`);
        params.push(val);
      }
    }

    // If partner_id was set without partner_name, auto-fill partner_name
    if (req.body.relationship_partner_id && !req.body.relationship_partner_name) {
      const [pRows] = await pool.query('SELECT first_name, last_name FROM users WHERE id = ? LIMIT 1', [
        Number(req.body.relationship_partner_id),
      ]);
      if (pRows[0]) {
        updates.push('relationship_partner_name = ?');
        params.push(`${pRows[0].first_name} ${pRows[0].last_name}`.trim());
      }
    }

    if (updates.length > 0) {
      params.push(req.user.sub);
      await pool.query(`UPDATE users SET ${updates.join(', ')} WHERE id = ?`, params);
    }

    const [rows] = await pool.query(`SELECT ${USER_PUBLIC_COLS} FROM users WHERE id = ?`, [req.user.sub]);
    res.json({ user: formatUserRow(rows[0]) });
  } catch (err) {
    next(err);
  }
});

// ---------------------------------------------------------------------------
// Presence & Unread Summary
// ---------------------------------------------------------------------------
app.get('/api/presence/unread-summary', requireDb, authMiddleware, async (req, res, next) => {
  try {
    const meId = Number(req.user.sub);
    const [msgRows] = await pool.query(
      'SELECT COUNT(*) AS cnt FROM messages WHERE recipient_id = ? AND is_read = 0',
      [meId]
    );
    const [reqRows] = await pool.query(
      "SELECT COUNT(*) AS cnt FROM friendships WHERE recipient_id = ? AND status = 'pending'",
      [meId]
    );
    const [bySender] = await pool.query(
      `SELECT sender_id, COUNT(*) AS cnt
       FROM messages
       WHERE recipient_id = ? AND is_read = 0
       GROUP BY sender_id`,
      [meId]
    );
    res.json({
      total_unread: Number(msgRows[0]?.cnt || 0),
      pending_friend_requests: Number(reqRows[0]?.cnt || 0),
      by_sender: bySender.map((r) => ({ sender_id: Number(r.sender_id), count: Number(r.cnt) })),
    });
  } catch (err) {
    next(err);
  }
});

// ---------------------------------------------------------------------------
// Users, Profile Lookup & Mentions Autocomplete
// ---------------------------------------------------------------------------
app.get('/api/users', requireDb, authMiddleware, async (req, res, next) => {
  try {
    const q = String(req.query.q || '').trim();
    let rows;
    if (q) {
      const like = `%${q.replace(/^@/, '')}%`;
      [rows] = await pool.query(
        `SELECT ${USER_PUBLIC_COLS}
         FROM users
         WHERE first_name LIKE ? OR last_name LIKE ? OR CONCAT(first_name, ' ', last_name) LIKE ?
            OR username LIKE ? OR email LIKE ? OR current_city LIKE ?
         ORDER BY is_online DESC, id DESC LIMIT 50`,
        [like, like, like, like, like, like]
      );
    } else {
      [rows] = await pool.query(
        `SELECT ${USER_PUBLIC_COLS}
         FROM users ORDER BY is_online DESC, id DESC LIMIT 80`
      );
    }
    res.json({ users: rows.map(formatUserRow) });
  } catch (err) {
    next(err);
  }
});

// Resolve user by @username or name (for clicking @mentions!)
app.get('/api/users/resolve', requireDb, authMiddleware, async (req, res, next) => {
  try {
    const raw = String(req.query.handle || req.query.q || '').trim().replace(/^@/, '');
    if (!raw) return res.status(400).json({ error: 'handle is required.' });
    const low = raw.toLowerCase();
    const spaced = low.replace(/[._-]+/g, ' ');
    const [rows] = await pool.query(
      `SELECT ${USER_PUBLIC_COLS} FROM users
       WHERE LOWER(username) = ?
          OR LOWER(CONCAT(first_name, '_', last_name)) = ?
          OR LOWER(CONCAT(first_name, '.', last_name)) = ?
          OR LOWER(CONCAT(first_name, ' ', last_name)) = ?
          OR LOWER(first_name) = ?
       LIMIT 1`,
      [low, low, low, spaced, low]
    );
    if (!rows.length) {
      const like = `%${spaced}%`;
      const [fuzzy] = await pool.query(
        `SELECT ${USER_PUBLIC_COLS} FROM users
         WHERE CONCAT(first_name, ' ', last_name) LIKE ? OR username LIKE ?
         LIMIT 1`,
        [like, like]
      );
      if (!fuzzy.length) return res.status(404).json({ error: 'User not found.' });
      return res.json({ user: formatUserRow(fuzzy[0]) });
    }
    res.json({ user: formatUserRow(rows[0]) });
  } catch (err) {
    next(err);
  }
});

// Full Profile endpoint (works even for non-friends & non-followers!)
app.get('/api/users/:id/profile', requireDb, authMiddleware, async (req, res, next) => {
  try {
    const targetId = Number(req.params.id);
    const meId = Number(req.user.sub);
    const [rows] = await pool.query(`SELECT ${USER_PUBLIC_COLS} FROM users WHERE id = ? LIMIT 1`, [targetId]);
    if (!rows.length) return res.status(404).json({ error: 'User not found.' });

    const profile = formatUserRow(rows[0]);

    // Partner lookup if linked
    let partner = null;
    if (profile.relationship_partner_id) {
      const [pRows] = await pool.query(
        'SELECT id, first_name, last_name, username, avatar_url FROM users WHERE id = ? LIMIT 1',
        [profile.relationship_partner_id]
      );
      if (pRows[0]) {
        partner = {
          id: Number(pRows[0].id),
          display_name: `${pRows[0].first_name} ${pRows[0].last_name}`.trim(),
          username: pRows[0].username || '',
          avatar_url: pRows[0].avatar_url || '',
        };
      }
    }

    // Friendship status
    const [frRows] = await pool.query(
      `SELECT * FROM friendships
       WHERE (requester_id = ? AND recipient_id = ?) OR (requester_id = ? AND recipient_id = ?)
       LIMIT 1`,
      [meId, targetId, targetId, meId]
    );
    let friendship_status = 'none';
    let friendship_id = null;
    if (frRows[0]) {
      friendship_id = Number(frRows[0].id);
      if (frRows[0].status === 'accepted') friendship_status = 'friends';
      else if (frRows[0].status === 'pending') {
        friendship_status = Number(frRows[0].requester_id) === meId ? 'pending_outgoing' : 'pending_incoming';
      }
    }

    // Follow status & counts
    const [[followCheck], [followerCnt], [followingCnt], [friendsCnt]] = await Promise.all([
      pool.query('SELECT id FROM follows WHERE follower_id = ? AND following_id = ? LIMIT 1', [meId, targetId]),
      pool.query('SELECT COUNT(*) AS cnt FROM follows WHERE following_id = ?', [targetId]),
      pool.query('SELECT COUNT(*) AS cnt FROM follows WHERE follower_id = ?', [targetId]),
      pool.query(
        "SELECT COUNT(*) AS cnt FROM friendships WHERE status = 'accepted' AND (requester_id = ? OR recipient_id = ?)",
        [targetId, targetId]
      ),
    ]);

    // User's friends preview
    const [friendUsers] = await pool.query(
      `SELECT ${USER_PUBLIC_COLS.split(',').map((c) => `u.${c.trim()}`).join(', ')}
       FROM friendships f
       JOIN users u ON u.id = IF(f.requester_id = ?, f.recipient_id, f.requester_id)
       WHERE f.status = 'accepted' AND (f.requester_id = ? OR f.recipient_id = ?)
       LIMIT 12`,
      [targetId, targetId, targetId]
    );

    // Marketplace items listed by this user
    const [marketItems] = await pool.query(
      'SELECT * FROM marketplace_items WHERE seller_id = ? ORDER BY created_at DESC LIMIT 20',
      [targetId]
    );

    res.json({
      user: profile,
      partner,
      friendship_status,
      friendship_id,
      is_following: followCheck.length > 0,
      followers_count: Number(followerCnt[0]?.cnt || 0),
      following_count: Number(followingCnt[0]?.cnt || 0),
      friends_count: Number(friendsCnt[0]?.cnt || 0),
      friends: friendUsers.map(formatUserRow),
      marketplace_items: marketItems,
    });
  } catch (err) {
    next(err);
  }
});

// ---------------------------------------------------------------------------
// Friends, Requests, Follow & People You May Know (Contacts + Location + Mutuals)
// ---------------------------------------------------------------------------
app.get('/api/friends', requireDb, authMiddleware, async (req, res, next) => {
  try {
    const meId = Number(req.user.sub);
    const [rows] = await pool.query(
      `SELECT ${USER_PUBLIC_COLS.split(',').map((c) => `u.${c.trim()}`).join(', ')}, f.id AS friendship_id
       FROM friendships f
       JOIN users u ON u.id = IF(f.requester_id = ?, f.recipient_id, f.requester_id)
       WHERE f.status = 'accepted' AND (f.requester_id = ? OR f.recipient_id = ?)
       ORDER BY u.is_online DESC, u.first_name ASC`,
      [meId, meId, meId]
    );
    res.json({ friends: rows.map((r) => ({ ...formatUserRow(r), friendship_id: Number(r.friendship_id) })) });
  } catch (err) {
    next(err);
  }
});

app.get('/api/friends/requests', requireDb, authMiddleware, async (req, res, next) => {
  try {
    const meId = Number(req.user.sub);
    const [incoming] = await pool.query(
      `SELECT f.id AS request_id, f.created_at AS requested_at, ${USER_PUBLIC_COLS.split(',').map((c) => `u.${c.trim()}`).join(', ')}
       FROM friendships f
       JOIN users u ON u.id = f.requester_id
       WHERE f.recipient_id = ? AND f.status = 'pending'
       ORDER BY f.created_at DESC`,
      [meId]
    );
    const [outgoing] = await pool.query(
      `SELECT f.id AS request_id, f.created_at AS requested_at, ${USER_PUBLIC_COLS.split(',').map((c) => `u.${c.trim()}`).join(', ')}
       FROM friendships f
       JOIN users u ON u.id = f.recipient_id
       WHERE f.requester_id = ? AND f.status = 'pending'
       ORDER BY f.created_at DESC`,
      [meId]
    );
    res.json({
      incoming: incoming.map((r) => ({ ...formatUserRow(r), request_id: Number(r.request_id), requested_at: r.requested_at })),
      outgoing: outgoing.map((r) => ({ ...formatUserRow(r), request_id: Number(r.request_id), requested_at: r.requested_at })),
    });
  } catch (err) {
    next(err);
  }
});

app.post('/api/friends/request', requireDb, authMiddleware, async (req, res, next) => {
  try {
    const meId = Number(req.user.sub);
    const recipientId = Number(req.body.recipient_id || req.body.user_id);
    if (!recipientId || recipientId === meId) {
      return res.status(400).json({ error: 'Valid recipient_id is required.' });
    }

    const [existing] = await pool.query(
      `SELECT * FROM friendships
       WHERE (requester_id = ? AND recipient_id = ?) OR (requester_id = ? AND recipient_id = ?)
       LIMIT 1`,
      [meId, recipientId, recipientId, meId]
    );

    if (existing.length) {
      const f = existing[0];
      if (f.status === 'accepted') return res.json({ status: 'friends', id: Number(f.id) });
      if (f.status === 'pending' && Number(f.requester_id) === recipientId) {
        // Auto-accept mutual request
        await pool.query("UPDATE friendships SET status = 'accepted' WHERE id = ?", [f.id]);
        await pool.query('INSERT IGNORE INTO follows (follower_id, following_id) VALUES (?, ?), (?, ?)', [
          meId, recipientId, recipientId, meId,
        ]);
        return res.json({ status: 'friends', id: Number(f.id) });
      }
      if (f.status === 'declined') {
        await pool.query("UPDATE friendships SET requester_id = ?, recipient_id = ?, status = 'pending' WHERE id = ?", [
          meId, recipientId, f.id,
        ]);
        const actorName = `${req.user.first_name || ''} ${req.user.last_name || ''}`.trim();
        await createNotification({ userId: recipientId, actorId: meId, type: 'friend_request', message: `${actorName} sent you a friend request.` });
        return res.status(201).json({ status: 'pending_outgoing', id: Number(f.id) });
      }
      return res.json({ status: 'pending_outgoing', id: Number(f.id) });
    }

    const [result] = await pool.query(
      "INSERT INTO friendships (requester_id, recipient_id, status) VALUES (?, ?, 'pending')",
      [meId, recipientId]
    );
    const actorName = `${req.user.first_name || ''} ${req.user.last_name || ''}`.trim();
    await createNotification({ userId: recipientId, actorId: meId, type: 'friend_request', message: `${actorName} sent you a friend request.` });
    res.status(201).json({ status: 'pending_outgoing', id: Number(result.insertId) });
  } catch (err) {
    next(err);
  }
});

app.post('/api/friends/respond', requireDb, authMiddleware, async (req, res, next) => {
  try {
    const meId = Number(req.user.sub);
    const requestId = req.body.request_id ? Number(req.body.request_id) : null;
    const requesterId = req.body.requester_id ? Number(req.body.requester_id) : null;
    const action = String(req.body.action || '').toLowerCase(); // 'accept' | 'decline'

    if (!['accept', 'decline'].includes(action)) {
      return res.status(400).json({ error: "action must be 'accept' or 'decline'." });
    }

    const [rows] = requestId
      ? await pool.query("SELECT * FROM friendships WHERE id = ? AND recipient_id = ? AND status = 'pending' LIMIT 1", [requestId, meId])
      : await pool.query("SELECT * FROM friendships WHERE requester_id = ? AND recipient_id = ? AND status = 'pending' LIMIT 1", [requesterId, meId]);

    if (!rows.length) return res.status(404).json({ error: 'Pending friend request not found.' });
    const reqRow = rows[0];

    if (action === 'accept') {
      await pool.query("UPDATE friendships SET status = 'accepted' WHERE id = ?", [reqRow.id]);
      // Mutual follow when becoming friends (like Facebook!)
      await pool.query('INSERT IGNORE INTO follows (follower_id, following_id) VALUES (?, ?), (?, ?)', [
        meId, reqRow.requester_id, reqRow.requester_id, meId,
      ]);
      const actorName = `${req.user.first_name || ''} ${req.user.last_name || ''}`.trim();
      await createNotification({ userId: reqRow.requester_id, actorId: meId, type: 'friend_accept', message: `${actorName} accepted your friend request.` });
      return res.json({ status: 'friends', request_id: Number(reqRow.id) });
    } else {
      await pool.query('DELETE FROM friendships WHERE id = ?', [reqRow.id]);
      return res.json({ status: 'declined', request_id: Number(reqRow.id) });
    }
  } catch (err) {
    next(err);
  }
});

app.delete('/api/friends/requests/:id', requireDb, authMiddleware, async (req, res, next) => {
  try {
    const meId = Number(req.user.sub);
    await pool.query('DELETE FROM friendships WHERE id = ? AND (requester_id = ? OR recipient_id = ?)', [
      Number(req.params.id), meId, meId,
    ]);
    res.json({ ok: true });
  } catch (err) {
    next(err);
  }
});

app.delete('/api/friends/:userId', requireDb, authMiddleware, async (req, res, next) => {
  try {
    const meId = Number(req.user.sub);
    const otherId = Number(req.params.userId);
    await pool.query(
      'DELETE FROM friendships WHERE (requester_id = ? AND recipient_id = ?) OR (requester_id = ? AND recipient_id = ?)',
      [meId, otherId, otherId, meId]
    );
    await pool.query('DELETE FROM follows WHERE (follower_id = ? AND following_id = ?) OR (follower_id = ? AND following_id = ?)', [
      meId, otherId, otherId, meId,
    ]);
    res.json({ ok: true });
  } catch (err) {
    next(err);
  }
});

app.post('/api/friends/sync-contacts', requireDb, authMiddleware, async (req, res, next) => {
  try {
    const meId = Number(req.user.sub);
    const contacts = Array.isArray(req.body.contacts) ? req.body.contacts.slice(0, 200) : [];
    let added = 0;
    for (const c of contacts) {
      const phone = normalizePhone(c.phone || c.value || '');
      const email = String(c.email || (String(c.value || '').includes('@') ? c.value : '')).trim().toLowerCase();
      const name = String(c.name || '').trim() || null;
      if (!phone && !email) continue;
      await pool.query(
        'INSERT INTO user_contacts (user_id, contact_phone, contact_email, contact_name) VALUES (?, ?, ?, ?)',
        [meId, phone || null, email || null, name]
      );
      added++;
    }
    res.json({ ok: true, added });
  } catch (err) {
    next(err);
  }
});

app.post('/api/friends/suggestions/:userId/dismiss', requireDb, authMiddleware, async (req, res, next) => {
  try {
    await pool.query('INSERT IGNORE INTO dismissed_suggestions (user_id, suggested_user_id) VALUES (?, ?)', [
      Number(req.user.sub),
      Number(req.params.userId),
    ]);
    res.json({ ok: true });
  } catch (err) {
    next(err);
  }
});

// Smart "People You May Know" based on: Contacts + Nearby City/Hometown + Mutual Friends + Schools
app.get('/api/friends/suggestions', requireDb, authMiddleware, async (req, res, next) => {
  try {
    const meId = Number(req.user.sub);
    const [meRows] = await pool.query(`SELECT ${USER_PUBLIC_COLS} FROM users WHERE id = ? LIMIT 1`, [meId]);
    if (!meRows.length) return res.json({ suggestions: [] });
    const me = meRows[0];

    const [friendships] = await pool.query(
      'SELECT requester_id, recipient_id, status FROM friendships WHERE requester_id = ? OR recipient_id = ?',
      [meId, meId]
    );
    const excludeIds = new Set([meId]);
    const myFriendIds = new Set();
    for (const f of friendships) {
      const other = Number(f.requester_id) === meId ? Number(f.recipient_id) : Number(f.requester_id);
      if (f.status === 'accepted' || f.status === 'pending') excludeIds.add(other);
      if (f.status === 'accepted') myFriendIds.add(other);
    }

    const [dismissed] = await pool.query('SELECT suggested_user_id FROM dismissed_suggestions WHERE user_id = ?', [meId]);
    for (const d of dismissed) excludeIds.add(Number(d.suggested_user_id));

    // User's saved phone/email contacts
    const [myContacts] = await pool.query(
      'SELECT contact_phone, contact_email FROM user_contacts WHERE user_id = ?',
      [meId]
    );
    const contactPhones = new Set(myContacts.map((c) => normalizePhone(c.contact_phone)).filter(Boolean));
    const contactEmails = new Set(myContacts.map((c) => String(c.contact_email || '').toLowerCase()).filter(Boolean));

    // Fetch mutual friend counts (2nd-degree connections)
    const mutualCounts = {};
    if (myFriendIds.size > 0) {
      const fArr = [...myFriendIds];
      const ph = fArr.map(() => '?').join(',');
      const [fof] = await pool.query(
        `SELECT requester_id, recipient_id FROM friendships
         WHERE status = 'accepted' AND (requester_id IN (${ph}) OR recipient_id IN (${ph}))`,
        [...fArr, ...fArr]
      );
      for (const row of fof) {
        const a = Number(row.requester_id);
        const b = Number(row.recipient_id);
        if (myFriendIds.has(a) && !excludeIds.has(b)) mutualCounts[b] = (mutualCounts[b] || 0) + 1;
        if (myFriendIds.has(b) && !excludeIds.has(a)) mutualCounts[a] = (mutualCounts[a] || 0) + 1;
      }
    }

    const [candidates] = await pool.query(`SELECT ${USER_PUBLIC_COLS} FROM users WHERE id <> ? ORDER BY id DESC LIMIT 200`, [meId]);
    const myCity = String(me.current_city || '').trim().toLowerCase();
    const myBirth = String(me.place_of_birth || '').trim().toLowerCase();
    const myUni = String(me.university || '').trim().toLowerCase();
    const mySchool = String(me.school_attended || '').trim().toLowerCase();
    const myCurSchool = String(me.current_school || '').trim().toLowerCase();

    const scored = [];
    for (const c of candidates) {
      const cid = Number(c.id);
      if (excludeIds.has(cid)) continue;

      let score = 0;
      const reasons = [];

      const cPhone = normalizePhone(c.phone || '');
      const cEmail = String(c.email || '').toLowerCase();
      if ((cPhone && contactPhones.has(cPhone)) || (cEmail && contactEmails.has(cEmail))) {
        score += 100;
        reasons.push('From your contacts');
      }

      const mutuals = mutualCounts[cid] || 0;
      if (mutuals > 0) {
        score += mutuals * 20;
        reasons.push(`${mutuals} mutual friend${mutuals === 1 ? '' : 's'}`);
      }

      const cCity = String(c.current_city || '').trim().toLowerCase();
      const cBirth = String(c.place_of_birth || '').trim().toLowerCase();
      if (myCity && cCity && (cCity === myCity || cCity.includes(myCity) || myCity.includes(cCity))) {
        score += 35;
        reasons.push(`Near you • ${c.current_city}`);
      } else if (myBirth && cBirth && (cBirth === myBirth || cBirth.includes(myBirth) || myBirth.includes(cBirth))) {
        score += 20;
        reasons.push(`From ${c.place_of_birth}`);
      }

      const cUni = String(c.university || '').trim().toLowerCase();
      const cSchool = String(c.school_attended || '').trim().toLowerCase();
      const cCurSchool = String(c.current_school || '').trim().toLowerCase();
      if ((myUni && cUni && cUni === myUni) || (myCurSchool && cCurSchool && cCurSchool === myCurSchool)) {
        score += 25;
        reasons.push(`Same university/school`);
      } else if (mySchool && cSchool && cSchool === mySchool) {
        score += 18;
        reasons.push(`Attended ${c.school_attended}`);
      }

      // Still show remaining members as discoverable suggestions
      if (reasons.length === 0) reasons.push(c.current_city ? `Lives in ${c.current_city}` : 'Suggested for you');
      scored.push({
        ...formatUserRow(c),
        score,
        mutual_friends: mutuals,
        reason: reasons[0],
        reasons,
      });
    }

    scored.sort((a, b) => b.score - a.score || b.id - a.id);
    res.json({ suggestions: scored.slice(0, 30) });
  } catch (err) {
    next(err);
  }
});

// Follow / Unfollow Users
app.post('/api/follow/:userId', requireDb, authMiddleware, async (req, res, next) => {
  try {
    const meId = Number(req.user.sub);
    const targetId = Number(req.params.userId);
    if (!targetId || targetId === meId) return res.status(400).json({ error: 'Cannot follow yourself.' });

    const [exists] = await pool.query('SELECT id FROM follows WHERE follower_id = ? AND following_id = ? LIMIT 1', [
      meId, targetId,
    ]);
    if (exists.length) {
      await pool.query('DELETE FROM follows WHERE id = ?', [exists[0].id]);
      return res.json({ is_following: false });
    }
    await pool.query('INSERT INTO follows (follower_id, following_id) VALUES (?, ?)', [meId, targetId]);
    const actorName = `${req.user.first_name || ''} ${req.user.last_name || ''}`.trim();
    await createNotification({ userId: targetId, actorId: meId, type: 'follow', message: `${actorName} started following you.` });
    res.json({ is_following: true });
  } catch (err) {
    next(err);
  }
});

// ---------------------------------------------------------------------------
// Posts, Feed (Friends + Following + Followed Pages + Free Ads), Reactions & Comments
// ---------------------------------------------------------------------------
app.get('/api/posts', requireDb, authMiddleware, async (req, res, next) => {
  try {
    const meId = Number(req.user.sub);
    const groupId = req.query.group_id ? Number(req.query.group_id) : null;
    const pageId = req.query.page_id ? Number(req.query.page_id) : null;
    const authorId = req.query.author_id ? Number(req.query.author_id) : null;
    const isWatch = req.query.videos === '1';

    let sql = `
      SELECT p.*, u.first_name, u.last_name, u.username, u.avatar_url,
             pg.name AS page_name, pg.avatar_url AS page_avatar_url,
             g.name AS group_name
      FROM posts p
      JOIN users u ON u.id = p.author_id
      LEFT JOIN pages_table pg ON pg.id = p.page_id
      LEFT JOIN groups_table g ON g.id = p.group_id
    `;
    const where = [];
    const params = [];

    if (groupId) {
      // Dedicated Group Timeline
      where.push('p.group_id = ?');
      params.push(groupId);
    } else if (pageId) {
      // Dedicated Page Timeline (respect privacy unless owner)
      where.push('p.page_id = ? AND p.group_id IS NULL');
      params.push(pageId);
      const pc = buildPostPrivacyClause('p', meId);
      where.push(pc.sql);
      params.push(...pc.params);
    } else if (authorId) {
      // Profile Timeline (respect privacy: only_me hidden from others, friends only for friends)
      where.push('p.author_id = ? AND p.page_id IS NULL AND p.group_id IS NULL');
      params.push(authorId);
      const pc = buildPostPrivacyClause('p', meId);
      where.push(pc.sql);
      params.push(...pc.params);
    } else if (isWatch) {
      // Watch tab: videos respecting privacy
      where.push("p.group_id IS NULL AND (p.media_type = 'video' OR p.media_url LIKE '%.mp4%' OR p.media_url LIKE '%.webm%' OR p.media_url LIKE 'data:video/%')");
      const pc = buildPostPrivacyClause('p', meId);
      where.push(pc.sql);
      params.push(...pc.params);
    } else {
      // Main News Feed: ONLY own posts, accepted friends' posts, followed users' posts, and owned/followed pages' posts!
      where.push('p.group_id IS NULL');
      where.push(`(
        (p.page_id IS NULL AND (
          p.author_id = ?
          OR p.author_id IN (SELECT following_id FROM follows WHERE follower_id = ?)
          OR p.author_id IN (
            SELECT IF(requester_id = ?, recipient_id, requester_id)
            FROM friendships
            WHERE status = 'accepted' AND (requester_id = ? OR recipient_id = ?)
          )
        ))
        OR (p.page_id IS NOT NULL AND (
          p.page_id IN (SELECT id FROM pages_table WHERE owner_id = ?)
          OR p.page_id IN (SELECT page_id FROM page_followers WHERE user_id = ?)
        ))
      )`);
      params.push(meId, meId, meId, meId, meId, meId, meId);
      const pc = buildPostPrivacyClause('p', meId);
      where.push(pc.sql);
      params.push(...pc.params);
    }

    if (where.length) sql += ` WHERE ${where.join(' AND ')}`;
    sql += ' ORDER BY p.created_at DESC, p.id DESC LIMIT 100';

    const [rows] = await pool.query(sql, params);
    const hydrated = await hydratePosts(rows, meId);
    res.json({ posts: hydrated });
  } catch (err) {
    next(err);
  }
});

app.post('/api/posts', requireDb, authMiddleware, async (req, res, next) => {
  try {
    const content = String(req.body.content || '').trim();
    const mediaUrl = req.body.media_url || null;
    const mediaType = req.body.media_type || null;
    const fileName = req.body.file_name ? String(req.body.file_name).trim().slice(0, 250) : null;
    const fileSize = req.body.file_size !== undefined && req.body.file_size !== null ? Number(req.body.file_size) : null;
    const groupId = req.body.group_id ? Number(req.body.group_id) : null;
    const pageId = req.body.page_id ? Number(req.body.page_id) : null;
    const sharedPostId = req.body.shared_post_id ? Number(req.body.shared_post_id) : null;
    const privacy = normalizePostPrivacy(req.body.privacy || 'public');

    if (!content && !mediaUrl && !sharedPostId) {
      return res.status(400).json({ error: 'Post cannot be empty.' });
    }

    if (pageId) {
      const [pRows] = await pool.query('SELECT owner_id FROM pages_table WHERE id = ? LIMIT 1', [pageId]);
      if (!pRows.length || Number(pRows[0].owner_id) !== Number(req.user.sub)) {
        return res.status(403).json({ error: 'Only the page owner can post as this page.' });
      }
    }

    const [result] = await pool.query(
      `INSERT INTO posts (author_id, group_id, page_id, shared_post_id, content, media_url, media_type, file_name, file_size, privacy)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      [req.user.sub, groupId, pageId, sharedPostId, content, mediaUrl, mediaType, fileName, Number.isFinite(fileSize) ? fileSize : null, privacy]
    );

    const actorName = `${req.user.first_name || ''} ${req.user.last_name || ''}`.trim();
    await notifyMentionsInText({ text: content, actorId: req.user.sub, actorName, postId: result.insertId, groupId, pageId });

    if (sharedPostId) {
      const [orig] = await pool.query('SELECT author_id FROM posts WHERE id = ? LIMIT 1', [sharedPostId]);
      if (orig[0]) {
        await createNotification({
          userId: orig[0].author_id,
          actorId: req.user.sub,
          type: 'share',
          postId: result.insertId,
          message: `${actorName} shared your post.`,
        });
      }
    }

    const [rows] = await pool.query(
      `SELECT p.*, u.first_name, u.last_name, u.username, u.avatar_url,
              pg.name AS page_name, pg.avatar_url AS page_avatar_url,
              g.name AS group_name
       FROM posts p
       JOIN users u ON u.id = p.author_id
       LEFT JOIN pages_table pg ON pg.id = p.page_id
       LEFT JOIN groups_table g ON g.id = p.group_id
       WHERE p.id = ?`,
      [result.insertId]
    );
    const hydrated = await hydratePosts(rows, Number(req.user.sub));
    res.status(201).json({ post: hydrated[0] });
  } catch (err) {
    next(err);
  }
});

// Edit post content, media, and/or privacy
app.patch('/api/posts/:id', requireDb, authMiddleware, async (req, res, next) => {
  try {
    const postId = Number(req.params.id);
    const meId = Number(req.user.sub);
    const [existing] = await pool.query('SELECT * FROM posts WHERE id = ? LIMIT 1', [postId]);
    if (!existing.length) return res.status(404).json({ error: 'Post not found.' });
    const post = existing[0];

    let canManage = Number(post.author_id) === meId;
    if (!canManage && post.page_id) {
      const [pg] = await pool.query('SELECT owner_id FROM pages_table WHERE id = ? LIMIT 1', [post.page_id]);
      if (pg[0] && Number(pg[0].owner_id) === meId) canManage = true;
    }
    if (!canManage) return res.status(403).json({ error: 'You can only edit your own posts.' });

    const nextContent = req.body.content !== undefined ? String(req.body.content || '').trim() : post.content;
    let nextMediaUrl = post.media_url;
    let nextMediaType = post.media_type;
    let nextFileName = post.file_name || null;
    let nextFileSize = post.file_size || null;
    if (req.body.remove_media) {
      nextMediaUrl = null;
      nextMediaType = null;
      nextFileName = null;
      nextFileSize = null;
    } else if (req.body.media_url !== undefined) {
      nextMediaUrl = req.body.media_url || null;
      nextMediaType = req.body.media_type || (nextMediaUrl ? post.media_type : null);
      nextFileName = req.body.file_name !== undefined ? (req.body.file_name || null) : (nextMediaUrl ? post.file_name : null);
      nextFileSize = req.body.file_size !== undefined ? (req.body.file_size ?? null) : (nextMediaUrl ? post.file_size : null);
    }
    const nextPrivacy = req.body.privacy !== undefined ? normalizePostPrivacy(req.body.privacy) : normalizePostPrivacy(post.privacy);

    if (!nextContent && !nextMediaUrl && !post.shared_post_id) {
      return res.status(400).json({ error: 'Post cannot be empty.' });
    }

    await pool.query(
      'UPDATE posts SET content = ?, media_url = ?, media_type = ?, file_name = ?, file_size = ?, privacy = ?, updated_at = NOW() WHERE id = ?',
      [nextContent, nextMediaUrl, nextMediaType, nextFileName, nextFileSize, nextPrivacy, postId]
    );

    const [rows] = await pool.query(
      `SELECT p.*, u.first_name, u.last_name, u.username, u.avatar_url,
              pg.name AS page_name, pg.avatar_url AS page_avatar_url,
              g.name AS group_name
       FROM posts p
       JOIN users u ON u.id = p.author_id
       LEFT JOIN pages_table pg ON pg.id = p.page_id
       LEFT JOIN groups_table g ON g.id = p.group_id
       WHERE p.id = ?`,
      [postId]
    );
    const hydrated = await hydratePosts(rows, meId);
    res.json({ post: hydrated[0] });
  } catch (err) {
    next(err);
  }
});

// Edit post audience (privacy) only
app.patch('/api/posts/:id/privacy', requireDb, authMiddleware, async (req, res, next) => {
  try {
    const postId = Number(req.params.id);
    const meId = Number(req.user.sub);
    const [existing] = await pool.query('SELECT id, author_id, page_id FROM posts WHERE id = ? LIMIT 1', [postId]);
    if (!existing.length) return res.status(404).json({ error: 'Post not found.' });
    const post = existing[0];

    let canManage = Number(post.author_id) === meId;
    if (!canManage && post.page_id) {
      const [pg] = await pool.query('SELECT owner_id FROM pages_table WHERE id = ? LIMIT 1', [post.page_id]);
      if (pg[0] && Number(pg[0].owner_id) === meId) canManage = true;
    }
    if (!canManage) return res.status(403).json({ error: 'You can only change privacy on your own posts.' });

    const privacy = normalizePostPrivacy(req.body.privacy);
    await pool.query('UPDATE posts SET privacy = ? WHERE id = ?', [privacy, postId]);

    const [rows] = await pool.query(
      `SELECT p.*, u.first_name, u.last_name, u.username, u.avatar_url,
              pg.name AS page_name, pg.avatar_url AS page_avatar_url,
              g.name AS group_name
       FROM posts p
       JOIN users u ON u.id = p.author_id
       LEFT JOIN pages_table pg ON pg.id = p.page_id
       LEFT JOIN groups_table g ON g.id = p.group_id
       WHERE p.id = ?`,
      [postId]
    );
    const hydrated = await hydratePosts(rows, meId);
    res.json({ post_id: postId, privacy, post: hydrated[0] });
  } catch (err) {
    next(err);
  }
});

// Delete post
app.delete('/api/posts/:id', requireDb, authMiddleware, async (req, res, next) => {
  try {
    const postId = Number(req.params.id);
    const meId = Number(req.user.sub);
    const [existing] = await pool.query('SELECT id, author_id, page_id, group_id FROM posts WHERE id = ? LIMIT 1', [postId]);
    if (!existing.length) return res.status(404).json({ error: 'Post not found.' });
    const post = existing[0];

    let canDelete = Number(post.author_id) === meId;
    if (!canDelete && post.page_id) {
      const [pg] = await pool.query('SELECT owner_id FROM pages_table WHERE id = ? LIMIT 1', [post.page_id]);
      if (pg[0] && Number(pg[0].owner_id) === meId) canDelete = true;
    }
    if (!canDelete && post.group_id) {
      const [gm] = await pool.query('SELECT role FROM group_members WHERE group_id = ? AND user_id = ? LIMIT 1', [post.group_id, meId]);
      if (gm[0] && gm[0].role === 'admin') canDelete = true;
    }
    if (!canDelete) return res.status(403).json({ error: 'You can only delete your own posts.' });

    await pool.query('DELETE FROM post_reactions WHERE post_id = ?', [postId]);
    await pool.query('DELETE FROM post_comments WHERE post_id = ?', [postId]);
    await pool.query('UPDATE posts SET shared_post_id = NULL WHERE shared_post_id = ?', [postId]);
    await pool.query('UPDATE ads SET post_id = NULL WHERE post_id = ?', [postId]);
    await pool.query('DELETE FROM posts WHERE id = ?', [postId]);

    res.json({ ok: true, deleted_id: postId });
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

    const [orig] = await pool.query('SELECT author_id FROM posts WHERE id = ? LIMIT 1', [postId]);
    if (orig[0]) {
      const actorName = `${req.user.first_name || ''} ${req.user.last_name || ''}`.trim();
      await createNotification({
        userId: orig[0].author_id,
        actorId: req.user.sub,
        type: 'reaction',
        postId,
        message: `${actorName} reacted (${reaction}) to your post.`,
      });
    }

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
    const pageId = req.body.page_id ? Number(req.body.page_id) : null;

    if (!content) {
      return res.status(400).json({ error: 'Comment text is required.' });
    }

    const [result] = await pool.query(
      'INSERT INTO post_comments (post_id, author_id, parent_id, page_id, content) VALUES (?, ?, ?, ?, ?)',
      [postId, req.user.sub, parentId, pageId, content]
    );

    const actorName = `${req.user.first_name || ''} ${req.user.last_name || ''}`.trim();
    await notifyMentionsInText({ text: content, actorId: req.user.sub, actorName, postId, pageId });

    const [orig] = await pool.query('SELECT author_id FROM posts WHERE id = ? LIMIT 1', [postId]);
    if (orig[0]) {
      await createNotification({
        userId: orig[0].author_id,
        actorId: req.user.sub,
        type: 'comment',
        postId,
        message: `${actorName} commented on your post.`,
      });
    }

    const [rows] = await pool.query(
      `SELECT c.*, u.first_name, u.last_name, u.username, u.avatar_url,
              pg.name AS page_name, pg.avatar_url AS page_avatar_url
       FROM post_comments c
       JOIN users u ON u.id = c.author_id
       LEFT JOIN pages_table pg ON pg.id = c.page_id
       WHERE c.id = ?`,
      [result.insertId]
    );
    const c = rows[0];
    res.status(201).json({
      comment: { ...c, author_username: c.username || '', author_name: `${c.first_name} ${c.last_name}`.trim() },
    });
  } catch (err) {
    next(err);
  }
});

// ---------------------------------------------------------------------------
// Stories + Story Reactions & Viewers
// ---------------------------------------------------------------------------
app.get('/api/stories', requireDb, authMiddleware, async (req, res, next) => {
  try {
    const meId = Number(req.user.sub);
    const [rows] = await pool.query(
      `SELECT s.*, u.first_name, u.last_name, u.username, u.avatar_url,
              pg.name AS page_name, pg.avatar_url AS page_avatar_url
       FROM stories s
       JOIN users u ON u.id = s.author_id
       LEFT JOIN pages_table pg ON pg.id = s.page_id
       WHERE s.expires_at IS NULL OR s.expires_at > NOW()
       ORDER BY s.created_at DESC LIMIT 60`
    );

    const storyIds = rows.map((r) => Number(r.id));
    const reactionsByStory = {};
    const viewsByStory = {};

    if (storyIds.length) {
      const ph = storyIds.map(() => '?').join(',');
      const [reacts] = await pool.query(
        `SELECT sr.story_id, sr.user_id, sr.reaction, u.first_name, u.last_name, u.username, u.avatar_url
         FROM story_reactions sr
         JOIN users u ON u.id = sr.user_id
         WHERE sr.story_id IN (${ph})`,
        storyIds
      );
      for (const r of reacts) {
        const sid = Number(r.story_id);
        reactionsByStory[sid] = reactionsByStory[sid] || [];
        reactionsByStory[sid].push({
          user_id: Number(r.user_id),
          reaction: r.reaction,
          user_name: `${r.first_name} ${r.last_name}`.trim(),
          username: r.username || '',
          avatar_url: r.avatar_url || '',
        });
      }

      const [views] = await pool.query(
        `SELECT sv.story_id, sv.user_id, sv.viewed_at, u.first_name, u.last_name, u.username, u.avatar_url
         FROM story_views sv
         JOIN users u ON u.id = sv.user_id
         WHERE sv.story_id IN (${ph})`,
        storyIds
      );
      for (const v of views) {
        const sid = Number(v.story_id);
        viewsByStory[sid] = viewsByStory[sid] || [];
        viewsByStory[sid].push({
          user_id: Number(v.user_id),
          viewed_at: v.viewed_at,
          user_name: `${v.first_name} ${v.last_name}`.trim(),
          username: v.username || '',
          avatar_url: v.avatar_url || '',
        });
      }
    }

    res.json({
      stories: rows.map((s) => {
        const sid = Number(s.id);
        const sReacts = reactionsByStory[sid] || [];
        const sViews = viewsByStory[sid] || [];
        const mine = sReacts.find((r) => r.user_id === meId);
        return {
          ...s,
          id: sid,
          author_id: Number(s.author_id),
          author_username: s.username || '',
          author_name: `${s.first_name} ${s.last_name}`.trim(),
          reactions: sReacts,
          my_reaction: mine ? mine.reaction : null,
          views_count: sViews.length,
          viewers: Number(s.author_id) === meId ? sViews : [],
        };
      }),
    });
  } catch (err) {
    next(err);
  }
});

app.post('/api/stories', requireDb, authMiddleware, async (req, res, next) => {
  try {
    const mediaUrl = String(req.body.media_url || '').trim();
    const mediaType = String(req.body.media_type || (mediaUrl.startsWith('data:video/') ? 'video' : 'image'));
    const caption = req.body.caption ? String(req.body.caption).trim() : null;
    const pageId = req.body.page_id ? Number(req.body.page_id) : null;
    if (!mediaUrl) return res.status(400).json({ error: 'media_url is required.' });

    const [result] = await pool.query(
      `INSERT INTO stories (author_id, page_id, media_url, media_type, caption, expires_at)
       VALUES (?, ?, ?, ?, ?, DATE_ADD(NOW(), INTERVAL 24 HOUR))`,
      [req.user.sub, pageId, mediaUrl, mediaType, caption]
    );
    res.status(201).json({ id: Number(result.insertId) });
  } catch (err) {
    next(err);
  }
});

app.post('/api/stories/:id/view', requireDb, authMiddleware, async (req, res, next) => {
  try {
    const storyId = Number(req.params.id);
    await pool.query('INSERT IGNORE INTO story_views (story_id, user_id) VALUES (?, ?)', [storyId, Number(req.user.sub)]);
    res.json({ ok: true });
  } catch (err) {
    next(err);
  }
});

app.post('/api/stories/:id/react', requireDb, authMiddleware, async (req, res, next) => {
  try {
    const storyId = Number(req.params.id);
    const reaction = String(req.body.reaction || '').trim();
    if (!reaction) {
      await pool.query('DELETE FROM story_reactions WHERE story_id = ? AND user_id = ?', [storyId, Number(req.user.sub)]);
      return res.json({ story_id: storyId, reaction: null });
    }
    await pool.query(
      `INSERT INTO story_reactions (story_id, user_id, reaction) VALUES (?, ?, ?)
       ON DUPLICATE KEY UPDATE reaction = VALUES(reaction)`,
      [storyId, Number(req.user.sub), reaction]
    );
    const [orig] = await pool.query('SELECT author_id FROM stories WHERE id = ? LIMIT 1', [storyId]);
    if (orig[0]) {
      const actorName = `${req.user.first_name || ''} ${req.user.last_name || ''}`.trim();
      await createNotification({
        userId: orig[0].author_id,
        actorId: req.user.sub,
        type: 'story_reaction',
        storyId,
        message: `${actorName} reacted (${reaction}) to your story.`,
      });
    }
    res.json({ story_id: storyId, reaction });
  } catch (err) {
    next(err);
  }
});

// ---------------------------------------------------------------------------
// Groups + Dedicated Group Detail + Telegram-Style Group Chats & Privacy
// ---------------------------------------------------------------------------
app.get('/api/groups', requireDb, authMiddleware, async (req, res, next) => {
  try {
    const meId = Number(req.user.sub);
    const [rows] = await pool.query(
      `SELECT g.*,
              (SELECT COUNT(*) FROM group_members gm WHERE gm.group_id = g.id) AS members_count,
              (SELECT role FROM group_members gm WHERE gm.group_id = g.id AND gm.user_id = ? LIMIT 1) AS my_role,
              lm.body AS last_body,
              lm.media_type AS last_media_type,
              lm.file_name AS last_file_name,
              lm.created_at AS last_at,
              lm.sender_id AS last_sender_id,
              CONCAT(lu.first_name, ' ', lu.last_name) AS last_sender_name
       FROM groups_table g
       LEFT JOIN group_messages lm ON lm.id = (
         SELECT id FROM group_messages WHERE group_id = g.id ORDER BY created_at DESC, id DESC LIMIT 1
       )
       LEFT JOIN users lu ON lu.id = lm.sender_id
       WHERE (g.privacy IS NULL OR g.privacy <> 'private')
          OR g.owner_id = ?
          OR EXISTS(SELECT 1 FROM group_members gm2 WHERE gm2.group_id = g.id AND gm2.user_id = ?)
       ORDER BY (lm.created_at IS NOT NULL) DESC, lm.created_at DESC, g.created_at DESC
       LIMIT 100`,
      [meId, meId, meId]
    );
    res.json({
      groups: rows.map((g) => ({
        ...g,
        id: Number(g.id),
        owner_id: Number(g.owner_id),
        privacy: g.privacy === 'private' ? 'private' : 'public',
        members_count: Number(g.members_count || 0),
        is_member: Boolean(g.my_role) || Number(g.owner_id) === meId,
        my_role: g.my_role || (Number(g.owner_id) === meId ? 'admin' : null),
        last_body: g.last_body || '',
        last_media_type: g.last_media_type || null,
        last_file_name: g.last_file_name || null,
        last_at: g.last_at || null,
        last_sender_id: g.last_sender_id ? Number(g.last_sender_id) : null,
        last_sender_name: g.last_sender_name ? String(g.last_sender_name).trim() : '',
      })),
    });
  } catch (err) {
    next(err);
  }
});

app.post('/api/groups', requireDb, authMiddleware, async (req, res, next) => {
  try {
    const name = String(req.body.name || '').trim();
    const description = String(req.body.description || '').trim();
    const privacy = req.body.privacy === 'private' ? 'private' : 'public';
    const coverUrl = req.body.cover_url || null;
    const avatarUrl = req.body.avatar_url || null;
    if (!name) return res.status(400).json({ error: 'Group name is required.' });

    const [result] = await pool.query(
      'INSERT INTO groups_table (name, description, owner_id, privacy, avatar_url, cover_url) VALUES (?, ?, ?, ?, ?, ?)',
      [name, description, req.user.sub, privacy, avatarUrl, coverUrl]
    );
    await pool.query("INSERT IGNORE INTO group_members (group_id, user_id, role) VALUES (?, ?, 'admin')", [
      result.insertId,
      req.user.sub,
    ]);

    // Join creator's active sockets to this group room
    const userSockets = onlineUsers.get(Number(req.user.sub));
    if (userSockets) {
      for (const sid of userSockets) {
        io.sockets.sockets.get(sid)?.join(`group:${result.insertId}`);
      }
    }

    res.status(201).json({
      id: Number(result.insertId),
      name,
      description,
      privacy,
      avatar_url: avatarUrl,
      cover_url: coverUrl,
      owner_id: Number(req.user.sub),
      is_member: true,
      my_role: 'admin',
      members_count: 1,
    });
  } catch (err) {
    next(err);
  }
});

app.get('/api/groups/:id', requireDb, authMiddleware, async (req, res, next) => {
  try {
    const groupId = Number(req.params.id);
    const meId = Number(req.user.sub);
    const [rows] = await pool.query(
      `SELECT g.*,
              (SELECT COUNT(*) FROM group_members gm WHERE gm.group_id = g.id) AS members_count,
              (SELECT role FROM group_members gm WHERE gm.group_id = g.id AND gm.user_id = ? LIMIT 1) AS my_role
       FROM groups_table g WHERE g.id = ? LIMIT 1`,
      [meId, groupId]
    );
    if (!rows.length) return res.status(404).json({ error: 'Group not found.' });
    const g = rows[0];
    const isMember = Boolean(g.my_role) || Number(g.owner_id) === meId;
    if (g.privacy === 'private' && !isMember) {
      return res.status(403).json({ error: 'This group is private.' });
    }
    res.json({
      group: {
        ...g,
        id: Number(g.id),
        owner_id: Number(g.owner_id),
        privacy: g.privacy === 'private' ? 'private' : 'public',
        members_count: Number(g.members_count || 0),
        is_member: isMember,
        my_role: g.my_role || (Number(g.owner_id) === meId ? 'admin' : null),
      },
    });
  } catch (err) {
    next(err);
  }
});

app.get('/api/groups/:id/members', requireDb, authMiddleware, async (req, res, next) => {
  try {
    const groupId = Number(req.params.id);
    const meId = Number(req.user.sub);
    const [gRows] = await pool.query('SELECT owner_id, privacy FROM groups_table WHERE id = ? LIMIT 1', [groupId]);
    if (!gRows.length) return res.status(404).json({ error: 'Group not found.' });
    if (gRows[0].privacy === 'private' && Number(gRows[0].owner_id) !== meId) {
      const [mem] = await pool.query('SELECT id FROM group_members WHERE group_id = ? AND user_id = ? LIMIT 1', [groupId, meId]);
      if (!mem.length) return res.status(403).json({ error: 'This group is private.' });
    }
    const [rows] = await pool.query(
      `SELECT gm.role, gm.joined_at, ${USER_PUBLIC_COLS.split(',').map((c) => `u.${c.trim()}`).join(', ')}
       FROM group_members gm
       JOIN users u ON u.id = gm.user_id
       WHERE gm.group_id = ?
       ORDER BY FIELD(gm.role, 'admin', 'moderator', 'member'), gm.joined_at ASC`,
      [groupId]
    );
    const formatted = rows.map((r) => ({ ...formatUserRow(r), role: r.role, joined_at: r.joined_at }));
    res.json({
      admins: formatted.filter((m) => m.role === 'admin'),
      moderators: formatted.filter((m) => m.role === 'moderator'),
      members: formatted.filter((m) => m.role === 'member'),
      all: formatted,
    });
  } catch (err) {
    next(err);
  }
});

app.post('/api/groups/:id/join', requireDb, authMiddleware, async (req, res, next) => {
  try {
    const groupId = Number(req.params.id);
    const meId = Number(req.user.sub);
    const [gRows] = await pool.query('SELECT owner_id, privacy FROM groups_table WHERE id = ? LIMIT 1', [groupId]);
    if (!gRows.length) return res.status(404).json({ error: 'Group not found.' });

    const [mem] = await pool.query('SELECT role FROM group_members WHERE group_id = ? AND user_id = ? LIMIT 1', [
      groupId, meId,
    ]);
    if (mem.length) {
      if (Number(gRows[0].owner_id) === meId) {
        return res.status(400).json({ error: 'Group owner cannot leave their own group.' });
      }
      await pool.query('DELETE FROM group_members WHERE group_id = ? AND user_id = ?', [groupId, meId]);
      const userSockets = onlineUsers.get(meId);
      if (userSockets) {
        for (const sid of userSockets) io.sockets.sockets.get(sid)?.leave(`group:${groupId}`);
      }
      return res.json({ is_member: false, my_role: null });
    }

    if (gRows[0].privacy === 'private') {
      return res.status(403).json({ error: 'This group chat is private. You can only join when added by a group admin.' });
    }

    await pool.query("INSERT INTO group_members (group_id, user_id, role) VALUES (?, ?, 'member')", [groupId, meId]);
    const userSockets = onlineUsers.get(meId);
    if (userSockets) {
      for (const sid of userSockets) io.sockets.sockets.get(sid)?.join(`group:${groupId}`);
    }
    res.json({ is_member: true, my_role: 'member' });
  } catch (err) {
    next(err);
  }
});

// Admin adds a member directly (for private or public groups)
app.post('/api/groups/:id/members', requireDb, authMiddleware, async (req, res, next) => {
  try {
    const groupId = Number(req.params.id);
    const meId = Number(req.user.sub);
    const targetUserId = Number(req.body.user_id);
    if (!targetUserId) return res.status(400).json({ error: 'user_id is required.' });

    const [gRows] = await pool.query('SELECT id, name, owner_id FROM groups_table WHERE id = ? LIMIT 1', [groupId]);
    if (!gRows.length) return res.status(404).json({ error: 'Group not found.' });

    const [meRole] = await pool.query('SELECT role FROM group_members WHERE group_id = ? AND user_id = ? LIMIT 1', [
      groupId, meId,
    ]);
    const canAdd = Number(gRows[0].owner_id) === meId || (meRole[0] && ['admin', 'moderator'].includes(meRole[0].role));
    if (!canAdd) return res.status(403).json({ error: 'Only group admins or moderators can add members.' });

    await pool.query("INSERT IGNORE INTO group_members (group_id, user_id, role) VALUES (?, ?, 'member')", [
      groupId, targetUserId,
    ]);
    const targetSockets = onlineUsers.get(targetUserId);
    if (targetSockets) {
      for (const sid of targetSockets) io.sockets.sockets.get(sid)?.join(`group:${groupId}`);
    }
    const actorName = `${req.user.first_name || ''} ${req.user.last_name || ''}`.trim();
    await createNotification({
      userId: targetUserId,
      actorId: meId,
      type: 'group_add',
      groupId,
      message: `${actorName} added you to the group "${gRows[0].name}".`,
    });
    res.status(201).json({ ok: true, group_id: groupId, user_id: targetUserId });
  } catch (err) {
    next(err);
  }
});

app.patch('/api/groups/:id/members/:userId/role', requireDb, authMiddleware, async (req, res, next) => {
  try {
    const groupId = Number(req.params.id);
    const targetUserId = Number(req.params.userId);
    const role = String(req.body.role || '');
    if (!['admin', 'moderator', 'member'].includes(role)) {
      return res.status(400).json({ error: 'Invalid role.' });
    }
    const [meRole] = await pool.query('SELECT role FROM group_members WHERE group_id = ? AND user_id = ? LIMIT 1', [
      groupId, Number(req.user.sub),
    ]);
    if (!meRole.length || meRole[0].role !== 'admin') {
      return res.status(403).json({ error: 'Only group admins can change member roles.' });
    }
    await pool.query('UPDATE group_members SET role = ? WHERE group_id = ? AND user_id = ?', [
      role, groupId, targetUserId,
    ]);
    res.json({ ok: true, user_id: targetUserId, role });
  } catch (err) {
    next(err);
  }
});

// Telegram-style Group Chat Messages
app.get('/api/groups/:id/messages', requireDb, authMiddleware, async (req, res, next) => {
  try {
    const groupId = Number(req.params.id);
    const meId = Number(req.user.sub);
    const [gRows] = await pool.query('SELECT id, owner_id, privacy FROM groups_table WHERE id = ? LIMIT 1', [groupId]);
    if (!gRows.length) return res.status(404).json({ error: 'Group not found.' });

    const [mem] = await pool.query('SELECT role FROM group_members WHERE group_id = ? AND user_id = ? LIMIT 1', [groupId, meId]);
    const isMember = mem.length > 0 || Number(gRows[0].owner_id) === meId;
    if (gRows[0].privacy === 'private' && !isMember) {
      return res.status(403).json({ error: 'This group chat is private.' });
    }

    const [rows] = await pool.query(
      `SELECT gm.*,
              u.first_name, u.last_name, u.username, u.avatar_url,
              rq.body AS reply_body, rq.media_type AS reply_media_type, rq.file_name AS reply_file_name,
              CONCAT(ru.first_name, ' ', ru.last_name) AS reply_sender_name
       FROM group_messages gm
       JOIN users u ON u.id = gm.sender_id
       LEFT JOIN group_messages rq ON rq.id = gm.reply_to_id
       LEFT JOIN users ru ON ru.id = rq.sender_id
       WHERE gm.group_id = ?
       ORDER BY gm.created_at ASC, gm.id ASC
       LIMIT 300`,
      [groupId]
    );
    res.json({
      is_member: isMember,
      messages: rows.map((m) => ({
        ...m,
        id: Number(m.id),
        group_id: Number(m.group_id),
        sender_id: Number(m.sender_id),
        sender_name: `${m.first_name || ''} ${m.last_name || ''}`.trim(),
        sender_username: m.username || '',
        sender_avatar_url: m.avatar_url || '',
        reply_sender_name: m.reply_sender_name ? String(m.reply_sender_name).trim() : '',
      })),
    });
  } catch (err) {
    next(err);
  }
});

app.post('/api/groups/:id/messages', requireDb, authMiddleware, async (req, res, next) => {
  try {
    const groupId = Number(req.params.id);
    const senderId = Number(req.user.sub);
    const body = req.body.body ? String(req.body.body).trim() : null;
    const mediaUrl = req.body.media_url || null;
    const mediaType = req.body.media_type || null;
    const fileName = req.body.file_name ? String(req.body.file_name).trim().slice(0, 250) : null;
    const fileSize = req.body.file_size !== undefined && req.body.file_size !== null ? Number(req.body.file_size) : null;
    const durationSec = req.body.duration_sec !== undefined && req.body.duration_sec !== null ? Number(req.body.duration_sec) : null;
    const replyToId = req.body.reply_to_id ? Number(req.body.reply_to_id) : null;

    if (!body && !mediaUrl) {
      return res.status(400).json({ error: 'Message text or media is required.' });
    }

    const [gRows] = await pool.query('SELECT id, name, owner_id, privacy FROM groups_table WHERE id = ? LIMIT 1', [groupId]);
    if (!gRows.length) return res.status(404).json({ error: 'Group not found.' });

    const [mem] = await pool.query('SELECT role FROM group_members WHERE group_id = ? AND user_id = ? LIMIT 1', [groupId, senderId]);
    const isMember = mem.length > 0 || Number(gRows[0].owner_id) === senderId;
    if (!isMember) {
      if (gRows[0].privacy === 'private') {
        return res.status(403).json({ error: 'This group chat is private. You must be added by an admin.' });
      }
      // Auto-join public group if user sends a message
      await pool.query("INSERT IGNORE INTO group_members (group_id, user_id, role) VALUES (?, ?, 'member')", [groupId, senderId]);
      const userSockets = onlineUsers.get(senderId);
      if (userSockets) {
        for (const sid of userSockets) io.sockets.sockets.get(sid)?.join(`group:${groupId}`);
      }
    }

    const [result] = await pool.query(
      `INSERT INTO group_messages (group_id, sender_id, body, media_url, media_type, file_name, file_size, duration_sec, reply_to_id)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      [groupId, senderId, body, mediaUrl, mediaType, fileName, Number.isFinite(fileSize) ? fileSize : null, Number.isFinite(durationSec) ? durationSec : null, replyToId]
    );

    const [rows] = await pool.query(
      `SELECT gm.*,
              u.first_name, u.last_name, u.username, u.avatar_url,
              rq.body AS reply_body, rq.media_type AS reply_media_type, rq.file_name AS reply_file_name,
              CONCAT(ru.first_name, ' ', ru.last_name) AS reply_sender_name
       FROM group_messages gm
       JOIN users u ON u.id = gm.sender_id
       LEFT JOIN group_messages rq ON rq.id = gm.reply_to_id
       LEFT JOIN users ru ON ru.id = rq.sender_id
       WHERE gm.id = ? LIMIT 1`,
      [result.insertId]
    );
    const m = rows[0];
    const msg = {
      ...m,
      id: Number(m.id),
      group_id: Number(m.group_id),
      sender_id: Number(m.sender_id),
      sender_name: `${m.first_name || ''} ${m.last_name || ''}`.trim(),
      sender_username: m.username || '',
      sender_avatar_url: m.avatar_url || '',
      reply_sender_name: m.reply_sender_name ? String(m.reply_sender_name).trim() : '',
    };

    const [members] = await pool.query('SELECT user_id FROM group_members WHERE group_id = ?', [groupId]);
    for (const memRow of members) {
      emitToUser(memRow.user_id, 'group:message:new', msg);
    }

    res.status(201).json({ message: msg });
  } catch (err) {
    next(err);
  }
});

// ---------------------------------------------------------------------------
// Pages + Dedicated Page Timeline + Follow + Edit Page
// ---------------------------------------------------------------------------
app.get('/api/pages', requireDb, authMiddleware, async (req, res, next) => {
  try {
    const meId = Number(req.user.sub);
    const [rows] = await pool.query(
      `SELECT p.*,
              (SELECT COUNT(*) FROM page_followers pf WHERE pf.page_id = p.id) AS followers_count,
              EXISTS(SELECT 1 FROM page_followers pf WHERE pf.page_id = p.id AND pf.user_id = ?) AS is_following
       FROM pages_table p
       ORDER BY p.created_at DESC LIMIT 100`,
      [meId]
    );
    res.json({
      pages: rows.map((p) => ({
        ...p,
        id: Number(p.id),
        owner_id: Number(p.owner_id),
        followers_count: Number(p.followers_count || 0),
        is_following: Boolean(p.is_following),
      })),
    });
  } catch (err) {
    next(err);
  }
});

app.get('/api/pages/:id', requireDb, authMiddleware, async (req, res, next) => {
  try {
    const pageId = Number(req.params.id);
    const meId = Number(req.user.sub);
    const [rows] = await pool.query(
      `SELECT p.*,
              u.first_name AS owner_first_name, u.last_name AS owner_last_name,
              (SELECT COUNT(*) FROM page_followers pf WHERE pf.page_id = p.id) AS followers_count,
              EXISTS(SELECT 1 FROM page_followers pf WHERE pf.page_id = p.id AND pf.user_id = ?) AS is_following
       FROM pages_table p
       JOIN users u ON u.id = p.owner_id
       WHERE p.id = ? LIMIT 1`,
      [meId, pageId]
    );
    if (!rows.length) return res.status(404).json({ error: 'Page not found.' });
    const p = rows[0];
    res.json({
      page: {
        ...p,
        id: Number(p.id),
        owner_id: Number(p.owner_id),
        owner_name: `${p.owner_first_name || ''} ${p.owner_last_name || ''}`.trim(),
        followers_count: Number(p.followers_count || 0),
        is_following: Boolean(p.is_following),
      },
    });
  } catch (err) {
    next(err);
  }
});

app.post('/api/pages', requireDb, authMiddleware, async (req, res, next) => {
  try {
    const name = String(req.body.name || '').trim();
    const category = String(req.body.category || 'Community').trim();
    const description = String(req.body.description || '').trim();
    const avatarUrl = req.body.avatar_url || null;
    const coverUrl = req.body.cover_url || null;
    const phone = String(req.body.phone || '').trim() || null;
    const email = String(req.body.email || '').trim() || null;
    const location = String(req.body.location || '').trim() || null;
    if (!name) return res.status(400).json({ error: 'Page name is required.' });

    const [result] = await pool.query(
      `INSERT INTO pages_table (name, category, description, owner_id, avatar_url, cover_url, phone, email, location)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      [name, category, description, req.user.sub, avatarUrl, coverUrl, phone, email, location]
    );
    await pool.query('INSERT IGNORE INTO page_followers (page_id, user_id) VALUES (?, ?)', [
      result.insertId,
      req.user.sub,
    ]);
    res.status(201).json({
      id: Number(result.insertId),
      name,
      category,
      description,
      owner_id: Number(req.user.sub),
      avatar_url: avatarUrl,
      cover_url: coverUrl,
      followers_count: 1,
      is_following: true,
    });
  } catch (err) {
    next(err);
  }
});

app.patch('/api/pages/:id', requireDb, authMiddleware, async (req, res, next) => {
  try {
    const pageId = Number(req.params.id);
    const [existing] = await pool.query('SELECT owner_id FROM pages_table WHERE id = ? LIMIT 1', [pageId]);
    if (!existing.length) return res.status(404).json({ error: 'Page not found.' });
    if (Number(existing[0].owner_id) !== Number(req.user.sub)) {
      return res.status(403).json({ error: 'Only the page owner can edit this page.' });
    }
    const updates = [];
    const params = [];
    for (const f of ['name', 'category', 'description', 'avatar_url', 'cover_url', 'phone', 'email', 'website', 'location']) {
      if (Object.prototype.hasOwnProperty.call(req.body, f)) {
        updates.push(`${f} = ?`);
        params.push(req.body[f] === '' ? null : req.body[f]);
      }
    }
    if (updates.length) {
      params.push(pageId);
      await pool.query(`UPDATE pages_table SET ${updates.join(', ')} WHERE id = ?`, params);
    }
    const [rows] = await pool.query('SELECT * FROM pages_table WHERE id = ? LIMIT 1', [pageId]);
    res.json({ page: rows[0] });
  } catch (err) {
    next(err);
  }
});

app.post('/api/pages/:id/follow', requireDb, authMiddleware, async (req, res, next) => {
  try {
    const pageId = Number(req.params.id);
    const meId = Number(req.user.sub);
    const [exists] = await pool.query('SELECT id FROM page_followers WHERE page_id = ? AND user_id = ? LIMIT 1', [
      pageId, meId,
    ]);
    if (exists.length) {
      await pool.query('DELETE FROM page_followers WHERE id = ?', [exists[0].id]);
      return res.json({ is_following: false });
    }
    await pool.query('INSERT INTO page_followers (page_id, user_id) VALUES (?, ?)', [pageId, meId]);
    res.json({ is_following: true });
  } catch (err) {
    next(err);
  }
});

// ---------------------------------------------------------------------------
// Adsenta — Free Ads (Boost Page Posts OR Create Standalone Ads; Reaches ALL Users Even in Freemode!)
// ---------------------------------------------------------------------------
app.get('/api/ads', requireDb, authMiddleware, async (req, res, next) => {
  try {
    await cleanupExpiredFreeAds();
    const pageId = req.query.page_id ? Number(req.query.page_id) : null;
    const onlyActive = req.query.active === '1';

    let sql = `
      SELECT a.*, pg.name AS page_name, pg.avatar_url AS page_avatar_url, pg.category AS page_category
      FROM ads a
      JOIN pages_table pg ON pg.id = a.page_id
    `;
    const where = ['(a.post_id IS NOT NULL OR a.expires_at IS NULL OR a.expires_at > NOW())'];
    const params = [];
    if (pageId) {
      where.push('a.page_id = ?');
      params.push(pageId);
    }
    if (onlyActive) {
      where.push('a.is_active = 1');
    }
    if (where.length) sql += ` WHERE ${where.join(' AND ')}`;
    sql += ' ORDER BY a.created_at DESC, a.id DESC LIMIT 60';

    const [rows] = await pool.query(sql, params);
    res.json({
      ads: rows.map((a) => ({
        ...a,
        id: Number(a.id),
        page_id: Number(a.page_id),
        owner_id: Number(a.owner_id),
        post_id: a.post_id ? Number(a.post_id) : null,
        is_active: Boolean(a.is_active),
        impressions: Number(a.impressions || 0),
        clicks: Number(a.clicks || 0),
        expires_at: a.post_id ? null : (a.expires_at || null),
      })),
    });
  } catch (err) {
    next(err);
  }
});

app.post('/api/ads', requireDb, authMiddleware, async (req, res, next) => {
  try {
    const pageId = Number(req.body.page_id);
    const postId = req.body.post_id ? Number(req.body.post_id) : null;
    let title = String(req.body.title || '').trim();
    let content = String(req.body.content || '').trim();
    let mediaUrl = req.body.media_url || null;
    let mediaType = req.body.media_type || null;
    const ctaLabel = String(req.body.cta_label || 'Learn More').trim().slice(0, 60);
    const ctaUrl = req.body.cta_url ? String(req.body.cta_url).trim() : null;

    if (!pageId) return res.status(400).json({ error: 'page_id is required to run an ad on Adsenta.' });
    const [pgRows] = await pool.query('SELECT id, name, owner_id FROM pages_table WHERE id = ? LIMIT 1', [pageId]);
    if (!pgRows.length || Number(pgRows[0].owner_id) !== Number(req.user.sub)) {
      return res.status(403).json({ error: 'Only the page owner can advertise this page.' });
    }

    // If boosting an existing post from a page, inherit its content & media (does NOT auto-delete after 3 days)
    if (postId) {
      const [pRows] = await pool.query('SELECT content, media_url, media_type FROM posts WHERE id = ? LIMIT 1', [postId]);
      if (pRows[0]) {
        if (!content) content = pRows[0].content || '';
        if (!mediaUrl) mediaUrl = pRows[0].media_url || null;
        if (!mediaType) mediaType = pRows[0].media_type || null;
      }
      if (!title) title = `${pgRows[0].name} • Sponsored Post`;
    }

    if (!title) return res.status(400).json({ error: 'Ad title/headline is required.' });

    const [result] = await pool.query(
      `INSERT INTO ads (page_id, owner_id, post_id, title, content, media_url, media_type, cta_label, cta_url, is_active, expires_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ${postId ? 'NULL' : 'DATE_ADD(NOW(), INTERVAL 3 DAY)'})`,
      [pageId, req.user.sub, postId, title, content || null, mediaUrl, mediaType, ctaLabel, ctaUrl]
    );

    const [created] = await pool.query(
      `SELECT a.*, pg.name AS page_name, pg.avatar_url AS page_avatar_url, pg.category AS page_category
       FROM ads a JOIN pages_table pg ON pg.id = a.page_id WHERE a.id = ?`,
      [result.insertId]
    );
    res.status(201).json({ ad: created[0] });
  } catch (err) {
    next(err);
  }
});

app.patch('/api/ads/:id', requireDb, authMiddleware, async (req, res, next) => {
  try {
    const adId = Number(req.params.id);
    const [existing] = await pool.query('SELECT owner_id FROM ads WHERE id = ? LIMIT 1', [adId]);
    if (!existing.length) return res.status(404).json({ error: 'Ad not found.' });
    if (Number(existing[0].owner_id) !== Number(req.user.sub)) {
      return res.status(403).json({ error: 'Not allowed.' });
    }
    const isActive = req.body.is_active ? 1 : 0;
    await pool.query('UPDATE ads SET is_active = ? WHERE id = ?', [isActive, adId]);
    res.json({ ok: true, id: adId, is_active: Boolean(isActive) });
  } catch (err) {
    next(err);
  }
});

app.delete('/api/ads/:id', requireDb, authMiddleware, async (req, res, next) => {
  try {
    const adId = Number(req.params.id);
    await pool.query('DELETE FROM ads WHERE id = ? AND owner_id = ?', [adId, Number(req.user.sub)]);
    res.json({ ok: true });
  } catch (err) {
    next(err);
  }
});

app.post('/api/ads/:id/impression', requireDb, authMiddleware, async (req, res, next) => {
  try {
    await pool.query('UPDATE ads SET impressions = impressions + 1 WHERE id = ?', [Number(req.params.id)]);
    res.json({ ok: true });
  } catch (err) {
    next(err);
  }
});

app.post('/api/ads/:id/click', requireDb, authMiddleware, async (req, res, next) => {
  try {
    await pool.query('UPDATE ads SET clicks = clicks + 1 WHERE id = ?', [Number(req.params.id)]);
    res.json({ ok: true });
  } catch (err) {
    next(err);
  }
});

// ---------------------------------------------------------------------------
// Marketplace (Requires Contact Details!)
// ---------------------------------------------------------------------------
app.get('/api/marketplace', requireDb, authMiddleware, async (req, res, next) => {
  try {
    const [rows] = await pool.query(
      `SELECT m.*, u.first_name, u.last_name, u.username, u.avatar_url AS seller_avatar_url, u.current_city AS seller_city
       FROM marketplace_items m
       JOIN users u ON u.id = m.seller_id
       ORDER BY m.created_at DESC LIMIT 100`
    );
    res.json({
      items: rows.map((m) => ({
        ...m,
        id: Number(m.id),
        seller_id: Number(m.seller_id),
        seller_name: `${m.first_name} ${m.last_name}`.trim(),
        seller_username: m.username || '',
      })),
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
    const contactPhone = String(req.body.contact_phone || '').trim();
    const contactEmail = String(req.body.contact_email || '').trim();
    const contactInfo = String(req.body.contact_info || '').trim();
    const location = String(req.body.location || '').trim() || null;
    const category = String(req.body.category || 'General').trim();
    const itemCondition = String(req.body.item_condition || 'Used').trim();

    if (!title) return res.status(400).json({ error: 'Product title is required.' });
    if (!contactPhone && !contactEmail && !contactInfo) {
      return res.status(400).json({
        error: 'Contact details are required (phone number, email, or preferred contact info).',
      });
    }

    const [result] = await pool.query(
      `INSERT INTO marketplace_items
        (seller_id, title, price_zar, description, image_url, contact_phone, contact_email, contact_info, location, category, item_condition)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      [
        req.user.sub,
        title,
        priceZar,
        description,
        imageUrl,
        contactPhone || null,
        contactEmail || null,
        contactInfo || null,
        location,
        category,
        itemCondition,
      ]
    );
    res.status(201).json({ id: Number(result.insertId) });
  } catch (err) {
    next(err);
  }
});

// ---------------------------------------------------------------------------
// Messages (Instant Socket.IO delivery + read receipts + voice/video/PDF + reply)
// ---------------------------------------------------------------------------
app.get('/api/messages/:peerId', requireDb, authMiddleware, async (req, res, next) => {
  try {
    const peerId = Number(req.params.peerId);
    const meId = Number(req.user.sub);

    const [rows] = await pool.query(
      `SELECT m.*,
              mi.title AS product_title, mi.price_zar AS product_price, mi.image_url AS product_image,
              rq.body AS reply_body, rq.media_type AS reply_media_type, rq.file_name AS reply_file_name,
              CONCAT(ru.first_name, ' ', ru.last_name) AS reply_sender_name
       FROM messages m
       LEFT JOIN marketplace_items mi ON mi.id = m.marketplace_item_id
       LEFT JOIN messages rq ON rq.id = m.reply_to_id
       LEFT JOIN users ru ON ru.id = rq.sender_id
       WHERE (m.sender_id = ? AND m.recipient_id = ?) OR (m.sender_id = ? AND m.recipient_id = ?)
       ORDER BY m.created_at ASC, m.id ASC LIMIT 300`,
      [meId, peerId, peerId, meId]
    );

    // Mark incoming messages as read
    const [upd] = await pool.query(
      'UPDATE messages SET is_read = 1, read_at = NOW() WHERE sender_id = ? AND recipient_id = ? AND is_read = 0',
      [peerId, meId]
    );
    if (upd.affectedRows > 0) {
      emitToUser(peerId, 'message:read', { by: meId });
    }

    res.json({
      messages: rows.map((m) => ({
        ...m,
        reply_sender_name: m.reply_sender_name ? String(m.reply_sender_name).trim() : '',
      })),
    });
  } catch (err) {
    next(err);
  }
});

app.post('/api/messages', requireDb, authMiddleware, async (req, res, next) => {
  try {
    const senderId = Number(req.user.sub);
    const recipientId = Number(req.body.recipient_id);
    const body = req.body.body ? String(req.body.body).trim() : null;
    const mediaUrl = req.body.media_url || null;
    const mediaType = req.body.media_type || null; // 'audio' | 'video' | 'image' | 'pdf'
    const fileName = req.body.file_name ? String(req.body.file_name).trim().slice(0, 250) : null;
    const fileSize = req.body.file_size !== undefined && req.body.file_size !== null ? Number(req.body.file_size) : null;
    const durationSec = req.body.duration_sec !== undefined && req.body.duration_sec !== null ? Number(req.body.duration_sec) : null;
    const marketplaceItemId = req.body.marketplace_item_id ? Number(req.body.marketplace_item_id) : null;
    const pageId = req.body.page_id ? Number(req.body.page_id) : null;
    const replyToId = req.body.reply_to_id ? Number(req.body.reply_to_id) : null;

    if (!recipientId || (!body && !mediaUrl)) {
      return res.status(400).json({ error: 'recipient_id and body or media_url are required.' });
    }

    const [result] = await pool.query(
      `INSERT INTO messages (sender_id, recipient_id, body, media_url, media_type, file_name, file_size, duration_sec, marketplace_item_id, page_id, reply_to_id)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      [
        senderId,
        recipientId,
        body,
        mediaUrl,
        mediaType,
        fileName,
        Number.isFinite(fileSize) ? fileSize : null,
        Number.isFinite(durationSec) ? durationSec : null,
        marketplaceItemId,
        pageId,
        replyToId,
      ]
    );

    const [rows] = await pool.query(
      `SELECT m.*,
              mi.title AS product_title, mi.price_zar AS product_price, mi.image_url AS product_image,
              rq.body AS reply_body, rq.media_type AS reply_media_type, rq.file_name AS reply_file_name,
              CONCAT(ru.first_name, ' ', ru.last_name) AS reply_sender_name
       FROM messages m
       LEFT JOIN marketplace_items mi ON mi.id = m.marketplace_item_id
       LEFT JOIN messages rq ON rq.id = m.reply_to_id
       LEFT JOIN users ru ON ru.id = rq.sender_id
       WHERE m.id = ?`,
      [result.insertId]
    );
    const msg = {
      ...rows[0],
      reply_sender_name: rows[0]?.reply_sender_name ? String(rows[0].reply_sender_name).trim() : '',
    };

    // Emit INSTANTLY to both recipient & sender!
    emitToUser(recipientId, 'message:new', msg);
    emitToUser(senderId, 'message:new', msg);

    res.status(201).json({ message: msg });
  } catch (err) {
    next(err);
  }
});

// Recent conversations summary for Inbox — ONLY users the user has messaged + group chats they belong to!
app.get('/api/conversations', requireDb, authMiddleware, async (req, res, next) => {
  try {
    const meId = Number(req.user.sub);
    const [rows] = await pool.query(
      `SELECT u.id, u.first_name, u.last_name, u.username, u.avatar_url, u.is_online, u.last_seen,
              m.body AS last_body, m.media_type AS last_media_type, m.file_name AS last_file_name,
              m.created_at AS last_at, m.sender_id AS last_sender_id,
              (SELECT COUNT(*) FROM messages um WHERE um.sender_id = u.id AND um.recipient_id = ? AND um.is_read = 0) AS unread_count
       FROM users u
       INNER JOIN messages m ON m.id = (
         SELECT id FROM messages
         WHERE (sender_id = ? AND recipient_id = u.id) OR (sender_id = u.id AND recipient_id = ?)
         ORDER BY created_at DESC, id DESC LIMIT 1
       )
       WHERE u.id <> ?
       ORDER BY m.created_at DESC, m.id DESC
       LIMIT 150`,
      [meId, meId, meId, meId]
    );

    const [groupRows] = await pool.query(
      `SELECT g.*,
              (SELECT COUNT(*) FROM group_members gm WHERE gm.group_id = g.id) AS members_count,
              gm_me.role AS my_role,
              lm.body AS last_body, lm.media_type AS last_media_type, lm.file_name AS last_file_name,
              lm.created_at AS last_at, lm.sender_id AS last_sender_id,
              CONCAT(lu.first_name, ' ', lu.last_name) AS last_sender_name
       FROM groups_table g
       INNER JOIN group_members gm_me ON gm_me.group_id = g.id AND gm_me.user_id = ?
       LEFT JOIN group_messages lm ON lm.id = (
         SELECT id FROM group_messages WHERE group_id = g.id ORDER BY created_at DESC, id DESC LIMIT 1
       )
       LEFT JOIN users lu ON lu.id = lm.sender_id
       ORDER BY COALESCE(lm.created_at, g.created_at) DESC, g.id DESC
       LIMIT 100`,
      [meId]
    );

    res.json({
      conversations: rows.map((r) => ({
        ...formatUserRow(r),
        last_body: r.last_body || '',
        last_media_type: r.last_media_type || null,
        last_file_name: r.last_file_name || null,
        last_at: r.last_at || null,
        last_sender_id: r.last_sender_id ? Number(r.last_sender_id) : null,
        unread_count: Number(r.unread_count || 0),
      })),
      group_chats: groupRows.map((g) => ({
        ...g,
        id: Number(g.id),
        owner_id: Number(g.owner_id),
        privacy: g.privacy === 'private' ? 'private' : 'public',
        members_count: Number(g.members_count || 0),
        is_member: true,
        my_role: g.my_role || 'member',
        last_body: g.last_body || '',
        last_media_type: g.last_media_type || null,
        last_file_name: g.last_file_name || null,
        last_at: g.last_at || null,
        last_sender_id: g.last_sender_id ? Number(g.last_sender_id) : null,
        last_sender_name: g.last_sender_name ? String(g.last_sender_name).trim() : '',
      })),
    });
  } catch (err) {
    next(err);
  }
});

// Search inside Chats (direct messages, group messages, users, and PUBLIC groups only — private groups hidden!)
app.get('/api/chats/search', requireDb, authMiddleware, async (req, res, next) => {
  try {
    const meId = Number(req.user.sub);
    const q = String(req.query.q || '').trim();
    if (!q) {
      return res.json({ users: [], messages: [], group_messages: [], public_groups: [] });
    }
    const clean = q.replace(/^@/, '');
    const like = `%${clean}%`;

    const [[users], [directMsgs], [groupMsgs], [pubGroups]] = await Promise.all([
      pool.query(
        `SELECT ${USER_PUBLIC_COLS} FROM users
         WHERE id <> ? AND (
           first_name LIKE ? OR last_name LIKE ? OR CONCAT(first_name, ' ', last_name) LIKE ? OR username LIKE ?
         )
         ORDER BY is_online DESC, id DESC LIMIT 25`,
        [meId, like, like, like, like]
      ),
      pool.query(
        `SELECT m.*, IF(m.sender_id = ?, m.recipient_id, m.sender_id) AS peer_id,
                u.first_name, u.last_name, u.username, u.avatar_url, u.is_online
         FROM messages m
         JOIN users u ON u.id = IF(m.sender_id = ?, m.recipient_id, m.sender_id)
         WHERE (m.sender_id = ? OR m.recipient_id = ?)
           AND (m.body LIKE ? OR m.file_name LIKE ?)
           AND (m.media_type IS NULL OR m.media_type <> 'call')
         ORDER BY m.created_at DESC LIMIT 30`,
        [meId, meId, meId, meId, like, like]
      ),
      pool.query(
        `SELECT gm.*, g.name AS group_name, g.privacy AS group_privacy,
                u.first_name, u.last_name, u.username, u.avatar_url
         FROM group_messages gm
         JOIN groups_table g ON g.id = gm.group_id
         JOIN group_members mem ON mem.group_id = g.id AND mem.user_id = ?
         JOIN users u ON u.id = gm.sender_id
         WHERE (gm.body LIKE ? OR gm.file_name LIKE ?)
         ORDER BY gm.created_at DESC LIMIT 30`,
        [meId, like, like]
      ),
      pool.query(
        `SELECT g.*,
                (SELECT COUNT(*) FROM group_members gm WHERE gm.group_id = g.id) AS members_count,
                (SELECT role FROM group_members gm WHERE gm.group_id = g.id AND gm.user_id = ? LIMIT 1) AS my_role
         FROM groups_table g
         WHERE (g.privacy IS NULL OR g.privacy <> 'private')
           AND (g.name LIKE ? OR g.description LIKE ?)
         ORDER BY g.id DESC LIMIT 25`,
        [meId, like, like]
      ),
    ]);

    res.json({
      users: users.map(formatUserRow),
      messages: directMsgs.map((m) => ({
        ...m,
        id: Number(m.id),
        peer_id: Number(m.peer_id),
        peer_name: `${m.first_name || ''} ${m.last_name || ''}`.trim(),
        peer_username: m.username || '',
        peer_avatar_url: m.avatar_url || '',
        peer_is_online: Boolean(m.is_online) || isUserOnline(m.peer_id),
      })),
      group_messages: groupMsgs.map((gm) => ({
        ...gm,
        id: Number(gm.id),
        group_id: Number(gm.group_id),
        sender_name: `${gm.first_name || ''} ${gm.last_name || ''}`.trim(),
      })),
      public_groups: pubGroups.map((g) => ({
        ...g,
        id: Number(g.id),
        owner_id: Number(g.owner_id),
        privacy: 'public',
        members_count: Number(g.members_count || 0),
        is_member: Boolean(g.my_role) || Number(g.owner_id) === meId,
      })),
    });
  } catch (err) {
    next(err);
  }
});

// All voice & video call history for Inbox
app.get('/api/calls', requireDb, authMiddleware, async (req, res, next) => {
  try {
    const meId = Number(req.user.sub);
    const [rows] = await pool.query(
      `SELECT cl.*,
              IF(cl.caller_id = ?, cl.callee_id, cl.caller_id) AS peer_id,
              u.first_name, u.last_name, u.username, u.avatar_url, u.is_online, u.last_seen
       FROM call_logs cl
       JOIN users u ON u.id = IF(cl.caller_id = ?, cl.callee_id, cl.caller_id)
       WHERE cl.caller_id = ? OR cl.callee_id = ?
       ORDER BY cl.started_at DESC, cl.id DESC
       LIMIT 150`,
      [meId, meId, meId, meId]
    );
    res.json({
      calls: rows.map((r) => ({
        id: Number(r.id),
        caller_id: Number(r.caller_id),
        callee_id: Number(r.callee_id),
        peer_id: Number(r.peer_id),
        peer: formatUserRow({
          id: r.peer_id,
          first_name: r.first_name,
          last_name: r.last_name,
          username: r.username,
          avatar_url: r.avatar_url,
          is_online: r.is_online,
          last_seen: r.last_seen,
        }),
        direction: Number(r.caller_id) === meId ? 'outgoing' : 'incoming',
        call_type: r.call_type === 'video' ? 'video' : 'audio',
        status: r.status || 'missed',
        duration_sec: Number(r.duration_sec || 0),
        started_at: r.started_at,
        answered_at: r.answered_at || null,
        ended_at: r.ended_at || null,
      })),
    });
  } catch (err) {
    next(err);
  }
});

// ---------------------------------------------------------------------------
// Notifications
// ---------------------------------------------------------------------------
app.get('/api/notifications', requireDb, authMiddleware, async (req, res, next) => {
  try {
    const [rows] = await pool.query(
      `SELECT n.*, u.first_name AS actor_first_name, u.last_name AS actor_last_name, u.avatar_url AS actor_avatar_url
       FROM notifications n
       LEFT JOIN users u ON u.id = n.actor_id
       WHERE n.user_id = ?
       ORDER BY n.created_at DESC, n.id DESC LIMIT 50`,
      [Number(req.user.sub)]
    );
    res.json({ notifications: rows });
  } catch (err) {
    next(err);
  }
});

app.post('/api/notifications/read-all', requireDb, authMiddleware, async (req, res, next) => {
  try {
    await pool.query('UPDATE notifications SET is_read = 1 WHERE user_id = ?', [Number(req.user.sub)]);
    res.json({ ok: true });
  } catch (err) {
    next(err);
  }
});

app.patch('/api/notifications/:id/read', requireDb, authMiddleware, async (req, res, next) => {
  try {
    await pool.query('UPDATE notifications SET is_read = 1 WHERE id = ? AND user_id = ?', [
      Number(req.params.id),
      Number(req.user.sub),
    ]);
    res.json({ ok: true });
  } catch (err) {
    next(err);
  }
});

// ---------------------------------------------------------------------------
// Global All-in-One Search (Users, Pages, Public Groups Only, Posts, Ads, Marketplace)
// ---------------------------------------------------------------------------
app.get('/api/search', requireDb, authMiddleware, async (req, res, next) => {
  try {
    await cleanupExpiredFreeAds();
    const q = String(req.query.q || '').trim();
    const meId = Number(req.user.sub);
    if (!q) {
      return res.json({ users: [], pages: [], groups: [], posts: [], ads: [], marketplace: [] });
    }
    const clean = q.replace(/^@/, '');
    const like = `%${clean}%`;

    const [
      [users],
      [pages],
      [groups],
      [rawPosts],
      [ads],
      [marketplace],
    ] = await Promise.all([
      pool.query(
        `SELECT ${USER_PUBLIC_COLS} FROM users
         WHERE first_name LIKE ? OR last_name LIKE ? OR CONCAT(first_name, ' ', last_name) LIKE ?
            OR username LIKE ? OR current_city LIKE ? OR university LIKE ? OR school_attended LIKE ?
         ORDER BY is_online DESC, id DESC LIMIT 30`,
        [like, like, like, like, like, like, like]
      ),
      pool.query(
        `SELECT p.*,
                (SELECT COUNT(*) FROM page_followers pf WHERE pf.page_id = p.id) AS followers_count,
                EXISTS(SELECT 1 FROM page_followers pf WHERE pf.page_id = p.id AND pf.user_id = ?) AS is_following
         FROM pages_table p
         WHERE p.name LIKE ? OR p.category LIKE ? OR p.description LIKE ?
         ORDER BY p.id DESC LIMIT 30`,
        [meId, like, like, like]
      ),
      // Private groups are NEVER returned by search!
      pool.query(
        `SELECT g.*,
                (SELECT COUNT(*) FROM group_members gm WHERE gm.group_id = g.id) AS members_count,
                (SELECT role FROM group_members gm WHERE gm.group_id = g.id AND gm.user_id = ? LIMIT 1) AS my_role
         FROM groups_table g
         WHERE (g.privacy IS NULL OR g.privacy <> 'private')
           AND (g.name LIKE ? OR g.description LIKE ?)
         ORDER BY g.id DESC LIMIT 30`,
        [meId, like, like]
      ),
      pool.query(
        `SELECT p.*, u.first_name, u.last_name, u.username, u.avatar_url,
                pg.name AS page_name, pg.avatar_url AS page_avatar_url,
                g.name AS group_name
         FROM posts p
         JOIN users u ON u.id = p.author_id
         LEFT JOIN pages_table pg ON pg.id = p.page_id
         LEFT JOIN groups_table g ON g.id = p.group_id
         WHERE (p.content LIKE ?
            OR CONCAT(u.first_name, ' ', u.last_name) LIKE ?
            OR u.username LIKE ?
            OR pg.name LIKE ?
            OR g.name LIKE ?)
           AND (g.id IS NULL OR g.privacy IS NULL OR g.privacy <> 'private')
           AND ${buildPostPrivacyClause('p', meId).sql}
         ORDER BY p.created_at DESC LIMIT 40`,
        [like, like, like, like, like, ...buildPostPrivacyClause('p', meId).params]
      ),
      pool.query(
        `SELECT a.*, pg.name AS page_name, pg.avatar_url AS page_avatar_url, pg.category AS page_category
         FROM ads a
         JOIN pages_table pg ON pg.id = a.page_id
         WHERE a.is_active = 1
           AND (a.post_id IS NOT NULL OR a.expires_at IS NULL OR a.expires_at > NOW())
           AND (a.title LIKE ? OR a.content LIKE ? OR pg.name LIKE ?)
         ORDER BY a.created_at DESC LIMIT 30`,
        [like, like, like]
      ),
      pool.query(
        `SELECT m.*, u.first_name, u.last_name, u.username
         FROM marketplace_items m
         JOIN users u ON u.id = m.seller_id
         WHERE m.title LIKE ? OR m.description LIKE ? OR m.category LIKE ? OR m.location LIKE ?
         ORDER BY m.created_at DESC LIMIT 20`,
        [like, like, like, like]
      ),
    ]);

    const posts = await hydratePosts(rawPosts, meId);

    res.json({
      query: q,
      users: users.map(formatUserRow),
      pages: pages.map((p) => ({
        ...p,
        id: Number(p.id),
        followers_count: Number(p.followers_count || 0),
        is_following: Boolean(p.is_following),
      })),
      groups: groups.map((g) => ({
        ...g,
        id: Number(g.id),
        members_count: Number(g.members_count || 0),
        is_member: Boolean(g.my_role),
      })),
      posts,
      ads: ads.map((a) => ({ ...a, id: Number(a.id), page_id: Number(a.page_id) })),
      marketplace: marketplace.map((m) => ({
        ...m,
        id: Number(m.id),
        seller_id: Number(m.seller_id),
        seller_name: `${m.first_name} ${m.last_name}`.trim(),
      })),
    });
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
// Bind HTTP + Socket.IO Server Immediately for Render Health Checks
// ---------------------------------------------------------------------------
server.listen(PORT, '0.0.0.0', () => {
  console.log(`[SERVER] Listening on 0.0.0.0:${PORT} (HTTP + Socket.IO)`);
  connectDatabaseWithRetry();
});