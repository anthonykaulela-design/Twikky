require('dotenv').config();
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const express = require('express');
const cors = require('cors');
const helmet = require('helmet');
const morgan = require('morgan');
const mysql = require('mysql2/promise');
const multer = require('multer');

const app = express();

// -------------------- CORS (Express 5 safe, trailing-slash normalized) --------------------
const allowedOrigins = (process.env.CLIENT_ORIGIN || '')
  .split(',')
  .map((s) => s.trim().replace(/\/+$/, ''))
  .filter(Boolean);

const corsOptions = {
  origin(origin, callback) {
    if (!origin) return callback(null, true);
    const normalized = origin.replace(/\/+$/, '');
    if (allowedOrigins.length === 0 || allowedOrigins.includes(normalized)) {
      return callback(null, true);
    }
    return callback(new Error(`Origin not allowed by CORS: ${origin}`));
  },
  credentials: true,
  methods: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'],
  allowedHeaders: ['Content-Type', 'Authorization', 'X-Act-As-Page'],
};

app.use(helmet({ crossOriginResourcePolicy: { policy: 'cross-origin' } }));
app.use(cors(corsOptions));
app.use(express.json({ limit: '15mb' }));
app.use(morgan('combined'));

// -------------------- UPLOADS (Raw images, videos, voice/video notes) --------------------
const uploadDir = path.join(__dirname, 'uploads');
fs.mkdirSync(uploadDir, { recursive: true });
app.use('/uploads', express.static(uploadDir, { maxAge: '7d' }));

const storage = multer.diskStorage({
  destination: (_req, _file, cb) => cb(null, uploadDir),
  filename: (_req, file, cb) => {
    const ext = path.extname(file.originalname || '').toLowerCase();
    cb(null, `${Date.now()}-${crypto.randomBytes(6).toString('hex')}${ext}`);
  },
});

const upload = multer({
  storage,
  limits: { fileSize: 150 * 1024 * 1024 },
  fileFilter: (_req, file, cb) => {
    if (
      file.mimetype.startsWith('image/') ||
      file.mimetype.startsWith('video/') ||
      file.mimetype.startsWith('audio/')
    ) {
      return cb(null, true);
    }
    return cb(new Error('Unsupported file type.'));
  },
});

// -------------------- TiDB / MySQL Pool --------------------
const pool = mysql.createPool({
  host: process.env.TIDB_HOST || process.env.DB_HOST || 'localhost',
  port: Number(process.env.TIDB_PORT || process.env.DB_PORT || 4000),
  user: process.env.TIDB_USER || process.env.DB_USER || 'root',
  password: process.env.TIDB_PASSWORD || process.env.DB_PASSWORD || '',
  database: process.env.TIDB_DATABASE || process.env.DB_NAME || 'twikky',
  waitForConnections: true,
  connectionLimit: 10,
  charset: 'utf8mb4',
  ssl:
    (process.env.TIDB_ENABLE_SSL || 'true').toLowerCase() === 'true'
      ? { minVersion: 'TLSv1.2' }
      : undefined,
});

// -------------------- Auth & Password Helpers --------------------
const JWT_SECRET = process.env.JWT_SECRET || 'change-me-in-render-env';

function hashPassword(plain) {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(plain, salt, 64).toString('hex');
  return `${salt}:${derived}`;
}

function verifyPassword(plain, stored) {
  const [salt, key] = String(stored || '').split(':');
  if (!salt || !key) return false;
  const derived = crypto.scryptSync(plain, salt, 64);
  const keyBuf = Buffer.from(key, 'hex');
  return derived.length === keyBuf.length && crypto.timingSafeEqual(derived, keyBuf);
}

function signToken(payload) {
  const header = Buffer.from(JSON.stringify({ alg: 'HS256', typ: 'JWT' })).toString('base64url');
  const body = Buffer.from(JSON.stringify({ ...payload, exp: Date.now() + 7 * 86400e3 })).toString('base64url');
  const sig = crypto.createHmac('sha256', JWT_SECRET).update(`${header}.${body}`).digest('base64url');
  return `${header}.${body}.${sig}`;
}

function verifyToken(token) {
  const parts = String(token || '').split('.');
  if (parts.length !== 3) return null;
  const [header, body, sig] = parts;
  const expected = crypto.createHmac('sha256', JWT_SECRET).update(`${header}.${body}`).digest('base64url');
  if (sig !== expected) return null;
  const payload = JSON.parse(Buffer.from(body, 'base64url').toString('utf8'));
  if (!payload.exp || payload.exp < Date.now()) return null;
  return payload;
}

async function authMiddleware(req, res, next) {
  try {
    const auth = req.headers.authorization || '';
    const token = auth.startsWith('Bearer ') ? auth.slice(7) : null;
    const decoded = verifyToken(token);
    if (!decoded) return res.status(401).json({ error: 'Unauthorized' });

    const [rows] = await pool.query(
      `SELECT id, first_name, last_name, email, role, is_active, avatar_url, cover_url,
              allow_tagged_on_profile, allow_non_friend_mentions
       FROM users WHERE id = ?`,
      [decoded.sub]
    );
    const user = rows[0];
    if (!user || !user.is_active) return res.status(403).json({ error: 'Account deactivated.' });
    req.user = user;
    req.actAsPageId = req.headers['x-act-as-page'] ? Number(req.headers['x-act-as-page']) : null;
    next();
  } catch (err) {
    next(err);
  }
}

function adminOnly(req, res, next) {
  if (req.user?.role !== 'admin') return res.status(403).json({ error: 'Admin access required.' });
  next();
}

// -------------------- Database Bootstrap, Migrations & Seeded Admin --------------------
async function ensureColumn(table, column, definition) {
  const [rows] = await pool.query(
    `SELECT 1 FROM INFORMATION_SCHEMA.COLUMNS
     WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ? AND COLUMN_NAME = ?`,
    [table, column]
  );
  if (!rows.length) {
    await pool.query(`ALTER TABLE \`${table}\` ADD COLUMN \`${column}\` ${definition}`);
  }
}

async function initDatabase() {
  const statements = [
    `CREATE TABLE IF NOT EXISTS users (
      id BIGINT AUTO_INCREMENT PRIMARY KEY,
      first_name VARCHAR(80) NOT NULL,
      last_name VARCHAR(80) NOT NULL,
      email VARCHAR(190) NOT NULL UNIQUE,
      password_hash VARCHAR(255) NOT NULL,
      role ENUM('user','admin') NOT NULL DEFAULT 'user',
      is_active TINYINT(1) NOT NULL DEFAULT 1,
      avatar_url VARCHAR(500) NULL,
      cover_url VARCHAR(500) NULL,
      allow_tagged_on_profile TINYINT(1) NOT NULL DEFAULT 1,
      allow_non_friend_mentions TINYINT(1) NOT NULL DEFAULT 1,
      created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    )`,
    `CREATE TABLE IF NOT EXISTS system_config (
      config_key VARCHAR(100) PRIMARY KEY,
      config_value TEXT NOT NULL,
      updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
    )`,
    `CREATE TABLE IF NOT EXISTS friendships (
      user_id BIGINT NOT NULL,
      friend_id BIGINT NOT NULL,
      status ENUM('pending','accepted') NOT NULL DEFAULT 'accepted',
      created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
      PRIMARY KEY (user_id, friend_id)
    )`,
    `CREATE TABLE IF NOT EXISTS pages (
      id BIGINT AUTO_INCREMENT PRIMARY KEY,
      owner_id BIGINT NOT NULL,
      name VARCHAR(140) NOT NULL,
      category VARCHAR(80) NOT NULL DEFAULT 'Community',
      description TEXT NULL,
      avatar_url VARCHAR(500) NULL,
      cover_url VARCHAR(500) NULL,
      created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    )`,
    `CREATE TABLE IF NOT EXISTS page_followers (
      page_id BIGINT NOT NULL,
      user_id BIGINT NOT NULL,
      created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
      PRIMARY KEY (page_id, user_id)
    )`,
    `CREATE TABLE IF NOT EXISTS \`groups\` (
      id BIGINT AUTO_INCREMENT PRIMARY KEY,
      creator_id BIGINT NOT NULL,
      name VARCHAR(140) NOT NULL,
      description TEXT NULL,
      cover_url VARCHAR(500) NULL,
      privacy ENUM('public','private') NOT NULL DEFAULT 'public',
      created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    )`,
    `CREATE TABLE IF NOT EXISTS group_members (
      group_id BIGINT NOT NULL,
      user_id BIGINT NOT NULL,
      role ENUM('admin','moderator','member') NOT NULL DEFAULT 'member',
      status ENUM('invited','pending','approved') NOT NULL DEFAULT 'approved',
      invited_by BIGINT NULL,
      joined_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
      PRIMARY KEY (group_id, user_id)
    )`,
    `CREATE TABLE IF NOT EXISTS posts (
      id BIGINT AUTO_INCREMENT PRIMARY KEY,
      author_id BIGINT NOT NULL,
      page_id BIGINT NULL,
      group_id BIGINT NULL,
      shared_post_id BIGINT NULL,
      content TEXT NOT NULL,
      media_url VARCHAR(500) NULL,
      media_type ENUM('image','video','audio') NULL,
      privacy ENUM('public','friends','only_me') NOT NULL DEFAULT 'friends',
      created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    )`,
    `CREATE TABLE IF NOT EXISTS post_tags (
      post_id BIGINT NOT NULL,
      target_user_id BIGINT NOT NULL,
      tag_type ENUM('tag','mention') NOT NULL DEFAULT 'tag',
      created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
      PRIMARY KEY (post_id, target_user_id, tag_type)
    )`,
    `CREATE TABLE IF NOT EXISTS reactions (
      post_id BIGINT NOT NULL,
      user_id BIGINT NOT NULL,
      type ENUM('like','love','haha','wow','sad','angry') NOT NULL DEFAULT 'like',
      PRIMARY KEY (post_id, user_id)
    )`,
    `CREATE TABLE IF NOT EXISTS comments (
      id BIGINT AUTO_INCREMENT PRIMARY KEY,
      post_id BIGINT NOT NULL,
      user_id BIGINT NOT NULL,
      content TEXT NOT NULL,
      created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    )`,
    `CREATE TABLE IF NOT EXISTS stories (
      id BIGINT AUTO_INCREMENT PRIMARY KEY,
      user_id BIGINT NOT NULL,
      media_url VARCHAR(500) NOT NULL,
      media_type ENUM('image','video') NOT NULL DEFAULT 'image',
      caption VARCHAR(255) NULL,
      expires_at DATETIME NOT NULL,
      created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    )`,
    `CREATE TABLE IF NOT EXISTS story_views (
      story_id BIGINT NOT NULL,
      viewer_id BIGINT NOT NULL,
      viewed_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
      PRIMARY KEY (story_id, viewer_id)
    )`,
    `CREATE TABLE IF NOT EXISTS conversations (
      id BIGINT AUTO_INCREMENT PRIMARY KEY,
      title VARCHAR(140) NULL,
      is_group TINYINT(1) NOT NULL DEFAULT 0,
      e2ee_enabled TINYINT(1) NOT NULL DEFAULT 1,
      created_by BIGINT NOT NULL,
      created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    )`,
    `CREATE TABLE IF NOT EXISTS conversation_members (
      conversation_id BIGINT NOT NULL,
      user_id BIGINT NOT NULL,
      public_key TEXT NULL,
      typing_at DATETIME NULL,
      joined_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
      PRIMARY KEY (conversation_id, user_id)
    )`,
    `CREATE TABLE IF NOT EXISTS messages (
      id BIGINT AUTO_INCREMENT PRIMARY KEY,
      conversation_id BIGINT NOT NULL,
      sender_id BIGINT NOT NULL,
      body TEXT NOT NULL,
      media_url VARCHAR(500) NULL,
      media_type ENUM('text','image','video','audio','voice_note','video_note') NOT NULL DEFAULT 'text',
      is_e2ee TINYINT(1) NOT NULL DEFAULT 1,
      envelope_json TEXT NULL,
      created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    )`,
    `CREATE TABLE IF NOT EXISTS call_signals (
      id BIGINT AUTO_INCREMENT PRIMARY KEY,
      conversation_id BIGINT NOT NULL,
      sender_id BIGINT NOT NULL,
      call_type ENUM('voice','video') NOT NULL,
      signal_type ENUM('offer','answer','ice','hangup') NOT NULL,
      payload_json TEXT NOT NULL,
      created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    )`,
    `CREATE TABLE IF NOT EXISTS reports (
      id BIGINT AUTO_INCREMENT PRIMARY KEY,
      reporter_id BIGINT NOT NULL,
      target_type ENUM('post','user','group_post') NOT NULL,
      target_id BIGINT NOT NULL,
      group_id BIGINT NULL,
      reason VARCHAR(255) NOT NULL,
      status ENUM('open','resolved','dismissed') NOT NULL DEFAULT 'open',
      admin_note TEXT NULL,
      created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    )`,
  ];

  for (const sql of statements) {
    await pool.query(sql);
  }

  // Idempotent migrations for legacy tables
  await ensureColumn('users', 'role', "ENUM('user','admin') NOT NULL DEFAULT 'user'");
  await ensureColumn('users', 'is_active', 'TINYINT(1) NOT NULL DEFAULT 1');
  await ensureColumn('users', 'avatar_url', 'VARCHAR(500) NULL');
  await ensureColumn('users', 'cover_url', 'VARCHAR(500) NULL');
  await ensureColumn('users', 'allow_tagged_on_profile', 'TINYINT(1) NOT NULL DEFAULT 1');
  await ensureColumn('users', 'allow_non_friend_mentions', 'TINYINT(1) NOT NULL DEFAULT 1');

  await ensureColumn('posts', 'page_id', 'BIGINT NULL');
  await ensureColumn('posts', 'group_id', 'BIGINT NULL');
  await ensureColumn('posts', 'shared_post_id', 'BIGINT NULL');
  await ensureColumn('posts', 'media_type', "ENUM('image','video','audio') NULL");

  await ensureColumn('group_members', 'status', "ENUM('invited','pending','approved') NOT NULL DEFAULT 'approved'");
  await ensureColumn('group_members', 'invited_by', 'BIGINT NULL');

  await ensureColumn('conversations', 'e2ee_enabled', 'TINYINT(1) NOT NULL DEFAULT 1');
  await ensureColumn('conversation_members', 'public_key', 'TEXT NULL');
  await ensureColumn('conversation_members', 'typing_at', 'DATETIME NULL');
  await ensureColumn('messages', 'is_e2ee', 'TINYINT(1) NOT NULL DEFAULT 1');
  await ensureColumn('messages', 'envelope_json', 'TEXT NULL');

  // Seed requested site admin (email: Admin, password: Admin)
  const [adminRows] = await pool.query('SELECT id FROM users WHERE email = ?', ['Admin']);
  if (!adminRows.length) {
    await pool.query(
      `INSERT INTO users (first_name, last_name, email, password_hash, role, is_active)
       VALUES ('Site', 'Admin', 'Admin', ?, 'admin', 1)`,
      [hashPassword('Admin')]
    );
  }

  await pool.query(
    `INSERT IGNORE INTO system_config (config_key, config_value) VALUES
     ('platform_name', 'Twikky'),
     ('maintenance_mode', 'false'),
     ('recruit_reward_usd', '0.50'),
     ('story_ttl_hours', '24')`
  );
}

// -------------------- Health --------------------
app.get('/health', (_req, res) => res.json({ status: 'ok', service: 'twikky-backend' }));

// -------------------- Auth & Password --------------------
app.post('/api/auth/register', async (req, res, next) => {
  try {
    const { firstName, lastName, email, password } = req.body;
    if (!firstName || !lastName || !email || !password || password.length < 8) {
      return res.status(400).json({ error: 'Valid name, email, and 8+ char password required.' });
    }
    const [existing] = await pool.query('SELECT id FROM users WHERE email = ?', [email.trim()]);
    if (existing.length) return res.status(409).json({ error: 'Email already registered.' });

    const [result] = await pool.query(
      `INSERT INTO users (first_name, last_name, email, password_hash, role)
       VALUES (?, ?, ?, ?, 'user')`,
      [firstName.trim(), lastName.trim(), email.trim(), hashPassword(password)]
    );
    const token = signToken({ sub: result.insertId, role: 'user' });
    res.status(201).json({ token });
  } catch (err) {
    next(err);
  }
});

app.post('/api/auth/login', async (req, res, next) => {
  try {
    const { email, password } = req.body;
    const [rows] = await pool.query('SELECT * FROM users WHERE email = ?', [String(email || '').trim()]);
    const user = rows[0];
    if (!user || !verifyPassword(password || '', user.password_hash)) {
      return res.status(401).json({ error: 'Invalid credentials.' });
    }
    if (!user.is_active) return res.status(403).json({ error: 'Account deactivated.' });
    const token = signToken({ sub: user.id, role: user.role });
    res.json({ token, role: user.role });
  } catch (err) {
    next(err);
  }
});

app.get('/api/auth/me', authMiddleware, async (req, res) => {
  const [pages] = await pool.query('SELECT * FROM pages WHERE owner_id = ?', [req.user.id]);
  res.json({ ...req.user, owned_pages: pages, active_page_id: req.actAsPageId });
});

app.patch('/api/auth/password', authMiddleware, async (req, res, next) => {
  try {
    const { currentPassword, newPassword } = req.body;
    if (!newPassword || newPassword.length < 8) {
      return res.status(400).json({ error: 'New password must be at least 8 characters.' });
    }
    const [rows] = await pool.query('SELECT password_hash FROM users WHERE id = ?', [req.user.id]);
    if (!verifyPassword(currentPassword || '', rows[0]?.password_hash)) {
      return res.status(400).json({ error: 'Current password is incorrect.' });
    }
    await pool.query('UPDATE users SET password_hash = ? WHERE id = ?', [hashPassword(newPassword), req.user.id]);
    res.json({ ok: true });
  } catch (err) {
    next(err);
  }
});

app.patch('/api/auth/profile-media', authMiddleware, async (req, res, next) => {
  try {
    const { avatarUrl, coverUrl, allowTaggedOnProfile, allowNonFriendMentions } = req.body;
    const updates = [];
    const params = [];
    if (avatarUrl !== undefined) { updates.push('avatar_url = ?'); params.push(avatarUrl); }
    if (coverUrl !== undefined) { updates.push('cover_url = ?'); params.push(coverUrl); }
    if (allowTaggedOnProfile !== undefined) { updates.push('allow_tagged_on_profile = ?'); params.push(allowTaggedOnProfile ? 1 : 0); }
    if (allowNonFriendMentions !== undefined) { updates.push('allow_non_friend_mentions = ?'); params.push(allowNonFriendMentions ? 1 : 0); }
    if (!updates.length) return res.status(400).json({ error: 'No fields to update.' });
    params.push(req.user.id);
    await pool.query(`UPDATE users SET ${updates.join(', ')} WHERE id = ?`, params);
    res.json({ ok: true });
  } catch (err) {
    next(err);
  }
});

// -------------------- Upload --------------------
app.post('/api/upload', authMiddleware, upload.single('file'), (req, res) => {
  if (!req.file) return res.status(400).json({ error: 'No file uploaded.' });
  const mediaType = req.file.mimetype.startsWith('video/')
    ? 'video'
    : req.file.mimetype.startsWith('audio/')
      ? 'audio'
      : 'image';
  res.status(201).json({ url: `/uploads/${req.file.filename}`, mediaType });
});

// -------------------- Pages (Create, Follow, Switch, Post) --------------------
app.get('/api/pages', authMiddleware, async (req, res, next) => {
  try {
    const [rows] = await pool.query(
      `SELECT p.*,
              COUNT(pf.user_id) AS follower_count,
              MAX(CASE WHEN pf.user_id = ? THEN 1 ELSE 0 END) AS is_following
       FROM pages p
       LEFT JOIN page_followers pf ON pf.page_id = p.id
       GROUP BY p.id ORDER BY p.created_at DESC`,
      [req.user.id]
    );
    res.json(rows);
  } catch (err) { next(err); }
});

app.post('/api/pages', authMiddleware, async (req, res, next) => {
  try {
    const { name, category = 'Community', description = '', avatarUrl = null, coverUrl = null } = req.body;
    if (!name?.trim()) return res.status(400).json({ error: 'Page name is required.' });
    const [result] = await pool.query(
      'INSERT INTO pages (owner_id, name, category, description, avatar_url, cover_url) VALUES (?, ?, ?, ?, ?, ?)',
      [req.user.id, name.trim(), category.trim(), description.trim(), avatarUrl, coverUrl]
    );
    await pool.query('INSERT IGNORE INTO page_followers (page_id, user_id) VALUES (?, ?)', [result.insertId, req.user.id]);
    res.status(201).json({ id: result.insertId, name: name.trim() });
  } catch (err) { next(err); }
});

app.post('/api/pages/:id/follow', authMiddleware, async (req, res, next) => {
  try {
    const pageId = Number(req.params.id);
    const [existing] = await pool.query('SELECT 1 FROM page_followers WHERE page_id = ? AND user_id = ?', [pageId, req.user.id]);
    if (existing.length) {
      await pool.query('DELETE FROM page_followers WHERE page_id = ? AND user_id = ?', [pageId, req.user.id]);
      return res.json({ following: false });
    }
    await pool.query('INSERT INTO page_followers (page_id, user_id) VALUES (?, ?)', [pageId, req.user.id]);
    res.json({ following: true });
  } catch (err) { next(err); }
});

// -------------------- Groups (Create, Invite, Join, Approve, Roles, Moderation) --------------------
app.get('/api/groups', authMiddleware, async (req, res, next) => {
  try {
    const [rows] = await pool.query(
      `SELECT g.*,
              SUM(CASE WHEN gm.status = 'approved' THEN 1 ELSE 0 END) AS member_count,
              MAX(CASE WHEN gm.user_id = ? THEN gm.status ELSE NULL END) AS my_status,
              MAX(CASE WHEN gm.user_id = ? THEN gm.role ELSE NULL END) AS my_role
       FROM \`groups\` g
       LEFT JOIN group_members gm ON gm.group_id = g.id
       GROUP BY g.id ORDER BY g.created_at DESC`,
      [req.user.id, req.user.id]
    );
    res.json(rows);
  } catch (err) { next(err); }
});

app.post('/api/groups', authMiddleware, async (req, res, next) => {
  try {
    const { name, description = '', coverUrl = null, privacy = 'public' } = req.body;
    if (!name?.trim()) return res.status(400).json({ error: 'Group name is required.' });
    const [result] = await pool.query(
      'INSERT INTO `groups` (creator_id, name, description, cover_url, privacy) VALUES (?, ?, ?, ?, ?)',
      [req.user.id, name.trim(), description.trim(), coverUrl, privacy === 'private' ? 'private' : 'public']
    );
    await pool.query(
      "INSERT INTO group_members (group_id, user_id, role, status) VALUES (?, ?, 'admin', 'approved')",
      [result.insertId, req.user.id]
    );
    res.status(201).json({ id: result.insertId, name: name.trim() });
  } catch (err) { next(err); }
});

app.post('/api/groups/:id/invite', authMiddleware, async (req, res, next) => {
  try {
    const groupId = Number(req.params.id);
    const targetUserId = Number(req.body.userId);
    await pool.query(
      `INSERT INTO group_members (group_id, user_id, role, status, invited_by)
       VALUES (?, ?, 'member', 'invited', ?)
       ON DUPLICATE KEY UPDATE status = IF(status = 'approved', 'approved', 'invited'), invited_by = VALUES(invited_by)`,
      [groupId, targetUserId, req.user.id]
    );
    res.json({ ok: true, status: 'invited' });
  } catch (err) { next(err); }
});

app.post('/api/groups/:id/request-join', authMiddleware, async (req, res, next) => {
  try {
    const groupId = Number(req.params.id);
    const [existing] = await pool.query('SELECT status FROM group_members WHERE group_id = ? AND user_id = ?', [groupId, req.user.id]);
    const nextStatus = existing[0]?.status === 'approved' ? 'approved' : 'pending';
    await pool.query(
      `INSERT INTO group_members (group_id, user_id, role, status)
       VALUES (?, ?, 'member', ?)
       ON DUPLICATE KEY UPDATE status = VALUES(status)`,
      [groupId, req.user.id, nextStatus]
    );
    res.json({ status: nextStatus });
  } catch (err) { next(err); }
});

app.get('/api/groups/:id/members', authMiddleware, async (req, res, next) => {
  try {
    const groupId = Number(req.params.id);
    const [rows] = await pool.query(
      `SELECT gm.user_id, gm.role, gm.status, u.first_name, u.last_name, u.avatar_url
       FROM group_members gm JOIN users u ON u.id = gm.user_id
       WHERE gm.group_id = ?`,
      [groupId]
    );
    res.json(rows);
  } catch (err) { next(err); }
});

app.post('/api/groups/:id/members/:userId/decision', authMiddleware, async (req, res, next) => {
  try {
    const groupId = Number(req.params.id);
    const targetUserId = Number(req.params.userId);
    const { action, role } = req.body;

    const [actorRows] = await pool.query(
      "SELECT role FROM group_members WHERE group_id = ? AND user_id = ? AND status = 'approved'",
      [groupId, req.user.id]
    );
    const actorRole = req.user.role === 'admin' ? 'admin' : actorRows[0]?.role;
    if (!['admin', 'moderator'].includes(actorRole)) return res.status(403).json({ error: 'Moderator or admin required.' });

    if (action === 'approve') {
      await pool.query("UPDATE group_members SET status = 'approved' WHERE group_id = ? AND user_id = ?", [groupId, targetUserId]);
    } else if (action === 'remove') {
      await pool.query('DELETE FROM group_members WHERE group_id = ? AND user_id = ?', [groupId, targetUserId]);
    } else if (action === 'set_role' && actorRole === 'admin' && ['admin', 'moderator', 'member'].includes(role)) {
      await pool.query('UPDATE group_members SET role = ? WHERE group_id = ? AND user_id = ?', [role, groupId, targetUserId]);
    }
    res.json({ ok: true });
  } catch (err) { next(err); }
});

// -------------------- Posts, Tags, Mentions, Shares & Reactions --------------------
app.post('/api/posts', authMiddleware, async (req, res, next) => {
  try {
    const { content = '', mediaUrl = null, mediaType = null, privacy = 'friends', groupId = null, sharedPostId = null, taggedUserIds = [], mentionedUserIds = [] } = req.body;
    let pageId = null;
    if (req.actAsPageId) {
      const [pRows] = await pool.query('SELECT id FROM pages WHERE id = ? AND owner_id = ?', [req.actAsPageId, req.user.id]);
      if (pRows.length) pageId = pRows[0].id;
    }

    const [result] = await pool.query(
      `INSERT INTO posts (author_id, page_id, group_id, shared_post_id, content, media_url, media_type, privacy)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
      [req.user.id, pageId, groupId, sharedPostId, content, mediaUrl, mediaType, privacy]
    );
    const postId = result.insertId;

    for (const uid of taggedUserIds) {
      const [fr] = await pool.query(
        "SELECT 1 FROM friendships WHERE ((user_id = ? AND friend_id = ?) OR (user_id = ? AND friend_id = ?)) AND status = 'accepted'",
        [req.user.id, uid, uid, req.user.id]
      );
      if (fr.length) {
        await pool.query("INSERT IGNORE INTO post_tags (post_id, target_user_id, tag_type) VALUES (?, ?, 'tag')", [postId, uid]);
      }
    }

    for (const uid of mentionedUserIds) {
      const [uRows] = await pool.query('SELECT allow_non_friend_mentions FROM users WHERE id = ?', [uid]);
      if (uRows[0]?.allow_non_friend_mentions) {
        await pool.query("INSERT IGNORE INTO post_tags (post_id, target_user_id, tag_type) VALUES (?, ?, 'mention')", [postId, uid]);
      }
    }

    res.status(201).json({ id: postId });
  } catch (err) { next(err); }
});

app.get('/api/posts/feed', authMiddleware, async (req, res, next) => {
  try {
    const [rows] = await pool.query(
      `SELECT p.*,
              COALESCE(pg.name, u.first_name) AS first_name,
              COALESCE('', u.last_name) AS last_name,
              COALESCE(pg.avatar_url, u.avatar_url) AS avatar_url,
              (SELECT COUNT(*) FROM reactions r WHERE r.post_id = p.id) AS reaction_count,
              (SELECT type FROM reactions r WHERE r.post_id = p.id AND r.user_id = ?) AS my_reaction,
              (SELECT COUNT(*) FROM comments c WHERE c.post_id = p.id) AS comment_count
       FROM posts p
       JOIN users u ON u.id = p.author_id
       LEFT JOIN pages pg ON pg.id = p.page_id
       ORDER BY p.created_at DESC LIMIT 100`,
      [req.user.id]
    );
    res.json(rows);
  } catch (err) { next(err); }
});

app.get('/api/users/:id/timeline', authMiddleware, async (req, res, next) => {
  try {
    const targetId = Number(req.params.id);
    const [targetRows] = await pool.query('SELECT allow_tagged_on_profile FROM users WHERE id = ?', [targetId]);
    const allowTagged = targetRows[0]?.allow_tagged_on_profile ? 1 : 0;

    const [rows] = await pool.query(
      `SELECT DISTINCT p.*, u.first_name, u.last_name, u.avatar_url
       FROM posts p
       JOIN users u ON u.id = p.author_id
       LEFT JOIN post_tags pt ON pt.post_id = p.id AND pt.target_user_id = ?
       WHERE p.group_id IS NULL AND (
         p.author_id = ?
         OR (pt.tag_type = 'mention')
         OR (? = 1 AND pt.tag_type = 'tag')
       )
       ORDER BY p.created_at DESC`,
      [targetId, targetId, allowTagged]
    );
    res.json(rows);
  } catch (err) { next(err); }
});

app.delete('/api/posts/:id', authMiddleware, async (req, res, next) => {
  try {
    const postId = Number(req.params.id);
    const [rows] = await pool.query('SELECT author_id, group_id FROM posts WHERE id = ?', [postId]);
    const post = rows[0];
    if (!post) return res.status(404).json({ error: 'Not found.' });

    let canDelete = req.user.role === 'admin' || post.author_id === req.user.id;
    if (!canDelete && post.group_id) {
      const [gm] = await pool.query(
        "SELECT role FROM group_members WHERE group_id = ? AND user_id = ? AND status = 'approved'",
        [post.group_id, req.user.id]
      );
      canDelete = ['admin', 'moderator'].includes(gm[0]?.role);
    }
    if (!canDelete) return res.status(403).json({ error: 'Forbidden.' });
    await pool.query('DELETE FROM posts WHERE id = ?', [postId]);
    res.json({ ok: true });
  } catch (err) { next(err); }
});

app.post('/api/reactions/:postId', authMiddleware, async (req, res, next) => {
  try {
    const postId = Number(req.params.postId);
    const { type } = req.body;
    if (!type) {
      await pool.query('DELETE FROM reactions WHERE post_id = ? AND user_id = ?', [postId, req.user.id]);
      return res.json({ reaction: null });
    }
    await pool.query(
      'INSERT INTO reactions (post_id, user_id, type) VALUES (?, ?, ?) ON DUPLICATE KEY UPDATE type = VALUES(type)',
      [postId, req.user.id, type]
    );
    res.json({ reaction: type });
  } catch (err) { next(err); }
});

app.get('/api/posts/:postId/comments', authMiddleware, async (req, res, next) => {
  try {
    const [rows] = await pool.query(
      `SELECT c.*, u.first_name, u.last_name FROM comments c JOIN users u ON u.id = c.user_id WHERE c.post_id = ? ORDER BY c.created_at ASC`,
      [Number(req.params.postId)]
    );
    res.json(rows);
  } catch (err) { next(err); }
});

app.post('/api/posts/:postId/comments', authMiddleware, async (req, res, next) => {
  try {
    const { content } = req.body;
    if (!content?.trim()) return res.status(400).json({ error: 'Comment required.' });
    await pool.query('INSERT INTO comments (post_id, user_id, content) VALUES (?, ?, ?)', [Number(req.params.postId), req.user.id, content.trim()]);
    res.status(201).json({ ok: true });
  } catch (err) { next(err); }
});

// -------------------- Stories (24h TTL + Author-Only Viewers) --------------------
app.get('/api/stories', authMiddleware, async (req, res, next) => {
  try {
    const [rows] = await pool.query(
      `SELECT s.*, u.first_name, u.last_name, u.avatar_url
       FROM stories s JOIN users u ON u.id = s.user_id
       WHERE s.expires_at > NOW() ORDER BY s.created_at DESC`
    );
    res.json(rows);
  } catch (err) { next(err); }
});

app.post('/api/stories', authMiddleware, async (req, res, next) => {
  try {
    const { mediaUrl, mediaType = 'image', caption = '' } = req.body;
    if (!mediaUrl) return res.status(400).json({ error: 'mediaUrl required.' });
    const [result] = await pool.query(
      `INSERT INTO stories (user_id, media_url, media_type, caption, expires_at)
       VALUES (?, ?, ?, ?, DATE_ADD(NOW(), INTERVAL 24 HOUR))`,
      [req.user.id, mediaUrl, mediaType === 'video' ? 'video' : 'image', caption]
    );
    res.status(201).json({ id: result.insertId });
  } catch (err) { next(err); }
});

app.post('/api/stories/:id/view', authMiddleware, async (req, res, next) => {
  try {
    await pool.query('INSERT IGNORE INTO story_views (story_id, viewer_id) VALUES (?, ?)', [Number(req.params.id), req.user.id]);
    res.json({ ok: true });
  } catch (err) { next(err); }
});

app.get('/api/stories/:id/viewers', authMiddleware, async (req, res, next) => {
  try {
    const storyId = Number(req.params.id);
    const [sRows] = await pool.query('SELECT user_id FROM stories WHERE id = ?', [storyId]);
    if (!sRows.length) return res.status(404).json({ error: 'Story not found.' });
    if (sRows[0].user_id !== req.user.id) return res.status(403).json({ error: 'Only the story author can view viewers.' });

    const [viewers] = await pool.query(
      `SELECT u.id, u.first_name, u.last_name, u.avatar_url, sv.viewed_at
       FROM story_views sv JOIN users u ON u.id = sv.viewer_id WHERE sv.story_id = ? ORDER BY sv.viewed_at DESC`,
      [storyId]
    );
    res.json(viewers);
  } catch (err) { next(err); }
});

// -------------------- Conversations (Group Chats, Search, E2EE, Typing, Voice/Video Notes & Calls) --------------------
app.post('/api/conversations', authMiddleware, async (req, res, next) => {
  try {
    const { title = null, memberIds = [], isGroup = false, e2eeEnabled = true } = req.body;
    const [result] = await pool.query(
      'INSERT INTO conversations (title, is_group, e2ee_enabled, created_by) VALUES (?, ?, ?, ?)',
      [title, isGroup ? 1 : 0, e2eeEnabled ? 1 : 0, req.user.id]
    );
    const cid = result.insertId;
    const unique = Array.from(new Set([req.user.id, ...memberIds.map(Number)]));
    for (const uid of unique) {
      await pool.query('INSERT IGNORE INTO conversation_members (conversation_id, user_id) VALUES (?, ?)', [cid, uid]);
    }
    res.status(201).json({ id: cid });
  } catch (err) { next(err); }
});

app.get('/api/conversations', authMiddleware, async (req, res, next) => {
  try {
    const q = `%${String(req.query.q || '').trim()}%`;
    const [rows] = await pool.query(
      `SELECT DISTINCT c.*
       FROM conversations c
       JOIN conversation_members cm ON cm.conversation_id = c.id
       LEFT JOIN messages m ON m.conversation_id = c.id
       WHERE cm.user_id = ? AND (? = '%%' OR COALESCE(c.title,'') LIKE ? OR COALESCE(m.body,'') LIKE ?)
       ORDER BY c.created_at DESC`,
      [req.user.id, q, q, q]
    );
    res.json(rows);
  } catch (err) { next(err); }
});

app.post('/api/conversations/:id/typing', authMiddleware, async (req, res, next) => {
  try {
    await pool.query(
      'UPDATE conversation_members SET typing_at = NOW() WHERE conversation_id = ? AND user_id = ?',
      [Number(req.params.id), req.user.id]
    );
    res.json({ ok: true });
  } catch (err) { next(err); }
});

app.get('/api/conversations/:id/typing', authMiddleware, async (req, res, next) => {
  try {
    const [rows] = await pool.query(
      `SELECT u.id, u.first_name, u.last_name
       FROM conversation_members cm JOIN users u ON u.id = cm.user_id
       WHERE cm.conversation_id = ? AND cm.user_id <> ? AND cm.typing_at > DATE_SUB(NOW(), INTERVAL 5 SECOND)`,
      [Number(req.params.id), req.user.id]
    );
    res.json({ typing: rows, playSound: rows.length > 0, soundCue: 'twikky-typing-blip' });
  } catch (err) { next(err); }
});

app.get('/api/conversations/:id/messages', authMiddleware, async (req, res, next) => {
  try {
    const [rows] = await pool.query(
      `SELECT id, conversation_id, sender_id, body, media_url, media_type, is_e2ee, envelope_json, created_at
       FROM messages WHERE conversation_id = ? ORDER BY created_at ASC`,
      [Number(req.params.id)]
    );
    res.json(rows);
  } catch (err) { next(err); }
});

app.post('/api/conversations/:id/messages', authMiddleware, async (req, res, next) => {
  try {
    const { body = '', mediaUrl = null, mediaType = 'text', isE2ee = true, envelopeJson = null } = req.body;
    const [result] = await pool.query(
      `INSERT INTO messages (conversation_id, sender_id, body, media_url, media_type, is_e2ee, envelope_json)
       VALUES (?, ?, ?, ?, ?, ?, ?)`,
      [Number(req.params.id), req.user.id, body, mediaUrl, mediaType, isE2ee ? 1 : 0, envelopeJson ? JSON.stringify(envelopeJson) : null]
    );
    res.status(201).json({ id: result.insertId });
  } catch (err) { next(err); }
});

app.post('/api/calls/signal', authMiddleware, async (req, res, next) => {
  try {
    const { conversationId, callType = 'voice', signalType, payload } = req.body;
    const [result] = await pool.query(
      'INSERT INTO call_signals (conversation_id, sender_id, call_type, signal_type, payload_json) VALUES (?, ?, ?, ?, ?)',
      [Number(conversationId), req.user.id, callType, signalType, JSON.stringify(payload || {})]
    );
    res.status(201).json({ id: result.insertId });
  } catch (err) { next(err); }
});

app.get('/api/calls/signals', authMiddleware, async (req, res, next) => {
  try {
    const conversationId = Number(req.query.conversationId);
    const sinceId = Number(req.query.sinceId || 0);
    const [rows] = await pool.query(
      'SELECT * FROM call_signals WHERE conversation_id = ? AND id > ? ORDER BY id ASC',
      [conversationId, sinceId]
    );
    res.json(rows);
  } catch (err) { next(err); }
});

// -------------------- Search (Groups, Friends, Posts, Pages) --------------------
app.get('/api/search', authMiddleware, async (req, res, next) => {
  try {
    const q = `%${String(req.query.q || '').trim()}%`;
    const [friends] = await pool.query(
      "SELECT id, first_name, last_name, avatar_url FROM users WHERE role = 'user' AND (first_name LIKE ? OR last_name LIKE ? OR email LIKE ?) LIMIT 20",
      [q, q, q]
    );
    const [groups] = await pool.query('SELECT * FROM `groups` WHERE name LIKE ? OR description LIKE ? LIMIT 20', [q, q]);
    const [pages] = await pool.query('SELECT * FROM pages WHERE name LIKE ? OR description LIKE ? LIMIT 20', [q, q]);
    const [posts] = await pool.query('SELECT * FROM posts WHERE content LIKE ? ORDER BY created_at DESC LIMIT 20', [q]);
    res.json({ friends, groups, pages, posts });
  } catch (err) { next(err); }
});

// -------------------- Reports --------------------
app.post('/api/reports', authMiddleware, async (req, res, next) => {
  try {
    const { targetType, targetId, groupId = null, reason } = req.body;
    if (!['post', 'user', 'group_post'].includes(targetType) || !reason?.trim()) {
      return res.status(400).json({ error: 'Valid targetType and reason required.' });
    }
    const [result] = await pool.query(
      'INSERT INTO reports (reporter_id, target_type, target_id, group_id, reason) VALUES (?, ?, ?, ?, ?)',
      [req.user.id, targetType, Number(targetId), groupId ? Number(groupId) : null, reason.trim()]
    );
    res.status(201).json({ id: result.insertId });
  } catch (err) { next(err); }
});

// -------------------- Site Admin Dashboard APIs --------------------
app.get('/api/admin/overview', authMiddleware, adminOnly, async (_req, res, next) => {
  try {
    const [[usersCount]] = await pool.query('SELECT COUNT(*) AS count FROM users');
    const [[postsCount]] = await pool.query('SELECT COUNT(*) AS count FROM posts');
    const [[groupsCount]] = await pool.query('SELECT COUNT(*) AS count FROM `groups`');
    const [[pagesCount]] = await pool.query('SELECT COUNT(*) AS count FROM pages');
    const [[openReports]] = await pool.query("SELECT COUNT(*) AS count FROM reports WHERE status = 'open'");
    res.json({
      users: usersCount.count,
      posts: postsCount.count,
      groups: groupsCount.count,
      pages: pagesCount.count,
      openReports: openReports.count,
    });
  } catch (err) { next(err); }
});

app.get('/api/admin/users', authMiddleware, adminOnly, async (_req, res, next) => {
  try {
    const [rows] = await pool.query('SELECT id, first_name, last_name, email, role, is_active, created_at FROM users ORDER BY id DESC');
    res.json(rows);
  } catch (err) { next(err); }
});

app.patch('/api/admin/users/:id/status', authMiddleware, adminOnly, async (req, res, next) => {
  try {
    await pool.query('UPDATE users SET is_active = ? WHERE id = ?', [req.body.isActive ? 1 : 0, Number(req.params.id)]);
    res.json({ ok: true });
  } catch (err) { next(err); }
});

app.get('/api/admin/reports', authMiddleware, adminOnly, async (_req, res, next) => {
  try {
    const [rows] = await pool.query('SELECT * FROM reports ORDER BY created_at DESC');
    res.json(rows);
  } catch (err) { next(err); }
});

app.patch('/api/admin/reports/:id', authMiddleware, adminOnly, async (req, res, next) => {
  try {
    const { status = 'resolved', adminNote = '', removeContent = false } = req.body;
    const reportId = Number(req.params.id);
    const [rRows] = await pool.query('SELECT * FROM reports WHERE id = ?', [reportId]);
    const report = rRows[0];
    if (report && removeContent && (report.target_type === 'post' || report.target_type === 'group_post')) {
      await pool.query('DELETE FROM posts WHERE id = ?', [report.target_id]);
    }
    await pool.query('UPDATE reports SET status = ?, admin_note = ? WHERE id = ?', [status, adminNote, reportId]);
    res.json({ ok: true });
  } catch (err) { next(err); }
});

app.get('/api/admin/config', authMiddleware, adminOnly, async (_req, res, next) => {
  try {
    const [rows] = await pool.query('SELECT config_key, config_value FROM system_config');
    res.json(Object.fromEntries(rows.map((r) => [r.config_key, r.config_value])));
  } catch (err) { next(err); }
});

app.put('/api/admin/config', authMiddleware, adminOnly, async (req, res, next) => {
  try {
    for (const [k, v] of Object.entries(req.body || {})) {
      await pool.query(
        'INSERT INTO system_config (config_key, config_value) VALUES (?, ?) ON DUPLICATE KEY UPDATE config_value = VALUES(config_value)',
        [String(k), String(v)]
      );
    }
    res.json({ ok: true });
  } catch (err) { next(err); }
});

// -------------------- Error Handling --------------------
app.use((_req, res) => res.status(404).json({ error: 'Route not found.' }));

app.use((err, _req, res, _next) => {
  if (err?.message?.startsWith('Origin not allowed by CORS')) {
    return res.status(403).json({ error: err.message });
  }
  console.error('Unhandled server error:', err);
  return res.status(500).json({ error: err?.message || 'Internal server error.' });
});

const PORT = process.env.PORT || 5000;
initDatabase()
  .then(() => {
    app.listen(PORT, () => console.log(`Twikky backend running on port ${PORT}`));
  })
  .catch((err) => {
    console.error('Database initialization failed:', err);
    process.exit(1);
  });