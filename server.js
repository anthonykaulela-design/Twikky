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
app.set('trust proxy', 1);
app.use(helmet({ crossOriginResourcePolicy: { policy: 'cross-origin' } }));

const allowedOrigins = (process.env.CLIENT_ORIGIN || '')
  .split(',')
  .map((o) => o.trim().replace(/\/+$/, ''))
  .filter(Boolean);

app.use(
  cors({
    origin(origin, callback) {
      if (!origin || !allowedOrigins.length) return callback(null, true);
      const normalized = origin.replace(/\/+$/, '');
      if (allowedOrigins.includes(normalized)) return callback(null, origin);
      return callback(new Error(`CORS origin not allowed: ${origin}`));
    },
    credentials: true,
  })
);

app.use(express.json({ limit: '50mb' }));
app.use(express.urlencoded({ extended: true, limit: '50mb' }));
app.use(morgan('combined'));

const uploadDir = path.join(__dirname, 'uploads');
fs.mkdirSync(uploadDir, { recursive: true });
app.use('/uploads', express.static(uploadDir, { maxAge: '7d' }));

const indexHtmlPath = ['index_5.html', 'index_2.html', 'index_4.html', 'index_3.html', 'index.html']
  .map((f) => path.join(__dirname, f))
  .find((p) => fs.existsSync(p));

const ALLOWED_REACTIONS = ['like', 'love', 'care', 'haha', 'wow', 'sad', 'angry'];

const upload = multer({
  storage: multer.diskStorage({
    destination: (_req, _file, cb) => cb(null, uploadDir),
    filename: (_req, file, cb) => {
      const extMap = {
        'audio/webm': '.webm',
        'audio/webm;codecs=opus': '.webm',
        'audio/mp4': '.m4a',
        'audio/mpeg': '.mp3',
        'audio/ogg': '.ogg',
        'video/webm': '.webm',
        'video/webm;codecs=vp8,opus': '.webm',
        'video/mp4': '.mp4',
        'image/jpeg': '.jpg',
        'image/png': '.png',
        'image/webp': '.webp',
        'image/gif': '.gif',
      };
      const rawMime = String(file.mimetype || '').toLowerCase();
      const rawExt = path.extname(file.originalname || '').toLowerCase();
      const ext = rawExt && rawExt.length <= 6 ? rawExt : extMap[rawMime] || '.bin';
      cb(null, `${Date.now()}-${crypto.randomBytes(6).toString('hex')}${ext}`);
    },
  }),
  limits: { fileSize: 250 * 1024 * 1024 },
});

const pool = mysql.createPool({
  host: process.env.DB_HOST || process.env.TIDB_HOST || 'localhost',
  port: Number(process.env.DB_PORT || process.env.TIDB_PORT || 4000),
  user: process.env.DB_USER || process.env.TIDB_USER || 'root',
  password: process.env.DB_PASSWORD || process.env.TIDB_PASSWORD || '',
  database: process.env.DB_NAME || process.env.TIDB_DATABASE || 'twikky',
  waitForConnections: true,
  connectionLimit: 12,
  charset: 'utf8mb4',
  ssl:
    (process.env.DB_ENABLE_SSL || process.env.TIDB_ENABLE_SSL || 'true').toLowerCase() === 'true'
      ? { minVersion: 'TLSv1.2' }
      : undefined,
});

const JWT_SECRET = process.env.JWT_SECRET || 'change-me-in-env';
const ROLE_RANK = {
  user: 1,
  page_admin: 2,
  group_moderator: 2,
  group_admin: 3,
  moderator: 4,
  admin: 5,
  super_admin: 6,
};

const sseClients = new Map();
function pushRealtimeEvent(userId, event, payload) {
  const clients = sseClients.get(Number(userId));
  if (!clients || !clients.size) return;
  const frame = `event: ${event}\ndata: ${JSON.stringify(payload)}\n\n`;
  for (const res of clients) {
    try {
      res.write(frame);
    } catch {}
  }
}

function makeHash(plain) {
  const salt = crypto.randomBytes(16).toString('hex');
  return `${salt}:${crypto.scryptSync(String(plain), salt, 64).toString('hex')}`;
}
function verifyHash(plain, stored) {
  const [salt, key] = String(stored || '').split(':');
  if (!salt || !key) return false;
  const b = Buffer.from(key, 'hex');
  const a = crypto.scryptSync(String(plain).toLowerCase(), salt, 64);
  if (a.length === b.length && crypto.timingSafeEqual(a, b)) return true;
  const c = crypto.scryptSync(String(plain), salt, 64);
  return c.length === b.length && crypto.timingSafeEqual(c, b);
}
function signToken(sub, role = 'user') {
  const h = Buffer.from(JSON.stringify({ alg: 'HS256', typ: 'JWT' })).toString('base64url');
  const p = Buffer.from(JSON.stringify({ sub, role, exp: Date.now() + 7 * 86400e3 })).toString('base64url');
  const s = crypto.createHmac('sha256', JWT_SECRET).update(`${h}.${p}`).digest('base64url');
  return `${h}.${p}.${s}`;
}
function verifyToken(t) {
  const parts = String(t || '').split('.');
  if (parts.length !== 3) return null;
  const [h, p, s] = parts;
  if (crypto.createHmac('sha256', JWT_SECRET).update(`${h}.${p}`).digest('base64url') !== s) return null;
  const d = JSON.parse(Buffer.from(p, 'base64url').toString('utf8'));
  return d.exp > Date.now() ? d : null;
}
function sanitizeUser(row) {
  if (!row) return null;
  const { password_hash, password, two_factor_secret, ...safe } = row;
  return safe;
}
function normalizeReaction(type) {
  const t = String(type || '').toLowerCase().trim();
  return ALLOWED_REACTIONS.includes(t) ? t : null;
}

const colCache = new Map();
async function getCols(table) {
  if (colCache.has(table)) return colCache.get(table);
  const [rows] = await pool.query(
    'SELECT COLUMN_NAME FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ?',
    [table]
  );
  const set = new Set(rows.map((r) => r.COLUMN_NAME));
  colCache.set(table, set);
  return set;
}
const tableExists = async (t) => (await getCols(t)).size > 0;
async function ensureColumn(table, column, definition) {
  const cols = await getCols(table);
  if (!cols.has(column)) {
    await pool.query(`ALTER TABLE \`${table}\` ADD COLUMN ${column} ${definition}`).catch(() => {});
    colCache.delete(table);
  }
}
async function getFriendPairCols() {
  const cols = await getCols('friendships');
  return {
    cols,
    senders: ['requester_id', 'user_id'].filter((c) => cols.has(c)),
    receivers: ['addressee_id', 'friend_id'].filter((c) => cols.has(c)),
  };
}
async function getGroupOwnerCol() {
  const cols = await getCols('groups');
  for (const c of ['creator_id', 'owner_id', 'created_by', 'user_id']) {
    if (cols.has(c)) return c;
  }
  return null;
}
async function canManagePage(userId, pageId) {
  const [rows] = await pool.query(
    `SELECT 1 FROM pages WHERE id=? AND owner_id=?
     UNION
     SELECT 1 FROM page_admins WHERE page_id=? AND user_id=? LIMIT 1`,
    [Number(pageId), Number(userId), Number(pageId), Number(userId)]
  );
  return rows.length > 0;
}
async function createNotification(userId, actorId, type, title, body, targetType = null, targetId = null) {
  if (!userId || Number(userId) === Number(actorId)) return;
  await pool
    .query(
      'INSERT INTO notifications (user_id, actor_id, type, title, body, target_type, target_id) VALUES (?, ?, ?, ?, ?, ?, ?)',
      [Number(userId), actorId ? Number(actorId) : null, type, title, body || '', targetType, targetId]
    )
    .catch(() => {});
}
async function logAdminAction(actorId, action, targetType, targetId, details = {}) {
  await pool
    .query(
      'INSERT INTO admin_audit_logs (actor_id, action, target_type, target_id, details_json) VALUES (?, ?, ?, ?, ?)',
      [actorId, action, targetType, targetId ? String(targetId) : null, JSON.stringify(details)]
    )
    .catch(() => {});
}

async function auth(req, res, next) {
  const hdr = req.headers.authorization || '';
  const rawToken = hdr.startsWith('Bearer ') ? hdr.slice(7) : req.query.token || '';
  const decoded = verifyToken(rawToken);
  if (!decoded) return res.status(401).json({ error: 'Unauthorized' });
  const [rows] = await pool.query('SELECT * FROM users WHERE id = ?', [decoded.sub]);
  if (!rows[0]) return res.status(401).json({ error: 'Unauthorized' });
  if (rows[0].is_suspended || rows[0].account_status === 'suspended') {
    return res.status(403).json({ error: 'Account suspended.' });
  }
  req.user = sanitizeUser(rows[0]);
  next();
}
function requireRole(minRole) {
  return (req, res, next) => {
    if ((ROLE_RANK[req.user?.role || 'user'] || 1) < (ROLE_RANK[minRole] || 5)) {
      return res.status(403).json({ error: 'Insufficient permissions.' });
    }
    next();
  };
}
async function areFriends(a, b) {
  if (!(await tableExists('friendships'))) return false;
  const { senders, receivers } = await getFriendPairCols();
  if (!senders.length || !receivers.length) return false;
  const conds = [],
    params = [];
  for (const s of senders) {
    for (const r of receivers) {
      conds.push(`((${s}=? AND ${r}=?) OR (${s}=? AND ${r}=?))`);
      params.push(a, b, b, a);
    }
  }
  const [rows] = await pool.query(
    `SELECT 1 FROM friendships WHERE (${conds.join(' OR ')}) AND status='accepted' LIMIT 1`,
    params
  );
  return rows.length > 0;
}
async function isFollowing(followerId, targetId) {
  if (!(await tableExists('user_follows'))) return false;
  const [rows] = await pool.query('SELECT 1 FROM user_follows WHERE follower_id=? AND following_id=? LIMIT 1', [
    followerId,
    targetId,
  ]);
  return rows.length > 0;
}
async function isBlocked(blockerId, blockedId, type = null) {
  if (!(await tableExists('blocks'))) return false;
  const sql = type
    ? 'SELECT 1 FROM blocks WHERE blocker_id=? AND blocked_id=? AND block_type=? LIMIT 1'
    : 'SELECT 1 FROM blocks WHERE blocker_id=? AND blocked_id=? LIMIT 1';
  const [rows] = await pool.query(sql, type ? [blockerId, blockedId, type] : [blockerId, blockedId]);
  return rows.length > 0;
}

async function initDb() {
  await pool.query('SELECT 1');
  await pool.query(`CREATE TABLE IF NOT EXISTS users (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    first_name VARCHAR(80) NOT NULL, last_name VARCHAR(80) NOT NULL,
    email VARCHAR(180) NOT NULL UNIQUE, phone VARCHAR(40) DEFAULT NULL,
    password_hash VARCHAR(255) NOT NULL, avatar_url VARCHAR(500) DEFAULT NULL,
    cover_url VARCHAR(500) DEFAULT NULL, bio TEXT DEFAULT NULL, about TEXT DEFAULT NULL,
    relationship_status VARCHAR(60) DEFAULT NULL, school VARCHAR(140) DEFAULT NULL,
    university VARCHAR(140) DEFAULT NULL, stats_visibility VARCHAR(24) NOT NULL DEFAULT 'everyone',
    contacts_consent TINYINT(1) NOT NULL DEFAULT 0, is_online TINYINT(1) NOT NULL DEFAULT 0,
    last_seen_at TIMESTAMP NULL DEFAULT NULL, created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
  )`);
  for (const [col, def] of [
    ['role', "VARCHAR(32) NOT NULL DEFAULT 'user'"],
    ['username', 'VARCHAR(80) DEFAULT NULL'],
    ['location', 'VARCHAR(140) DEFAULT NULL'],
    ['workplace', 'VARCHAR(140) DEFAULT NULL'],
    ['interests', 'TEXT DEFAULT NULL'],
    ['is_verified_badge', 'TINYINT(1) NOT NULL DEFAULT 0'],
    ['account_status', "VARCHAR(24) NOT NULL DEFAULT 'active'"],
    ['is_suspended', 'TINYINT(1) NOT NULL DEFAULT 0'],
    ['suspension_reason', 'VARCHAR(255) DEFAULT NULL'],
    ['profile_visibility', "VARCHAR(24) NOT NULL DEFAULT 'everyone'"],
    ['friend_request_privacy', "VARCHAR(24) NOT NULL DEFAULT 'everyone'"],
    ['referral_code', 'VARCHAR(32) DEFAULT NULL'],
    ['referred_by', 'BIGINT DEFAULT NULL'],
    ['referral_balance_usd', 'DECIMAL(10,2) NOT NULL DEFAULT 0.00'],
  ]) {
    await ensureColumn('users', col, def);
  }

  await pool.query(`CREATE TABLE IF NOT EXISTS friendships (
    id BIGINT AUTO_INCREMENT PRIMARY KEY, requester_id BIGINT NOT NULL, addressee_id BIGINT NOT NULL,
    status ENUM('pending','accepted','declined') NOT NULL DEFAULT 'pending',
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP, UNIQUE KEY uq_friend_pair (requester_id, addressee_id)
  )`);
  await pool.query(`CREATE TABLE IF NOT EXISTS posts (
    id BIGINT AUTO_INCREMENT PRIMARY KEY, author_id BIGINT NOT NULL, content TEXT,
    media_url VARCHAR(500) DEFAULT NULL, media_type VARCHAR(24) DEFAULT NULL,
    privacy ENUM('public','friends','only_me') NOT NULL DEFAULT 'friends',
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
  )`);
  for (const [col, def] of [
    ['group_id', 'BIGINT DEFAULT NULL'],
    ['page_id', 'BIGINT DEFAULT NULL'],
    ['shared_post_id', 'BIGINT DEFAULT NULL'],
    ['feeling', 'VARCHAR(60) DEFAULT NULL'],
    ['location_tag', 'VARCHAR(140) DEFAULT NULL'],
    ['link_url', 'VARCHAR(500) DEFAULT NULL'],
    ['link_title', 'VARCHAR(220) DEFAULT NULL'],
    ['media_gallery_json', 'LONGTEXT DEFAULT NULL'],
    ['comments_enabled', 'TINYINT(1) NOT NULL DEFAULT 1'],
    ['is_sponsored', 'TINYINT(1) NOT NULL DEFAULT 0'],
    ['is_pinned', 'TINYINT(1) NOT NULL DEFAULT 0'],
    ['moderation_status', "VARCHAR(24) NOT NULL DEFAULT 'active'"],
  ]) {
    await ensureColumn('posts', col, def);
  }

  await pool.query(`CREATE TABLE IF NOT EXISTS post_polls (
    post_id BIGINT PRIMARY KEY, question VARCHAR(255) NOT NULL,
    options_json LONGTEXT NOT NULL, created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
  )`);
  await pool.query(`CREATE TABLE IF NOT EXISTS post_poll_votes (
    post_id BIGINT NOT NULL, user_id BIGINT NOT NULL, option_index INT NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP, PRIMARY KEY (post_id, user_id)
  )`);
  await pool.query(`CREATE TABLE IF NOT EXISTS close_friends (
    user_id BIGINT NOT NULL, friend_id BIGINT NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP, PRIMARY KEY (user_id, friend_id)
  )`);
  await pool.query(`CREATE TABLE IF NOT EXISTS pokes (
    id BIGINT AUTO_INCREMENT PRIMARY KEY, sender_id BIGINT NOT NULL, recipient_id BIGINT NOT NULL,
    poke_count INT NOT NULL DEFAULT 1, updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    UNIQUE KEY uq_poke_pair (sender_id, recipient_id)
  )`);
  await pool.query(`CREATE TABLE IF NOT EXISTS saved_listings (
    user_id BIGINT NOT NULL, listing_id BIGINT NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP, PRIMARY KEY (user_id, listing_id)
  )`);
  await pool.query(`CREATE TABLE IF NOT EXISTS comments (
    id BIGINT AUTO_INCREMENT PRIMARY KEY, post_id BIGINT NOT NULL, user_id BIGINT NOT NULL,
    content TEXT NOT NULL, created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
  )`);
  await ensureColumn('comments', 'parent_id', 'BIGINT DEFAULT NULL');
  await ensureColumn('comments', 'updated_at', 'TIMESTAMP NULL DEFAULT NULL');

  await pool.query(`CREATE TABLE IF NOT EXISTS reactions (
    post_id BIGINT NOT NULL, user_id BIGINT NOT NULL, type VARCHAR(24) NOT NULL DEFAULT 'like',
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP, PRIMARY KEY (post_id, user_id)
  )`);
  await pool.query(`CREATE TABLE IF NOT EXISTS stories (
    id BIGINT AUTO_INCREMENT PRIMARY KEY, user_id BIGINT NOT NULL, media_url VARCHAR(500) NOT NULL,
    media_type VARCHAR(24) NOT NULL DEFAULT 'image', caption VARCHAR(255) DEFAULT '',
    privacy ENUM('public','friends') NOT NULL DEFAULT 'friends', expires_at TIMESTAMP NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
  )`);
  await pool.query(`CREATE TABLE IF NOT EXISTS \`groups\` (
    id BIGINT AUTO_INCREMENT PRIMARY KEY, creator_id BIGINT NOT NULL, name VARCHAR(160) NOT NULL,
    description TEXT, privacy ENUM('public','private') NOT NULL DEFAULT 'public',
    cover_url VARCHAR(500) DEFAULT NULL, created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
  )`);
  await pool.query(`CREATE TABLE IF NOT EXISTS group_members (
    group_id BIGINT NOT NULL, user_id BIGINT NOT NULL, role VARCHAR(24) NOT NULL DEFAULT 'member',
    status VARCHAR(24) NOT NULL DEFAULT 'approved', joined_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (group_id, user_id)
  )`);
  await pool.query(`CREATE TABLE IF NOT EXISTS group_invites (
    id BIGINT AUTO_INCREMENT PRIMARY KEY, group_id BIGINT NOT NULL, inviter_id BIGINT NOT NULL,
    invitee_id BIGINT NOT NULL, status VARCHAR(24) NOT NULL DEFAULT 'pending',
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP, UNIQUE KEY uq_group_invite (group_id, invitee_id)
  )`);
  await pool.query(`CREATE TABLE IF NOT EXISTS direct_messages (
    id BIGINT AUTO_INCREMENT PRIMARY KEY, sender_id BIGINT NOT NULL, recipient_id BIGINT NOT NULL,
    body TEXT, media_url VARCHAR(500) DEFAULT NULL, message_type ENUM('text','image','audio','video') NOT NULL DEFAULT 'text',
    is_request TINYINT(1) NOT NULL DEFAULT 0, is_read TINYINT(1) NOT NULL DEFAULT 0,
    delivered_at TIMESTAMP NULL DEFAULT NULL, read_at TIMESTAMP NULL DEFAULT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP, INDEX idx_dm_pair (sender_id, recipient_id, id)
  )`);
  await pool.query(`CREATE TABLE IF NOT EXISTS conversations (
    id BIGINT AUTO_INCREMENT PRIMARY KEY, title VARCHAR(160) DEFAULT NULL,
    is_group TINYINT(1) NOT NULL DEFAULT 1, created_by BIGINT NOT NULL, created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
  )`);
  await pool.query(`CREATE TABLE IF NOT EXISTS conversation_members (
    conversation_id BIGINT NOT NULL, user_id BIGINT NOT NULL, role VARCHAR(24) NOT NULL DEFAULT 'member',
    last_read_message_id BIGINT DEFAULT 0, joined_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (conversation_id, user_id)
  )`);
  await pool.query(`CREATE TABLE IF NOT EXISTS conversation_messages (
    id BIGINT AUTO_INCREMENT PRIMARY KEY, conversation_id BIGINT NOT NULL, sender_id BIGINT NOT NULL,
    body TEXT, media_url VARCHAR(500) DEFAULT NULL, message_type VARCHAR(24) NOT NULL DEFAULT 'text',
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
  )`);
  await pool.query(`CREATE TABLE IF NOT EXISTS typing_indicators (
    user_id BIGINT NOT NULL, target_key VARCHAR(80) NOT NULL,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP, PRIMARY KEY (user_id, target_key)
  )`);
  await pool.query(`CREATE TABLE IF NOT EXISTS call_sessions (
    id VARCHAR(64) PRIMARY KEY, call_type ENUM('audio','video') NOT NULL DEFAULT 'audio',
    mode ENUM('direct','group') NOT NULL DEFAULT 'direct', title VARCHAR(160) DEFAULT NULL,
    conversation_id BIGINT DEFAULT NULL, host_id BIGINT NOT NULL,
    status ENUM('ringing','active','ended') NOT NULL DEFAULT 'ringing',
    started_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP, ended_at TIMESTAMP NULL DEFAULT NULL
  )`);
  await pool.query(`CREATE TABLE IF NOT EXISTS call_participants (
    call_id VARCHAR(64) NOT NULL, user_id BIGINT NOT NULL,
    status ENUM('invited','joined','declined','left') NOT NULL DEFAULT 'invited',
    audio_enabled TINYINT(1) NOT NULL DEFAULT 1, video_enabled TINYINT(1) NOT NULL DEFAULT 1,
    joined_at TIMESTAMP NULL DEFAULT NULL, left_at TIMESTAMP NULL DEFAULT NULL, PRIMARY KEY (call_id, user_id)
  )`);
  await pool.query(`CREATE TABLE IF NOT EXISTS call_signals (
    id BIGINT AUTO_INCREMENT PRIMARY KEY, call_id VARCHAR(64) NOT NULL,
    from_user_id BIGINT NOT NULL, to_user_id BIGINT NOT NULL,
    signal_type ENUM('offer','answer','ice','mute','video_toggle','hangup') NOT NULL,
    payload_json LONGTEXT NOT NULL, consumed TINYINT(1) NOT NULL DEFAULT 0,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
  )`);
  await pool.query(`CREATE TABLE IF NOT EXISTS marketplace_listings (
    id BIGINT AUTO_INCREMENT PRIMARY KEY, seller_id BIGINT NOT NULL, title VARCHAR(180) NOT NULL,
    price DECIMAL(12,2) NOT NULL DEFAULT 0.00, currency VARCHAR(10) NOT NULL DEFAULT 'USD',
    category VARCHAR(80) NOT NULL DEFAULT 'General', item_condition VARCHAR(40) NOT NULL DEFAULT 'Used - Good',
    location VARCHAR(140) DEFAULT '', description TEXT, media_url VARCHAR(500) DEFAULT NULL,
    status ENUM('available','pending','sold') NOT NULL DEFAULT 'available', created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
  )`);
  await ensureColumn('marketplace_listings', 'views_count', 'BIGINT NOT NULL DEFAULT 0');
  await pool.query(`CREATE TABLE IF NOT EXISTS blocks (
    id BIGINT AUTO_INCREMENT PRIMARY KEY, blocker_id BIGINT NOT NULL, blocked_id BIGINT NOT NULL,
    block_type ENUM('profile','messages') NOT NULL DEFAULT 'profile',
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP, UNIQUE KEY uq_block (blocker_id, blocked_id, block_type)
  )`);
  await pool.query(`CREATE TABLE IF NOT EXISTS user_follows (
    follower_id BIGINT NOT NULL, following_id BIGINT NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP, PRIMARY KEY (follower_id, following_id)
  )`);
  await pool.query(`CREATE TABLE IF NOT EXISTS pages (
    id BIGINT AUTO_INCREMENT PRIMARY KEY, owner_id BIGINT NOT NULL, name VARCHAR(160) NOT NULL,
    category VARCHAR(80) DEFAULT 'Community', description TEXT, contact_email VARCHAR(160) DEFAULT NULL,
    website VARCHAR(255) DEFAULT NULL, avatar_url VARCHAR(500) DEFAULT NULL, cover_url VARCHAR(500) DEFAULT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
  )`);
  await pool.query(`CREATE TABLE IF NOT EXISTS page_followers (
    page_id BIGINT NOT NULL, user_id BIGINT NOT NULL, created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (page_id, user_id)
  )`);
  await pool.query(`CREATE TABLE IF NOT EXISTS page_admins (
    page_id BIGINT NOT NULL, user_id BIGINT NOT NULL, role VARCHAR(24) NOT NULL DEFAULT 'admin',
    PRIMARY KEY (page_id, user_id)
  )`);
  await pool.query(`CREATE TABLE IF NOT EXISTS notifications (
    id BIGINT AUTO_INCREMENT PRIMARY KEY, user_id BIGINT NOT NULL, actor_id BIGINT DEFAULT NULL,
    type VARCHAR(48) NOT NULL, title VARCHAR(180) NOT NULL, body TEXT,
    target_type VARCHAR(40) DEFAULT NULL, target_id BIGINT DEFAULT NULL,
    is_read TINYINT(1) NOT NULL DEFAULT 0, created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
  )`);
  await pool.query(`CREATE TABLE IF NOT EXISTS saved_posts (
    user_id BIGINT NOT NULL, post_id BIGINT NOT NULL, created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (user_id, post_id)
  )`);
  await pool.query(`CREATE TABLE IF NOT EXISTS hidden_posts (
    user_id BIGINT NOT NULL, post_id BIGINT NOT NULL, created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (user_id, post_id)
  )`);
  await pool.query(`CREATE TABLE IF NOT EXISTS post_shares (
    id BIGINT AUTO_INCREMENT PRIMARY KEY, post_id BIGINT NOT NULL, user_id BIGINT NOT NULL,
    target_type VARCHAR(24) NOT NULL DEFAULT 'profile', target_id BIGINT DEFAULT NULL,
    caption TEXT, created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
  )`);
  await pool.query(`CREATE TABLE IF NOT EXISTS comment_reactions (
    comment_id BIGINT NOT NULL, user_id BIGINT NOT NULL, type VARCHAR(24) NOT NULL DEFAULT 'like',
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP, PRIMARY KEY (comment_id, user_id)
  )`);
  await pool.query(`CREATE TABLE IF NOT EXISTS reports (
    id BIGINT AUTO_INCREMENT PRIMARY KEY, reporter_id BIGINT NOT NULL,
    target_type ENUM('user','post','comment','page','group') NOT NULL, target_id BIGINT NOT NULL,
    reason VARCHAR(120) NOT NULL, details TEXT,
    status ENUM('open','reviewing','resolved','dismissed') NOT NULL DEFAULT 'open',
    resolution_action VARCHAR(120) DEFAULT NULL, reviewed_by BIGINT DEFAULT NULL,
    reviewed_at TIMESTAMP NULL DEFAULT NULL, appeal_text TEXT DEFAULT NULL,
    appeal_status VARCHAR(24) DEFAULT NULL, created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
  )`);
  await pool.query(`CREATE TABLE IF NOT EXISTS admin_audit_logs (
    id BIGINT AUTO_INCREMENT PRIMARY KEY, actor_id BIGINT NOT NULL, action VARCHAR(120) NOT NULL,
    target_type VARCHAR(40) NOT NULL, target_id VARCHAR(64) DEFAULT NULL,
    details_json TEXT, created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
  )`);
  await pool.query(`CREATE TABLE IF NOT EXISTS platform_settings (
    setting_key VARCHAR(80) PRIMARY KEY, setting_value TEXT NOT NULL,
    updated_by BIGINT DEFAULT NULL, updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
  )`);
  await pool.query(`CREATE TABLE IF NOT EXISTS referral_rewards (
    id BIGINT AUTO_INCREMENT PRIMARY KEY, referrer_id BIGINT NOT NULL, referred_user_id BIGINT NOT NULL,
    amount_usd DECIMAL(10,2) NOT NULL DEFAULT 0.50, status VARCHAR(24) NOT NULL DEFAULT 'credited',
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP, UNIQUE KEY uq_ref_user (referred_user_id)
  )`);
  await pool.query(`CREATE TABLE IF NOT EXISTS events (
    id BIGINT AUTO_INCREMENT PRIMARY KEY, creator_id BIGINT NOT NULL, title VARCHAR(180) NOT NULL,
    description TEXT, location VARCHAR(180) DEFAULT NULL, starts_at DATETIME NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
  )`);
  await ensureColumn('events', 'group_id', 'BIGINT DEFAULT NULL');
  await pool.query(`CREATE TABLE IF NOT EXISTS event_rsvps (
    event_id BIGINT NOT NULL, user_id BIGINT NOT NULL,
    status ENUM('going','interested','declined') NOT NULL DEFAULT 'interested',
    PRIMARY KEY (event_id, user_id)
  )`);
  await pool.query(`CREATE TABLE IF NOT EXISTS ad_campaigns (
    id BIGINT AUTO_INCREMENT PRIMARY KEY, advertiser_id BIGINT NOT NULL, title VARCHAR(160) NOT NULL,
    post_id BIGINT DEFAULT NULL, budget_usd DECIMAL(10,2) NOT NULL DEFAULT 10.00,
    status VARCHAR(24) NOT NULL DEFAULT 'active', impressions BIGINT NOT NULL DEFAULT 0,
    clicks BIGINT NOT NULL DEFAULT 0, created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
  )`);
  for (const [col, def] of [
    ['page_id', 'BIGINT DEFAULT NULL'],
    ['copy_text', 'TEXT DEFAULT NULL'],
    ['image_url', 'VARCHAR(500) DEFAULT NULL'],
    ['cta_label', "VARCHAR(60) NOT NULL DEFAULT 'Learn More'"],
    ['cta_url', 'VARCHAR(500) DEFAULT NULL'],
    ['target_location', 'VARCHAR(160) DEFAULT NULL'],
    ['audience_type', "VARCHAR(40) NOT NULL DEFAULT 'local'"],
  ]) {
    await ensureColumn('ad_campaigns', col, def);
  }
  await pool.query(`CREATE TABLE IF NOT EXISTS verification_requests (
    id BIGINT AUTO_INCREMENT PRIMARY KEY, user_id BIGINT NOT NULL,
    entity_type VARCHAR(24) NOT NULL DEFAULT 'user', entity_id BIGINT NOT NULL,
    notes TEXT, status VARCHAR(24) NOT NULL DEFAULT 'pending', created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
  )`);
}

app.get('/health', (_req, res) => res.json({ ok: true }));

// Auth & Profile Media
app.post('/api/auth/register', async (req, res, next) => {
  try {
    const { firstName, lastName, email, password, referralCode } = req.body;
    if (!firstName || !lastName || !email || !password || password.length < 8) {
      return res.status(400).json({ error: 'Invalid registration fields.' });
    }
    const [ex] = await pool.query('SELECT id FROM users WHERE LOWER(TRIM(email)) = LOWER(?) LIMIT 1', [email]);
    if (ex.length) return res.status(409).json({ error: 'Email already registered.' });
    let referredBy = null;
    if (referralCode) {
      const [refRows] = await pool.query('SELECT id FROM users WHERE referral_code = ? LIMIT 1', [
        String(referralCode).trim(),
      ]);
      if (refRows[0]) referredBy = refRows[0].id;
    }
    const [r] = await pool.query(
      'INSERT INTO users (first_name, last_name, email, password_hash, referred_by, account_status) VALUES (?, ?, ?, ?, ?, ?)',
      [firstName.trim(), lastName.trim(), email.trim(), makeHash(password), referredBy, 'active']
    );
    const userId = r.insertId;
    const ownCode = `TWK-${userId}`;
    await pool.query('UPDATE users SET referral_code = ? WHERE id = ?', [ownCode, userId]).catch(() => {});
    if (referredBy) {
      await pool
        .query('INSERT IGNORE INTO referral_rewards (referrer_id, referred_user_id, amount_usd) VALUES (?, ?, 0.50)', [
          referredBy,
          userId,
        ])
        .catch(() => {});
      await pool
        .query('UPDATE users SET referral_balance_usd = referral_balance_usd + 0.50 WHERE id = ?', [referredBy])
        .catch(() => {});
      await createNotification(referredBy, userId, 'referral', 'New recruit bonus!', `${firstName.trim()} joined (+$0.50 USD).`);
    }
    res.status(201).json({ token: signToken(userId, 'user'), referralCode: ownCode });
  } catch (e) {
    next(e);
  }
});
app.post('/api/auth/login', async (req, res, next) => {
  try {
    const { email, password } = req.body;
    const [rows] = await pool.query('SELECT * FROM users WHERE LOWER(TRIM(email)) = LOWER(?) LIMIT 1', [email]);
    const u = rows[0];
    if (!u || !verifyHash(password, u.password_hash || u.password || '')) {
      return res.status(401).json({ error: 'Invalid credentials.' });
    }
    if (u.is_suspended || u.account_status === 'suspended') {
      return res.status(403).json({ error: 'Account suspended.' });
    }
    res.json({ token: signToken(u.id, u.role || 'user') });
  } catch (e) {
    next(e);
  }
});
app.get('/api/auth/me', auth, (req, res) => res.json(req.user));
app.patch('/api/auth/profile-media', auth, async (req, res, next) => {
  try {
    const cols = await getCols('users');
    const sets = [],
      vals = [];
    if (req.body.avatarUrl !== undefined && cols.has('avatar_url')) {
      sets.push('avatar_url=?');
      vals.push(req.body.avatarUrl);
    }
    if (req.body.coverUrl !== undefined && cols.has('cover_url')) {
      sets.push('cover_url=?');
      vals.push(req.body.coverUrl);
    }
    if (sets.length) {
      vals.push(req.user.id);
      await pool.query(`UPDATE users SET ${sets.join(', ')} WHERE id=?`, vals);
    }
    const [rows] = await pool.query('SELECT * FROM users WHERE id=?', [req.user.id]);
    res.json(sanitizeUser(rows[0]));
  } catch (e) {
    next(e);
  }
});

// Users, Follows, Close Friends & Pokes
app.patch('/api/users/me', auth, async (req, res, next) => {
  try {
    const cols = await getCols('users');
    const allowed = [
      'first_name',
      'last_name',
      'username',
      'phone',
      'location',
      'workplace',
      'interests',
      'relationship_status',
      'school',
      'university',
      'bio',
      'about',
      'stats_visibility',
      'profile_visibility',
      'friend_request_privacy',
    ];
    const sets = [],
      vals = [];
    for (const k of allowed) {
      if (req.body[k] !== undefined && cols.has(k)) {
        sets.push(`${k}=?`);
        vals.push(req.body[k] === '' ? null : String(req.body[k]).trim());
      }
    }
    if (sets.length) {
      vals.push(req.user.id);
      await pool.query(`UPDATE users SET ${sets.join(', ')} WHERE id=?`, vals);
    }
    const [rows] = await pool.query('SELECT * FROM users WHERE id=?', [req.user.id]);
    res.json(sanitizeUser(rows[0]));
  } catch (e) {
    next(e);
  }
});
app.get('/api/users/:id', auth, async (req, res, next) => {
  try {
    const targetId = Number(req.params.id),
      uid = Number(req.user.id);
    if (targetId !== uid && (await isBlocked(targetId, uid, 'profile'))) {
      return res.status(403).json({ error: 'Profile unavailable.' });
    }
    const [rows] = await pool.query('SELECT * FROM users WHERE id=?', [targetId]);
    if (!rows[0]) return res.status(404).json({ error: 'Not found.' });
    const isSelf = targetId === uid;
    const friend = !isSelf && (await areFriends(uid, targetId));
    const following = !isSelf && (await isFollowing(uid, targetId));
    const canSeePrivate = isSelf || friend || following;
    const [posts] = await pool.query(
      canSeePrivate
        ? "SELECT p.*, u.first_name, u.last_name, u.avatar_url, u.is_verified_badge, g.name AS group_name, g.privacy AS group_privacy FROM posts p JOIN users u ON u.id=p.author_id LEFT JOIN `groups` g ON g.id=p.group_id WHERE p.author_id=? AND COALESCE(p.moderation_status,'active')='active' ORDER BY p.is_pinned DESC, p.created_at DESC"
        : "SELECT p.*, u.first_name, u.last_name, u.avatar_url, u.is_verified_badge, g.name AS group_name, g.privacy AS group_privacy FROM posts p JOIN users u ON u.id=p.author_id LEFT JOIN `groups` g ON g.id=p.group_id WHERE p.author_id=? AND p.privacy='public' AND COALESCE(p.moderation_status,'active')='active' ORDER BY p.is_pinned DESC, p.created_at DESC",
      [targetId]
    );
    const [stories] = await pool
      .query(
        canSeePrivate
          ? 'SELECT s.*, u.first_name, u.last_name FROM stories s JOIN users u ON u.id=s.user_id WHERE s.user_id=? AND s.expires_at>NOW() ORDER BY s.created_at DESC'
          : "SELECT s.*, u.first_name, u.last_name FROM stories s JOIN users u ON u.id=s.user_id WHERE s.user_id=? AND s.expires_at>NOW() AND s.privacy='public' ORDER BY s.created_at DESC",
        [targetId]
      )
      .catch(() => [[]]);
    const [[followersRow]] = await pool.query('SELECT COUNT(*) AS cnt FROM user_follows WHERE following_id=?', [targetId]);
    const [cfRows] = await pool.query('SELECT 1 FROM close_friends WHERE user_id=? AND friend_id=? LIMIT 1', [
      uid,
      targetId,
    ]);
    res.json({
      user: sanitizeUser(rows[0]),
      relationship: { is_friend: friend, is_following: following, is_close_friend: cfRows.length > 0 },
      stats: { followers_count: Number(followersRow?.cnt || 0) },
      block_state: { aBlockedBMessages: await isBlocked(uid, targetId, 'messages') },
      posts: await attachSharedAndPollData(posts, uid),
      stories,
    });
  } catch (e) {
    next(e);
  }
});
app.post('/api/close-friends/:userId', auth, async (req, res, next) => {
  try {
    await pool.query('INSERT IGNORE INTO close_friends (user_id, friend_id) VALUES (?, ?)', [
      req.user.id,
      Number(req.params.userId),
    ]);
    res.json({ closeFriend: true });
  } catch (e) {
    next(e);
  }
});
app.delete('/api/close-friends/:userId', auth, async (req, res, next) => {
  try {
    await pool.query('DELETE FROM close_friends WHERE user_id=? AND friend_id=?', [
      req.user.id,
      Number(req.params.userId),
    ]);
    res.json({ closeFriend: false });
  } catch (e) {
    next(e);
  }
});
app.post('/api/pokes/:userId', auth, async (req, res, next) => {
  try {
    const tid = Number(req.params.userId);
    if (!tid || tid === Number(req.user.id)) return res.status(400).json({ error: 'Invalid user.' });
    await pool.query(
      'INSERT INTO pokes (sender_id, recipient_id, poke_count) VALUES (?, ?, 1) ON DUPLICATE KEY UPDATE poke_count=poke_count+1, updated_at=NOW()',
      [req.user.id, tid]
    );
    await createNotification(
      tid,
      req.user.id,
      'poke',
      'You were poked!',
      `${req.user.first_name} ${req.user.last_name} poked you.`,
      'user',
      req.user.id
    );
    pushRealtimeEvent(tid, 'poke', { fromUserId: req.user.id, fromName: `${req.user.first_name} ${req.user.last_name}` });
    res.status(201).json({ ok: true });
  } catch (e) {
    next(e);
  }
});
app.get('/api/pokes', auth, async (req, res, next) => {
  try {
    const [rows] = await pool.query(
      'SELECT pk.*, u.first_name, u.last_name FROM pokes pk JOIN users u ON u.id=pk.sender_id WHERE pk.recipient_id=? ORDER BY pk.updated_at DESC LIMIT 20',
      [req.user.id]
    );
    res.json(rows);
  } catch (e) {
    next(e);
  }
});

// Upload (multipart + base64 voice/video note fallback)
app.post('/api/upload', auth, upload.single('file'), (req, res) => {
  if (!req.file) return res.status(400).json({ error: 'No file uploaded.' });
  const mime = String(req.file.mimetype || '').toLowerCase();
  const ext = path.extname(req.file.filename || '').toLowerCase();
  const mediaType =
    mime.startsWith('video/') || ['.mp4', '.webm', '.mov'].includes(ext)
      ? 'video'
      : mime.startsWith('audio/') || ['.mp3', '.wav', '.ogg', '.m4a', '.aac'].includes(ext)
        ? 'audio'
        : 'image';
  res.status(201).json({ url: `/uploads/${req.file.filename}`, mediaType, mimeType: mime });
});

app.post('/api/upload/base64', auth, (req, res) => {
  try {
    const { dataUrl, mediaType: requestedType } = req.body || {};
    if (!dataUrl || typeof dataUrl !== 'string') return res.status(400).json({ error: 'Missing dataUrl.' });
    const match = dataUrl.match(/^data:([a-zA-Z0-9.+/-]+);base64,(.+)$/);
    if (!match) return res.status(400).json({ error: 'Invalid base64 media payload.' });
    const mime = match[1].toLowerCase();
    const buf = Buffer.from(match[2], 'base64');
    if (!buf.length) return res.status(400).json({ error: 'Empty media buffer.' });
    const ext = mime.includes('mp4')
      ? mime.startsWith('audio/')
        ? '.m4a'
        : '.mp4'
      : mime.includes('ogg')
        ? '.ogg'
        : mime.includes('png')
          ? '.png'
          : mime.includes('jpeg') || mime.includes('jpg')
            ? '.jpg'
            : '.webm';
    const filename = `${Date.now()}-${crypto.randomBytes(6).toString('hex')}${ext}`;
    fs.writeFileSync(path.join(uploadDir, filename), buf);
    const mediaType =
      requestedType || (mime.startsWith('video/') ? 'video' : mime.startsWith('audio/') ? 'audio' : 'image');
    res.status(201).json({ url: `/uploads/${filename}`, mediaType, mimeType: mime });
  } catch (e) {
    res.status(500).json({ error: e.message || 'Base64 upload failed.' });
  }
});

// WebRTC Calling (1-to-1 & Group)
app.get('/api/calls/stream', auth, (req, res) => {
  res.setHeader('Content-Type', 'text/event-stream');
  res.setHeader('Cache-Control', 'no-cache');
  res.setHeader('Connection', 'keep-alive');
  res.flushHeaders?.();
  const uid = Number(req.user.id);
  if (!sseClients.has(uid)) sseClients.set(uid, new Set());
  sseClients.get(uid).add(res);
  res.write(`event: connected\ndata: ${JSON.stringify({ userId: uid })}\n\n`);
  const keepAlive = setInterval(() => {
    try {
      res.write(': ping\n\n');
    } catch {}
  }, 20000);
  req.on('close', () => {
    clearInterval(keepAlive);
    sseClients.get(uid)?.delete(res);
  });
});
app.get('/api/calls/ice-servers', auth, (_req, res) => {
  const iceServers = [
    { urls: ['stun:stun.l.google.com:19302', 'stun:stun1.l.google.com:19302', 'stun:stun2.l.google.com:19302'] },
  ];
  if (process.env.TURN_URL) {
    iceServers.push({
      urls: process.env.TURN_URL.split(',').map((u) => u.trim()).filter(Boolean),
      username: process.env.TURN_USERNAME,
      credential: process.env.TURN_PASSWORD,
    });
  }
  res.json({ iceServers });
});
app.get('/api/calls/history', auth, async (req, res, next) => {
  try {
    const [rows] = await pool.query(
      `SELECT cs.*, cp.status AS my_status, u.first_name AS host_first_name, u.last_name AS host_last_name
       FROM call_sessions cs
       JOIN call_participants cp ON cp.call_id=cs.id
       JOIN users u ON u.id=cs.host_id
       WHERE cp.user_id=? ORDER BY cs.started_at DESC LIMIT 30`,
      [req.user.id]
    );
    res.json(rows);
  } catch (e) {
    next(e);
  }
});
app.post('/api/calls/start', auth, async (req, res, next) => {
  try {
    const hostId = Number(req.user.id);
    const callType = req.body.callType === 'video' ? 'video' : 'audio';
    const mode = req.body.mode === 'group' ? 'group' : 'direct';
    const title = req.body.title || (mode === 'group' ? 'Group Call' : `${req.user.first_name} ${req.user.last_name}`);
    const invitees = [...new Set((req.body.participantIds || []).map(Number).filter((id) => id && id !== hostId))];
    if (!invitees.length) return res.status(400).json({ error: 'At least one participant is required.' });
    const callId = crypto.randomUUID();
    await pool.query(
      'INSERT INTO call_sessions (id, call_type, mode, title, conversation_id, host_id, status) VALUES (?, ?, ?, ?, ?, ?, ?)',
      [callId, callType, mode, title, req.body.conversationId || null, hostId, 'ringing']
    );
    await pool.query(
      "INSERT INTO call_participants (call_id, user_id, status, audio_enabled, video_enabled, joined_at) VALUES (?, ?, 'joined', 1, ?, NOW())",
      [callId, hostId, callType === 'video' ? 1 : 0]
    );
    for (const tid of invitees) {
      await pool.query(
        "INSERT IGNORE INTO call_participants (call_id, user_id, status, audio_enabled, video_enabled) VALUES (?, ?, 'invited', 1, ?)",
        [callId, tid, callType === 'video' ? 1 : 0]
      );
      pushRealtimeEvent(tid, 'incoming_call', {
        callId,
        callType,
        mode,
        title,
        hostId,
        hostName: `${req.user.first_name} ${req.user.last_name}`,
      });
    }
    res.status(201).json({ callId, callType, mode, title, participantIds: [hostId, ...invitees] });
  } catch (e) {
    next(e);
  }
});
app.get('/api/calls/incoming', auth, async (req, res, next) => {
  try {
    const [rows] = await pool.query(
      `SELECT cs.*, u.first_name AS host_first_name, u.last_name AS host_last_name
       FROM call_sessions cs JOIN call_participants cp ON cp.call_id=cs.id JOIN users u ON u.id=cs.host_id
       WHERE cp.user_id=? AND cp.status='invited' AND cs.status IN ('ringing','active') ORDER BY cs.started_at DESC LIMIT 10`,
      [req.user.id]
    );
    res.json(rows);
  } catch (e) {
    next(e);
  }
});
app.get('/api/calls/:callId', auth, async (req, res, next) => {
  try {
    const [[call]] = await pool.query('SELECT * FROM call_sessions WHERE id=?', [req.params.callId]);
    if (!call) return res.status(404).json({ error: 'Call not found.' });
    const [participants] = await pool.query(
      'SELECT cp.*, u.first_name, u.last_name FROM call_participants cp JOIN users u ON u.id=cp.user_id WHERE cp.call_id=?',
      [req.params.callId]
    );
    res.json({ call, participants });
  } catch (e) {
    next(e);
  }
});
app.post('/api/calls/:callId/join', auth, async (req, res, next) => {
  try {
    const callId = req.params.callId,
      uid = Number(req.user.id);
    const [[call]] = await pool.query('SELECT * FROM call_sessions WHERE id=?', [callId]);
    if (!call) return res.status(404).json({ error: 'Call not found.' });
    await pool.query(
      "INSERT INTO call_participants (call_id, user_id, status, audio_enabled, video_enabled, joined_at) VALUES (?, ?, 'joined', 1, 1, NOW()) ON DUPLICATE KEY UPDATE status='joined', joined_at=NOW(), left_at=NULL",
      [callId, uid]
    );
    await pool.query("UPDATE call_sessions SET status='active' WHERE id=?", [callId]);
    const [others] = await pool.query(
      'SELECT cp.user_id, u.first_name, u.last_name FROM call_participants cp JOIN users u ON u.id=cp.user_id WHERE cp.call_id=? AND cp.user_id<>? AND cp.status="joined"',
      [callId, uid]
    );
    const myName = `${req.user.first_name} ${req.user.last_name}`;
    for (const o of others) {
      pushRealtimeEvent(o.user_id, 'participant_joined', { callId, userId: uid, userName: myName });
    }
    res.json({
      ok: true,
      status: 'active',
      callType: call.call_type,
      mode: call.mode,
      title: call.title,
      peers: others.map((o) => ({ userId: Number(o.user_id), userName: `${o.first_name} ${o.last_name}` })),
    });
  } catch (e) {
    next(e);
  }
});
app.post('/api/calls/:callId/state', auth, async (req, res, next) => {
  try {
    const callId = req.params.callId,
      uid = Number(req.user.id);
    const audioEnabled = req.body.audioEnabled === undefined ? null : req.body.audioEnabled ? 1 : 0;
    const videoEnabled = req.body.videoEnabled === undefined ? null : req.body.videoEnabled ? 1 : 0;
    await pool.query(
      'UPDATE call_participants SET audio_enabled=COALESCE(?,audio_enabled), video_enabled=COALESCE(?,video_enabled) WHERE call_id=? AND user_id=?',
      [audioEnabled, videoEnabled, callId, uid]
    );
    const [others] = await pool.query(
      "SELECT user_id FROM call_participants WHERE call_id=? AND user_id<>? AND status='joined'",
      [callId, uid]
    );
    for (const o of others) {
      pushRealtimeEvent(o.user_id, 'participant_state', { callId, userId: uid, audioEnabled, videoEnabled });
    }
    res.json({ ok: true });
  } catch (e) {
    next(e);
  }
});
app.post('/api/calls/:callId/decline', auth, async (req, res, next) => {
  try {
    const callId = req.params.callId,
      uid = Number(req.user.id);
    await pool.query("UPDATE call_participants SET status='declined', left_at=NOW() WHERE call_id=? AND user_id=?", [
      callId,
      uid,
    ]);
    const [others] = await pool.query(
      "SELECT user_id FROM call_participants WHERE call_id=? AND user_id<>? AND status IN ('joined','invited')",
      [callId, uid]
    );
    for (const o of others) pushRealtimeEvent(o.user_id, 'call_declined', { callId, userId: uid });
    res.json({ ok: true });
  } catch (e) {
    next(e);
  }
});
app.post('/api/calls/:callId/signal', auth, async (req, res, next) => {
  try {
    const toUserId = Number(req.body.toUserId);
    const signalType = ['offer', 'answer', 'ice', 'mute', 'video_toggle', 'hangup'].includes(req.body.signalType)
      ? req.body.signalType
      : null;
    if (!toUserId || !signalType) return res.status(400).json({ error: 'Invalid signal.' });
    const [r] = await pool.query(
      'INSERT INTO call_signals (call_id, from_user_id, to_user_id, signal_type, payload_json) VALUES (?, ?, ?, ?, ?)',
      [req.params.callId, req.user.id, toUserId, signalType, JSON.stringify(req.body.payload || {})]
    );
    pushRealtimeEvent(toUserId, 'call_signal', {
      id: r.insertId,
      callId: req.params.callId,
      fromUserId: req.user.id,
      from_user_id: req.user.id,
      fromName: `${req.user.first_name} ${req.user.last_name}`,
      toUserId,
      signalType,
      payload: req.body.payload || {},
    });
    res.status(201).json({ id: r.insertId });
  } catch (e) {
    next(e);
  }
});
app.get('/api/calls/:callId/signals', auth, async (req, res, next) => {
  try {
    const sinceId = Number(req.query.sinceId || 0);
    const includeConsumed = String(req.query.includeConsumed || '') === '1';
    const whereClause = includeConsumed
      ? 'cs.call_id=? AND cs.to_user_id=? AND cs.id>?'
      : 'cs.call_id=? AND cs.to_user_id=? AND cs.consumed=0 AND cs.id>?';
    const [rows] = await pool.query(
      `SELECT cs.*, u.first_name, u.last_name FROM call_signals cs LEFT JOIN users u ON u.id=cs.from_user_id WHERE ${whereClause} ORDER BY cs.id ASC LIMIT 150`,
      [req.params.callId, req.user.id, sinceId]
    );
    if (rows.length && !includeConsumed) {
      await pool.query(
        `UPDATE call_signals SET consumed=1 WHERE id IN (${rows.map(() => '?').join(',')})`,
        rows.map((r) => r.id)
      );
    }
    res.json(
      rows.map((r) => ({
        ...r,
        fromUserId: Number(r.from_user_id),
        toUserId: Number(r.to_user_id),
        fromName: `${r.first_name || 'User'} ${r.last_name || ''}`.trim(),
        payload: JSON.parse(r.payload_json || '{}'),
      }))
    );
  } catch (e) {
    next(e);
  }
});
app.post('/api/calls/:callId/leave', auth, async (req, res, next) => {
  try {
    const callId = req.params.callId,
      uid = Number(req.user.id);
    await pool.query("UPDATE call_participants SET status='left', left_at=NOW() WHERE call_id=? AND user_id=?", [
      callId,
      uid,
    ]);
    const [remaining] = await pool.query(
      "SELECT user_id FROM call_participants WHERE call_id=? AND status='joined'",
      [callId]
    );
    for (const r of remaining) pushRealtimeEvent(r.user_id, 'participant_left', { callId, userId: uid });
    if (!remaining.length) {
      await pool.query("UPDATE call_sessions SET status='ended', ended_at=NOW() WHERE id=?", [callId]);
      const [invited] = await pool.query(
        "SELECT user_id FROM call_participants WHERE call_id=? AND status='invited'",
        [callId]
      );
      for (const inv of invited) pushRealtimeEvent(inv.user_id, 'call_ended', { callId });
    }
    res.json({ ok: true, remaining: remaining.length });
  } catch (e) {
    next(e);
  }
});

// Friends, Follows, Blocks
app.get('/api/friends', auth, async (req, res, next) => {
  try {
    const uid = Number(req.user.id);
    const { senders, receivers } = await getFriendPairCols();
    if (!senders.length || !receivers.length) return res.json([]);
    const s = senders[0],
      r = receivers[0];
    const [rows] = await pool.query(
      `SELECT DISTINCT u.id, u.first_name, u.last_name, u.avatar_url, u.is_online, u.last_seen_at,
              EXISTS(SELECT 1 FROM close_friends cf WHERE cf.user_id=? AND cf.friend_id=u.id) AS is_close_friend
       FROM friendships f JOIN users u ON u.id=IF(f.${s}=?, f.${r}, f.${s}) WHERE (f.${s}=? OR f.${r}=?) AND f.status='accepted'`,
      [uid, uid, uid, uid]
    );
    res.json(rows);
  } catch (e) {
    next(e);
  }
});
app.get('/api/friends/requests', auth, async (req, res, next) => {
  try {
    const uid = Number(req.user.id);
    const { senders, receivers } = await getFriendPairCols();
    if (!senders.length || !receivers.length) return res.json([]);
    const s = senders[0],
      r = receivers[0];
    const [rows] = await pool.query(
      `SELECT f.id AS request_id, u.id, u.first_name, u.last_name FROM friendships f JOIN users u ON u.id=f.${s} WHERE f.${r}=? AND f.status='pending'`,
      [uid]
    );
    res.json(rows);
  } catch (e) {
    next(e);
  }
});
app.post('/api/friends/request', auth, async (req, res, next) => {
  try {
    const uid = Number(req.user.id),
      targetId = Number(req.body.receiverId);
    if (!targetId || targetId === uid) return res.status(400).json({ error: 'Invalid user.' });
    if ((await isBlocked(targetId, uid, 'profile')) || (await isBlocked(uid, targetId, 'profile'))) {
      return res.status(403).json({ error: 'Cannot send friend request.' });
    }
    const { cols } = await getFriendPairCols();
    const ic = [],
      iv = [];
    if (cols.has('requester_id')) {
      ic.push('requester_id');
      iv.push(uid);
    }
    if (cols.has('addressee_id')) {
      ic.push('addressee_id');
      iv.push(targetId);
    }
    if (cols.has('user_id') && !ic.includes('user_id')) {
      ic.push('user_id');
      iv.push(uid);
    }
    if (cols.has('friend_id') && !ic.includes('friend_id')) {
      ic.push('friend_id');
      iv.push(targetId);
    }
    ic.push('status');
    iv.push('pending');
    await pool.query(
      `INSERT INTO friendships (${ic.join(',')}) VALUES (${ic.map(() => '?').join(',')}) ON DUPLICATE KEY UPDATE status=IF(status='accepted','accepted','pending')`,
      iv
    );
    await createNotification(
      targetId,
      uid,
      'friend_request',
      'New friend request',
      `${req.user.first_name} ${req.user.last_name} sent you a friend request.`,
      'user',
      uid
    );
    res.status(201).json({ ok: true });
  } catch (e) {
    next(e);
  }
});
app.patch('/api/friends/requests/:id', auth, async (req, res, next) => {
  try {
    const reqId = Number(req.params.id);
    const [rows] = await pool.query('SELECT * FROM friendships WHERE id=?', [reqId]);
    if (req.body.action === 'accept') {
      await pool.query("UPDATE friendships SET status='accepted' WHERE id=?", [reqId]);
      if (rows[0]) {
        await createNotification(
          rows[0].requester_id || rows[0].user_id,
          req.user.id,
          'friend_accepted',
          'Friend request accepted',
          `${req.user.first_name} ${req.user.last_name} accepted your request.`,
          'user',
          req.user.id
        );
      }
    } else {
      await pool.query('DELETE FROM friendships WHERE id=?', [reqId]);
    }
    res.json({ ok: true });
  } catch (e) {
    next(e);
  }
});
app.delete('/api/friends/:userId', auth, async (req, res, next) => {
  try {
    const uid = Number(req.user.id),
      peerId = Number(req.params.userId);
    const { senders, receivers } = await getFriendPairCols();
    if (senders.length && receivers.length) {
      await pool.query(
        `DELETE FROM friendships WHERE (${senders[0]}=? AND ${receivers[0]}=?) OR (${senders[0]}=? AND ${receivers[0]}=?)`,
        [uid, peerId, peerId, uid]
      );
    }
    res.json({ ok: true });
  } catch (e) {
    next(e);
  }
});
app.post('/api/follows/:userId', auth, async (req, res, next) => {
  try {
    await pool.query('INSERT IGNORE INTO user_follows (follower_id, following_id) VALUES (?, ?)', [
      req.user.id,
      Number(req.params.userId),
    ]);
    res.json({ following: true });
  } catch (e) {
    next(e);
  }
});
app.delete('/api/follows/:userId', auth, async (req, res, next) => {
  try {
    await pool.query('DELETE FROM user_follows WHERE follower_id=? AND following_id=?', [
      req.user.id,
      Number(req.params.userId),
    ]);
    res.json({ following: false });
  } catch (e) {
    next(e);
  }
});
app.post('/api/blocks', auth, async (req, res, next) => {
  try {
    const blockType = req.body.blockType === 'messages' ? 'messages' : 'profile';
    await pool.query('INSERT IGNORE INTO blocks (blocker_id, blocked_id, block_type) VALUES (?, ?, ?)', [
      req.user.id,
      Number(req.body.userId),
      blockType,
    ]);
    res.status(201).json({ ok: true });
  } catch (e) {
    next(e);
  }
});
app.get('/api/blocks', auth, async (req, res, next) => {
  try {
    const [rows] = await pool.query(
      'SELECT b.blocked_id, b.block_type, u.first_name, u.last_name FROM blocks b JOIN users u ON u.id=b.blocked_id WHERE b.blocker_id=?',
      [req.user.id]
    );
    res.json(rows);
  } catch (e) {
    next(e);
  }
});
app.delete('/api/blocks/:userId', auth, async (req, res, next) => {
  try {
    await pool.query('DELETE FROM blocks WHERE blocker_id=? AND blocked_id=? AND block_type=?', [
      req.user.id,
      Number(req.params.userId),
      req.query.type === 'messages' ? 'messages' : 'profile',
    ]);
    res.json({ ok: true });
  } catch (e) {
    next(e);
  }
});

// Messages, Group Conversations, Typing, Presence & Notifications
app.get('/api/messages/inbox', auth, async (req, res, next) => {
  try {
    const uid = Number(req.user.id);
    const [rows] = await pool.query(
      `SELECT dm.*, IF(dm.sender_id=?, dm.recipient_id, dm.sender_id) AS peer_id, u.first_name, u.last_name, u.avatar_url, u.is_online, u.last_seen_at
       FROM direct_messages dm JOIN users u ON u.id=IF(dm.sender_id=?, dm.recipient_id, dm.sender_id)
       WHERE dm.sender_id=? OR dm.recipient_id=? ORDER BY dm.id DESC`,
      [uid, uid, uid, uid]
    );
    const seen = new Map();
    for (const r of rows) {
      const pid = Number(r.peer_id);
      if (await isBlocked(uid, pid, 'messages')) continue;
      if (!seen.has(pid)) {
        const friend = await areFriends(uid, pid);
        seen.set(pid, {
          peer_id: pid,
          first_name: r.first_name,
          last_name: r.last_name,
          avatar_url: r.avatar_url,
          is_online: r.is_online,
          last_seen_at: r.last_seen_at,
          last_body: r.body,
          last_type: r.message_type,
          is_request: Number(r.recipient_id) === uid && Number(r.is_request) === 1 && !friend,
          unread_count: 0,
        });
      }
      if (Number(r.recipient_id) === uid && Number(r.is_read) === 0) seen.get(pid).unread_count += 1;
    }
    const primary = [],
      requests = [];
    for (const item of seen.values()) (item.is_request ? requests : primary).push(item);
    res.json({ primary, requests });
  } catch (e) {
    next(e);
  }
});
app.get('/api/messages/search', auth, async (req, res, next) => {
  try {
    const q = `%${String(req.query.q || '').trim()}%`;
    const [rows] = await pool.query(
      'SELECT * FROM direct_messages WHERE (sender_id=? OR recipient_id=?) AND body LIKE ? ORDER BY id DESC LIMIT 50',
      [req.user.id, req.user.id, q]
    );
    res.json(rows);
  } catch (e) {
    next(e);
  }
});
app.post('/api/messages/requests/:peerId/accept', auth, async (req, res, next) => {
  try {
    await pool.query('UPDATE direct_messages SET is_request=0 WHERE sender_id=? AND recipient_id=?', [
      Number(req.params.peerId),
      req.user.id,
    ]);
    res.json({ ok: true });
  } catch (e) {
    next(e);
  }
});
app.get('/api/messages/:peerId', auth, async (req, res, next) => {
  try {
    const peerId = Number(req.params.peerId);
    await pool.query('UPDATE direct_messages SET is_read=1, read_at=NOW() WHERE sender_id=? AND recipient_id=?', [
      peerId,
      req.user.id,
    ]);
    const [rows] = await pool.query(
      'SELECT * FROM direct_messages WHERE (sender_id=? AND recipient_id=?) OR (sender_id=? AND recipient_id=?) ORDER BY id ASC',
      [req.user.id, peerId, peerId, req.user.id]
    );
    res.json(rows);
  } catch (e) {
    next(e);
  }
});
app.post('/api/messages/:peerId', auth, async (req, res, next) => {
  try {
    const peerId = Number(req.params.peerId);
    if ((await isBlocked(peerId, req.user.id, 'messages')) || (await isBlocked(req.user.id, peerId, 'messages'))) {
      return res.status(403).json({ error: 'Messaging blocked.' });
    }
    const friend = await areFriends(req.user.id, peerId);
    const [prior] = await pool.query(
      'SELECT 1 FROM direct_messages WHERE ((sender_id=? AND recipient_id=?) OR (sender_id=? AND recipient_id=?)) AND is_request=0 LIMIT 1',
      [req.user.id, peerId, peerId, req.user.id]
    );
    const isRequest = !friend && prior.length === 0 ? 1 : 0;
    const messageType = ['text', 'image', 'audio', 'video'].includes(req.body.messageType)
      ? req.body.messageType
      : 'text';
    const [r] = await pool.query(
      'INSERT INTO direct_messages (sender_id, recipient_id, body, media_url, message_type, is_request, delivered_at) VALUES (?, ?, ?, ?, ?, ?, NOW())',
      [req.user.id, peerId, req.body.body || '', req.body.mediaUrl || null, messageType, isRequest]
    );
    await createNotification(
      peerId,
      req.user.id,
      'message',
      isRequest ? 'New message request' : 'New message',
      req.body.body || `Sent a ${messageType}`,
      'user',
      req.user.id
    );
    res.status(201).json({ id: r.insertId, is_request: isRequest });
  } catch (e) {
    next(e);
  }
});
app.post('/api/conversations', auth, async (req, res, next) => {
  try {
    const [r] = await pool.query('INSERT INTO conversations (title, is_group, created_by) VALUES (?, 1, ?)', [
      req.body.title || 'Group Chat',
      req.user.id,
    ]);
    const cid = r.insertId;
    for (const mid of [...new Set([Number(req.user.id), ...(req.body.memberIds || []).map(Number).filter(Boolean)])]) {
      await pool.query('INSERT IGNORE INTO conversation_members (conversation_id, user_id, role) VALUES (?, ?, ?)', [
        cid,
        mid,
        mid === Number(req.user.id) ? 'admin' : 'member',
      ]);
    }
    res.status(201).json({ id: cid });
  } catch (e) {
    next(e);
  }
});
app.get('/api/conversations', auth, async (req, res, next) => {
  try {
    const [rows] = await pool.query(
      'SELECT c.* FROM conversations c JOIN conversation_members cm ON cm.conversation_id=c.id WHERE cm.user_id=? ORDER BY c.id DESC',
      [req.user.id]
    );
    res.json(rows);
  } catch (e) {
    next(e);
  }
});
app.get('/api/conversations/:id/members', auth, async (req, res, next) => {
  try {
    const [rows] = await pool.query(
      'SELECT u.id, u.first_name, u.last_name, cm.role FROM conversation_members cm JOIN users u ON u.id=cm.user_id WHERE cm.conversation_id=?',
      [Number(req.params.id)]
    );
    res.json(rows);
  } catch (e) {
    next(e);
  }
});
app.get('/api/conversations/:id/messages', auth, async (req, res, next) => {
  try {
    const [rows] = await pool.query(
      'SELECT cm.*, u.first_name, u.last_name FROM conversation_messages cm JOIN users u ON u.id=cm.sender_id WHERE cm.conversation_id=? ORDER BY cm.id ASC',
      [Number(req.params.id)]
    );
    res.json(rows);
  } catch (e) {
    next(e);
  }
});
app.post('/api/conversations/:id/messages', auth, async (req, res, next) => {
  try {
    const messageType = ['text', 'image', 'audio', 'video'].includes(req.body.messageType)
      ? req.body.messageType
      : 'text';
    const [r] = await pool.query(
      'INSERT INTO conversation_messages (conversation_id, sender_id, body, media_url, message_type) VALUES (?, ?, ?, ?, ?)',
      [Number(req.params.id), req.user.id, req.body.body || '', req.body.mediaUrl || null, messageType]
    );
    res.status(201).json({ id: r.insertId });
  } catch (e) {
    next(e);
  }
});
app.post('/api/typing', auth, async (req, res, next) => {
  try {
    await pool.query(
      'INSERT INTO typing_indicators (user_id, target_key) VALUES (?, ?) ON DUPLICATE KEY UPDATE updated_at=NOW()',
      [req.user.id, String(req.body.targetKey || 'global')]
    );
    res.json({ ok: true });
  } catch (e) {
    next(e);
  }
});
app.get('/api/typing/:targetKey', auth, async (req, res, next) => {
  try {
    const [rows] = await pool.query(
      'SELECT t.user_id, u.first_name, u.last_name FROM typing_indicators t JOIN users u ON u.id=t.user_id WHERE t.target_key=? AND t.user_id<>? AND t.updated_at>DATE_SUB(NOW(), INTERVAL 6 SECOND)',
      [req.params.targetKey, req.user.id]
    );
    res.json(rows);
  } catch (e) {
    next(e);
  }
});
app.post('/api/presence/heartbeat', auth, async (req, res) => {
  await pool.query('UPDATE users SET is_online=1, last_seen_at=NOW() WHERE id=?', [req.user.id]).catch(() => {});
  res.json({ ok: true });
});
app.post('/api/presence/offline', auth, async (req, res) => {
  await pool.query('UPDATE users SET is_online=0, last_seen_at=NOW() WHERE id=?', [req.user.id]).catch(() => {});
  res.json({ ok: true });
});
app.post('/api/presence/contacts-consent', auth, async (req, res) => {
  await pool.query('UPDATE users SET contacts_consent=? WHERE id=?', [req.body?.allowed ? 1 : 0, req.user.id]).catch(() => {});
  res.json({ ok: true });
});
app.get('/api/presence/unread-summary', auth, async (req, res, next) => {
  try {
    const [rows] = await pool.query(
      'SELECT sender_id, COUNT(*) AS unread_count FROM direct_messages WHERE recipient_id=? AND is_read=0 GROUP BY sender_id',
      [req.user.id]
    );
    res.json({
      total_unread: rows.reduce((s, r) => s + Number(r.unread_count || 0), 0),
      by_sender: rows,
    });
  } catch (e) {
    next(e);
  }
});
app.get('/api/notifications', auth, async (req, res, next) => {
  try {
    const [rows] = await pool.query(
      'SELECT n.*, u.first_name AS actor_first_name, u.last_name AS actor_last_name FROM notifications n LEFT JOIN users u ON u.id=n.actor_id WHERE n.user_id=? ORDER BY n.id DESC LIMIT 50',
      [req.user.id]
    );
    res.json(rows);
  } catch (e) {
    next(e);
  }
});
app.post('/api/notifications/read-all', auth, async (req, res, next) => {
  try {
    await pool.query('UPDATE notifications SET is_read=1 WHERE user_id=?', [req.user.id]);
    res.json({ ok: true });
  } catch (e) {
    next(e);
  }
});

// Posts (strict public/follower/friend gating, shared original group metadata, reactions breakdown & polls)
async function attachSharedAndPollData(rows, uid) {
  if (!rows.length) return rows;
  const sharedIds = [...new Set(rows.map((r) => Number(r.shared_post_id)).filter(Boolean))];
  const sharedMap = new Map();
  if (sharedIds.length) {
    const [origs] = await pool.query(
      `SELECT p.*, u.first_name, u.last_name, u.avatar_url, u.is_verified_badge,
              g.id AS source_group_id, g.name AS source_group_name, g.privacy AS source_group_privacy
       FROM posts p
       JOIN users u ON u.id=p.author_id
       LEFT JOIN \`groups\` g ON g.id=p.group_id
       WHERE p.id IN (${sharedIds.map(() => '?').join(',')})`,
      sharedIds
    );
    for (const o of origs) sharedMap.set(Number(o.id), o);
  }
  const postIds = rows.map((r) => Number(r.id));
  const [polls] = await pool.query(`SELECT * FROM post_polls WHERE post_id IN (${postIds.map(() => '?').join(',')})`, postIds);
  const [votes] = await pool.query(
    `SELECT post_id, option_index, COUNT(*) AS cnt, MAX(user_id=?) AS mine FROM post_poll_votes WHERE post_id IN (${postIds.map(() => '?').join(',')}) GROUP BY post_id, option_index`,
    [uid, ...postIds]
  );
  const [rxBreakdown] = await pool.query(
    `SELECT post_id, type, COUNT(*) AS cnt FROM reactions WHERE post_id IN (${postIds.map(() => '?').join(',')}) GROUP BY post_id, type`,
    postIds
  );
  const rxMap = new Map();
  for (const rx of rxBreakdown) {
    const pid = Number(rx.post_id);
    if (!rxMap.has(pid)) rxMap.set(pid, {});
    rxMap.get(pid)[rx.type] = Number(rx.cnt || 0);
  }
  const pollMap = new Map();
  for (const pl of polls) {
    let opts = [];
    try {
      opts = JSON.parse(pl.options_json || '[]');
    } catch {}
    pollMap.set(Number(pl.post_id), {
      question: pl.question,
      options: opts.map((label, idx) => ({ index: idx, label, votes: 0, voted: false })),
    });
  }
  for (const v of votes) {
    const pl = pollMap.get(Number(v.post_id));
    if (pl && pl.options[v.option_index]) {
      pl.options[v.option_index].votes = Number(v.cnt || 0);
      if (Number(v.mine)) pl.options[v.option_index].voted = true;
    }
  }
  return rows.map((r) => {
    const orig = r.shared_post_id ? sharedMap.get(Number(r.shared_post_id)) || null : null;
    return {
      ...r,
      shared_post: orig,
      shared_group_id: orig?.source_group_id || null,
      shared_group_name: orig?.source_group_name || null,
      shared_group_privacy: orig?.source_group_privacy || null,
      reaction_counts: rxMap.get(Number(r.id)) || {},
      poll: pollMap.get(Number(r.id)) || null,
    };
  });
}

app.get('/api/posts/feed', auth, async (req, res, next) => {
  try {
    const uid = Number(req.user.id);
    const limit = Math.min(Number(req.query.limit || 25), 100);
    const offset = Math.max(Number(req.query.offset || 0), 0);
    const filter = String(req.query.filter || 'all');
    const sort = req.query.sort === 'relevant' ? 'reaction_count DESC, p.created_at DESC' : 'p.created_at DESC';
    const { senders, receivers } = (await tableExists('friendships'))
      ? await getFriendPairCols()
      : { senders: [], receivers: [] };

    const relClauses = ['p.author_id=?'],
      relParams = [uid];
    if (senders.length && receivers.length) {
      relClauses.push(
        `p.author_id IN (SELECT IF(${senders[0]}=?, ${receivers[0]}, ${senders[0]}) FROM friendships WHERE (${senders[0]}=? OR ${receivers[0]}=?) AND status='accepted')`
      );
      relParams.push(uid, uid, uid);
    }
    if (await tableExists('user_follows')) {
      relClauses.push('p.author_id IN (SELECT following_id FROM user_follows WHERE follower_id=?)');
      relParams.push(uid);
    }
    const relSql = `(${relClauses.join(' OR ')})`;

    let visibilityWhere;
    if (filter === 'following') {
      visibilityWhere = `(p.author_id=? OR (p.author_id IN (SELECT following_id FROM user_follows WHERE follower_id=?) AND p.privacy IN ('public','friends')))`;
    } else if (filter === 'close_friends') {
      visibilityWhere = `(p.author_id=? OR p.author_id IN (SELECT friend_id FROM close_friends WHERE user_id=?))`;
    } else {
      visibilityWhere = `(p.author_id=? OR p.privacy='public' OR (${relSql} AND p.privacy IN ('public','friends')) OR p.page_id IN (SELECT page_id FROM page_followers WHERE user_id=?))`;
    }
    const visParams =
      filter === 'following'
        ? [uid, uid]
        : filter === 'close_friends'
          ? [uid, uid]
          : [uid, ...relParams, uid];

    const [rows] = await pool.query(
      `SELECT p.*, u.first_name, u.last_name, u.avatar_url, u.is_verified_badge,
              g.name AS group_name, g.privacy AS group_privacy,
              (SELECT COUNT(*) FROM reactions rx WHERE rx.post_id=p.id) AS reaction_count,
              (SELECT COUNT(*) FROM comments cm WHERE cm.post_id=p.id) AS comment_count,
              (SELECT COUNT(*) FROM post_shares ps WHERE ps.post_id=p.id) AS share_count,
              (SELECT rx2.type FROM reactions rx2 WHERE rx2.post_id=p.id AND rx2.user_id=? LIMIT 1) AS my_reaction,
              EXISTS(SELECT 1 FROM saved_posts sp WHERE sp.post_id=p.id AND sp.user_id=?) AS is_saved
       FROM posts p
       JOIN users u ON u.id=p.author_id
       LEFT JOIN \`groups\` g ON g.id=p.group_id
       WHERE COALESCE(p.moderation_status,'active')='active' AND ${visibilityWhere}
         AND NOT EXISTS (SELECT 1 FROM blocks b WHERE b.block_type='profile' AND ((b.blocker_id=? AND b.blocked_id=p.author_id) OR (b.blocker_id=p.author_id AND b.blocked_id=?)))
         AND NOT EXISTS (SELECT 1 FROM hidden_posts h WHERE h.user_id=? AND h.post_id=p.id)
       ORDER BY ${sort} LIMIT ? OFFSET ?`,
      [uid, uid, ...visParams, uid, uid, uid, limit, offset]
    );
    res.json(await attachSharedAndPollData(rows, uid));
  } catch (e) {
    next(e);
  }
});
app.get('/api/posts/memories', auth, async (req, res, next) => {
  try {
    const uid = Number(req.user.id);
    const [rows] = await pool.query(
      "SELECT p.*, u.first_name, u.last_name, u.avatar_url, u.is_verified_badge FROM posts p JOIN users u ON u.id=p.author_id WHERE p.author_id=? AND p.created_at < DATE_SUB(NOW(), INTERVAL 1 DAY) ORDER BY p.created_at DESC LIMIT 20",
      [uid]
    );
    res.json(rows);
  } catch (e) {
    next(e);
  }
});
app.get('/api/posts/saved', auth, async (req, res, next) => {
  try {
    const [rows] = await pool.query(
      'SELECT p.*, u.first_name, u.last_name, u.avatar_url, u.is_verified_badge, g.name AS group_name, g.privacy AS group_privacy FROM saved_posts sp JOIN posts p ON p.id=sp.post_id JOIN users u ON u.id=p.author_id LEFT JOIN `groups` g ON g.id=p.group_id WHERE sp.user_id=? ORDER BY sp.created_at DESC',
      [req.user.id]
    );
    res.json(await attachSharedAndPollData(rows, Number(req.user.id)));
  } catch (e) {
    next(e);
  }
});
app.get('/api/posts/:id', auth, async (req, res, next) => {
  try {
    const [rows] = await pool.query(
      'SELECT p.*, u.first_name, u.last_name, u.avatar_url, u.is_verified_badge, g.name AS group_name, g.privacy AS group_privacy FROM posts p JOIN users u ON u.id=p.author_id LEFT JOIN `groups` g ON g.id=p.group_id WHERE p.id=?',
      [Number(req.params.id)]
    );
    if (!rows[0]) return res.status(404).json({ error: 'Post not found.' });
    const [enriched] = await attachSharedAndPollData(rows, Number(req.user.id));
    res.json(enriched);
  } catch (e) {
    next(e);
  }
});
app.post('/api/posts', auth, async (req, res, next) => {
  try {
    const privacy = ['public', 'friends', 'only_me'].includes(req.body.privacy) ? req.body.privacy : 'friends';
    const [r] = await pool.query(
      'INSERT INTO posts (author_id, group_id, page_id, content, feeling, location_tag, link_url, link_title, media_url, media_type, media_gallery_json, privacy, comments_enabled) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
      [
        req.user.id,
        req.body.groupId || null,
        req.body.pageId || null,
        req.body.content || '',
        req.body.feeling || null,
        req.body.locationTag || null,
        req.body.linkUrl || null,
        req.body.linkTitle || null,
        req.body.mediaUrl || null,
        req.body.mediaType || null,
        Array.isArray(req.body.mediaGallery) ? JSON.stringify(req.body.mediaGallery) : null,
        privacy,
        req.body.commentsEnabled === false ? 0 : 1,
      ]
    );
    const postId = r.insertId;
    if (req.body.pollQuestion && Array.isArray(req.body.pollOptions) && req.body.pollOptions.length >= 2) {
      await pool.query('INSERT INTO post_polls (post_id, question, options_json) VALUES (?, ?, ?)', [
        postId,
        String(req.body.pollQuestion).trim(),
        JSON.stringify(req.body.pollOptions.map((o) => String(o).trim()).filter(Boolean)),
      ]);
    }
    res.status(201).json({ id: postId });
  } catch (e) {
    next(e);
  }
});
app.post('/api/posts/:id/poll-vote', auth, async (req, res, next) => {
  try {
    await pool.query(
      'INSERT INTO post_poll_votes (post_id, user_id, option_index) VALUES (?, ?, ?) ON DUPLICATE KEY UPDATE option_index=VALUES(option_index)',
      [Number(req.params.id), req.user.id, Number(req.body.optionIndex || 0)]
    );
    res.json({ ok: true });
  } catch (e) {
    next(e);
  }
});
app.patch('/api/posts/:id/pin', auth, async (req, res, next) => {
  try {
    const postId = Number(req.params.id);
    const [[post]] = await pool.query('SELECT author_id, group_id FROM posts WHERE id=?', [postId]);
    if (!post) return res.status(404).json({ error: 'Post not found.' });
    let allowed = Number(post.author_id) === Number(req.user.id) || ROLE_RANK[req.user.role] >= 4;
    if (!allowed && post.group_id) {
      const [gm] = await pool.query(
        "SELECT role FROM group_members WHERE group_id=? AND user_id=? AND status='approved'",
        [post.group_id, req.user.id]
      );
      allowed = gm[0] && ['admin', 'moderator'].includes(gm[0].role);
    }
    if (!allowed) return res.status(403).json({ error: 'Cannot pin this post.' });
    const pinVal = req.body.isPinned === false ? 0 : 1;
    await pool.query('UPDATE posts SET is_pinned=? WHERE id=?', [pinVal, postId]);
    res.json({ ok: true, is_pinned: pinVal });
  } catch (e) {
    next(e);
  }
});
app.patch('/api/posts/:id', auth, async (req, res, next) => {
  try {
    await pool.query(
      'UPDATE posts SET content=COALESCE(?,content), privacy=COALESCE(?,privacy), comments_enabled=COALESCE(?,comments_enabled) WHERE id=? AND author_id=?',
      [
        req.body.content ?? null,
        req.body.privacy ?? null,
        req.body.commentsEnabled ?? null,
        Number(req.params.id),
        req.user.id,
      ]
    );
    res.json({ ok: true });
  } catch (e) {
    next(e);
  }
});
app.delete('/api/posts/:id', auth, async (req, res, next) => {
  try {
    const cond = ROLE_RANK[req.user.role] >= 4 ? 'id=?' : 'id=? AND author_id=?';
    const params = ROLE_RANK[req.user.role] >= 4 ? [Number(req.params.id)] : [Number(req.params.id), req.user.id];
    await pool.query(`DELETE FROM posts WHERE ${cond}`, params);
    res.json({ ok: true });
  } catch (e) {
    next(e);
  }
});
app.post('/api/posts/:id/save', auth, async (req, res, next) => {
  try {
    await pool.query('INSERT IGNORE INTO saved_posts (user_id, post_id) VALUES (?, ?)', [
      req.user.id,
      Number(req.params.id),
    ]);
    res.json({ saved: true });
  } catch (e) {
    next(e);
  }
});
app.delete('/api/posts/:id/save', auth, async (req, res, next) => {
  try {
    await pool.query('DELETE FROM saved_posts WHERE user_id=? AND post_id=?', [req.user.id, Number(req.params.id)]);
    res.json({ saved: false });
  } catch (e) {
    next(e);
  }
});
app.post('/api/posts/:id/hide', auth, async (req, res, next) => {
  try {
    await pool.query('INSERT IGNORE INTO hidden_posts (user_id, post_id) VALUES (?, ?)', [
      req.user.id,
      Number(req.params.id),
    ]);
    res.json({ hidden: true });
  } catch (e) {
    next(e);
  }
});
app.post('/api/posts/:id/share', auth, async (req, res, next) => {
  try {
    const postId = Number(req.params.id);
    const [orig] = await pool.query(
      'SELECT p.*, g.name AS group_name FROM posts p LEFT JOIN `groups` g ON g.id=p.group_id WHERE p.id=?',
      [postId]
    );
    if (!orig[0]) return res.status(404).json({ error: 'Post not found.' });
    const rootPostId = orig[0].shared_post_id || orig[0].id;
    const targetType = req.body.targetType === 'group' ? 'group' : 'profile';
    const targetId = targetType === 'group' ? Number(req.body.targetId || 0) || null : null;
    await pool.query(
      'INSERT INTO post_shares (post_id, user_id, target_type, target_id, caption) VALUES (?, ?, ?, ?, ?)',
      [rootPostId, req.user.id, targetType, targetId, req.body.caption || '']
    );
    const [ins] = await pool.query(
      'INSERT INTO posts (author_id, group_id, shared_post_id, content, privacy) VALUES (?, ?, ?, ?, ?)',
      [
        req.user.id,
        targetId,
        rootPostId,
        req.body.caption || '',
        ['public', 'friends', 'only_me'].includes(req.body.privacy) ? req.body.privacy : 'public',
      ]
    );
    await createNotification(
      orig[0].author_id,
      req.user.id,
      'share',
      'Post shared',
      orig[0].group_name
        ? `${req.user.first_name} shared a post from ${orig[0].group_name}.`
        : `${req.user.first_name} shared your post.`,
      'post',
      rootPostId
    );
    res.status(201).json({
      id: ins.insertId,
      sharedPostId: rootPostId,
      sourceGroupId: orig[0].group_id || null,
      sourceGroupName: orig[0].group_name || null,
    });
  } catch (e) {
    next(e);
  }
});
app.post('/api/reactions/:postId', auth, async (req, res, next) => {
  try {
    const postId = Number(req.params.postId);
    const type = normalizeReaction(req.body.type);
    if (!req.body.type || !type) {
      await pool.query('DELETE FROM reactions WHERE post_id=? AND user_id=?', [postId, req.user.id]);
    } else {
      await pool.query(
        'INSERT INTO reactions (post_id, user_id, type) VALUES (?, ?, ?) ON DUPLICATE KEY UPDATE type=VALUES(type)',
        [postId, req.user.id, type]
      );
    }
    res.json({ ok: true, type: type || null });
  } catch (e) {
    next(e);
  }
});
app.get('/api/posts/:postId/comments', auth, async (req, res, next) => {
  try {
    const [r] = await pool.query(
      `SELECT c.*, u.first_name, u.last_name, u.avatar_url,
              (SELECT COUNT(*) FROM comment_reactions cr WHERE cr.comment_id=c.id) AS reaction_count,
              (SELECT cr2.type FROM comment_reactions cr2 WHERE cr2.comment_id=c.id AND cr2.user_id=? LIMIT 1) AS my_reaction
       FROM comments c JOIN users u ON u.id=c.user_id WHERE c.post_id=? ORDER BY c.created_at ASC`,
      [req.user.id, Number(req.params.postId)]
    );
    res.json(r);
  } catch (e) {
    next(e);
  }
});
app.post('/api/posts/:postId/comments', auth, async (req, res, next) => {
  try {
    const postId = Number(req.params.postId);
    const [p] = await pool.query('SELECT author_id, comments_enabled FROM posts WHERE id=?', [postId]);
    if (!p[0]) return res.status(404).json({ error: 'Post not found.' });
    if (p[0].comments_enabled === 0) return res.status(403).json({ error: 'Comments are disabled.' });
    const [ins] = await pool.query('INSERT INTO comments (post_id, user_id, parent_id, content) VALUES (?, ?, ?, ?)', [
      postId,
      req.user.id,
      req.body.parentId || null,
      req.body.content,
    ]);
    await createNotification(
      p[0].author_id,
      req.user.id,
      'comment',
      'New comment',
      `${req.user.first_name} commented on your post.`,
      'post',
      postId
    );
    res.status(201).json({ id: ins.insertId });
  } catch (e) {
    next(e);
  }
});
app.patch('/api/comments/:id', auth, async (req, res, next) => {
  try {
    await pool.query('UPDATE comments SET content=?, updated_at=NOW() WHERE id=? AND user_id=?', [
      req.body.content,
      Number(req.params.id),
      req.user.id,
    ]);
    res.json({ ok: true });
  } catch (e) {
    next(e);
  }
});
app.delete('/api/comments/:id', auth, async (req, res, next) => {
  try {
    const cond = ROLE_RANK[req.user.role] >= 4 ? 'id=?' : 'id=? AND user_id=?';
    const params = ROLE_RANK[req.user.role] >= 4 ? [Number(req.params.id)] : [Number(req.params.id), req.user.id];
    await pool.query(`DELETE FROM comments WHERE ${cond}`, params);
    res.json({ ok: true });
  } catch (e) {
    next(e);
  }
});
app.post('/api/comments/:id/react', auth, async (req, res, next) => {
  try {
    const cid = Number(req.params.id);
    const type = normalizeReaction(req.body.type);
    if (!req.body.type || !type) {
      await pool.query('DELETE FROM comment_reactions WHERE comment_id=? AND user_id=?', [cid, req.user.id]);
    } else {
      await pool.query(
        'INSERT INTO comment_reactions (comment_id, user_id, type) VALUES (?, ?, ?) ON DUPLICATE KEY UPDATE type=VALUES(type)',
        [cid, req.user.id, type]
      );
    }
    res.json({ ok: true, type: type || null });
  } catch (e) {
    next(e);
  }
});

// Stories (strictly gated: self, public, or friends/followers)
app.get('/api/stories', auth, async (req, res, next) => {
  try {
    const uid = Number(req.user.id);
    const { senders, receivers } = (await tableExists('friendships'))
      ? await getFriendPairCols()
      : { senders: [], receivers: [] };
    const relClauses = ['s.user_id=?'],
      params = [uid];
    if (senders.length && receivers.length) {
      relClauses.push(
        `s.user_id IN (SELECT IF(${senders[0]}=?, ${receivers[0]}, ${senders[0]}) FROM friendships WHERE (${senders[0]}=? OR ${receivers[0]}=?) AND status='accepted')`
      );
      params.push(uid, uid, uid);
    }
    if (await tableExists('user_follows')) {
      relClauses.push('s.user_id IN (SELECT following_id FROM user_follows WHERE follower_id=?)');
      params.push(uid);
    }
    const [r] = await pool.query(
      `SELECT s.*, u.first_name, u.last_name, u.avatar_url
       FROM stories s JOIN users u ON u.id=s.user_id
       WHERE s.expires_at>NOW() AND (s.user_id=? OR s.privacy='public' OR (${relClauses.join(' OR ')} AND s.privacy='friends'))
         AND NOT EXISTS (SELECT 1 FROM blocks b WHERE b.block_type='profile' AND ((b.blocker_id=? AND b.blocked_id=s.user_id) OR (b.blocker_id=s.user_id AND b.blocked_id=?)))
       ORDER BY s.created_at DESC`,
      [uid, ...params, uid, uid]
    );
    res.json(r);
  } catch (e) {
    next(e);
  }
});
app.post('/api/stories', auth, async (req, res, next) => {
  try {
    const privacy = ['public', 'friends'].includes(req.body.privacy) ? req.body.privacy : 'friends';
    const [r] = await pool.query(
      'INSERT INTO stories (user_id, media_url, media_type, caption, privacy, expires_at) VALUES (?, ?, ?, ?, ?, ?)',
      [
        req.user.id,
        req.body.mediaUrl,
        req.body.mediaType || 'image',
        req.body.caption || '',
        privacy,
        new Date(Date.now() + 86400e3),
      ]
    );
    res.status(201).json({ id: r.insertId });
  } catch (e) {
    next(e);
  }
});
app.delete('/api/stories/:id', auth, async (req, res, next) => {
  try {
    await pool.query('DELETE FROM stories WHERE id=? AND user_id=?', [Number(req.params.id), req.user.id]);
    res.json({ ok: true });
  } catch (e) {
    next(e);
  }
});

// Groups, Pages, Events, Ads, Verification, Referrals, Marketplace & PYMK
app.get('/api/groups', auth, async (req, res, next) => {
  try {
    const [r] = await pool.query(
      `SELECT g.*, (SELECT COUNT(*) FROM group_members gm WHERE gm.group_id=g.id AND gm.status='approved') AS member_count,
              (SELECT gm2.status FROM group_members gm2 WHERE gm2.group_id=g.id AND gm2.user_id=? LIMIT 1) AS my_status,
              (SELECT gm3.role FROM group_members gm3 WHERE gm3.group_id=g.id AND gm3.user_id=? LIMIT 1) AS my_role
       FROM \`groups\` g ORDER BY g.created_at DESC`,
      [req.user.id, req.user.id]
    );
    res.json(r);
  } catch (e) {
    next(e);
  }
});
app.get('/api/groups/:id', auth, async (req, res, next) => {
  try {
    const [r] = await pool.query(
      `SELECT g.*, (SELECT COUNT(*) FROM group_members gm WHERE gm.group_id=g.id AND gm.status='approved') AS member_count,
              (SELECT gm2.status FROM group_members gm2 WHERE gm2.group_id=g.id AND gm2.user_id=? LIMIT 1) AS my_status,
              (SELECT gm3.role FROM group_members gm3 WHERE gm3.group_id=g.id AND gm3.user_id=? LIMIT 1) AS my_role
       FROM \`groups\` g WHERE g.id=?`,
      [req.user.id, req.user.id, Number(req.params.id)]
    );
    if (!r[0]) return res.status(404).json({ error: 'Group not found.' });
    res.json(r[0]);
  } catch (e) {
    next(e);
  }
});
app.get('/api/groups/:id/overview', auth, async (req, res, next) => {
  try {
    const gid = Number(req.params.id);
    const [[group]] = await pool.query(
      `SELECT g.*, (SELECT COUNT(*) FROM group_members gm WHERE gm.group_id=g.id AND gm.status='approved') AS member_count,
              (SELECT gm2.status FROM group_members gm2 WHERE gm2.group_id=g.id AND gm2.user_id=? LIMIT 1) AS my_status,
              (SELECT gm3.role FROM group_members gm3 WHERE gm3.group_id=g.id AND gm3.user_id=? LIMIT 1) AS my_role
       FROM \`groups\` g WHERE g.id=?`,
      [req.user.id, req.user.id, gid]
    );
    if (!group) return res.status(404).json({ error: 'Group not found.' });
    const [members] = await pool.query(
      'SELECT gm.*, u.first_name, u.last_name, u.avatar_url FROM group_members gm JOIN users u ON u.id=gm.user_id WHERE gm.group_id=? ORDER BY gm.joined_at DESC LIMIT 30',
      [gid]
    );
    const [photos] = await pool.query(
      "SELECT id, media_url, created_at FROM posts WHERE group_id=? AND media_type='image' AND media_url IS NOT NULL ORDER BY created_at DESC LIMIT 24",
      [gid]
    );
    const [videos] = await pool.query(
      "SELECT id, media_url, content, created_at FROM posts WHERE group_id=? AND media_type='video' AND media_url IS NOT NULL ORDER BY created_at DESC LIMIT 24",
      [gid]
    );
    const [events] = await pool.query('SELECT * FROM events WHERE group_id=? ORDER BY starts_at ASC LIMIT 20', [gid]).catch(() => [[]]);
    res.json({ group, members, photos, videos, events });
  } catch (e) {
    next(e);
  }
});
app.post('/api/groups', auth, async (req, res, next) => {
  try {
    const ownerCol = await getGroupOwnerCol();
    const cols = await getCols('groups');
    const ic = [],
      iv = [];
    if (ownerCol) {
      ic.push(ownerCol);
      iv.push(req.user.id);
    }
    ic.push('name');
    iv.push(req.body.name);
    if (cols.has('description')) {
      ic.push('description');
      iv.push(req.body.description || '');
    }
    if (cols.has('privacy')) {
      ic.push('privacy');
      iv.push(req.body.privacy || 'public');
    }
    if (cols.has('cover_url')) {
      ic.push('cover_url');
      iv.push(req.body.coverUrl || null);
    }
    const [r] = await pool.query(`INSERT INTO \`groups\` (${ic.join(',')}) VALUES (${ic.map(() => '?').join(',')})`, iv);
    await pool
      .query("INSERT INTO group_members (group_id, user_id, role, status) VALUES (?, ?, 'admin', 'approved')", [
        r.insertId,
        req.user.id,
      ])
      .catch(() => {});
    res.status(201).json({ id: r.insertId });
  } catch (e) {
    next(e);
  }
});
app.post('/api/groups/:id/join', auth, async (req, res, next) => {
  try {
    const gid = Number(req.params.id);
    const [g] = await pool.query('SELECT privacy FROM `groups` WHERE id=?', [gid]);
    const status = g[0]?.privacy === 'private' ? 'pending' : 'approved';
    await pool.query(
      "INSERT INTO group_members (group_id, user_id, role, status) VALUES (?, ?, 'member', ?) ON DUPLICATE KEY UPDATE status=VALUES(status)",
      [gid, req.user.id, status]
    );
    res.json({ ok: true, status });
  } catch (e) {
    next(e);
  }
});
app.patch('/api/groups/:id/members/:userId', auth, async (req, res, next) => {
  try {
    const gid = Number(req.params.id),
      mid = Number(req.params.userId);
    const [adminRows] = await pool.query(
      "SELECT role FROM group_members WHERE group_id=? AND user_id=? AND status='approved'",
      [gid, req.user.id]
    );
    if (!adminRows[0] || !['admin', 'moderator'].includes(adminRows[0].role)) {
      return res.status(403).json({ error: 'Group admin required.' });
    }
    const status = req.body.status ? String(req.body.status) : null;
    const role = req.body.role ? String(req.body.role) : null;
    if (status === 'removed') {
      await pool.query('DELETE FROM group_members WHERE group_id=? AND user_id=?', [gid, mid]);
    } else {
      await pool.query(
        'UPDATE group_members SET status=COALESCE(?,status), role=COALESCE(?,role) WHERE group_id=? AND user_id=?',
        [status, role, gid, mid]
      );
    }
    res.json({ ok: true });
  } catch (e) {
    next(e);
  }
});
app.post('/api/groups/:id/invite', auth, async (req, res, next) => {
  try {
    await pool.query('INSERT IGNORE INTO group_invites (group_id, inviter_id, invitee_id) VALUES (?, ?, ?)', [
      Number(req.params.id),
      req.user.id,
      Number(req.body.inviteeId),
    ]);
    res.status(201).json({ ok: true });
  } catch (e) {
    next(e);
  }
});
app.get('/api/groups/:id/members', auth, async (req, res, next) => {
  try {
    const [rows] = await pool.query(
      'SELECT gm.*, u.first_name, u.last_name, u.avatar_url FROM group_members gm JOIN users u ON u.id=gm.user_id WHERE gm.group_id=?',
      [Number(req.params.id)]
    );
    res.json(rows);
  } catch (e) {
    next(e);
  }
});
app.get('/api/groups/:id/posts', auth, async (req, res, next) => {
  try {
    const uid = Number(req.user.id);
    const [rows] = await pool.query(
      `SELECT p.*, u.first_name, u.last_name, u.avatar_url, u.is_verified_badge,
              g.name AS group_name, g.privacy AS group_privacy,
              (SELECT COUNT(*) FROM reactions rx WHERE rx.post_id=p.id) AS reaction_count,
              (SELECT COUNT(*) FROM comments cm WHERE cm.post_id=p.id) AS comment_count,
              (SELECT rx2.type FROM reactions rx2 WHERE rx2.post_id=p.id AND rx2.user_id=? LIMIT 1) AS my_reaction
       FROM posts p
       JOIN users u ON u.id=p.author_id
       LEFT JOIN \`groups\` g ON g.id=p.group_id
       WHERE p.group_id=? AND COALESCE(p.moderation_status,'active')='active'
       ORDER BY p.is_pinned DESC, p.created_at DESC`,
      [uid, Number(req.params.id)]
    );
    res.json(await attachSharedAndPollData(rows, uid));
  } catch (e) {
    next(e);
  }
});

app.get('/api/pages', auth, async (req, res, next) => {
  try {
    const [rows] = await pool.query(
      `SELECT pg.*, (SELECT COUNT(*) FROM page_followers pf WHERE pf.page_id=pg.id) AS follower_count,
              EXISTS(SELECT 1 FROM page_followers pf2 WHERE pf2.page_id=pg.id AND pf2.user_id=?) AS is_following,
              (pg.owner_id=? OR EXISTS(SELECT 1 FROM page_admins pa WHERE pa.page_id=pg.id AND pa.user_id=?)) AS can_manage
       FROM pages pg ORDER BY pg.created_at DESC`,
      [req.user.id, req.user.id, req.user.id]
    );
    res.json(rows);
  } catch (e) {
    next(e);
  }
});
app.get('/api/pages/:id', auth, async (req, res, next) => {
  try {
    const [rows] = await pool.query('SELECT * FROM pages WHERE id=?', [Number(req.params.id)]);
    if (!rows[0]) return res.status(404).json({ error: 'Page not found.' });
    res.json(rows[0]);
  } catch (e) {
    next(e);
  }
});
app.post('/api/pages', auth, async (req, res, next) => {
  try {
    const [r] = await pool.query(
      'INSERT INTO pages (owner_id, name, category, description, contact_email, website, avatar_url, cover_url) VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
      [
        req.user.id,
        req.body.name,
        req.body.category || 'Community',
        req.body.description || '',
        req.body.contactEmail || null,
        req.body.website || null,
        req.body.avatarUrl || null,
        req.body.coverUrl || null,
      ]
    );
    await pool.query("INSERT IGNORE INTO page_admins (page_id, user_id, role) VALUES (?, ?, 'owner')", [
      r.insertId,
      req.user.id,
    ]);
    await pool.query('INSERT IGNORE INTO page_followers (page_id, user_id) VALUES (?, ?)', [r.insertId, req.user.id]);
    res.status(201).json({ id: r.insertId });
  } catch (e) {
    next(e);
  }
});
app.post('/api/pages/:id/follow', auth, async (req, res, next) => {
  try {
    await pool.query('INSERT IGNORE INTO page_followers (page_id, user_id) VALUES (?, ?)', [
      Number(req.params.id),
      req.user.id,
    ]);
    res.json({ following: true });
  } catch (e) {
    next(e);
  }
});
app.delete('/api/pages/:id/follow', auth, async (req, res, next) => {
  try {
    await pool.query('DELETE FROM page_followers WHERE page_id=? AND user_id=?', [
      Number(req.params.id),
      req.user.id,
    ]);
    res.json({ following: false });
  } catch (e) {
    next(e);
  }
});

app.get('/api/events', auth, async (_req, res, next) => {
  try {
    const [rows] = await pool.query(
      'SELECT e.*, (SELECT COUNT(*) FROM event_rsvps er WHERE er.event_id=e.id AND er.status="going") AS going_count FROM events e ORDER BY e.starts_at ASC'
    );
    res.json(rows);
  } catch (e) {
    next(e);
  }
});
app.get('/api/events/:id', auth, async (req, res, next) => {
  try {
    const [rows] = await pool.query('SELECT * FROM events WHERE id=?', [Number(req.params.id)]);
    if (!rows[0]) return res.status(404).json({ error: 'Event not found.' });
    res.json(rows[0]);
  } catch (e) {
    next(e);
  }
});
app.post('/api/events', auth, async (req, res, next) => {
  try {
    const [r] = await pool.query(
      'INSERT INTO events (creator_id, group_id, title, description, location, starts_at) VALUES (?, ?, ?, ?, ?, ?)',
      [
        req.user.id,
        req.body.groupId || null,
        req.body.title,
        req.body.description || '',
        req.body.location || '',
        req.body.startsAt,
      ]
    );
    await pool.query("INSERT IGNORE INTO event_rsvps (event_id, user_id, status) VALUES (?, ?, 'going')", [
      r.insertId,
      req.user.id,
    ]);
    res.status(201).json({ id: r.insertId });
  } catch (e) {
    next(e);
  }
});
app.post('/api/events/:id/rsvp', auth, async (req, res, next) => {
  try {
    const status = ['going', 'interested', 'declined'].includes(req.body.status) ? req.body.status : 'interested';
    await pool.query(
      'INSERT INTO event_rsvps (event_id, user_id, status) VALUES (?, ?, ?) ON DUPLICATE KEY UPDATE status=VALUES(status)',
      [Number(req.params.id), req.user.id, status]
    );
    res.json({ ok: true, status });
  } catch (e) {
    next(e);
  }
});

// Ads (supports image uploads + running ads as a Page)
app.get('/api/ads', auth, async (_req, res, next) => {
  try {
    const [rows] = await pool.query(
      `SELECT a.*, p.name AS page_name, p.avatar_url AS page_avatar_url, u.first_name AS advertiser_first_name, u.last_name AS advertiser_last_name
       FROM ad_campaigns a
       LEFT JOIN pages p ON p.id=a.page_id
       JOIN users u ON u.id=a.advertiser_id
       ORDER BY a.id DESC`
    );
    res.json(rows);
  } catch (e) {
    next(e);
  }
});
app.post('/api/ads', auth, async (req, res, next) => {
  try {
    const pageId = req.body.pageId ? Number(req.body.pageId) : null;
    if (pageId && !(await canManagePage(req.user.id, pageId))) {
      return res.status(403).json({ error: 'You do not manage that Page.' });
    }
    const [r] = await pool.query(
      `INSERT INTO ad_campaigns
        (advertiser_id, page_id, title, copy_text, image_url, cta_label, cta_url, target_location, audience_type, post_id, budget_usd)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      [
        req.user.id,
        pageId,
        req.body.title,
        req.body.copyText || '',
        req.body.imageUrl || null,
        req.body.ctaLabel || 'Learn More',
        req.body.ctaUrl || null,
        req.body.targetLocation || req.user.location || '',
        req.body.audienceType || 'local',
        req.body.postId || null,
        Number(req.body.budgetUsd || 10),
      ]
    );
    res.status(201).json({ id: r.insertId });
  } catch (e) {
    next(e);
  }
});
app.patch('/api/ads/:id', auth, async (req, res, next) => {
  try {
    const id = Number(req.params.id);
    const [[ad]] = await pool.query('SELECT advertiser_id, page_id FROM ad_campaigns WHERE id=?', [id]);
    if (!ad) return res.status(404).json({ error: 'Ad not found.' });
    const ok = Number(ad.advertiser_id) === Number(req.user.id) || (ad.page_id && (await canManagePage(req.user.id, ad.page_id)));
    if (!ok) return res.status(403).json({ error: 'Forbidden.' });
    await pool.query(
      'UPDATE ad_campaigns SET status=COALESCE(?,status), budget_usd=COALESCE(?,budget_usd) WHERE id=?',
      [req.body.status || null, req.body.budgetUsd ?? null, id]
    );
    res.json({ ok: true });
  } catch (e) {
    next(e);
  }
});
app.post('/api/ads/:id/impression', auth, async (req, res, next) => {
  try {
    await pool.query('UPDATE ad_campaigns SET impressions=impressions+1 WHERE id=?', [Number(req.params.id)]);
    res.json({ ok: true });
  } catch (e) {
    next(e);
  }
});
app.post('/api/ads/:id/click', auth, async (req, res, next) => {
  try {
    await pool.query('UPDATE ad_campaigns SET clicks=clicks+1 WHERE id=?', [Number(req.params.id)]);
    res.json({ ok: true });
  } catch (e) {
    next(e);
  }
});

app.post('/api/verification/request', auth, async (req, res, next) => {
  try {
    const [r] = await pool.query(
      'INSERT INTO verification_requests (user_id, entity_type, entity_id, notes) VALUES (?, ?, ?, ?)',
      [req.user.id, req.body.entityType || 'user', Number(req.body.entityId || req.user.id), req.body.notes || '']
    );
    res.status(201).json({ id: r.insertId, status: 'pending' });
  } catch (e) {
    next(e);
  }
});
app.get('/api/referrals/me', auth, async (req, res, next) => {
  try {
    const [rows] = await pool.query('SELECT * FROM referral_rewards WHERE referrer_id=? ORDER BY id DESC', [
      req.user.id,
    ]);
    res.json({
      code: req.user.referral_code || `TWK-${req.user.id}`,
      balanceUsd: req.user.referral_balance_usd || 0,
      recruits: rows,
    });
  } catch (e) {
    next(e);
  }
});

// Marketplace (location-aware random/proximity-weighted feed)
app.get('/api/marketplace', auth, async (req, res, next) => {
  try {
    const q = String(req.query.q || '').trim().toLowerCase();
    const category = String(req.query.category || '').trim().toLowerCase();
    const locFilter = String(req.query.location || req.user.location || '').trim().toLowerCase();
    const nearMeOnly = String(req.query.nearMe || '') === '1';

    const [r] = await pool.query(
      `SELECT m.*, u.first_name, u.last_name, u.location AS seller_location,
              EXISTS(SELECT 1 FROM saved_listings sl WHERE sl.listing_id=m.id AND sl.user_id=?) AS is_saved
       FROM marketplace_listings m JOIN users u ON u.id=m.seller_id ORDER BY m.created_at DESC`,
      [req.user.id]
    );
    let items = r.map((row) => {
      const itemLoc = String(row.location || row.seller_location || '').toLowerCase();
      const isNear = Boolean(locFilter && itemLoc && (itemLoc.includes(locFilter) || locFilter.includes(itemLoc)));
      return { ...row, is_near_me: isNear, _score: (isNear ? 10 : 0) + Math.random() };
    });
    if (q) {
      items = items.filter(
        (it) =>
          String(it.title || '').toLowerCase().includes(q) ||
          String(it.description || '').toLowerCase().includes(q) ||
          String(it.location || '').toLowerCase().includes(q)
      );
    }
    if (category && category !== 'all') {
      items = items.filter((it) => String(it.category || '').toLowerCase() === category);
    }
    if (nearMeOnly) items = items.filter((it) => it.is_near_me);
    items.sort((a, b) => b._score - a._score);
    res.json(items.map(({ _score, ...rest }) => rest));
  } catch (e) {
    next(e);
  }
});
app.get('/api/marketplace/:id', auth, async (req, res, next) => {
  try {
    const id = Number(req.params.id);
    await pool.query('UPDATE marketplace_listings SET views_count=views_count+1 WHERE id=?', [id]).catch(() => {});
    const [r] = await pool.query(
      'SELECT m.*, u.first_name, u.last_name, u.location AS seller_location FROM marketplace_listings m JOIN users u ON u.id=m.seller_id WHERE m.id=?',
      [id]
    );
    if (!r[0]) return res.status(404).json({ error: 'Listing not found.' });
    res.json(r[0]);
  } catch (e) {
    next(e);
  }
});
app.post('/api/marketplace', auth, async (req, res, next) => {
  try {
    const [r] = await pool.query(
      'INSERT INTO marketplace_listings (seller_id, title, price, category, item_condition, location, description, media_url) VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
      [
        req.user.id,
        req.body.title,
        Number(req.body.price || 0),
        req.body.category || 'General',
        req.body.condition || 'Used - Good',
        req.body.location || req.user.location || '',
        req.body.description || '',
        req.body.mediaUrl || null,
      ]
    );
    res.status(201).json({ id: r.insertId });
  } catch (e) {
    next(e);
  }
});
app.patch('/api/marketplace/:id', auth, async (req, res, next) => {
  try {
    const id = Number(req.params.id);
    await pool.query(
      'UPDATE marketplace_listings SET title=COALESCE(?,title), price=COALESCE(?,price), location=COALESCE(?,location), status=COALESCE(?,status) WHERE id=? AND seller_id=?',
      [req.body.title ?? null, req.body.price ?? null, req.body.location ?? null, req.body.status ?? null, id, req.user.id]
    );
    res.json({ ok: true });
  } catch (e) {
    next(e);
  }
});
app.delete('/api/marketplace/:id', auth, async (req, res, next) => {
  try {
    await pool.query('DELETE FROM marketplace_listings WHERE id=? AND seller_id=?', [Number(req.params.id), req.user.id]);
    res.json({ ok: true });
  } catch (e) {
    next(e);
  }
});
app.post('/api/marketplace/:id/save', auth, async (req, res, next) => {
  try {
    await pool.query('INSERT IGNORE INTO saved_listings (user_id, listing_id) VALUES (?, ?)', [
      req.user.id,
      Number(req.params.id),
    ]);
    res.json({ ok: true });
  } catch (e) {
    next(e);
  }
});
app.get('/api/recommendations/pymk', auth, async (req, res, next) => {
  try {
    const [r] = await pool.query(
      'SELECT id, first_name, last_name, location FROM users WHERE id<>? AND COALESCE(is_suspended,0)=0 LIMIT 12',
      [req.user.id]
    );
    res.json(r);
  } catch (e) {
    next(e);
  }
});

// Reports, Settings & Admin
app.post('/api/reports', auth, async (req, res, next) => {
  try {
    const [r] = await pool.query(
      'INSERT INTO reports (reporter_id, target_type, target_id, reason, details) VALUES (?, ?, ?, ?, ?)',
      [req.user.id, req.body.targetType, Number(req.body.targetId), req.body.reason || 'Policy violation', req.body.details || '']
    );
    res.status(201).json({ id: r.insertId, status: 'open' });
  } catch (e) {
    next(e);
  }
});
app.get('/api/reports/mine', auth, async (req, res, next) => {
  try {
    const [rows] = await pool.query('SELECT * FROM reports WHERE reporter_id=? ORDER BY id DESC', [req.user.id]);
    res.json(rows);
  } catch (e) {
    next(e);
  }
});
app.get('/api/settings', auth, async (_req, res, next) => {
  try {
    const [rows] = await pool.query('SELECT setting_key, setting_value FROM platform_settings');
    res.json(Object.fromEntries(rows.map((r) => [r.setting_key, r.setting_value])));
  } catch (e) {
    next(e);
  }
});
app.patch('/api/settings', auth, requireRole('admin'), async (req, res, next) => {
  try {
    for (const [k, v] of Object.entries(req.body || {})) {
      await pool.query(
        'INSERT INTO platform_settings (setting_key, setting_value, updated_by) VALUES (?, ?, ?) ON DUPLICATE KEY UPDATE setting_value=VALUES(setting_value), updated_by=VALUES(updated_by)',
        [String(k), String(v), req.user.id]
      );
    }
    res.json({ ok: true });
  } catch (e) {
    next(e);
  }
});
app.get('/api/admin/overview', auth, requireRole('moderator'), async (_req, res, next) => {
  try {
    const [[[users]], [[posts]], [[groups]], [[pages]], [[openReports]]] = await Promise.all([
      pool.query('SELECT COUNT(*) AS cnt FROM users'),
      pool.query('SELECT COUNT(*) AS cnt FROM posts'),
      pool.query('SELECT COUNT(*) AS cnt FROM `groups`'),
      pool.query('SELECT COUNT(*) AS cnt FROM pages'),
      pool.query("SELECT COUNT(*) AS cnt FROM reports WHERE status IN ('open','reviewing')"),
    ]);
    res.json({
      users: users.cnt,
      posts: posts.cnt,
      groups: groups.cnt,
      pages: pages.cnt,
      openReports: openReports.cnt,
    });
  } catch (e) {
    next(e);
  }
});
app.get('/api/admin/users', auth, requireRole('admin'), async (req, res, next) => {
  try {
    const q = `%${String(req.query.q || '').trim()}%`;
    const [rows] = await pool.query(
      'SELECT id, first_name, last_name, email, role, account_status, is_suspended, is_verified_badge, created_at FROM users WHERE first_name LIKE ? OR last_name LIKE ? OR email LIKE ? ORDER BY id DESC LIMIT 100',
      [q, q, q]
    );
    res.json(rows);
  } catch (e) {
    next(e);
  }
});
app.patch('/api/admin/users/:id', auth, requireRole('admin'), async (req, res, next) => {
  try {
    const targetId = Number(req.params.id);
    if (req.body.role && ROLE_RANK[req.user.role] < 6) {
      return res.status(403).json({ error: 'Super admin required.' });
    }
    await pool.query(
      'UPDATE users SET role=COALESCE(?,role), is_suspended=COALESCE(?,is_suspended), suspension_reason=COALESCE(?,suspension_reason), is_verified_badge=COALESCE(?,is_verified_badge) WHERE id=?',
      [
        req.body.role ?? null,
        req.body.isSuspended ?? null,
        req.body.suspensionReason ?? null,
        req.body.isVerifiedBadge ?? null,
        targetId,
      ]
    );
    await logAdminAction(req.user.id, 'update_user', 'user', targetId, req.body);
    res.json({ ok: true });
  } catch (e) {
    next(e);
  }
});
app.get('/api/admin/reports', auth, requireRole('moderator'), async (_req, res, next) => {
  try {
    const [rows] = await pool.query('SELECT * FROM reports ORDER BY id DESC LIMIT 100');
    res.json(rows);
  } catch (e) {
    next(e);
  }
});
app.patch('/api/admin/reports/:id', auth, requireRole('moderator'), async (req, res, next) => {
  try {
    const rid = Number(req.params.id);
    const { status = 'resolved', resolutionAction = null, removeTarget = false } = req.body;
    const [[rep]] = await pool.query('SELECT * FROM reports WHERE id=?', [rid]);
    if (rep && removeTarget) {
      if (rep.target_type === 'post') await pool.query("UPDATE posts SET moderation_status='removed' WHERE id=?", [rep.target_id]);
      if (rep.target_type === 'comment') await pool.query('DELETE FROM comments WHERE id=?', [rep.target_id]);
      if (rep.target_type === 'user') await pool.query('UPDATE users SET is_suspended=1 WHERE id=?', [rep.target_id]);
    }
    await pool.query(
      'UPDATE reports SET status=?, resolution_action=?, reviewed_by=?, reviewed_at=NOW() WHERE id=?',
      [status, resolutionAction, req.user.id, rid]
    );
    await logAdminAction(req.user.id, 'review_report', 'report', rid, { status, resolutionAction, removeTarget });
    res.json({ ok: true });
  } catch (e) {
    next(e);
  }
});
app.get('/api/admin/audit-logs', auth, requireRole('admin'), async (_req, res, next) => {
  try {
    const [rows] = await pool.query(
      'SELECT l.*, u.first_name, u.last_name FROM admin_audit_logs l LEFT JOIN users u ON u.id=l.actor_id ORDER BY l.id DESC LIMIT 100'
    );
    res.json(rows);
  } catch (e) {
    next(e);
  }
});

// Search
app.get('/api/search', auth, async (req, res, next) => {
  try {
    const type = String(req.query.type || 'all'),
      q = `%${String(req.query.q || '').trim()}%`;
    const users =
      type === 'all' || type === 'users'
        ? (
            await pool.query(
              'SELECT id, first_name, last_name, email, avatar_url, is_verified_badge FROM users WHERE (first_name LIKE ? OR last_name LIKE ? OR email LIKE ? OR username LIKE ?) AND COALESCE(is_suspended,0)=0 LIMIT 20',
              [q, q, q, q]
            )
          )[0]
        : [];
    const groups =
      type === 'all' || type === 'groups'
        ? (await pool.query('SELECT * FROM `groups` WHERE name LIKE ? OR description LIKE ? LIMIT 20', [q, q]))[0]
        : [];
    const pages =
      type === 'all' || type === 'pages'
        ? (await pool.query('SELECT * FROM pages WHERE name LIKE ? OR description LIKE ? LIMIT 20', [q, q]))[0]
        : [];
    const posts =
      type === 'all' || type === 'posts'
        ? (
            await pool.query(
              "SELECT p.*, u.first_name, u.last_name, u.avatar_url, g.name AS group_name, g.privacy AS group_privacy FROM posts p JOIN users u ON u.id=p.author_id LEFT JOIN `groups` g ON g.id=p.group_id WHERE COALESCE(p.moderation_status,'active')='active' AND p.privacy='public' AND p.content LIKE ? ORDER BY p.created_at DESC LIMIT 20",
              [q]
            )
          )[0]
        : [];
    res.json({ users, groups, pages, posts });
  } catch (e) {
    next(e);
  }
});

// SPA fallback
if (indexHtmlPath) {
  app.get('*', (req, res, next) => {
    if (req.path.startsWith('/api/') || req.path.startsWith('/uploads/')) return next();
    res.sendFile(indexHtmlPath);
  });
}

app.use((req, res) =>
  res.status(404).json({ error: `Route not found: ${req.method} ${req.originalUrl}` })
);
app.use((err, _req, res, _next) => {
  if (err?.type === 'entity.parse.failed') {
    return res.status(400).json({ error: 'Invalid JSON request body.' });
  }
  res.status(err?.status || 500).json({ error: err?.message || 'Server error' });
});

const PORT = process.env.PORT || 5000;
initDb()
  .then(() => app.listen(PORT, () => console.log(`Twikky backend listening on ${PORT}`)))
  .catch((err) => {
    console.error('Failed to initialize DB:', err);
    process.exit(1);
  });