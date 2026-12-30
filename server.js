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
app.use(cors({ origin: true, credentials: true }));
app.use(express.json({ limit: '15mb' }));
app.use(morgan('combined'));

const uploadDir = path.join(__dirname, 'uploads');
fs.mkdirSync(uploadDir, { recursive: true });
app.use('/uploads', express.static(uploadDir, { maxAge: '7d' }));

const indexHtmlPath = ['index_4.html', 'index_3.html', 'index.html']
  .map((f) => path.join(__dirname, f))
  .find((p) => fs.existsSync(p));

const upload = multer({
  storage: multer.diskStorage({
    destination: (_req, _file, cb) => cb(null, uploadDir),
    filename: (_req, file, cb) => {
      const ext = path.extname(file.originalname || '').toLowerCase() || '.webm';
      cb(null, `${Date.now()}-${crypto.randomBytes(6).toString('hex')}${ext}`);
    },
  }),
  limits: { fileSize: 150 * 1024 * 1024 },
});

const pool = mysql.createPool({
  host: process.env.TIDB_HOST || process.env.DB_HOST || 'localhost',
  port: Number(process.env.TIDB_PORT || process.env.DB_PORT || 4000),
  user: process.env.TIDB_USER || process.env.DB_USER || 'root',
  password: process.env.TIDB_PASSWORD || process.env.DB_PASSWORD || '',
  database: process.env.TIDB_DATABASE || process.env.DB_NAME || 'twikky',
  waitForConnections: true,
  connectionLimit: 10,
  charset: 'utf8mb4',
  ssl: (process.env.TIDB_ENABLE_SSL || 'true').toLowerCase() === 'true' ? { minVersion: 'TLSv1.2' } : undefined,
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

// In-memory SSE clients for instant real-time WebRTC signaling & call rings
const sseClients = new Map(); // userId -> Set<res>
function pushRealtimeEvent(userId, event, payload) {
  const uid = Number(userId);
  const clients = sseClients.get(uid);
  if (!clients || !clients.size) return;
  const frame = `event: ${event}\ndata: ${JSON.stringify(payload)}\n\n`;
  for (const res of clients) {
    try { res.write(frame); } catch {}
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
function sha256(val) {
  return crypto.createHash('sha256').update(String(val)).digest('hex');
}
function signToken(sub, role = 'user', sessionId = null) {
  const h = Buffer.from(JSON.stringify({ alg: 'HS256', typ: 'JWT' })).toString('base64url');
  const p = Buffer.from(JSON.stringify({ sub, role, sid: sessionId, exp: Date.now() + 7 * 86400e3 })).toString('base64url');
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
  const senders = ['requester_id', 'user_id'].filter((c) => cols.has(c));
  const receivers = ['addressee_id', 'friend_id'].filter((c) => cols.has(c));
  return { cols, senders, receivers };
}
async function getGroupOwnerCol() {
  const cols = await getCols('groups');
  for (const c of ['creator_id', 'owner_id', 'created_by', 'user_id']) {
    if (cols.has(c)) return c;
  }
  return null;
}

async function createNotification(userId, actorId, type, title, body, targetType = null, targetId = null) {
  if (!userId || Number(userId) === Number(actorId)) return;
  await pool.query(
    `INSERT INTO notifications (user_id, actor_id, type, title, body, target_type, target_id)
     VALUES (?, ?, ?, ?, ?, ?, ?)`,
    [Number(userId), actorId ? Number(actorId) : null, type, title, body || '', targetType, targetId]
  ).catch(() => {});
}

async function logAdminAction(actorId, action, targetType, targetId, details = {}) {
  await pool.query(
    `INSERT INTO admin_audit_logs (actor_id, action, target_type, target_id, details_json)
     VALUES (?, ?, ?, ?, ?)`,
    [actorId, action, targetType, targetId ? String(targetId) : null, JSON.stringify(details)]
  ).catch(() => {});
}

async function auth(req, res, next) {
  const hdr = req.headers.authorization || '';
  const rawToken = hdr.startsWith('Bearer ') ? hdr.slice(7) : (req.query.token || '');
  const decoded = verifyToken(rawToken);
  if (!decoded) return res.status(401).json({ error: 'Unauthorized' });

  if (decoded.sid && (await tableExists('user_sessions'))) {
    const [sess] = await pool.query(
      'SELECT id FROM user_sessions WHERE id = ? AND user_id = ? AND revoked_at IS NULL LIMIT 1',
      [decoded.sid, decoded.sub]
    );
    if (!sess.length) return res.status(401).json({ error: 'Session revoked or expired' });
    await pool.query('UPDATE user_sessions SET last_active_at = NOW() WHERE id = ?', [decoded.sid]).catch(() => {});
  }

  const [rows] = await pool.query('SELECT * FROM users WHERE id = ?', [decoded.sub]);
  if (!rows[0]) return res.status(401).json({ error: 'Unauthorized' });
  if (rows[0].is_suspended || rows[0].account_status === 'suspended') {
    return res.status(403).json({ error: 'Account suspended.' });
  }
  req.user = sanitizeUser(rows[0]);
  req.sessionId = decoded.sid || null;
  next();
}

function requireRole(minRole) {
  return (req, res, next) => {
    const current = ROLE_RANK[req.user?.role || 'user'] || 1;
    const needed = ROLE_RANK[minRole] || 5;
    if (current < needed) return res.status(403).json({ error: 'Insufficient permissions.' });
    next();
  };
}

async function areFriends(a, b) {
  if (!(await tableExists('friendships'))) return false;
  const { senders, receivers } = await getFriendPairCols();
  if (!senders.length || !receivers.length) return false;
  const conds = [], params = [];
  for (const s of senders) {
    for (const r of receivers) {
      conds.push(`((${s} = ? AND ${r} = ?) OR (${s} = ? AND ${r} = ?))`);
      params.push(a, b, b, a);
    }
  }
  const [rows] = await pool.query(
    `SELECT 1 FROM friendships WHERE (${conds.join(' OR ')}) AND status = 'accepted' LIMIT 1`,
    params
  );
  return rows.length > 0;
}

async function isFollowing(followerId, targetId) {
  if (!(await tableExists('user_follows'))) return false;
  const [rows] = await pool.query(
    'SELECT 1 FROM user_follows WHERE follower_id = ? AND following_id = ? LIMIT 1',
    [followerId, targetId]
  );
  return rows.length > 0;
}

async function isBlocked(blockerId, blockedId, type = null) {
  if (!(await tableExists('blocks'))) return false;
  const sql = type
    ? 'SELECT 1 FROM blocks WHERE blocker_id = ? AND blocked_id = ? AND block_type = ? LIMIT 1'
    : 'SELECT 1 FROM blocks WHERE blocker_id = ? AND blocked_id = ? LIMIT 1';
  const params = type ? [blockerId, blockedId, type] : [blockerId, blockedId];
  const [rows] = await pool.query(sql, params);
  return rows.length > 0;
}

async function initDb() {
  await pool.query('SELECT 1');

  await pool.query(`CREATE TABLE IF NOT EXISTS users (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    first_name VARCHAR(80) NOT NULL,
    last_name VARCHAR(80) NOT NULL,
    email VARCHAR(180) NOT NULL UNIQUE,
    phone VARCHAR(40) DEFAULT NULL,
    password_hash VARCHAR(255) NOT NULL,
    avatar_url VARCHAR(500) DEFAULT NULL,
    cover_url VARCHAR(500) DEFAULT NULL,
    bio TEXT DEFAULT NULL,
    about TEXT DEFAULT NULL,
    relationship_status VARCHAR(60) DEFAULT NULL,
    school VARCHAR(140) DEFAULT NULL,
    university VARCHAR(140) DEFAULT NULL,
    stats_visibility VARCHAR(24) NOT NULL DEFAULT 'everyone',
    contacts_consent TINYINT(1) NOT NULL DEFAULT 0,
    is_online TINYINT(1) NOT NULL DEFAULT 0,
    last_seen_at TIMESTAMP NULL DEFAULT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
  )`);

  await ensureColumn('users', 'role', "VARCHAR(32) NOT NULL DEFAULT 'user'");
  await ensureColumn('users', 'username', 'VARCHAR(80) DEFAULT NULL');
  await ensureColumn('users', 'location', 'VARCHAR(140) DEFAULT NULL');
  await ensureColumn('users', 'workplace', 'VARCHAR(140) DEFAULT NULL');
  await ensureColumn('users', 'interests', 'TEXT DEFAULT NULL');
  await ensureColumn('users', 'email_verified', 'TINYINT(1) NOT NULL DEFAULT 0');
  await ensureColumn('users', 'phone_verified', 'TINYINT(1) NOT NULL DEFAULT 0');
  await ensureColumn('users', 'two_factor_enabled', 'TINYINT(1) NOT NULL DEFAULT 0');
  await ensureColumn('users', 'two_factor_secret', 'VARCHAR(128) DEFAULT NULL');
  await ensureColumn('users', 'is_verified_badge', 'TINYINT(1) NOT NULL DEFAULT 0');
  await ensureColumn('users', 'account_status', "VARCHAR(24) NOT NULL DEFAULT 'active'");
  await ensureColumn('users', 'is_suspended', 'TINYINT(1) NOT NULL DEFAULT 0');
  await ensureColumn('users', 'suspension_reason', 'VARCHAR(255) DEFAULT NULL');
  await ensureColumn('users', 'profile_visibility', "VARCHAR(24) NOT NULL DEFAULT 'everyone'");
  await ensureColumn('users', 'friend_request_privacy', "VARCHAR(24) NOT NULL DEFAULT 'everyone'");
  await ensureColumn('users', 'referral_code', 'VARCHAR(32) DEFAULT NULL');
  await ensureColumn('users', 'referred_by', 'BIGINT DEFAULT NULL');
  await ensureColumn('users', 'referral_balance_usd', 'DECIMAL(10,2) NOT NULL DEFAULT 0.00');

  await pool.query(`CREATE TABLE IF NOT EXISTS friendships (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    requester_id BIGINT NOT NULL,
    addressee_id BIGINT NOT NULL,
    status ENUM('pending','accepted','declined') NOT NULL DEFAULT 'pending',
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    UNIQUE KEY uq_friend_pair (requester_id, addressee_id)
  )`);

  await pool.query(`CREATE TABLE IF NOT EXISTS posts (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    author_id BIGINT NOT NULL,
    content TEXT,
    media_url VARCHAR(500) DEFAULT NULL,
    media_type VARCHAR(24) DEFAULT NULL,
    privacy ENUM('public','friends','only_me') NOT NULL DEFAULT 'friends',
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
  )`);
  await ensureColumn('posts', 'group_id', 'BIGINT DEFAULT NULL');
  await ensureColumn('posts', 'page_id', 'BIGINT DEFAULT NULL');
  await ensureColumn('posts', 'link_url', 'VARCHAR(500) DEFAULT NULL');
  await ensureColumn('posts', 'link_title', 'VARCHAR(220) DEFAULT NULL');
  await ensureColumn('posts', 'media_gallery_json', 'LONGTEXT DEFAULT NULL');
  await ensureColumn('posts', 'comments_enabled', 'TINYINT(1) NOT NULL DEFAULT 1');
  await ensureColumn('posts', 'is_sponsored', 'TINYINT(1) NOT NULL DEFAULT 0');
  await ensureColumn('posts', 'moderation_status', "VARCHAR(24) NOT NULL DEFAULT 'active'");

  await pool.query(`CREATE TABLE IF NOT EXISTS comments (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    post_id BIGINT NOT NULL,
    user_id BIGINT NOT NULL,
    content TEXT NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
  )`);
  await ensureColumn('comments', 'parent_id', 'BIGINT DEFAULT NULL');
  await ensureColumn('comments', 'updated_at', 'TIMESTAMP NULL DEFAULT NULL');

  await pool.query(`CREATE TABLE IF NOT EXISTS reactions (
    post_id BIGINT NOT NULL,
    user_id BIGINT NOT NULL,
    type VARCHAR(24) NOT NULL DEFAULT 'like',
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (post_id, user_id)
  )`);

  await pool.query(`CREATE TABLE IF NOT EXISTS stories (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    user_id BIGINT NOT NULL,
    media_url VARCHAR(500) NOT NULL,
    media_type VARCHAR(24) NOT NULL DEFAULT 'image',
    caption VARCHAR(255) DEFAULT '',
    privacy ENUM('public','friends') NOT NULL DEFAULT 'public',
    expires_at TIMESTAMP NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
  )`);

  await pool.query(`CREATE TABLE IF NOT EXISTS \`groups\` (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    creator_id BIGINT NOT NULL,
    name VARCHAR(160) NOT NULL,
    description TEXT,
    privacy ENUM('public','private') NOT NULL DEFAULT 'public',
    cover_url VARCHAR(500) DEFAULT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
  )`);
  await pool.query(`CREATE TABLE IF NOT EXISTS group_members (
    group_id BIGINT NOT NULL,
    user_id BIGINT NOT NULL,
    role VARCHAR(24) NOT NULL DEFAULT 'member',
    status VARCHAR(24) NOT NULL DEFAULT 'approved',
    joined_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (group_id, user_id)
  )`);

  await pool.query(`CREATE TABLE IF NOT EXISTS direct_messages (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    sender_id BIGINT NOT NULL,
    recipient_id BIGINT NOT NULL,
    body TEXT,
    media_url VARCHAR(500) DEFAULT NULL,
    message_type ENUM('text','image','audio','video') NOT NULL DEFAULT 'text',
    is_request TINYINT(1) NOT NULL DEFAULT 0,
    is_read TINYINT(1) NOT NULL DEFAULT 0,
    delivered_at TIMESTAMP NULL DEFAULT NULL,
    read_at TIMESTAMP NULL DEFAULT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_dm_pair (sender_id, recipient_id, id),
    INDEX idx_dm_recipient (recipient_id, is_request, is_read)
  )`);
  await pool.query(`CREATE TABLE IF NOT EXISTS conversations (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    title VARCHAR(160) DEFAULT NULL,
    is_group TINYINT(1) NOT NULL DEFAULT 1,
    created_by BIGINT NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
  )`);
  await pool.query(`CREATE TABLE IF NOT EXISTS conversation_members (
    conversation_id BIGINT NOT NULL,
    user_id BIGINT NOT NULL,
    role VARCHAR(24) NOT NULL DEFAULT 'member',
    last_read_message_id BIGINT DEFAULT 0,
    joined_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (conversation_id, user_id)
  )`);
  await pool.query(`CREATE TABLE IF NOT EXISTS conversation_messages (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    conversation_id BIGINT NOT NULL,
    sender_id BIGINT NOT NULL,
    body TEXT,
    media_url VARCHAR(500) DEFAULT NULL,
    message_type VARCHAR(24) NOT NULL DEFAULT 'text',
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_cm_conv (conversation_id, id)
  )`);
  await pool.query(`CREATE TABLE IF NOT EXISTS typing_indicators (
    user_id BIGINT NOT NULL,
    target_key VARCHAR(80) NOT NULL,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    PRIMARY KEY (user_id, target_key)
  )`);

  // 1-to-1 & Group Audio/Video Calling Tables
  await pool.query(`CREATE TABLE IF NOT EXISTS call_sessions (
    id VARCHAR(64) PRIMARY KEY,
    call_type ENUM('audio','video') NOT NULL DEFAULT 'audio',
    mode ENUM('direct','group') NOT NULL DEFAULT 'direct',
    title VARCHAR(160) DEFAULT NULL,
    conversation_id BIGINT DEFAULT NULL,
    host_id BIGINT NOT NULL,
    status ENUM('ringing','active','ended') NOT NULL DEFAULT 'ringing',
    started_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    ended_at TIMESTAMP NULL DEFAULT NULL
  )`);
  await pool.query(`CREATE TABLE IF NOT EXISTS call_participants (
    call_id VARCHAR(64) NOT NULL,
    user_id BIGINT NOT NULL,
    status ENUM('invited','joined','declined','left') NOT NULL DEFAULT 'invited',
    audio_enabled TINYINT(1) NOT NULL DEFAULT 1,
    video_enabled TINYINT(1) NOT NULL DEFAULT 1,
    joined_at TIMESTAMP NULL DEFAULT NULL,
    left_at TIMESTAMP NULL DEFAULT NULL,
    PRIMARY KEY (call_id, user_id)
  )`);
  await pool.query(`CREATE TABLE IF NOT EXISTS call_signals (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    call_id VARCHAR(64) NOT NULL,
    from_user_id BIGINT NOT NULL,
    to_user_id BIGINT NOT NULL,
    signal_type ENUM('offer','answer','ice','mute','video_toggle','hangup') NOT NULL,
    payload_json LONGTEXT NOT NULL,
    consumed TINYINT(1) NOT NULL DEFAULT 0,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_cs_to (to_user_id, consumed, id),
    INDEX idx_cs_call (call_id, id)
  )`);

  await pool.query(`CREATE TABLE IF NOT EXISTS marketplace_listings (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    seller_id BIGINT NOT NULL,
    title VARCHAR(180) NOT NULL,
    price DECIMAL(12,2) NOT NULL DEFAULT 0.00,
    currency VARCHAR(10) NOT NULL DEFAULT 'USD',
    category VARCHAR(80) NOT NULL DEFAULT 'General',
    item_condition VARCHAR(40) NOT NULL DEFAULT 'Used - Good',
    location VARCHAR(140) DEFAULT '',
    description TEXT,
    media_url VARCHAR(500) DEFAULT NULL,
    status ENUM('available','pending','sold') NOT NULL DEFAULT 'available',
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
  )`);
  await pool.query(`CREATE TABLE IF NOT EXISTS blocks (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    blocker_id BIGINT NOT NULL,
    blocked_id BIGINT NOT NULL,
    block_type ENUM('profile','messages') NOT NULL DEFAULT 'profile',
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    UNIQUE KEY uq_block (blocker_id, blocked_id, block_type)
  )`);
  await pool.query(`CREATE TABLE IF NOT EXISTS user_follows (
    follower_id BIGINT NOT NULL,
    following_id BIGINT NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (follower_id, following_id)
  )`);
  await pool.query(`CREATE TABLE IF NOT EXISTS pages (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    owner_id BIGINT NOT NULL,
    name VARCHAR(160) NOT NULL,
    category VARCHAR(80) DEFAULT 'Community',
    description TEXT,
    contact_email VARCHAR(160) DEFAULT NULL,
    website VARCHAR(255) DEFAULT NULL,
    avatar_url VARCHAR(500) DEFAULT NULL,
    cover_url VARCHAR(500) DEFAULT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
  )`);
  await pool.query(`CREATE TABLE IF NOT EXISTS page_followers (
    page_id BIGINT NOT NULL,
    user_id BIGINT NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (page_id, user_id)
  )`);
  await pool.query(`CREATE TABLE IF NOT EXISTS page_admins (
    page_id BIGINT NOT NULL,
    user_id BIGINT NOT NULL,
    role VARCHAR(24) NOT NULL DEFAULT 'admin',
    PRIMARY KEY (page_id, user_id)
  )`);
  await pool.query(`CREATE TABLE IF NOT EXISTS group_invites (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    group_id BIGINT NOT NULL,
    inviter_id BIGINT NOT NULL,
    invitee_id BIGINT NOT NULL,
    status VARCHAR(24) NOT NULL DEFAULT 'pending',
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    UNIQUE KEY uq_group_invite (group_id, invitee_id)
  )`);
  await pool.query(`CREATE TABLE IF NOT EXISTS notifications (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    user_id BIGINT NOT NULL,
    actor_id BIGINT DEFAULT NULL,
    type VARCHAR(48) NOT NULL,
    title VARCHAR(180) NOT NULL,
    body TEXT,
    target_type VARCHAR(40) DEFAULT NULL,
    target_id BIGINT DEFAULT NULL,
    is_read TINYINT(1) NOT NULL DEFAULT 0,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_notif_user (user_id, is_read, id)
  )`);
  await pool.query(`CREATE TABLE IF NOT EXISTS saved_posts (
    user_id BIGINT NOT NULL,
    post_id BIGINT NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (user_id, post_id)
  )`);
  await pool.query(`CREATE TABLE IF NOT EXISTS hidden_posts (
    user_id BIGINT NOT NULL,
    post_id BIGINT NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (user_id, post_id)
  )`);
  await pool.query(`CREATE TABLE IF NOT EXISTS post_shares (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    post_id BIGINT NOT NULL,
    user_id BIGINT NOT NULL,
    target_type VARCHAR(24) NOT NULL DEFAULT 'profile',
    target_id BIGINT DEFAULT NULL,
    caption TEXT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
  )`);
  await pool.query(`CREATE TABLE IF NOT EXISTS comment_reactions (
    comment_id BIGINT NOT NULL,
    user_id BIGINT NOT NULL,
    type VARCHAR(24) NOT NULL DEFAULT 'like',
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (comment_id, user_id)
  )`);
  await pool.query(`CREATE TABLE IF NOT EXISTS reports (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    reporter_id BIGINT NOT NULL,
    target_type ENUM('user','post','comment','page','group') NOT NULL,
    target_id BIGINT NOT NULL,
    reason VARCHAR(120) NOT NULL,
    details TEXT,
    status ENUM('open','reviewing','resolved','dismissed') NOT NULL DEFAULT 'open',
    resolution_action VARCHAR(120) DEFAULT NULL,
    reviewed_by BIGINT DEFAULT NULL,
    reviewed_at TIMESTAMP NULL DEFAULT NULL,
    appeal_text TEXT DEFAULT NULL,
    appeal_status VARCHAR(24) DEFAULT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
  )`);
  await pool.query(`CREATE TABLE IF NOT EXISTS admin_audit_logs (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    actor_id BIGINT NOT NULL,
    action VARCHAR(120) NOT NULL,
    target_type VARCHAR(40) NOT NULL,
    target_id VARCHAR(64) DEFAULT NULL,
    details_json TEXT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
  )`);
  await pool.query(`CREATE TABLE IF NOT EXISTS platform_settings (
    setting_key VARCHAR(80) PRIMARY KEY,
    setting_value TEXT NOT NULL,
    updated_by BIGINT DEFAULT NULL,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
  )`);
  await pool.query(`CREATE TABLE IF NOT EXISTS auth_tokens (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    user_id BIGINT NOT NULL,
    purpose ENUM('email_verify','password_reset') NOT NULL,
    token_hash VARCHAR(128) NOT NULL,
    expires_at TIMESTAMP NOT NULL,
    used_at TIMESTAMP NULL DEFAULT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
  )`);
  await pool.query(`CREATE TABLE IF NOT EXISTS user_sessions (
    id VARCHAR(64) PRIMARY KEY,
    user_id BIGINT NOT NULL,
    user_agent VARCHAR(255) DEFAULT NULL,
    ip_address VARCHAR(64) DEFAULT NULL,
    revoked_at TIMESTAMP NULL DEFAULT NULL,
    last_active_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
  )`);
  await pool.query(`CREATE TABLE IF NOT EXISTS referral_rewards (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    referrer_id BIGINT NOT NULL,
    referred_user_id BIGINT NOT NULL,
    amount_usd DECIMAL(10,2) NOT NULL DEFAULT 0.50,
    status VARCHAR(24) NOT NULL DEFAULT 'credited',
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    UNIQUE KEY uq_ref_user (referred_user_id)
  )`);
  await pool.query(`CREATE TABLE IF NOT EXISTS events (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    creator_id BIGINT NOT NULL,
    title VARCHAR(180) NOT NULL,
    description TEXT,
    location VARCHAR(180) DEFAULT NULL,
    starts_at DATETIME NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
  )`);
  await pool.query(`CREATE TABLE IF NOT EXISTS event_rsvps (
    event_id BIGINT NOT NULL,
    user_id BIGINT NOT NULL,
    status ENUM('going','interested','declined') NOT NULL DEFAULT 'interested',
    PRIMARY KEY (event_id, user_id)
  )`);
  await pool.query(`CREATE TABLE IF NOT EXISTS ad_campaigns (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    advertiser_id BIGINT NOT NULL,
    title VARCHAR(160) NOT NULL,
    post_id BIGINT DEFAULT NULL,
    budget_usd DECIMAL(10,2) NOT NULL DEFAULT 10.00,
    status VARCHAR(24) NOT NULL DEFAULT 'active',
    impressions BIGINT NOT NULL DEFAULT 0,
    clicks BIGINT NOT NULL DEFAULT 0,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
  )`);
  await pool.query(`CREATE TABLE IF NOT EXISTS verification_requests (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    user_id BIGINT NOT NULL,
    entity_type VARCHAR(24) NOT NULL DEFAULT 'user',
    entity_id BIGINT NOT NULL,
    notes TEXT,
    status VARCHAR(24) NOT NULL DEFAULT 'pending',
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
  )`);
}

app.get('/health', (_req, res) => res.json({ ok: true, server: 'server_3.js' }));

if (indexHtmlPath) {
  app.get('/', (_req, res) => res.sendFile(indexHtmlPath));
}

// ============================================================
// 1-TO-1 & GROUP AUDIO / VIDEO CALLING (WebRTC Signaling + SSE)
// ============================================================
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
    try { res.write(': ping\n\n'); } catch {}
  }, 25000);

  req.on('close', () => {
    clearInterval(keepAlive);
    sseClients.get(uid)?.delete(res);
  });
});

app.get('/api/calls/ice-servers', auth, (_req, res) => {
  const servers = [{ urls: ['stun:stun.l.google.com:19302', 'stun:stun1.l.google.com:19302'] }];
  if (process.env.TURN_URL) {
    servers.push({
      urls: [process.env.TURN_URL],
      username: process.env.TURN_USERNAME || undefined,
      credential: process.env.TURN_PASSWORD || undefined,
    });
  }
  res.json({ iceServers: servers });
});

app.post('/api/calls/start', auth, async (req, res, next) => {
  try {
    const hostId = Number(req.user.id);
    const callType = req.body.callType === 'video' ? 'video' : 'audio';
    const mode = req.body.mode === 'group' ? 'group' : 'direct';
    const title = req.body.title || (mode === 'group' ? 'Group Call' : `${req.user.first_name} ${req.user.last_name}`);
    const conversationId = req.body.conversationId ? Number(req.body.conversationId) : null;
    const rawTargets = Array.isArray(req.body.participantIds) ? req.body.participantIds.map(Number).filter(Boolean) : [];
    const invitees = [...new Set(rawTargets.filter((id) => id !== hostId))];

    if (!invitees.length) return res.status(400).json({ error: 'At least one participant is required.' });
    for (const tid of invitees) {
      if (await isBlocked(tid, hostId, 'messages') || await isBlocked(hostId, tid, 'messages')) {
        return res.status(403).json({ error: 'Cannot call a blocked user.' });
      }
    }

    const callId = crypto.randomUUID();
    await pool.query(
      'INSERT INTO call_sessions (id, call_type, mode, title, conversation_id, host_id, status) VALUES (?, ?, ?, ?, ?, ?, ?)',
      [callId, callType, mode, title, conversationId, hostId, 'ringing']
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
        callId, callType, mode, title, hostId,
        hostName: `${req.user.first_name} ${req.user.last_name}`,
        participantIds: [hostId, ...invitees],
      });
      await createNotification(tid, hostId, 'call', `Incoming ${callType} call`, `${req.user.first_name} ${req.user.last_name} is calling you.`, 'call', null);
    }
    res.status(201).json({ callId, callType, mode, title, participantIds: [hostId, ...invitees] });
  } catch (e) { next(e); }
});

app.get('/api/calls/incoming', auth, async (req, res, next) => {
  try {
    const uid = Number(req.user.id);
    const [rows] = await pool.query(
      `SELECT cs.*, u.first_name AS host_first_name, u.last_name AS host_last_name
       FROM call_sessions cs
       JOIN call_participants cp ON cp.call_id = cs.id
       JOIN users u ON u.id = cs.host_id
       WHERE cp.user_id = ? AND cp.status = 'invited' AND cs.status IN ('ringing','active')
       ORDER BY cs.started_at DESC LIMIT 10`,
      [uid]
    );
    res.json(rows);
  } catch (e) { next(e); }
});

app.get('/api/calls/:callId', auth, async (req, res, next) => {
  try {
    const callId = req.params.callId;
    const [[call]] = await pool.query('SELECT * FROM call_sessions WHERE id = ?', [callId]);
    if (!call) return res.status(404).json({ error: 'Call not found.' });
    const [participants] = await pool.query(
      `SELECT cp.*, u.first_name, u.last_name, u.avatar_url
       FROM call_participants cp JOIN users u ON u.id = cp.user_id
       WHERE cp.call_id = ?`,
      [callId]
    );
    res.json({ call, participants });
  } catch (e) { next(e); }
});

app.post('/api/calls/:callId/join', auth, async (req, res, next) => {
  try {
    const callId = req.params.callId;
    const uid = Number(req.user.id);
    await pool.query(
      "INSERT INTO call_participants (call_id, user_id, status, audio_enabled, video_enabled, joined_at) VALUES (?, ?, 'joined', 1, 1, NOW()) ON DUPLICATE KEY UPDATE status='joined', joined_at=NOW(), left_at=NULL",
      [callId, uid]
    );
    await pool.query("UPDATE call_sessions SET status = 'active' WHERE id = ? AND status = 'ringing'", [callId]);
    const [others] = await pool.query(
      "SELECT user_id FROM call_participants WHERE call_id = ? AND user_id <> ? AND status = 'joined'",
      [callId, uid]
    );
    for (const o of others) {
      pushRealtimeEvent(o.user_id, 'participant_joined', {
        callId, userId: uid, userName: `${req.user.first_name} ${req.user.last_name}`,
      });
    }
    res.json({ ok: true, peers: others.map((o) => Number(o.user_id)) });
  } catch (e) { next(e); }
});

app.post('/api/calls/:callId/decline', auth, async (req, res, next) => {
  try {
    const callId = req.params.callId;
    const uid = Number(req.user.id);
    await pool.query("UPDATE call_participants SET status='declined', left_at=NOW() WHERE call_id=? AND user_id=?", [callId, uid]);
    const [others] = await pool.query("SELECT user_id FROM call_participants WHERE call_id=? AND user_id<>? AND status IN ('joined','invited')", [callId, uid]);
    for (const o of others) pushRealtimeEvent(o.user_id, 'call_declined', { callId, userId: uid });
    res.json({ ok: true });
  } catch (e) { next(e); }
});

app.post('/api/calls/:callId/signal', auth, async (req, res, next) => {
  try {
    const callId = req.params.callId;
    const fromUserId = Number(req.user.id);
    const toUserId = Number(req.body.toUserId);
    const allowed = ['offer', 'answer', 'ice', 'mute', 'video_toggle', 'hangup'];
    const signalType = allowed.includes(req.body.signalType) ? req.body.signalType : null;
    if (!toUserId || !signalType) return res.status(400).json({ error: 'Invalid signal.' });

    const payloadJson = JSON.stringify(req.body.payload || {});
    const [r] = await pool.query(
      'INSERT INTO call_signals (call_id, from_user_id, to_user_id, signal_type, payload_json) VALUES (?, ?, ?, ?, ?)',
      [callId, fromUserId, toUserId, signalType, payloadJson]
    );
    pushRealtimeEvent(toUserId, 'call_signal', {
      id: r.insertId, callId, fromUserId, toUserId, signalType, payload: req.body.payload || {},
    });
    res.status(201).json({ id: r.insertId });
  } catch (e) { next(e); }
});

app.get('/api/calls/:callId/signals', auth, async (req, res, next) => {
  try {
    const callId = req.params.callId;
    const uid = Number(req.user.id);
    const [rows] = await pool.query(
      'SELECT * FROM call_signals WHERE call_id = ? AND to_user_id = ? AND consumed = 0 ORDER BY id ASC LIMIT 100',
      [callId, uid]
    );
    if (rows.length) {
      await pool.query(
        `UPDATE call_signals SET consumed = 1 WHERE id IN (${rows.map(() => '?').join(',')})`,
        rows.map((r) => r.id)
      );
    }
    res.json(rows.map((r) => ({ ...r, payload: JSON.parse(r.payload_json || '{}') })));
  } catch (e) { next(e); }
});

app.post('/api/calls/:callId/leave', auth, async (req, res, next) => {
  try {
    const callId = req.params.callId;
    const uid = Number(req.user.id);
    await pool.query("UPDATE call_participants SET status='left', left_at=NOW() WHERE call_id=? AND user_id=?", [callId, uid]);
    const [remaining] = await pool.query("SELECT user_id FROM call_participants WHERE call_id=? AND status='joined'", [callId]);
    for (const r of remaining) pushRealtimeEvent(r.user_id, 'participant_left', { callId, userId: uid });
    if (!remaining.length) {
      await pool.query("UPDATE call_sessions SET status='ended', ended_at=NOW() WHERE id=?", [callId]);
    }
    res.json({ ok: true, remaining: remaining.length });
  } catch (e) { next(e); }
});

// ============================================================
// Auth & Account Security
// ============================================================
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
      const [refRows] = await pool.query('SELECT id FROM users WHERE referral_code = ? LIMIT 1', [String(referralCode).trim()]);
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
      await pool.query(
        'INSERT IGNORE INTO referral_rewards (referrer_id, referred_user_id, amount_usd) VALUES (?, ?, 0.50)',
        [referredBy, userId]
      ).catch(() => {});
      await pool.query('UPDATE users SET referral_balance_usd = referral_balance_usd + 0.50 WHERE id = ?', [referredBy]).catch(() => {});
      await createNotification(referredBy, userId, 'referral', 'New recruit bonus!', `${firstName.trim()} joined using your referral link (+$0.50 USD).`);
    }

    const rawVerifyToken = crypto.randomBytes(24).toString('hex');
    await pool.query(
      "INSERT INTO auth_tokens (user_id, purpose, token_hash, expires_at) VALUES (?, 'email_verify', ?, DATE_ADD(NOW(), INTERVAL 24 HOUR))",
      [userId, sha256(rawVerifyToken)]
    );

    const sid = crypto.randomUUID();
    await pool.query(
      'INSERT INTO user_sessions (id, user_id, user_agent, ip_address) VALUES (?, ?, ?, ?)',
      [sid, userId, req.headers['user-agent'] || null, req.ip || null]
    );

    res.status(201).json({ token: signToken(userId, 'user', sid), verificationToken: rawVerifyToken, referralCode: ownCode });
  } catch (e) { next(e); }
});

app.post('/api/auth/login', async (req, res, next) => {
  try {
    const { email, password, twoFactorCode } = req.body;
    const [rows] = await pool.query('SELECT * FROM users WHERE LOWER(TRIM(email)) = LOWER(?) LIMIT 1', [email]);
    const u = rows[0];
    if (!u || !verifyHash(password, u.password_hash || u.password || '')) {
      return res.status(401).json({ error: 'Invalid credentials.' });
    }
    if (u.is_suspended || u.account_status === 'suspended') {
      return res.status(403).json({ error: 'Account suspended.' });
    }
    if (u.two_factor_enabled && !twoFactorCode) {
      return res.status(206).json({ requiresTwoFactor: true, error: 'Two-factor code required.' });
    }
    if (u.account_status === 'deactivated') {
      await pool.query("UPDATE users SET account_status = 'active' WHERE id = ?", [u.id]);
    }
    const sid = crypto.randomUUID();
    await pool.query(
      'INSERT INTO user_sessions (id, user_id, user_agent, ip_address) VALUES (?, ?, ?, ?)',
      [sid, u.id, req.headers['user-agent'] || null, req.ip || null]
    );
    res.json({ token: signToken(u.id, u.role || 'user', sid) });
  } catch (e) { next(e); }
});

app.post('/api/auth/request-verify-email', auth, async (req, res, next) => {
  try {
    const raw = crypto.randomBytes(24).toString('hex');
    await pool.query(
      "INSERT INTO auth_tokens (user_id, purpose, token_hash, expires_at) VALUES (?, 'email_verify', ?, DATE_ADD(NOW(), INTERVAL 24 HOUR))",
      [req.user.id, sha256(raw)]
    );
    res.json({ ok: true, verificationToken: raw });
  } catch (e) { next(e); }
});

app.post('/api/auth/verify-email', async (req, res, next) => {
  try {
    const hash = sha256(req.body.token || '');
    const [rows] = await pool.query(
      "SELECT * FROM auth_tokens WHERE purpose='email_verify' AND token_hash=? AND used_at IS NULL AND expires_at > NOW() LIMIT 1",
      [hash]
    );
    if (!rows[0]) return res.status(400).json({ error: 'Invalid or expired verification token.' });
    await pool.query('UPDATE auth_tokens SET used_at = NOW() WHERE id = ?', [rows[0].id]);
    await pool.query('UPDATE users SET email_verified = 1 WHERE id = ?', [rows[0].user_id]);
    res.json({ ok: true, emailVerified: true });
  } catch (e) { next(e); }
});

app.post('/api/auth/forgot-password', async (req, res, next) => {
  try {
    const [rows] = await pool.query('SELECT id FROM users WHERE LOWER(TRIM(email)) = LOWER(?) LIMIT 1', [req.body.email || '']);
    if (!rows[0]) return res.json({ ok: true });
    const raw = crypto.randomBytes(24).toString('hex');
    await pool.query(
      "INSERT INTO auth_tokens (user_id, purpose, token_hash, expires_at) VALUES (?, 'password_reset', ?, DATE_ADD(NOW(), INTERVAL 1 HOUR))",
      [rows[0].id, sha256(raw)]
    );
    res.json({ ok: true, resetToken: raw });
  } catch (e) { next(e); }
});

app.post('/api/auth/reset-password', async (req, res, next) => {
  try {
    const { token: rawToken, newPassword } = req.body;
    if (!newPassword || newPassword.length < 8) return res.status(400).json({ error: 'Password must be at least 8 chars.' });
    const [rows] = await pool.query(
      "SELECT * FROM auth_tokens WHERE purpose='password_reset' AND token_hash=? AND used_at IS NULL AND expires_at > NOW() LIMIT 1",
      [sha256(rawToken || '')]
    );
    if (!rows[0]) return res.status(400).json({ error: 'Invalid or expired reset token.' });
    await pool.query('UPDATE auth_tokens SET used_at = NOW() WHERE id = ?', [rows[0].id]);
    await pool.query('UPDATE users SET password_hash = ? WHERE id = ?', [makeHash(newPassword), rows[0].user_id]);
    await pool.query('UPDATE user_sessions SET revoked_at = NOW() WHERE user_id = ?', [rows[0].user_id]);
    res.json({ ok: true });
  } catch (e) { next(e); }
});

app.post('/api/auth/change-password', auth, async (req, res, next) => {
  try {
    const { currentPassword, newPassword } = req.body;
    if (!newPassword || newPassword.length < 8) return res.status(400).json({ error: 'Password must be at least 8 chars.' });
    const [rows] = await pool.query('SELECT password_hash, password FROM users WHERE id = ?', [req.user.id]);
    if (!verifyHash(currentPassword, rows[0]?.password_hash || rows[0]?.password || '')) {
      return res.status(401).json({ error: 'Current password is incorrect.' });
    }
    await pool.query('UPDATE users SET password_hash = ? WHERE id = ?', [makeHash(newPassword), req.user.id]);
    res.json({ ok: true });
  } catch (e) { next(e); }
});

app.post('/api/auth/2fa', auth, async (req, res, next) => {
  try {
    const enabled = Boolean(req.body.enabled);
    const secret = enabled ? crypto.randomBytes(16).toString('hex') : null;
    await pool.query('UPDATE users SET two_factor_enabled = ?, two_factor_secret = ? WHERE id = ?', [enabled ? 1 : 0, secret, req.user.id]);
    res.json({ twoFactorEnabled: enabled, secret });
  } catch (e) { next(e); }
});

app.get('/api/auth/sessions', auth, async (req, res, next) => {
  try {
    const [rows] = await pool.query(
      'SELECT id, user_agent, ip_address, last_active_at, created_at, revoked_at FROM user_sessions WHERE user_id = ? ORDER BY last_active_at DESC',
      [req.user.id]
    );
    res.json(rows);
  } catch (e) { next(e); }
});

app.delete('/api/auth/sessions/:sessionId', auth, async (req, res, next) => {
  try {
    await pool.query('UPDATE user_sessions SET revoked_at = NOW() WHERE id = ? AND user_id = ?', [req.params.sessionId, req.user.id]);
    res.json({ ok: true });
  } catch (e) { next(e); }
});

app.post('/api/auth/deactivate', auth, async (req, res, next) => {
  try {
    await pool.query("UPDATE users SET account_status = 'deactivated', is_online = 0 WHERE id = ?", [req.user.id]);
    res.json({ ok: true });
  } catch (e) { next(e); }
});

app.delete('/api/auth/me', auth, async (req, res, next) => {
  try {
    await pool.query('DELETE FROM users WHERE id = ?', [req.user.id]);
    res.json({ ok: true });
  } catch (e) { next(e); }
});

app.get('/api/auth/me', auth, (req, res) => res.json(req.user));

app.get('/api/users/me/export', auth, async (req, res, next) => {
  try {
    const uid = req.user.id;
    const [[posts], [comments], [messages], [notifications]] = await Promise.all([
      pool.query('SELECT * FROM posts WHERE author_id = ?', [uid]),
      pool.query('SELECT * FROM comments WHERE user_id = ?', [uid]),
      pool.query('SELECT * FROM direct_messages WHERE sender_id = ? OR recipient_id = ?', [uid, uid]),
      pool.query('SELECT * FROM notifications WHERE user_id = ?', [uid]),
    ]);
    res.json({ exportedAt: new Date().toISOString(), profile: req.user, posts, comments, messages, notifications });
  } catch (e) { next(e); }
});

app.patch('/api/auth/profile-media', auth, async (req, res, next) => {
  try {
    const cols = await getCols('users');
    const sets = [], vals = [];
    if (req.body.avatarUrl !== undefined && cols.has('avatar_url')) { sets.push('avatar_url = ?'); vals.push(req.body.avatarUrl); }
    if (req.body.coverUrl !== undefined && cols.has('cover_url')) { sets.push('cover_url = ?'); vals.push(req.body.coverUrl); }
    if (sets.length) { vals.push(req.user.id); await pool.query(`UPDATE users SET ${sets.join(', ')} WHERE id = ?`, vals); }
    const [rows] = await pool.query('SELECT * FROM users WHERE id = ?', [req.user.id]);
    res.json(sanitizeUser(rows[0]));
  } catch (e) { next(e); }
});

app.patch('/api/users/me', auth, async (req, res, next) => {
  try {
    const cols = await getCols('users');
    const allowed = [
      'first_name', 'last_name', 'username', 'phone', 'location', 'workplace', 'interests',
      'relationship_status', 'school', 'university', 'bio', 'about',
      'stats_visibility', 'profile_visibility', 'friend_request_privacy'
    ];
    const sets = [], vals = [];
    for (const k of allowed) {
      if (req.body[k] !== undefined && cols.has(k)) {
        sets.push(`${k} = ?`);
        vals.push(req.body[k] === '' ? null : String(req.body[k]).trim());
      }
    }
    if (sets.length) { vals.push(req.user.id); await pool.query(`UPDATE users SET ${sets.join(', ')} WHERE id = ?`, vals); }
    const [rows] = await pool.query('SELECT * FROM users WHERE id = ?', [req.user.id]);
    res.json(sanitizeUser(rows[0]));
  } catch (e) { next(e); }
});

app.get('/api/users/:id', auth, async (req, res, next) => {
  try {
    const targetId = Number(req.params.id);
    const uid = Number(req.user.id);
    if (targetId !== uid && (await isBlocked(targetId, uid, 'profile'))) {
      return res.status(403).json({ error: 'Profile unavailable.' });
    }
    const [rows] = await pool.query('SELECT * FROM users WHERE id = ?', [targetId]);
    if (!rows[0]) return res.status(404).json({ error: 'Not found.' });
    const user = sanitizeUser(rows[0]);

    const isSelf = targetId === uid;
    const friend = isSelf ? false : await areFriends(uid, targetId);
    const following = isSelf ? false : await isFollowing(uid, targetId);
    const canSeePrivate = isSelf || friend || following;
    const msgBlocked = await isBlocked(uid, targetId, 'messages');

    const postCols = await getCols('posts');
    const hasPrivacy = postCols.has('privacy');
    const postSql = canSeePrivate || !hasPrivacy
      ? "SELECT p.*, u.first_name, u.last_name, u.avatar_url FROM posts p JOIN users u ON u.id = p.author_id WHERE p.author_id = ? AND COALESCE(p.moderation_status,'active') = 'active' ORDER BY p.created_at DESC"
      : "SELECT p.*, u.first_name, u.last_name, u.avatar_url FROM posts p JOIN users u ON u.id = p.author_id WHERE p.author_id = ? AND p.privacy = 'public' AND COALESCE(p.moderation_status,'active') = 'active' ORDER BY p.created_at DESC";
    const [posts] = await pool.query(postSql, [targetId]);

    const storyCols = await getCols('stories');
    const hasStoryPrivacy = storyCols.has('privacy');
    const storySql = canSeePrivate || !hasStoryPrivacy
      ? 'SELECT s.*, u.first_name, u.last_name FROM stories s JOIN users u ON u.id = s.user_id WHERE s.user_id = ? AND s.expires_at > NOW() ORDER BY s.created_at DESC'
      : "SELECT s.*, u.first_name, u.last_name FROM stories s JOIN users u ON u.id = s.user_id WHERE s.user_id = ? AND s.expires_at > NOW() AND s.privacy = 'public' ORDER BY s.created_at DESC";
    const [stories] = await pool.query(storySql, [targetId]).catch(() => [[]]);

    const [[followersRow]] = await pool.query('SELECT COUNT(*) AS cnt FROM user_follows WHERE following_id = ?', [targetId]);

    res.json({
      user,
      relationship: { is_friend: friend, is_following: following },
      stats: { can_see_stats: true, friends_count: 0, followers_count: Number(followersRow?.cnt || 0) },
      block_state: { aBlockedBMessages: msgBlocked },
      posts,
      stories,
    });
  } catch (e) { next(e); }
});

// Upload
app.post('/api/upload', auth, upload.single('file'), (req, res) => {
  if (!req.file) return res.status(400).json({ error: 'No file' });
  const mediaType = req.file.mimetype.startsWith('video/') ? 'video' : req.file.mimetype.startsWith('audio/') ? 'audio' : 'image';
  res.status(201).json({ url: `/uploads/${req.file.filename}`, mediaType });
});

// Friends
app.get('/api/friends', auth, async (req, res, next) => {
  try {
    const uid = Number(req.user.id);
    const { senders, receivers } = await getFriendPairCols();
    if (!senders.length || !receivers.length) return res.json([]);
    const s = senders[0], r = receivers[0];
    const [rows] = await pool.query(
      `SELECT DISTINCT u.id, u.first_name, u.last_name, u.avatar_url, u.is_online, u.last_seen_at
       FROM friendships f JOIN users u ON u.id = IF(f.${s} = ?, f.${r}, f.${s})
       WHERE (f.${s} = ? OR f.${r} = ?) AND f.status = 'accepted'`,
      [uid, uid, uid]
    );
    res.json(rows);
  } catch (e) { next(e); }
});

app.get('/api/friends/requests', auth, async (req, res, next) => {
  try {
    const uid = Number(req.user.id);
    const { senders, receivers } = await getFriendPairCols();
    if (!senders.length || !receivers.length) return res.json([]);
    const s = senders[0], r = receivers[0];
    const [rows] = await pool.query(
      `SELECT f.id AS request_id, u.id, u.first_name, u.last_name
       FROM friendships f JOIN users u ON u.id = f.${s}
       WHERE f.${r} = ? AND f.status = 'pending'`,
      [uid]
    );
    res.json(rows);
  } catch (e) { next(e); }
});

app.post('/api/friends/request', auth, async (req, res, next) => {
  try {
    const uid = Number(req.user.id);
    const targetId = Number(req.body.receiverId);
    if (!targetId || targetId === uid) return res.status(400).json({ error: 'Invalid user.' });
    if (await isBlocked(targetId, uid, 'profile') || await isBlocked(uid, targetId, 'profile')) {
      return res.status(403).json({ error: 'Cannot send friend request.' });
    }
    const [targetRows] = await pool.query('SELECT friend_request_privacy FROM users WHERE id = ?', [targetId]);
    const reqPriv = targetRows[0]?.friend_request_privacy || 'everyone';
    if (reqPriv === 'nobody') return res.status(403).json({ error: 'User does not accept friend requests.' });

    const { cols } = await getFriendPairCols();
    const insertCols = [], insertVals = [];
    if (cols.has('requester_id')) { insertCols.push('requester_id'); insertVals.push(uid); }
    if (cols.has('addressee_id')) { insertCols.push('addressee_id'); insertVals.push(targetId); }
    if (cols.has('user_id') && !insertCols.includes('user_id')) { insertCols.push('user_id'); insertVals.push(uid); }
    if (cols.has('friend_id') && !insertCols.includes('friend_id')) { insertCols.push('friend_id'); insertVals.push(targetId); }
    insertCols.push('status'); insertVals.push('pending');
    await pool.query(
      `INSERT INTO friendships (${insertCols.join(', ')}) VALUES (${insertCols.map(() => '?').join(', ')})
       ON DUPLICATE KEY UPDATE status = IF(status='accepted','accepted','pending')`,
      insertVals
    );
    await createNotification(targetId, uid, 'friend_request', 'New friend request', `${req.user.first_name} ${req.user.last_name} sent you a friend request.`, 'user', uid);
    res.status(201).json({ ok: true });
  } catch (e) { next(e); }
});

app.patch('/api/friends/requests/:id', auth, async (req, res, next) => {
  try {
    const reqId = Number(req.params.id);
    const [rows] = await pool.query('SELECT * FROM friendships WHERE id = ?', [reqId]);
    const action = req.body.action === 'accept' ? 'accepted' : 'declined';
    if (action === 'accepted') await pool.query("UPDATE friendships SET status='accepted' WHERE id=?", [reqId]);
    else await pool.query('DELETE FROM friendships WHERE id=?', [reqId]);
    if (rows[0] && action === 'accepted') {
      const senderId = rows[0].requester_id || rows[0].user_id;
      await createNotification(senderId, req.user.id, 'friend_accepted', 'Friend request accepted', `${req.user.first_name} ${req.user.last_name} accepted your friend request.`, 'user', req.user.id);
    }
    res.json({ ok: true });
  } catch (e) { next(e); }
});

app.delete('/api/friends/:userId', auth, async (req, res, next) => {
  try {
    const uid = Number(req.user.id), peerId = Number(req.params.userId);
    const { senders, receivers } = await getFriendPairCols();
    if (senders.length && receivers.length) {
      const s = senders[0], r = receivers[0];
      await pool.query(`DELETE FROM friendships WHERE (${s}=? AND ${r}=?) OR (${s}=? AND ${r}=?)`, [uid, peerId, peerId, uid]);
    }
    res.json({ ok: true });
  } catch (e) { next(e); }
});

// Follows & Blocks
app.post('/api/follows/:userId', auth, async (req, res, next) => {
  try {
    const targetId = Number(req.params.userId);
    await pool.query('INSERT IGNORE INTO user_follows (follower_id, following_id) VALUES (?, ?)', [req.user.id, targetId]);
    await createNotification(targetId, req.user.id, 'follow', 'New follower', `${req.user.first_name} ${req.user.last_name} followed you.`, 'user', req.user.id);
    res.json({ following: true });
  } catch (e) { next(e); }
});
app.delete('/api/follows/:userId', auth, async (req, res, next) => {
  try {
    await pool.query('DELETE FROM user_follows WHERE follower_id=? AND following_id=?', [req.user.id, Number(req.params.userId)]);
    res.json({ following: false });
  } catch (e) { next(e); }
});

app.post('/api/blocks', auth, async (req, res, next) => {
  try {
    const uid = Number(req.user.id), targetId = Number(req.body.userId);
    const blockType = req.body.blockType === 'messages' ? 'messages' : 'profile';
    await pool.query('INSERT IGNORE INTO blocks (blocker_id, blocked_id, block_type) VALUES (?, ?, ?)', [uid, targetId, blockType]);
    if (blockType === 'profile' && (await tableExists('friendships'))) {
      const { senders, receivers } = await getFriendPairCols();
      if (senders.length && receivers.length) {
        const s = senders[0], r = receivers[0];
        await pool.query(`DELETE FROM friendships WHERE (${s}=? AND ${r}=?) OR (${s}=? AND ${r}=?)`, [uid, targetId, targetId, uid]);
      }
    }
    res.status(201).json({ ok: true });
  } catch (e) { next(e); }
});
app.get('/api/blocks', auth, async (req, res, next) => {
  try {
    const [rows] = await pool.query('SELECT b.blocked_id, b.block_type, u.first_name, u.last_name FROM blocks b JOIN users u ON u.id = b.blocked_id WHERE b.blocker_id = ?', [req.user.id]);
    res.json(rows);
  } catch (e) { next(e); }
});
app.delete('/api/blocks/:userId', auth, async (req, res, next) => {
  try {
    await pool.query('DELETE FROM blocks WHERE blocker_id=? AND blocked_id=? AND block_type=?', [req.user.id, Number(req.params.userId), req.query.type === 'messages' ? 'messages' : 'profile']);
    res.json({ ok: true });
  } catch (e) { next(e); }
});

// Direct Messages & Group Conversations
app.get('/api/messages/inbox', auth, async (req, res, next) => {
  try {
    const uid = Number(req.user.id);
    const [rows] = await pool.query(
      `SELECT dm.*, IF(dm.sender_id = ?, dm.recipient_id, dm.sender_id) AS peer_id,
              u.first_name, u.last_name, u.avatar_url, u.is_online, u.last_seen_at
       FROM direct_messages dm JOIN users u ON u.id = IF(dm.sender_id = ?, dm.recipient_id, dm.sender_id)
       WHERE dm.sender_id = ? OR dm.recipient_id = ? ORDER BY dm.id DESC`,
      [uid, uid, uid, uid]
    );
    const seen = new Map();
    for (const r of rows) {
      const pid = Number(r.peer_id);
      if (await isBlocked(uid, pid, 'messages')) continue;
      if (!seen.has(pid)) {
        const friend = await areFriends(uid, pid);
        const isIncomingRequest = Number(r.recipient_id) === uid && Number(r.is_request) === 1 && !friend;
        seen.set(pid, {
          peer_id: pid, first_name: r.first_name, last_name: r.last_name, avatar_url: r.avatar_url,
          is_online: r.is_online, last_seen_at: r.last_seen_at, last_body: r.body, last_type: r.message_type,
          is_request: isIncomingRequest, unread_count: 0,
        });
      }
      if (Number(r.recipient_id) === uid && Number(r.is_read) === 0) seen.get(pid).unread_count += 1;
    }
    const primary = [], requests = [];
    for (const item of seen.values()) (item.is_request ? requests : primary).push(item);
    res.json({ primary, requests });
  } catch (e) { next(e); }
});

app.get('/api/messages/search', auth, async (req, res, next) => {
  try {
    const q = `%${String(req.query.q || '').trim()}%`;
    const [rows] = await pool.query(
      'SELECT * FROM direct_messages WHERE (sender_id=? OR recipient_id=?) AND body LIKE ? ORDER BY id DESC LIMIT 50',
      [req.user.id, req.user.id, q]
    );
    res.json(rows);
  } catch (e) { next(e); }
});

app.post('/api/messages/requests/:peerId/accept', auth, async (req, res, next) => {
  try {
    await pool.query('UPDATE direct_messages SET is_request = 0 WHERE sender_id = ? AND recipient_id = ?', [Number(req.params.peerId), req.user.id]);
    res.json({ ok: true });
  } catch (e) { next(e); }
});

app.get('/api/messages/:peerId', auth, async (req, res, next) => {
  try {
    const peerId = Number(req.params.peerId);
    await pool.query('UPDATE direct_messages SET is_read = 1, read_at = NOW() WHERE sender_id = ? AND recipient_id = ?', [peerId, req.user.id]);
    const [rows] = await pool.query(
      'SELECT * FROM direct_messages WHERE (sender_id = ? AND recipient_id = ?) OR (sender_id = ? AND recipient_id = ?) ORDER BY id ASC',
      [req.user.id, peerId, peerId, req.user.id]
    );
    res.json(rows);
  } catch (e) { next(e); }
});

app.post('/api/messages/:peerId', auth, async (req, res, next) => {
  try {
    const peerId = Number(req.params.peerId);
    if (await isBlocked(peerId, req.user.id, 'messages') || await isBlocked(req.user.id, peerId, 'messages')) {
      return res.status(403).json({ error: 'Messaging is blocked between these users.' });
    }
    const friend = await areFriends(req.user.id, peerId);
    const [priorAccepted] = await pool.query(
      'SELECT 1 FROM direct_messages WHERE ((sender_id=? AND recipient_id=?) OR (sender_id=? AND recipient_id=?)) AND is_request=0 LIMIT 1',
      [req.user.id, peerId, peerId, req.user.id]
    );
    const isRequest = !friend && priorAccepted.length === 0 ? 1 : 0;
    const messageType = ['text', 'image', 'audio', 'video'].includes(req.body.messageType) ? req.body.messageType : 'text';
    const [r] = await pool.query(
      'INSERT INTO direct_messages (sender_id, recipient_id, body, media_url, message_type, is_request, delivered_at) VALUES (?, ?, ?, ?, ?, ?, NOW())',
      [req.user.id, peerId, req.body.body || '', req.body.mediaUrl || null, messageType, isRequest]
    );
    await createNotification(peerId, req.user.id, 'message', isRequest ? 'New message request' : 'New message', req.body.body || `Sent a ${messageType}`, 'user', req.user.id);
    res.status(201).json({ id: r.insertId, is_request: isRequest });
  } catch (e) { next(e); }
});

app.post('/api/conversations', auth, async (req, res, next) => {
  try {
    const { title, memberIds = [] } = req.body;
    const [r] = await pool.query('INSERT INTO conversations (title, is_group, created_by) VALUES (?, 1, ?)', [title || 'Group Chat', req.user.id]);
    const cid = r.insertId;
    const allMembers = [...new Set([Number(req.user.id), ...memberIds.map(Number).filter(Boolean)])];
    for (const mid of allMembers) {
      await pool.query('INSERT IGNORE INTO conversation_members (conversation_id, user_id, role) VALUES (?, ?, ?)', [cid, mid, mid === Number(req.user.id) ? 'admin' : 'member']);
    }
    res.status(201).json({ id: cid });
  } catch (e) { next(e); }
});

app.get('/api/conversations', auth, async (req, res, next) => {
  try {
    const [rows] = await pool.query(
      'SELECT c.* FROM conversations c JOIN conversation_members cm ON cm.conversation_id = c.id WHERE cm.user_id = ? ORDER BY c.id DESC',
      [req.user.id]
    );
    res.json(rows);
  } catch (e) { next(e); }
});

app.get('/api/conversations/:id/members', auth, async (req, res, next) => {
  try {
    const [rows] = await pool.query(
      'SELECT u.id, u.first_name, u.last_name, cm.role FROM conversation_members cm JOIN users u ON u.id = cm.user_id WHERE cm.conversation_id = ?',
      [Number(req.params.id)]
    );
    res.json(rows);
  } catch (e) { next(e); }
});

app.get('/api/conversations/:id/messages', auth, async (req, res, next) => {
  try {
    const [rows] = await pool.query(
      'SELECT cm.*, u.first_name, u.last_name FROM conversation_messages cm JOIN users u ON u.id = cm.sender_id WHERE cm.conversation_id = ? ORDER BY cm.id ASC',
      [Number(req.params.id)]
    );
    res.json(rows);
  } catch (e) { next(e); }
});

app.post('/api/conversations/:id/messages', auth, async (req, res, next) => {
  try {
    const cid = Number(req.params.id);
    const [r] = await pool.query(
      'INSERT INTO conversation_messages (conversation_id, sender_id, body, media_url, message_type) VALUES (?, ?, ?, ?, ?)',
      [cid, req.user.id, req.body.body || '', req.body.mediaUrl || null, req.body.messageType || 'text']
    );
    res.status(201).json({ id: r.insertId });
  } catch (e) { next(e); }
});

app.post('/api/typing', auth, async (req, res, next) => {
  try {
    await pool.query(
      'INSERT INTO typing_indicators (user_id, target_key) VALUES (?, ?) ON DUPLICATE KEY UPDATE updated_at = NOW()',
      [req.user.id, String(req.body.targetKey || 'global')]
    );
    res.json({ ok: true });
  } catch (e) { next(e); }
});

app.get('/api/typing/:targetKey', auth, async (req, res, next) => {
  try {
    const [rows] = await pool.query(
      'SELECT t.user_id, u.first_name, u.last_name FROM typing_indicators t JOIN users u ON u.id = t.user_id WHERE t.target_key = ? AND t.user_id <> ? AND t.updated_at > DATE_SUB(NOW(), INTERVAL 6 SECOND)',
      [req.params.targetKey, req.user.id]
    );
    res.json(rows);
  } catch (e) { next(e); }
});

// Presence & Notifications
app.post('/api/presence/heartbeat', auth, async (req, res) => { await pool.query('UPDATE users SET is_online=1, last_seen_at=NOW() WHERE id=?', [req.user.id]).catch(() => {}); res.json({ ok: true }); });
app.post('/api/presence/offline', auth, async (req, res) => { await pool.query('UPDATE users SET is_online=0, last_seen_at=NOW() WHERE id=?', [req.user.id]).catch(() => {}); res.json({ ok: true }); });
app.post('/api/presence/contacts-consent', auth, async (req, res) => { await pool.query('UPDATE users SET contacts_consent=? WHERE id=?', [req.body?.allowed ? 1 : 0, req.user.id]).catch(() => {}); res.json({ ok: true }); });
app.get('/api/presence/unread-summary', auth, async (req, res, next) => {
  try {
    const [rows] = await pool.query('SELECT sender_id, COUNT(*) AS unread_count FROM direct_messages WHERE recipient_id=? AND is_read=0 GROUP BY sender_id', [req.user.id]);
    const total = rows.reduce((s, r) => s + Number(r.unread_count || 0), 0);
    res.json({ total_unread: total, by_sender: rows });
  } catch (e) { next(e); }
});

app.get('/api/notifications', auth, async (req, res, next) => {
  try {
    const [rows] = await pool.query(
      'SELECT n.*, u.first_name AS actor_first_name, u.last_name AS actor_last_name FROM notifications n LEFT JOIN users u ON u.id = n.actor_id WHERE n.user_id = ? ORDER BY n.id DESC LIMIT 50',
      [req.user.id]
    );
    res.json(rows);
  } catch (e) { next(e); }
});
app.post('/api/notifications/read-all', auth, async (req, res, next) => {
  try {
    await pool.query('UPDATE notifications SET is_read = 1 WHERE user_id = ?', [req.user.id]);
    res.json({ ok: true });
  } catch (e) { next(e); }
});

// Posts, Reactions, Comments, Shares, Saved & Hidden
app.get('/api/posts/feed', auth, async (req, res, next) => {
  try {
    const uid = Number(req.user.id);
    const limit = Math.min(Number(req.query.limit || 25), 100);
    const offset = Math.max(Number(req.query.offset || 0), 0);
    const sort = req.query.sort === 'relevant' ? 'reaction_count DESC, p.created_at DESC' : 'p.created_at DESC';
    const cols = await getCols('posts');
    const hasPrivacy = cols.has('privacy');
    const { senders, receivers } = (await tableExists('friendships')) ? await getFriendPairCols() : { senders: [], receivers: [] };

    const clauses = ['p.author_id = ?'], params = [uid];
    if (hasPrivacy) clauses.push("p.privacy = 'public'");
    if (senders.length && receivers.length) {
      const s = senders[0], r = receivers[0];
      clauses.push(`(p.author_id IN (SELECT IF(${s}=?, ${r}, ${s}) FROM friendships WHERE (${s}=? OR ${r}=?) AND status='accepted')${hasPrivacy ? " AND p.privacy IN ('public','friends')" : ''})`);
      params.push(uid, uid, uid);
    }
    if (await tableExists('user_follows')) {
      clauses.push(`(p.author_id IN (SELECT following_id FROM user_follows WHERE follower_id = ?)${hasPrivacy ? " AND p.privacy IN ('public','friends')" : ''})`);
      params.push(uid);
    }
    clauses.push('p.page_id IN (SELECT page_id FROM page_followers WHERE user_id = ?)');
    params.push(uid);

    const blockSql = " AND NOT EXISTS (SELECT 1 FROM blocks b WHERE b.block_type='profile' AND ((b.blocker_id=? AND b.blocked_id=p.author_id) OR (b.blocker_id=p.author_id AND b.blocked_id=?)))";
    const hiddenSql = ' AND NOT EXISTS (SELECT 1 FROM hidden_posts h WHERE h.user_id=? AND h.post_id=p.id)';
    params.push(uid, uid, uid);

    const [rows] = await pool.query(
      `SELECT p.*, u.first_name, u.last_name, u.avatar_url, u.is_verified_badge,
              (SELECT COUNT(*) FROM reactions rx WHERE rx.post_id = p.id) AS reaction_count,
              (SELECT COUNT(*) FROM comments cm WHERE cm.post_id = p.id) AS comment_count,
              (SELECT COUNT(*) FROM post_shares ps WHERE ps.post_id = p.id) AS share_count,
              (SELECT rx2.type FROM reactions rx2 WHERE rx2.post_id = p.id AND rx2.user_id = ? LIMIT 1) AS my_reaction,
              EXISTS(SELECT 1 FROM saved_posts sp WHERE sp.post_id = p.id AND sp.user_id = ?) AS is_saved
       FROM posts p JOIN users u ON u.id = p.author_id
       WHERE COALESCE(p.moderation_status,'active') = 'active' AND (${clauses.join(' OR ')}) ${blockSql} ${hiddenSql}
       ORDER BY ${sort} LIMIT ? OFFSET ?`,
      [uid, uid, ...params, limit, offset]
    );
    res.json(rows);
  } catch (e) { next(e); }
});

app.post('/api/posts', auth, async (req, res, next) => {
  try {
    const privacy = ['public', 'friends', 'only_me'].includes(req.body.privacy) ? req.body.privacy : 'friends';
    const [r] = await pool.query(
      `INSERT INTO posts (author_id, group_id, page_id, content, link_url, link_title, media_url, media_type, media_gallery_json, privacy, comments_enabled)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      [
        req.user.id,
        req.body.groupId ? Number(req.body.groupId) : null,
        req.body.pageId ? Number(req.body.pageId) : null,
        req.body.content || '',
        req.body.linkUrl || null,
        req.body.linkTitle || null,
        req.body.mediaUrl || null,
        req.body.mediaType || null,
        Array.isArray(req.body.mediaGallery) ? JSON.stringify(req.body.mediaGallery) : null,
        privacy,
        req.body.commentsEnabled === false ? 0 : 1,
      ]
    );
    res.status(201).json({ id: r.insertId });
  } catch (e) { next(e); }
});
app.patch('/api/posts/:id', auth, async (req, res, next) => {
  try {
    await pool.query(
      'UPDATE posts SET content = COALESCE(?, content), privacy = COALESCE(?, privacy), comments_enabled = COALESCE(?, comments_enabled) WHERE id=? AND author_id=?',
      [req.body.content ?? null, req.body.privacy ?? null, req.body.commentsEnabled ?? null, Number(req.params.id), req.user.id]
    );
    res.json({ ok: true });
  } catch (e) { next(e); }
});
app.delete('/api/posts/:id', auth, async (req, res, next) => {
  try {
    const cond = ROLE_RANK[req.user.role] >= 4 ? 'id=?' : 'id=? AND author_id=?';
    const params = ROLE_RANK[req.user.role] >= 4 ? [Number(req.params.id)] : [Number(req.params.id), req.user.id];
    await pool.query(`DELETE FROM posts WHERE ${cond}`, params);
    res.json({ ok: true });
  } catch (e) { next(e); }
});

app.post('/api/posts/:id/save', auth, async (req, res, next) => { try { await pool.query('INSERT IGNORE INTO saved_posts (user_id, post_id) VALUES (?, ?)', [req.user.id, Number(req.params.id)]); res.json({ saved: true }); } catch (e) { next(e); } });
app.delete('/api/posts/:id/save', auth, async (req, res, next) => { try { await pool.query('DELETE FROM saved_posts WHERE user_id=? AND post_id=?', [req.user.id, Number(req.params.id)]); res.json({ saved: false }); } catch (e) { next(e); } });
app.get('/api/posts/saved', auth, async (req, res, next) => { try { const [rows] = await pool.query('SELECT p.*, u.first_name, u.last_name FROM saved_posts sp JOIN posts p ON p.id=sp.post_id JOIN users u ON u.id=p.author_id WHERE sp.user_id=? ORDER BY sp.created_at DESC', [req.user.id]); res.json(rows); } catch (e) { next(e); } });
app.post('/api/posts/:id/hide', auth, async (req, res, next) => { try { await pool.query('INSERT IGNORE INTO hidden_posts (user_id, post_id) VALUES (?, ?)', [req.user.id, Number(req.params.id)]); res.json({ hidden: true }); } catch (e) { next(e); } });
app.post('/api/posts/:id/share', auth, async (req, res, next) => {
  try {
    const postId = Number(req.params.id);
    const [orig] = await pool.query('SELECT * FROM posts WHERE id = ?', [postId]);
    if (!orig[0]) return res.status(404).json({ error: 'Post not found.' });
    await pool.query('INSERT INTO post_shares (post_id, user_id, target_type, target_id, caption) VALUES (?, ?, ?, ?, ?)', [postId, req.user.id, req.body.targetType || 'profile', req.body.targetId || null, req.body.caption || '']);
    await pool.query('INSERT INTO posts (author_id, group_id, content, media_url, media_type, privacy) VALUES (?, ?, ?, ?, ?, ?)', [req.user.id, req.body.targetType === 'group' ? req.body.targetId : null, `${req.body.caption || 'Shared a post'}\n\n${orig[0].content}`, orig[0].media_url, orig[0].media_type, 'public']);
    await createNotification(orig[0].author_id, req.user.id, 'share', 'Post shared', `${req.user.first_name} ${req.user.last_name} shared your post.`, 'post', postId);
    res.status(201).json({ ok: true });
  } catch (e) { next(e); }
});

app.post('/api/reactions/:postId', auth, async (req, res, next) => {
  try {
    const postId = Number(req.params.postId);
    if (!req.body.type) await pool.query('DELETE FROM reactions WHERE post_id=? AND user_id=?', [postId, req.user.id]);
    else {
      await pool.query('INSERT INTO reactions (post_id, user_id, type) VALUES (?, ?, ?) ON DUPLICATE KEY UPDATE type=VALUES(type)', [postId, req.user.id, req.body.type]);
      const [p] = await pool.query('SELECT author_id FROM posts WHERE id = ?', [postId]);
      if (p[0]) await createNotification(p[0].author_id, req.user.id, 'reaction', 'New reaction', `${req.user.first_name} reacted (${req.body.type}) to your post.`, 'post', postId);
    }
    res.json({ ok: true });
  } catch (e) { next(e); }
});

app.get('/api/posts/:postId/comments', auth, async (req, res, next) => {
  try {
    const [r] = await pool.query(
      `SELECT c.*, u.first_name, u.last_name,
              (SELECT COUNT(*) FROM comment_reactions cr WHERE cr.comment_id = c.id) AS reaction_count
       FROM comments c JOIN users u ON u.id=c.user_id WHERE c.post_id=? ORDER BY c.created_at ASC`,
      [Number(req.params.postId)]
    );
    res.json(r);
  } catch (e) { next(e); }
});
app.post('/api/posts/:postId/comments', auth, async (req, res, next) => {
  try {
    const postId = Number(req.params.postId);
    const [p] = await pool.query('SELECT author_id, comments_enabled FROM posts WHERE id = ?', [postId]);
    if (!p[0]) return res.status(404).json({ error: 'Post not found.' });
    if (p[0].comments_enabled === 0) return res.status(403).json({ error: 'Comments are disabled on this post.' });
    const [ins] = await pool.query('INSERT INTO comments (post_id, user_id, parent_id, content) VALUES (?, ?, ?, ?)', [postId, req.user.id, req.body.parentId ? Number(req.body.parentId) : null, req.body.content]);
    await createNotification(p[0].author_id, req.user.id, 'comment', 'New comment', `${req.user.first_name} commented on your post.`, 'post', postId);
    res.status(201).json({ id: ins.insertId });
  } catch (e) { next(e); }
});
app.patch('/api/comments/:id', auth, async (req, res, next) => { try { await pool.query('UPDATE comments SET content=?, updated_at=NOW() WHERE id=? AND user_id=?', [req.body.content, Number(req.params.id), req.user.id]); res.json({ ok: true }); } catch (e) { next(e); } });
app.delete('/api/comments/:id', auth, async (req, res, next) => { try { const cond = ROLE_RANK[req.user.role] >= 4 ? 'id=?' : 'id=? AND user_id=?'; const params = ROLE_RANK[req.user.role] >= 4 ? [Number(req.params.id)] : [Number(req.params.id), req.user.id]; await pool.query(`DELETE FROM comments WHERE ${cond}`, params); res.json({ ok: true }); } catch (e) { next(e); } });
app.post('/api/comments/:id/react', auth, async (req, res, next) => { try { const cid = Number(req.params.id); if (!req.body.type) await pool.query('DELETE FROM comment_reactions WHERE comment_id=? AND user_id=?', [cid, req.user.id]); else await pool.query('INSERT INTO comment_reactions (comment_id, user_id, type) VALUES (?, ?, ?) ON DUPLICATE KEY UPDATE type=VALUES(type)', [cid, req.user.id, req.body.type]); res.json({ ok: true }); } catch (e) { next(e); } });

// Stories
app.get('/api/stories', auth, async (req, res, next) => {
  try {
    const uid = Number(req.user.id);
    const cols = await getCols('stories');
    const hasPrivacy = cols.has('privacy');
    const { senders, receivers } = (await tableExists('friendships')) ? await getFriendPairCols() : { senders: [], receivers: [] };
    const clauses = ['s.user_id = ?'], params = [uid];
    if (hasPrivacy) clauses.push("s.privacy = 'public'");
    if (senders.length && receivers.length) {
      const s = senders[0], r = receivers[0];
      clauses.push(`(s.user_id IN (SELECT IF(${s}=?, ${r}, ${s}) FROM friendships WHERE (${s}=? OR ${r}=?) AND status='accepted')${hasPrivacy ? " AND s.privacy IN ('public','friends')" : ''})`);
      params.push(uid, uid, uid);
    }
    if (await tableExists('user_follows')) {
      clauses.push(`(s.user_id IN (SELECT following_id FROM user_follows WHERE follower_id = ?)${hasPrivacy ? " AND s.privacy IN ('public','friends')" : ''})`);
      params.push(uid);
    }
    const [r] = await pool.query(`SELECT s.*, u.first_name, u.last_name FROM stories s JOIN users u ON u.id=s.user_id WHERE s.expires_at > NOW() AND (${clauses.join(' OR ')}) ORDER BY s.created_at DESC`, params);
    res.json(r);
  } catch (e) { next(e); }
});
app.post('/api/stories', auth, async (req, res, next) => {
  try {
    const cols = await getCols('stories');
    const privacy = ['public', 'friends'].includes(req.body.privacy) ? req.body.privacy : 'public';
    const insertCols = ['user_id', 'media_url', 'media_type', 'caption', 'expires_at'];
    const insertVals = [req.user.id, req.body.mediaUrl, req.body.mediaType || 'image', req.body.caption || '', new Date(Date.now() + 86400e3)];
    if (cols.has('privacy')) { insertCols.push('privacy'); insertVals.push(privacy); }
    const [r] = await pool.query(`INSERT INTO stories (${insertCols.join(', ')}) VALUES (${insertCols.map(() => '?').join(', ')})`, insertVals);
    res.status(201).json({ id: r.insertId });
  } catch (e) { next(e); }
});

// Groups & Pages
app.get('/api/groups', auth, async (req, res, next) => {
  try {
    const [r] = await pool.query(
      `SELECT g.*,
              (SELECT COUNT(*) FROM group_members gm WHERE gm.group_id=g.id AND gm.status='approved') AS member_count,
              (SELECT gm2.status FROM group_members gm2 WHERE gm2.group_id=g.id AND gm2.user_id=? LIMIT 1) AS my_status,
              (SELECT gm3.role FROM group_members gm3 WHERE gm3.group_id=g.id AND gm3.user_id=? LIMIT 1) AS my_role
       FROM \`groups\` g ORDER BY g.created_at DESC`,
      [req.user.id, req.user.id]
    );
    res.json(r);
  } catch (e) { next(e); }
});
app.post('/api/groups', auth, async (req, res, next) => {
  try {
    const cols = await getCols('groups');
    const ownerCol = await getGroupOwnerCol();
    const insertCols = [], insertVals = [];
    if (ownerCol) { insertCols.push(ownerCol); insertVals.push(req.user.id); }
    insertCols.push('name'); insertVals.push(req.body.name);
    if (cols.has('description')) { insertCols.push('description'); insertVals.push(req.body.description || ''); }
    if (cols.has('privacy')) { insertCols.push('privacy'); insertVals.push(req.body.privacy || 'public'); }
    if (cols.has('cover_url')) { insertCols.push('cover_url'); insertVals.push(req.body.coverUrl || null); }
    const [r] = await pool.query(`INSERT INTO \`groups\` (${insertCols.join(', ')}) VALUES (${insertCols.map(() => '?').join(', ')})`, insertVals);
    await pool.query("INSERT INTO group_members (group_id, user_id, role, status) VALUES (?, ?, 'admin', 'approved')", [r.insertId, req.user.id]).catch(() => {});
    res.status(201).json({ id: r.insertId });
  } catch (e) { next(e); }
});
app.post('/api/groups/:id/join', auth, async (req, res, next) => {
  try {
    const gid = Number(req.params.id);
    const [g] = await pool.query('SELECT privacy FROM `groups` WHERE id=?', [gid]);
    const status = g[0]?.privacy === 'private' ? 'pending' : 'approved';
    await pool.query("INSERT INTO group_members (group_id, user_id, role, status) VALUES (?, ?, 'member', ?) ON DUPLICATE KEY UPDATE status=VALUES(status)", [gid, req.user.id, status]);
    res.json({ ok: true, status });
  } catch (e) { next(e); }
});
app.get('/api/groups/:id/members', auth, async (req, res, next) => { try { const [rows] = await pool.query('SELECT gm.*, u.first_name, u.last_name FROM group_members gm JOIN users u ON u.id=gm.user_id WHERE gm.group_id=?', [Number(req.params.id)]); res.json(rows); } catch (e) { next(e); } });
app.get('/api/groups/:id/posts', auth, async (req, res, next) => { try { const [rows] = await pool.query("SELECT p.*, u.first_name, u.last_name FROM posts p JOIN users u ON u.id=p.author_id WHERE p.group_id=? AND COALESCE(p.moderation_status,'active')='active' ORDER BY p.created_at DESC", [Number(req.params.id)]); res.json(rows); } catch (e) { next(e); } });

app.get('/api/pages', auth, async (req, res, next) => {
  try {
    const [rows] = await pool.query(
      `SELECT pg.*, (SELECT COUNT(*) FROM page_followers pf WHERE pf.page_id=pg.id) AS follower_count,
              EXISTS(SELECT 1 FROM page_followers pf2 WHERE pf2.page_id=pg.id AND pf2.user_id=?) AS is_following
       FROM pages pg ORDER BY pg.created_at DESC`,
      [req.user.id]
    );
    res.json(rows);
  } catch (e) { next(e); }
});
app.post('/api/pages', auth, async (req, res, next) => {
  try {
    const [r] = await pool.query(
      'INSERT INTO pages (owner_id, name, category, description, contact_email, website, avatar_url, cover_url) VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
      [req.user.id, req.body.name, req.body.category || 'Community', req.body.description || '', req.body.contactEmail || null, req.body.website || null, req.body.avatarUrl || null, req.body.coverUrl || null]
    );
    await pool.query("INSERT IGNORE INTO page_admins (page_id, user_id, role) VALUES (?, ?, 'owner')", [r.insertId, req.user.id]);
    await pool.query('INSERT IGNORE INTO page_followers (page_id, user_id) VALUES (?, ?)', [r.insertId, req.user.id]);
    res.status(201).json({ id: r.insertId });
  } catch (e) { next(e); }
});
app.post('/api/pages/:id/follow', auth, async (req, res, next) => { try { await pool.query('INSERT IGNORE INTO page_followers (page_id, user_id) VALUES (?, ?)', [Number(req.params.id), req.user.id]); res.json({ following: true }); } catch (e) { next(e); } });
app.delete('/api/pages/:id/follow', auth, async (req, res, next) => { try { await pool.query('DELETE FROM page_followers WHERE page_id=? AND user_id=?', [Number(req.params.id), req.user.id]); res.json({ following: false }); } catch (e) { next(e); } });

// Reports & Admin
app.post('/api/reports', auth, async (req, res, next) => { try { const { targetType, targetId, reason, details } = req.body; const [r] = await pool.query('INSERT INTO reports (reporter_id, target_type, target_id, reason, details) VALUES (?, ?, ?, ?, ?)', [req.user.id, targetType, Number(targetId), reason || 'Policy violation', details || '']); res.status(201).json({ id: r.insertId, status: 'open' }); } catch (e) { next(e); } });
app.get('/api/reports/mine', auth, async (req, res, next) => { try { const [rows] = await pool.query('SELECT * FROM reports WHERE reporter_id=? ORDER BY id DESC', [req.user.id]); res.json(rows); } catch (e) { next(e); } });
app.get('/api/admin/overview', auth, requireRole('moderator'), async (_req, res, next) => {
  try {
    const [[[users]], [[posts]], [[groups]], [[pages]], [[openReports]]] = await Promise.all([
      pool.query('SELECT COUNT(*) AS cnt FROM users'),
      pool.query('SELECT COUNT(*) AS cnt FROM posts'),
      pool.query('SELECT COUNT(*) AS cnt FROM `groups`'),
      pool.query('SELECT COUNT(*) AS cnt FROM pages'),
      pool.query("SELECT COUNT(*) AS cnt FROM reports WHERE status IN ('open','reviewing')"),
    ]);
    res.json({ users: users.cnt, posts: posts.cnt, groups: groups.cnt, pages: pages.cnt, openReports: openReports.cnt });
  } catch (e) { next(e); }
});
app.get('/api/admin/users', auth, requireRole('admin'), async (req, res, next) => { try { const q = `%${String(req.query.q || '').trim()}%`; const [rows] = await pool.query('SELECT id, first_name, last_name, email, role, account_status, is_suspended, is_verified_badge, created_at FROM users WHERE first_name LIKE ? OR last_name LIKE ? OR email LIKE ? ORDER BY id DESC LIMIT 100', [q, q, q]); res.json(rows); } catch (e) { next(e); } });
app.patch('/api/admin/users/:id', auth, requireRole('admin'), async (req, res, next) => {
  try {
    const targetId = Number(req.params.id);
    if (req.body.role && ROLE_RANK[req.user.role] < 6) return res.status(403).json({ error: 'Super admin required to change roles.' });
    await pool.query('UPDATE users SET role=COALESCE(?,role), is_suspended=COALESCE(?,is_suspended), suspension_reason=COALESCE(?,suspension_reason), is_verified_badge=COALESCE(?,is_verified_badge) WHERE id=?', [req.body.role ?? null, req.body.isSuspended ?? null, req.body.suspensionReason ?? null, req.body.isVerifiedBadge ?? null, targetId]);
    await logAdminAction(req.user.id, 'update_user', 'user', targetId, req.body);
    res.json({ ok: true });
  } catch (e) { next(e); }
});
app.get('/api/admin/reports', auth, requireRole('moderator'), async (_req, res, next) => { try { const [rows] = await pool.query('SELECT * FROM reports ORDER BY id DESC LIMIT 100'); res.json(rows); } catch (e) { next(e); } });
app.patch('/api/admin/reports/:id', auth, requireRole('moderator'), async (req, res, next) => {
  try {
    const rid = Number(req.params.id);
    const { status = 'resolved', resolutionAction = null, removeTarget = false } = req.body;
    const [repRows] = await pool.query('SELECT * FROM reports WHERE id=?', [rid]);
    const rep = repRows[0];
    if (rep && removeTarget) {
      if (rep.target_type === 'post') await pool.query("UPDATE posts SET moderation_status='removed' WHERE id=?", [rep.target_id]);
      if (rep.target_type === 'comment') await pool.query('DELETE FROM comments WHERE id=?', [rep.target_id]);
      if (rep.target_type === 'user') await pool.query('UPDATE users SET is_suspended=1 WHERE id=?', [rep.target_id]);
    }
    await pool.query('UPDATE reports SET status=?, resolution_action=?, reviewed_by=?, reviewed_at=NOW() WHERE id=?', [status, resolutionAction, req.user.id, rid]);
    await logAdminAction(req.user.id, 'review_report', 'report', rid, { status, resolutionAction, removeTarget });
    res.json({ ok: true });
  } catch (e) { next(e); }
});
app.get('/api/admin/audit-logs', auth, requireRole('admin'), async (_req, res, next) => { try { const [rows] = await pool.query('SELECT l.*, u.first_name, u.last_name FROM admin_audit_logs l LEFT JOIN users u ON u.id=l.actor_id ORDER BY l.id DESC LIMIT 100'); res.json(rows); } catch (e) { next(e); } });

// Events, Ads, Verification, Referrals, Marketplace & PYMK
app.get('/api/events', auth, async (_req, res, next) => { try { const [rows] = await pool.query('SELECT e.*, (SELECT COUNT(*) FROM event_rsvps er WHERE er.event_id=e.id AND er.status="going") AS going_count FROM events e ORDER BY e.starts_at ASC'); res.json(rows); } catch (e) { next(e); } });
app.post('/api/events', auth, async (req, res, next) => { try { const [r] = await pool.query('INSERT INTO events (creator_id, title, description, location, starts_at) VALUES (?, ?, ?, ?, ?)', [req.user.id, req.body.title, req.body.description || '', req.body.location || '', req.body.startsAt]); await pool.query("INSERT IGNORE INTO event_rsvps (event_id, user_id, status) VALUES (?, ?, 'going')", [r.insertId, req.user.id]); res.status(201).json({ id: r.insertId }); } catch (e) { next(e); } });
app.post('/api/events/:id/rsvp', auth, async (req, res, next) => { try { const status = ['going', 'interested', 'declined'].includes(req.body.status) ? req.body.status : 'interested'; await pool.query('INSERT INTO event_rsvps (event_id, user_id, status) VALUES (?, ?, ?) ON DUPLICATE KEY UPDATE status=VALUES(status)', [Number(req.params.id), req.user.id, status]); res.json({ ok: true, status }); } catch (e) { next(e); } });
app.get('/api/ads', auth, async (_req, res, next) => { try { const [rows] = await pool.query('SELECT * FROM ad_campaigns ORDER BY id DESC'); res.json(rows); } catch (e) { next(e); } });
app.post('/api/ads', auth, async (req, res, next) => { try { const [r] = await pool.query('INSERT INTO ad_campaigns (advertiser_id, title, post_id, budget_usd) VALUES (?, ?, ?, ?)', [req.user.id, req.body.title, req.body.postId || null, Number(req.body.budgetUsd || 10)]); res.status(201).json({ id: r.insertId }); } catch (e) { next(e); } });
app.post('/api/verification/request', auth, async (req, res, next) => { try { const [r] = await pool.query('INSERT INTO verification_requests (user_id, entity_type, entity_id, notes) VALUES (?, ?, ?, ?)', [req.user.id, req.body.entityType || 'user', Number(req.body.entityId || req.user.id), req.body.notes || '']); res.status(201).json({ id: r.insertId, status: 'pending' }); } catch (e) { next(e); } });
app.get('/api/referrals/me', auth, async (req, res, next) => { try { const [rows] = await pool.query('SELECT * FROM referral_rewards WHERE referrer_id=? ORDER BY id DESC', [req.user.id]); res.json({ code: req.user.referral_code || `TWK-${req.user.id}`, balanceUsd: req.user.referral_balance_usd || 0, recruits: rows }); } catch (e) { next(e); } });
app.get('/api/marketplace', auth, async (_req, res, next) => { try { const [r] = await pool.query('SELECT m.*, u.first_name, u.last_name FROM marketplace_listings m JOIN users u ON u.id=m.seller_id ORDER BY m.created_at DESC'); res.json(r); } catch (e) { next(e); } });
app.post('/api/marketplace', auth, async (req, res, next) => { try { const [r] = await pool.query('INSERT INTO marketplace_listings (seller_id, title, price, category, item_condition, location, description, media_url) VALUES (?, ?, ?, ?, ?, ?, ?, ?)', [req.user.id, req.body.title, Number(req.body.price || 0), req.body.category || 'General', req.body.condition || 'Used - Good', req.body.location || '', req.body.description || '', req.body.mediaUrl || null]); res.status(201).json({ id: r.insertId }); } catch (e) { next(e); } });
app.get('/api/recommendations/pymk', auth, async (req, res, next) => { try { const [r] = await pool.query('SELECT id, first_name, last_name FROM users WHERE id <> ? AND COALESCE(is_suspended,0)=0 LIMIT 12', [req.user.id]); res.json(r); } catch (e) { next(e); } });

// Search
app.get('/api/search', auth, async (req, res, next) => {
  try {
    const uid = Number(req.user.id);
    const type = String(req.query.type || 'all');
    const q = `%${String(req.query.q || '').trim()}%`;

    const users = (type === 'all' || type === 'users') ? (await pool.query(
      `SELECT id, first_name, last_name, email, avatar_url, is_verified_badge FROM users
       WHERE (first_name LIKE ? OR last_name LIKE ? OR email LIKE ? OR username LIKE ?)
       AND COALESCE(is_suspended,0)=0
       AND NOT EXISTS (SELECT 1 FROM blocks b WHERE b.block_type='profile' AND ((b.blocker_id=? AND b.blocked_id=users.id) OR (b.blocker_id=users.id AND b.blocked_id=?)))
       LIMIT 20`,
      [q, q, q, q, uid, uid]
    ))[0] : [];
    const groups = ((type === 'all' || type === 'groups') && (await tableExists('groups'))) ? (await pool.query('SELECT * FROM `groups` WHERE name LIKE ? OR description LIKE ? LIMIT 20', [q, q]))[0] : [];
    const pages = ((type === 'all' || type === 'pages') && (await tableExists('pages'))) ? (await pool.query('SELECT * FROM pages WHERE name LIKE ? OR description LIKE ? LIMIT 20', [q, q]))[0] : [];
    let posts = [];
    if (type === 'all' || type === 'posts') {
      const postCols = await getCols('posts');
      const hasPrivacy = postCols.has('privacy');
      const { senders, receivers } = (await tableExists('friendships')) ? await getFriendPairCols() : { senders: [], receivers: [] };
      const visClauses = ['p.author_id = ?'], visParams = [uid];
      if (hasPrivacy) visClauses.push("p.privacy = 'public'");
      if (senders.length && receivers.length) {
        const s = senders[0], r = receivers[0];
        visClauses.push(`(p.author_id IN (SELECT IF(${s}=?, ${r}, ${s}) FROM friendships WHERE (${s}=? OR ${r}=?) AND status='accepted')${hasPrivacy ? " AND p.privacy IN ('public','friends')" : ''})`);
        visParams.push(uid, uid, uid);
      }
      if (await tableExists('user_follows')) {
        visClauses.push(`(p.author_id IN (SELECT following_id FROM user_follows WHERE follower_id = ?)${hasPrivacy ? " AND p.privacy IN ('public','friends')" : ''})`);
        visParams.push(uid);
      }
      posts = (await pool.query(
        `SELECT p.*, u.first_name, u.last_name, u.avatar_url FROM posts p JOIN users u ON u.id=p.author_id
         WHERE COALESCE(p.moderation_status,'active')='active' AND p.content LIKE ? AND (${visClauses.join(' OR ')})
         ORDER BY p.created_at DESC LIMIT 20`,
        [q, ...visParams]
      ))[0];
    }
    res.json({ users, groups, pages, posts });
  } catch (e) { next(e); }
});

app.use((req, res) => {
  res.status(404).json({ error: `Route not found: ${req.method} ${req.originalUrl}`, server: 'server_3.js' });
});

app.use((err, _req, res, _next) => res.status(500).json({ error: err?.message || 'Server error' }));

const PORT = process.env.PORT || 5000;
initDb()
  .then(() => app.listen(PORT, () => console.log(`Twikky backend (server_3.js) listening on ${PORT}`)))
  .catch((err) => {
    console.error('Failed to initialize DB:', err);
    process.exit(1);
  });