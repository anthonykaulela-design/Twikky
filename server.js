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
app.use(helmet({ crossOriginResourcePolicy: { policy: 'cross-origin' } }));
app.use(cors({ origin: true, credentials: true }));
app.use(express.json({ limit: '15mb' }));
app.use(morgan('combined'));

const uploadDir = path.join(__dirname, 'uploads');
fs.mkdirSync(uploadDir, { recursive: true });
app.use('/uploads', express.static(uploadDir, { maxAge: '7d' }));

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

async function auth(req, res, next) {
  const hdr = req.headers.authorization || '';
  const decoded = verifyToken(hdr.startsWith('Bearer ') ? hdr.slice(7) : '');
  if (!decoded) return res.status(401).json({ error: 'Unauthorized' });
  const [rows] = await pool.query('SELECT * FROM users WHERE id = ?', [decoded.sub]);
  if (!rows[0]) return res.status(401).json({ error: 'Unauthorized' });
  const { password_hash, password, ...safe } = rows[0];
  req.user = safe;
  next();
}

async function areFriends(a, b) {
  if (!(await tableExists('friendships'))) return false;
  const { senders, receivers } = await getFriendPairCols();
  if (!senders.length || !receivers.length) return false;
  const conds = [];
  const params = [];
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
  await pool.query(`CREATE TABLE IF NOT EXISTS direct_messages (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    sender_id BIGINT NOT NULL,
    recipient_id BIGINT NOT NULL,
    body TEXT,
    media_url VARCHAR(500) DEFAULT NULL,
    message_type ENUM('text','image','audio','video') NOT NULL DEFAULT 'text',
    is_request TINYINT(1) NOT NULL DEFAULT 0,
    is_read TINYINT(1) NOT NULL DEFAULT 0,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_dm_pair (sender_id, recipient_id, id),
    INDEX idx_dm_recipient (recipient_id, is_request, is_read)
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
    avatar_url VARCHAR(500) DEFAULT NULL,
    cover_url VARCHAR(500) DEFAULT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
  )`);
}

app.get('/health', (_req, res) => res.json({ ok: true }));

// Auth
app.post('/api/auth/register', async (req, res, next) => {
  try {
    const { firstName, lastName, email, password } = req.body;
    if (!firstName || !lastName || !email || !password || password.length < 8) {
      return res.status(400).json({ error: 'Invalid registration fields.' });
    }
    const [ex] = await pool.query('SELECT id FROM users WHERE LOWER(TRIM(email)) = LOWER(?) LIMIT 1', [email]);
    if (ex.length) return res.status(409).json({ error: 'Email already registered.' });
    const [r] = await pool.query(
      'INSERT INTO users (first_name, last_name, email, password_hash) VALUES (?, ?, ?, ?)',
      [firstName.trim(), lastName.trim(), email.trim(), makeHash(password)]
    );
    res.status(201).json({ token: signToken(r.insertId) });
  } catch (e) { next(e); }
});

app.post('/api/auth/login', async (req, res, next) => {
  try {
    const { email, password } = req.body;
    const [rows] = await pool.query('SELECT * FROM users WHERE LOWER(TRIM(email)) = LOWER(?) LIMIT 1', [email]);
    const u = rows[0];
    if (!u || !verifyHash(password, u.password_hash || u.password || '')) {
      return res.status(401).json({ error: 'Invalid credentials.' });
    }
    res.json({ token: signToken(u.id, u.role || 'user') });
  } catch (e) { next(e); }
});

app.get('/api/auth/me', auth, (req, res) => res.json(req.user));

app.patch('/api/auth/profile-media', auth, async (req, res, next) => {
  try {
    const cols = await getCols('users');
    const sets = [], vals = [];
    if (req.body.avatarUrl !== undefined && cols.has('avatar_url')) { sets.push('avatar_url = ?'); vals.push(req.body.avatarUrl); }
    if (req.body.coverUrl !== undefined && cols.has('cover_url')) { sets.push('cover_url = ?'); vals.push(req.body.coverUrl); }
    if (sets.length) { vals.push(req.user.id); await pool.query(`UPDATE users SET ${sets.join(', ')} WHERE id = ?`, vals); }
    const [rows] = await pool.query('SELECT * FROM users WHERE id = ?', [req.user.id]);
    const { password_hash, password, ...safe } = rows[0];
    res.json(safe);
  } catch (e) { next(e); }
});

app.patch('/api/users/me', auth, async (req, res, next) => {
  try {
    const cols = await getCols('users');
    const allowed = ['first_name', 'last_name', 'phone', 'relationship_status', 'school', 'university', 'bio', 'about', 'stats_visibility'];
    const sets = [], vals = [];
    for (const k of allowed) {
      if (req.body[k] !== undefined && cols.has(k)) {
        sets.push(`${k} = ?`);
        vals.push(req.body[k] === '' ? null : String(req.body[k]).trim());
      }
    }
    if (sets.length) { vals.push(req.user.id); await pool.query(`UPDATE users SET ${sets.join(', ')} WHERE id = ?`, vals); }
    const [rows] = await pool.query('SELECT * FROM users WHERE id = ?', [req.user.id]);
    const { password_hash, password, ...safe } = rows[0];
    res.json(safe);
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
    const { password_hash, password, ...user } = rows[0];

    const isSelf = targetId === uid;
    const friend = isSelf ? false : await areFriends(uid, targetId);
    const following = isSelf ? false : await isFollowing(uid, targetId);
    const canSeePrivate = isSelf || friend || following;
    const msgBlocked = await isBlocked(uid, targetId, 'messages');

    const postCols = await getCols('posts');
    const hasPrivacy = postCols.has('privacy');
    const postSql = canSeePrivate || !hasPrivacy
      ? 'SELECT p.*, u.first_name, u.last_name, u.avatar_url FROM posts p JOIN users u ON u.id = p.author_id WHERE p.author_id = ? ORDER BY p.created_at DESC'
      : "SELECT p.*, u.first_name, u.last_name, u.avatar_url FROM posts p JOIN users u ON u.id = p.author_id WHERE p.author_id = ? AND p.privacy = 'public' ORDER BY p.created_at DESC";
    const [posts] = await pool.query(postSql, [targetId]);

    const storyCols = await getCols('stories');
    const hasStoryPrivacy = storyCols.has('privacy');
    const storySql = canSeePrivate || !hasStoryPrivacy
      ? 'SELECT s.*, u.first_name, u.last_name FROM stories s JOIN users u ON u.id = s.user_id WHERE s.user_id = ? AND s.expires_at > NOW() ORDER BY s.created_at DESC'
      : "SELECT s.*, u.first_name, u.last_name FROM stories s JOIN users u ON u.id = s.user_id WHERE s.user_id = ? AND s.expires_at > NOW() AND s.privacy = 'public' ORDER BY s.created_at DESC";
    const [stories] = await pool.query(storySql, [targetId]).catch(() => [[]]);

    res.json({
      user,
      relationship: { is_friend: friend, is_following: following },
      stats: { can_see_stats: true, friends_count: 0, followers_count: 0 },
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

// Friends (Schema-safe for requester_id/addressee_id AND user_id/friend_id)
app.get('/api/friends', auth, async (req, res, next) => {
  try {
    const uid = Number(req.user.id);
    const { senders, receivers } = await getFriendPairCols();
    if (!senders.length || !receivers.length) return res.json([]);
    const s = senders[0], r = receivers[0];
    const [rows] = await pool.query(
      `SELECT DISTINCT u.id, u.first_name, u.last_name, u.avatar_url, u.is_online, u.last_seen_at
       FROM friendships f
       JOIN users u ON u.id = IF(f.${s} = ?, f.${r}, f.${s})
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
    const { cols, senders, receivers } = await getFriendPairCols();
    const insertCols = [];
    const insertVals = [];
    if (cols.has('requester_id')) { insertCols.push('requester_id'); insertVals.push(uid); }
    if (cols.has('addressee_id')) { insertCols.push('addressee_id'); insertVals.push(targetId); }
    if (cols.has('user_id') && !insertCols.includes('user_id')) { insertCols.push('user_id'); insertVals.push(uid); }
    if (cols.has('friend_id') && !insertCols.includes('friend_id')) { insertCols.push('friend_id'); insertVals.push(targetId); }
    insertCols.push('status');
    insertVals.push('pending');
    await pool.query(
      `INSERT INTO friendships (${insertCols.join(', ')}) VALUES (${insertCols.map(() => '?').join(', ')})
       ON DUPLICATE KEY UPDATE status = IF(status='accepted','accepted','pending')`,
      insertVals
    );
    res.status(201).json({ ok: true });
  } catch (e) { next(e); }
});

app.patch('/api/friends/requests/:id', auth, async (req, res, next) => {
  try {
    const action = req.body.action === 'accept' ? 'accepted' : 'declined';
    if (action === 'accepted') await pool.query("UPDATE friendships SET status='accepted' WHERE id=?", [Number(req.params.id)]);
    else await pool.query('DELETE FROM friendships WHERE id=?', [Number(req.params.id)]);
    res.json({ ok: true });
  } catch (e) { next(e); }
});

// Follows
app.post('/api/follows/:userId', auth, async (req, res, next) => {
  try {
    await pool.query('INSERT IGNORE INTO user_follows (follower_id, following_id) VALUES (?, ?)', [req.user.id, Number(req.params.userId)]);
    res.json({ following: true });
  } catch (e) { next(e); }
});
app.delete('/api/follows/:userId', auth, async (req, res, next) => {
  try {
    await pool.query('DELETE FROM user_follows WHERE follower_id=? AND following_id=?', [req.user.id, Number(req.params.userId)]);
    res.json({ following: false });
  } catch (e) { next(e); }
});

// Blocks
app.post('/api/blocks', auth, async (req, res, next) => {
  try {
    const uid = Number(req.user.id);
    const targetId = Number(req.body.userId);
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
    const [rows] = await pool.query(
      'SELECT b.blocked_id, b.block_type, u.first_name, u.last_name FROM blocks b JOIN users u ON u.id = b.blocked_id WHERE b.blocker_id = ?',
      [req.user.id]
    );
    res.json(rows);
  } catch (e) { next(e); }
});

app.delete('/api/blocks/:userId', auth, async (req, res, next) => {
  try {
    await pool.query(
      'DELETE FROM blocks WHERE blocker_id=? AND blocked_id=? AND block_type=?',
      [req.user.id, Number(req.params.userId), req.query.type === 'messages' ? 'messages' : 'profile']
    );
    res.json({ ok: true });
  } catch (e) { next(e); }
});

// Messages + Message Requests
app.get('/api/messages/inbox', auth, async (req, res, next) => {
  try {
    const uid = Number(req.user.id);
    const [rows] = await pool.query(
      `SELECT dm.*, IF(dm.sender_id = ?, dm.recipient_id, dm.sender_id) AS peer_id,
              u.first_name, u.last_name, u.avatar_url, u.is_online, u.last_seen_at
       FROM direct_messages dm
       JOIN users u ON u.id = IF(dm.sender_id = ?, dm.recipient_id, dm.sender_id)
       WHERE dm.sender_id = ? OR dm.recipient_id = ?
       ORDER BY dm.id DESC`,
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

app.post('/api/messages/requests/:peerId/accept', auth, async (req, res, next) => {
  try {
    await pool.query('UPDATE direct_messages SET is_request = 0 WHERE sender_id = ? AND recipient_id = ?', [Number(req.params.peerId), req.user.id]);
    res.json({ ok: true });
  } catch (e) { next(e); }
});

app.get('/api/messages/:peerId', auth, async (req, res, next) => {
  try {
    const peerId = Number(req.params.peerId);
    await pool.query('UPDATE direct_messages SET is_read = 1 WHERE sender_id = ? AND recipient_id = ?', [peerId, req.user.id]);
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
      'INSERT INTO direct_messages (sender_id, recipient_id, body, media_url, message_type, is_request) VALUES (?, ?, ?, ?, ?, ?)',
      [req.user.id, peerId, req.body.body || '', req.body.mediaUrl || null, messageType, isRequest]
    );
    res.status(201).json({ id: r.insertId, is_request: isRequest });
  } catch (e) { next(e); }
});

// Presence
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

// Posts (Privacy enforced: self, public, friends, or followers; blocks excluded)
app.get('/api/posts/feed', auth, async (req, res, next) => {
  try {
    const uid = Number(req.user.id);
    const cols = await getCols('posts');
    const hasPrivacy = cols.has('privacy');
    const { senders, receivers } = (await tableExists('friendships')) ? await getFriendPairCols() : { senders: [], receivers: [] };

    const clauses = ['p.author_id = ?'];
    const params = [uid];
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

    let blockSql = '';
    if (await tableExists('blocks')) {
      blockSql = " AND NOT EXISTS (SELECT 1 FROM blocks b WHERE b.block_type='profile' AND ((b.blocker_id=? AND b.blocked_id=p.author_id) OR (b.blocker_id=p.author_id AND b.blocked_id=?)))";
      params.push(uid, uid);
    }

    const [rows] = await pool.query(
      `SELECT p.*, u.first_name, u.last_name, u.avatar_url
       FROM posts p JOIN users u ON u.id = p.author_id
       WHERE (${clauses.join(' OR ')}) ${blockSql}
       ORDER BY p.created_at DESC LIMIT 100`,
      params
    );
    res.json(rows);
  } catch (e) { next(e); }
});

app.post('/api/posts', auth, async (req, res, next) => {
  try {
    const privacy = ['public', 'friends', 'only_me'].includes(req.body.privacy) ? req.body.privacy : 'friends';
    const [r] = await pool.query(
      'INSERT INTO posts (author_id, content, media_url, media_type, privacy) VALUES (?, ?, ?, ?, ?)',
      [req.user.id, req.body.content || '', req.body.mediaUrl || null, req.body.mediaType || null, privacy]
    );
    res.status(201).json({ id: r.insertId });
  } catch (e) { next(e); }
});
app.patch('/api/posts/:id', auth, async (req, res, next) => { try { await pool.query('UPDATE posts SET content=? WHERE id=? AND author_id=?', [req.body.content || '', Number(req.params.id), req.user.id]); res.json({ ok: true }); } catch (e) { next(e); } });
app.delete('/api/posts/:id', auth, async (req, res, next) => { try { await pool.query('DELETE FROM posts WHERE id=? AND author_id=?', [Number(req.params.id), req.user.id]); res.json({ ok: true }); } catch (e) { next(e); } });
app.post('/api/reactions/:postId', auth, async (req, res, next) => {
  try {
    if (!req.body.type) await pool.query('DELETE FROM reactions WHERE post_id=? AND user_id=?', [Number(req.params.postId), req.user.id]);
    else await pool.query('INSERT INTO reactions (post_id, user_id, type) VALUES (?, ?, ?) ON DUPLICATE KEY UPDATE type=VALUES(type)', [Number(req.params.postId), req.user.id, req.body.type]);
    res.json({ ok: true });
  } catch (e) { next(e); }
});
app.get('/api/posts/:postId/comments', auth, async (req, res, next) => { try { const [r] = await pool.query('SELECT c.*, u.first_name, u.last_name FROM comments c JOIN users u ON u.id=c.user_id WHERE c.post_id=? ORDER BY c.created_at ASC', [Number(req.params.postId)]); res.json(r); } catch (e) { next(e); } });
app.post('/api/posts/:postId/comments', auth, async (req, res, next) => { try { await pool.query('INSERT INTO comments (post_id, user_id, content) VALUES (?, ?, ?)', [Number(req.params.postId), req.user.id, req.body.content]); res.status(201).json({ ok: true }); } catch (e) { next(e); } });

// Stories (Privacy enforced)
app.get('/api/stories', auth, async (req, res, next) => {
  try {
    const uid = Number(req.user.id);
    const cols = await getCols('stories');
    const hasPrivacy = cols.has('privacy');
    const { senders, receivers } = (await tableExists('friendships')) ? await getFriendPairCols() : { senders: [], receivers: [] };

    const clauses = ['s.user_id = ?'];
    const params = [uid];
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

    const [r] = await pool.query(
      `SELECT s.*, u.first_name, u.last_name FROM stories s JOIN users u ON u.id=s.user_id WHERE s.expires_at > NOW() AND (${clauses.join(' OR ')}) ORDER BY s.created_at DESC`,
      params
    );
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
    const [r] = await pool.query(
      `INSERT INTO stories (${insertCols.join(', ')}) VALUES (${insertCols.map(() => '?').join(', ')})`,
      insertVals
    );
    res.status(201).json({ id: r.insertId });
  } catch (e) { next(e); }
});

// Groups (Schema-safe creator/owner column)
app.get('/api/groups', auth, async (req, res, next) => {
  try {
    const [r] = await pool.query('SELECT g.*, (SELECT COUNT(*) FROM group_members gm WHERE gm.group_id=g.id) AS member_count FROM `groups` g ORDER BY g.created_at DESC');
    res.json(r);
  } catch (e) { next(e); }
});

app.post('/api/groups', auth, async (req, res, next) => {
  try {
    const cols = await getCols('groups');
    const ownerCol = await getGroupOwnerCol();
    const insertCols = [];
    const insertVals = [];
    if (ownerCol) { insertCols.push(ownerCol); insertVals.push(req.user.id); }
    insertCols.push('name'); insertVals.push(req.body.name);
    if (cols.has('description')) { insertCols.push('description'); insertVals.push(req.body.description || ''); }
    if (cols.has('privacy')) { insertCols.push('privacy'); insertVals.push(req.body.privacy || 'public'); }
    const [r] = await pool.query(
      `INSERT INTO \`groups\` (${insertCols.join(', ')}) VALUES (${insertCols.map(() => '?').join(', ')})`,
      insertVals
    );
    await pool.query("INSERT INTO group_members (group_id, user_id, role, status) VALUES (?, ?, 'admin', 'approved')", [r.insertId, req.user.id]).catch(() => {});
    res.status(201).json({ id: r.insertId });
  } catch (e) { next(e); }
});

app.post('/api/groups/:id/join', auth, async (req, res, next) => {
  try {
    await pool.query("INSERT INTO group_members (group_id, user_id, role, status) VALUES (?, ?, 'member', 'approved') ON DUPLICATE KEY UPDATE status='approved'", [Number(req.params.id), req.user.id]);
    res.json({ ok: true });
  } catch (e) { next(e); }
});

// Marketplace & PYMK
app.get('/api/marketplace', auth, async (_req, res, next) => {
  try { const [r] = await pool.query('SELECT m.*, u.first_name, u.last_name FROM marketplace_listings m JOIN users u ON u.id=m.seller_id ORDER BY m.created_at DESC'); res.json(r); } catch (e) { next(e); }
});
app.post('/api/marketplace', auth, async (req, res, next) => {
  try { const [r] = await pool.query('INSERT INTO marketplace_listings (seller_id, title, price, location, description, media_url) VALUES (?, ?, ?, ?, ?, ?)', [req.user.id, req.body.title, Number(req.body.price || 0), req.body.location || '', req.body.description || '', req.body.mediaUrl || null]); res.status(201).json({ id: r.insertId }); } catch (e) { next(e); }
});
app.get('/api/recommendations/pymk', auth, async (req, res, next) => {
  try { const [r] = await pool.query('SELECT id, first_name, last_name FROM users WHERE id <> ? LIMIT 12', [req.user.id]); res.json(r); } catch (e) { next(e); }
});

// Search: People, Posts (public + own/friends/following), Pages & Groups
app.get('/api/search', auth, async (req, res, next) => {
  try {
    const uid = Number(req.user.id);
    const q = `%${String(req.query.q || '').trim()}%`;
    const [users] = await pool.query(
      `SELECT id, first_name, last_name, email, avatar_url FROM users
       WHERE (first_name LIKE ? OR last_name LIKE ? OR email LIKE ?)
       AND NOT EXISTS (SELECT 1 FROM blocks b WHERE b.block_type='profile' AND ((b.blocker_id=? AND b.blocked_id=users.id) OR (b.blocker_id=users.id AND b.blocked_id=?)))
       LIMIT 20`,
      [q, q, q, uid, uid]
    );
    const [groups] = (await tableExists('groups'))
      ? await pool.query('SELECT * FROM `groups` WHERE name LIKE ? OR description LIKE ? LIMIT 20', [q, q])
      : [[]];
    const [pages] = (await tableExists('pages'))
      ? await pool.query('SELECT * FROM pages WHERE name LIKE ? OR description LIKE ? LIMIT 20', [q, q])
      : [[]];

    const postCols = await getCols('posts');
    const hasPrivacy = postCols.has('privacy');
    const { senders, receivers } = (await tableExists('friendships')) ? await getFriendPairCols() : { senders: [], receivers: [] };
    const visClauses = ['p.author_id = ?'];
    const visParams = [uid];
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

    const [posts] = await pool.query(
      `SELECT p.*, u.first_name, u.last_name, u.avatar_url
       FROM posts p JOIN users u ON u.id=p.author_id
       WHERE p.content LIKE ? AND (${visClauses.join(' OR ')})
       ORDER BY p.created_at DESC LIMIT 20`,
      [q, ...visParams]
    );
    res.json({ users, groups, pages, posts });
  } catch (e) { next(e); }
});

app.use((err, _req, res, _next) => res.status(500).json({ error: err?.message || 'Server error' }));

const PORT = process.env.PORT || 5000;
initDb().then(() => app.listen(PORT, () => console.log(`Twikky backend listening on ${PORT}`)));