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

let admin = null;
let firebaseReady = false;
try {
  admin = require('firebase-admin');
  if (process.env.FIREBASE_SERVICE_ACCOUNT_JSON) {
    const serviceAccount = JSON.parse(process.env.FIREBASE_SERVICE_ACCOUNT_JSON);
    if (!admin.apps.length) {
      admin.initializeApp({ credential: admin.credential.cert(serviceAccount) });
    }
    firebaseReady = true;
  } else if (process.env.FIREBASE_PROJECT_ID) {
    if (!admin.apps.length) {
      admin.initializeApp({ projectId: process.env.FIREBASE_PROJECT_ID });
    }
    firebaseReady = true;
  }
} catch (_err) {
  firebaseReady = false;
}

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
const GOOGLE_CLIENT_ID = process.env.GOOGLE_CLIENT_ID || '';

function hashPasswordWithSalt(plain, salt) {
  const derived = crypto.scryptSync(String(plain), salt, 64).toString('hex');
  return `${salt}:${derived}`;
}

function hashPassword(plain) {
  const salt = crypto.randomBytes(16).toString('hex');
  return hashPasswordWithSalt(String(plain).toLowerCase(), salt);
}

function verifyExactHash(plain, stored) {
  const [salt, key] = String(stored || '').split(':');
  if (!salt || !key) return false;
  const derived = crypto.scryptSync(String(plain), salt, 64);
  const keyBuf = Buffer.from(key, 'hex');
  return derived.length === keyBuf.length && crypto.timingSafeEqual(derived, keyBuf);
}

function verifyPasswordFlexible(plain, stored) {
  const raw = String(plain || '');
  const lower = raw.toLowerCase();
  if (!stored) return false;

  if (stored.includes(':')) {
    return verifyExactHash(lower, stored) || verifyExactHash(raw, stored);
  }

  if (!stored.startsWith('$2')) {
    const a = Buffer.from(lower);
    const b = Buffer.from(String(stored).toLowerCase());
    if (a.length === b.length && crypto.timingSafeEqual(a, b)) return true;
    const c = Buffer.from(raw);
    const d = Buffer.from(String(stored));
    return c.length === d.length && crypto.timingSafeEqual(c, d);
  }

  return false;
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

// -------------------- Schema Inspection Helpers (No DDL) --------------------
const tableColCache = new Map();
async function getTableColumns(table) {
  if (tableColCache.has(table)) return tableColCache.get(table);
  const [rows] = await pool.query(
    `SELECT COLUMN_NAME
     FROM INFORMATION_SCHEMA.COLUMNS
     WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ?`,
    [table]
  );
  const set = new Set(rows.map((r) => r.COLUMN_NAME));
  tableColCache.set(table, set);
  return set;
}

async function tableExists(table) {
  const cols = await getTableColumns(table);
  return cols.size > 0;
}

async function authMiddleware(req, res, next) {
  try {
    const auth = req.headers.authorization || '';
    const token = auth.startsWith('Bearer ') ? auth.slice(7) : null;
    const decoded = verifyToken(token);
    if (!decoded) return res.status(401).json({ error: 'Unauthorized' });

    const cols = await getTableColumns('users');
    const selectCols = [
      'id',
      cols.has('first_name') ? 'first_name' : "'' AS first_name",
      cols.has('last_name') ? 'last_name' : "'' AS last_name",
      'email',
      cols.has('role') ? 'role' : "'user' AS role",
      cols.has('is_active') ? 'is_active' : '1 AS is_active',
      cols.has('avatar_url') ? 'avatar_url' : 'NULL AS avatar_url',
      cols.has('cover_url') ? 'cover_url' : 'NULL AS cover_url',
      cols.has('allow_tagged_on_profile') ? 'allow_tagged_on_profile' : '1 AS allow_tagged_on_profile',
      cols.has('allow_non_friend_mentions') ? 'allow_non_friend_mentions' : '1 AS allow_non_friend_mentions',
    ];

    const [rows] = await pool.query(`SELECT ${selectCols.join(', ')} FROM users WHERE id = ?`, [decoded.sub]);
    const user = rows[0];
    if (!user || user.is_active === 0 || user.is_active === false) {
      return res.status(403).json({ error: 'Account deactivated.' });
    }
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

async function createNotification(userId, actorId, type, targetId = null, message = '') {
  if (!userId || Number(userId) === Number(actorId)) return;
  if (!(await tableExists('notifications'))) return;
  await pool.query(
    'INSERT INTO notifications (user_id, actor_id, type, target_id, message) VALUES (?, ?, ?, ?, ?)',
    [Number(userId), Number(actorId), String(type), targetId ? Number(targetId) : null, String(message)]
  ).catch(() => {});
}

// -------------------- Existing DB Connectivity & Seed Check --------------------
async function initDatabase() {
  await pool.query('SELECT 1');

  const userCols = await getTableColumns('users');
  if (userCols.size && userCols.has('email') && userCols.has('password_hash')) {
    const [adminRows] = await pool.query('SELECT id FROM users WHERE LOWER(TRIM(email)) = LOWER(?) LIMIT 1', ['Admin']);
    if (!adminRows.length) {
      const insertCols = ['first_name', 'last_name', 'email', 'password_hash'];
      const insertVals = ['Site', 'Admin', 'Admin', hashPassword('Admin')];
      if (userCols.has('role')) { insertCols.push('role'); insertVals.push('admin'); }
      if (userCols.has('is_active')) { insertCols.push('is_active'); insertVals.push(1); }
      await pool.query(
        `INSERT INTO users (${insertCols.join(', ')}) VALUES (${insertCols.map(() => '?').join(', ')})`,
        insertVals
      );
    }
  }

  const configCols = await getTableColumns('system_config');
  if (configCols.has('config_key') && configCols.has('config_value')) {
    await pool.query(
      `INSERT IGNORE INTO system_config (config_key, config_value) VALUES
       ('platform_name', 'Twikky'),
       ('maintenance_mode', 'false'),
       ('recruit_reward_usd', '0.50'),
       ('story_ttl_hours', '24')`
    );
  }
}

// -------------------- Health --------------------
app.get('/health', (_req, res) =>
  res.json({ status: 'ok', service: 'twikky-backend', firebaseReady })
);

// -------------------- Auth, Google & Firebase Password Reset --------------------
app.post('/api/auth/register', async (req, res, next) => {
  try {
    const firstName = String(req.body?.firstName ?? req.body?.first_name ?? '').trim();
    const lastName = String(req.body?.lastName ?? req.body?.last_name ?? '').trim();
    const email = String(req.body?.email ?? req.body?.Email ?? '').trim();
    const password = String(req.body?.password ?? req.body?.Password ?? '');

    if (!firstName || !lastName || !email || !password || password.length < 8) {
      return res.status(400).json({ error: 'Valid name, email, and 8+ char password required.' });
    }

    const [existing] = await pool.query('SELECT id FROM users WHERE LOWER(TRIM(email)) = LOWER(?) LIMIT 1', [email]);
    if (existing.length) return res.status(409).json({ error: 'Email already registered.' });

    const userCols = await getTableColumns('users');
    const cols = ['first_name', 'last_name', 'email', 'password_hash'];
    const vals = [firstName, lastName, email, hashPassword(password)];
    if (userCols.has('role')) { cols.push('role'); vals.push('user'); }
    const [result] = await pool.query(
      `INSERT INTO users (${cols.join(', ')}) VALUES (${cols.map(() => '?').join(', ')})`,
      vals
    );
    const token = signToken({ sub: result.insertId, role: 'user' });
    res.status(201).json({ token });
  } catch (err) {
    next(err);
  }
});

app.post('/api/auth/login', async (req, res, next) => {
  try {
    const email = String(req.body?.email ?? req.body?.Email ?? '').trim();
    const password = String(req.body?.password ?? req.body?.Password ?? '');
    if (!email || !password) {
      return res.status(400).json({ error: 'Email and password are required.' });
    }

    const [rows] = await pool.query(
      'SELECT * FROM users WHERE LOWER(TRIM(email)) = LOWER(?) LIMIT 1',
      [email]
    );
    const user = rows[0];
    if (!user) return res.status(401).json({ error: 'Invalid credentials.' });
    if (user.is_active === 0 || user.is_active === false) {
      return res.status(403).json({ error: 'Account deactivated.' });
    }

    const storedHash = user.password_hash || user.password || '';
    if (storedHash.startsWith('$2')) {
      return res.status(401).json({
        error: 'Legacy password format detected. Reset your password via Firebase or sign in with Google.',
      });
    }

    if (!verifyPasswordFlexible(password, storedHash)) {
      return res.status(401).json({ error: 'Invalid credentials.' });
    }

    const role = user.role || 'user';
    const token = signToken({ sub: user.id, role });
    return res.json({ token, role });
  } catch (err) {
    next(err);
  }
});

app.post('/api/auth/google', async (req, res, next) => {
  try {
    const credential = String(req.body?.credential || '').trim();
    if (!credential) return res.status(400).json({ error: 'Google credential is required.' });

    const verifyRes = await fetch(
      `https://oauth2.googleapis.com/tokeninfo?id_token=${encodeURIComponent(credential)}`
    );
    if (!verifyRes.ok) return res.status(401).json({ error: 'Invalid Google token.' });
    const payload = await verifyRes.json();
    if (GOOGLE_CLIENT_ID && payload.aud !== GOOGLE_CLIENT_ID) {
      return res.status(401).json({ error: 'Google token audience mismatch.' });
    }
    if (payload.email_verified !== 'true' && payload.email_verified !== true) {
      return res.status(401).json({ error: 'Google email is not verified.' });
    }

    const email = String(payload.email || '').trim().toLowerCase();
    const firstName = String(payload.given_name || payload.name || 'Google').trim().split(/\s+/)[0] || 'Google';
    const lastName = String(payload.family_name || 'User').trim() || 'User';
    const avatarUrl = payload.picture || null;

    const [rows] = await pool.query('SELECT * FROM users WHERE LOWER(TRIM(email)) = ? LIMIT 1', [email]);
    let user = rows[0];
    if (!user) {
      const userCols = await getTableColumns('users');
      const cols = ['first_name', 'last_name', 'email', 'password_hash'];
      const vals = [firstName, lastName, email, hashPassword(crypto.randomBytes(24).toString('hex'))];
      if (userCols.has('role')) { cols.push('role'); vals.push('user'); }
      if (userCols.has('is_active')) { cols.push('is_active'); vals.push(1); }
      if (userCols.has('avatar_url') && avatarUrl) { cols.push('avatar_url'); vals.push(avatarUrl); }
      const [result] = await pool.query(
        `INSERT INTO users (${cols.join(', ')}) VALUES (${cols.map(() => '?').join(', ')})`,
        vals
      );
      const [created] = await pool.query('SELECT * FROM users WHERE id = ?', [result.insertId]);
      user = created[0];
    } else if (user.is_active === 0 || user.is_active === false) {
      return res.status(403).json({ error: 'Account deactivated.' });
    }

    const role = user.role || 'user';
    res.json({ token: signToken({ sub: user.id, role }), role });
  } catch (err) {
    next(err);
  }
});

// Firebase-verified password reset (client sends Firebase ID token after sendPasswordResetEmail / re-auth)
app.post('/api/auth/firebase-reset', async (req, res, next) => {
  try {
    if (!firebaseReady || !admin) {
      return res.status(503).json({ error: 'Firebase Admin is not configured on the server.' });
    }
    const idToken = String(req.body?.idToken || '').trim();
    const newPassword = String(req.body?.newPassword || '');
    if (!idToken) return res.status(400).json({ error: 'Firebase ID token is required.' });
    if (newPassword && newPassword.length < 8) {
      return res.status(400).json({ error: 'New password must be at least 8 characters.' });
    }

    const decoded = await admin.auth().verifyIdToken(idToken, true);
    const email = String(decoded.email || '').trim().toLowerCase();
    if (!email) return res.status(400).json({ error: 'Firebase token has no email.' });

    const [rows] = await pool.query('SELECT id, role FROM users WHERE LOWER(TRIM(email)) = ? LIMIT 1', [email]);
    const user = rows[0];
    if (!user) return res.status(404).json({ error: 'No Twikky account found for this email.' });

    if (newPassword) {
      await pool.query('UPDATE users SET password_hash = ? WHERE id = ?', [hashPassword(newPassword), user.id]);
    }
    const role = user.role || 'user';
    res.json({ ok: true, token: signToken({ sub: user.id, role }), role });
  } catch (err) {
    if (err?.code?.startsWith('auth/')) {
      return res.status(401).json({ error: 'Invalid or expired Firebase verification token.' });
    }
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
    if (!verifyPasswordFlexible(currentPassword || '', rows[0]?.password_hash)) {
      return res.status(400).json({ error: 'Current password is incorrect.' });
    }
    await pool.query('UPDATE users SET password_hash = ? WHERE id = ?', [hashPassword(newPassword), req.user.id]);
    res.json({ ok: true });
  } catch (err) { next(err); }
});

app.patch('/api/auth/profile-media', authMiddleware, async (req, res, next) => {
  try {
    const { avatarUrl, coverUrl, allowTaggedOnProfile, allowNonFriendMentions } = req.body;
    const cols = await getTableColumns('users');
    const updates = [];
    const params = [];
    if (avatarUrl !== undefined && cols.has('avatar_url')) { updates.push('avatar_url = ?'); params.push(avatarUrl); }
    if (coverUrl !== undefined && cols.has('cover_url')) { updates.push('cover_url = ?'); params.push(coverUrl); }
    if (allowTaggedOnProfile !== undefined && cols.has('allow_tagged_on_profile')) {
      updates.push('allow_tagged_on_profile = ?'); params.push(allowTaggedOnProfile ? 1 : 0);
    }
    if (allowNonFriendMentions !== undefined && cols.has('allow_non_friend_mentions')) {
      updates.push('allow_non_friend_mentions = ?'); params.push(allowNonFriendMentions ? 1 : 0);
    }
    if (!updates.length) return res.status(400).json({ error: 'No supported fields to update.' });
    params.push(req.user.id);
    await pool.query(`UPDATE users SET ${updates.join(', ')} WHERE id = ?`, params);
    res.json({ ok: true });
  } catch (err) { next(err); }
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

// -------------------- Friends, Follows, Blocks & Notifications --------------------
app.get('/api/friends', authMiddleware, async (req, res, next) => {
  try {
    if (!(await tableExists('friendships'))) return res.json([]);
    const [rows] = await pool.query(
      `SELECT u.id, u.first_name, u.last_name, u.avatar_url
       FROM friendships f
       JOIN users u ON u.id = IF(f.user_id = ?, f.friend_id, f.user_id)
       WHERE (f.user_id = ? OR f.friend_id = ?) AND f.status = 'accepted'`,
      [req.user.id, req.user.id, req.user.id]
    );
    res.json(rows);
  } catch (err) { next(err); }
});

app.get('/api/friends/requests', authMiddleware, async (req, res, next) => {
  try {
    if (!(await tableExists('friendships'))) return res.json([]);
    const [rows] = await pool.query(
      `SELECT f.id AS request_id, u.id, u.first_name, u.last_name, u.avatar_url
       FROM friendships f JOIN users u ON u.id = f.user_id
       WHERE f.friend_id = ? AND f.status = 'pending'`,
      [req.user.id]
    );
    res.json(rows);
  } catch (err) { next(err); }
});

app.post('/api/friends/request', authMiddleware, async (req, res, next) => {
  try {
    const targetId = Number(req.body?.receiverId ?? req.body?.userId);
    if (!targetId || targetId === req.user.id) return res.status(400).json({ error: 'Invalid user.' });
    await pool.query(
      `INSERT INTO friendships (user_id, friend_id, status) VALUES (?, ?, 'pending')
       ON DUPLICATE KEY UPDATE status = IF(status = 'accepted', 'accepted', 'pending')`,
      [req.user.id, targetId]
    );
    await createNotification(targetId, req.user.id, 'friend_request', req.user.id, 'sent you a friend request.');
    res.status(201).json({ ok: true });
  } catch (err) { next(err); }
});

app.patch('/api/friends/requests/:requestId', authMiddleware, async (req, res, next) => {
  try {
    const reqId = Number(req.params.requestId);
    const action = req.body?.action === 'accept' ? 'accepted' : 'declined';
    const [rows] = await pool.query('SELECT user_id, friend_id FROM friendships WHERE id = ?', [reqId]);
    const fr = rows[0];
    if (!fr || Number(fr.friend_id) !== Number(req.user.id)) return res.status(403).json({ error: 'Forbidden.' });
    if (action === 'accepted') {
      await pool.query("UPDATE friendships SET status = 'accepted' WHERE id = ?", [reqId]);
      await createNotification(fr.user_id, req.user.id, 'friend_accept', req.user.id, 'accepted your friend request.');
    } else {
      await pool.query('DELETE FROM friendships WHERE id = ?', [reqId]);
    }
    res.json({ ok: true, status: action });
  } catch (err) { next(err); }
});

app.post('/api/follows/:userId', authMiddleware, async (req, res, next) => {
  try {
    const targetId = Number(req.params.userId);
    if (!(await tableExists('user_follows'))) return res.status(404).json({ error: 'Follows table missing.' });
    await pool.query('INSERT IGNORE INTO user_follows (follower_id, following_id) VALUES (?, ?)', [req.user.id, targetId]);
    await createNotification(targetId, req.user.id, 'follow', req.user.id, 'started following you.');
    res.json({ following: true });
  } catch (err) { next(err); }
});

app.delete('/api/follows/:userId', authMiddleware, async (req, res, next) => {
  try {
    const targetId = Number(req.params.userId);
    if (!(await tableExists('user_follows'))) return res.json({ following: false });
    await pool.query('DELETE FROM user_follows WHERE follower_id = ? AND following_id = ?', [req.user.id, targetId]);
    res.json({ following: false });
  } catch (err) { next(err); }
});

app.get('/api/notifications', authMiddleware, async (req, res, next) => {
  try {
    if (!(await tableExists('notifications'))) return res.json([]);
    const [rows] = await pool.query(
      `SELECT n.*, u.first_name, u.last_name, u.avatar_url
       FROM notifications n LEFT JOIN users u ON u.id = n.actor_id
       WHERE n.user_id = ? ORDER BY n.created_at DESC LIMIT 50`,
      [req.user.id]
    );
    res.json(rows);
  } catch (err) { next(err); }
});

// -------------------- Pages --------------------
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

// -------------------- Groups --------------------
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
    await createNotification(targetUserId, req.user.id, 'group_invite', groupId, 'invited you to a group.');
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
    const [rows] = await pool.query(
      `SELECT gm.user_id, gm.role, gm.status, u.first_name, u.last_name, u.avatar_url
       FROM group_members gm JOIN users u ON u.id = gm.user_id WHERE gm.group_id = ?`,
      [Number(req.params.id)]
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

// -------------------- Posts (Strict Friends / Followers / Public Privacy) --------------------
app.post('/api/posts', authMiddleware, async (req, res, next) => {
  try {
    const {
      content = '',
      mediaUrl = null,
      mediaType = null,
      privacy = 'friends',
      groupId = null,
      sharedPostId = null,
      taggedUserIds = [],
      mentionedUserIds = [],
    } = req.body;

    let pageId = null;
    if (req.actAsPageId) {
      const [pRows] = await pool.query('SELECT id FROM pages WHERE id = ? AND owner_id = ?', [req.actAsPageId, req.user.id]);
      if (pRows.length) pageId = pRows[0].id;
    }

    const normalizedPrivacy = ['public', 'friends', 'only_me'].includes(privacy) ? privacy : 'friends';
    const [result] = await pool.query(
      `INSERT INTO posts (author_id, page_id, group_id, shared_post_id, content, media_url, media_type, privacy)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
      [req.user.id, pageId, groupId, sharedPostId, content, mediaUrl, mediaType, normalizedPrivacy]
    );
    const postId = result.insertId;

    for (const uid of taggedUserIds) {
      const [fr] = await pool.query(
        "SELECT 1 FROM friendships WHERE ((user_id = ? AND friend_id = ?) OR (user_id = ? AND friend_id = ?)) AND status = 'accepted'",
        [req.user.id, uid, uid, req.user.id]
      );
      if (fr.length) {
        await pool.query("INSERT IGNORE INTO post_tags (post_id, target_user_id, tag_type) VALUES (?, ?, 'tag')", [postId, uid]);
        await createNotification(uid, req.user.id, 'tag', postId, 'tagged you in a post.');
      }
    }

    for (const uid of mentionedUserIds) {
      const [uRows] = await pool.query('SELECT allow_non_friend_mentions FROM users WHERE id = ?', [uid]);
      if (uRows[0]?.allow_non_friend_mentions !== 0) {
        await pool.query("INSERT IGNORE INTO post_tags (post_id, target_user_id, tag_type) VALUES (?, ?, 'mention')", [postId, uid]);
        await createNotification(uid, req.user.id, 'mention', postId, 'mentioned you in a post.');
      }
    }

    res.status(201).json({ id: postId });
  } catch (err) { next(err); }
});

app.get('/api/posts/feed', authMiddleware, async (req, res, next) => {
  try {
    const hasFollows = await tableExists('user_follows');
    const hasBlocks = await tableExists('blocks');

    const followJoin = hasFollows
      ? 'LEFT JOIN user_follows uf ON uf.follower_id = ? AND uf.following_id = p.author_id'
      : '';
    const blockFilter = hasBlocks
      ? `AND NOT EXISTS (
           SELECT 1 FROM blocks b
           WHERE (b.blocker_id = ? AND b.blocked_id = p.author_id)
              OR (b.blocker_id = p.author_id AND b.blocked_id = ?)
         )`
      : '';

    const params = [req.user.id];
    if (hasFollows) params.push(req.user.id);
    params.push(req.user.id, req.user.id);
    if (hasFollows) params.push(req.user.id);
    if (hasBlocks) params.push(req.user.id, req.user.id);

    const [rows] = await pool.query(
      `SELECT p.*,
              COALESCE(pg.name, u.first_name) AS first_name,
              CASE WHEN p.page_id IS NULL THEN u.last_name ELSE '' END AS last_name,
              COALESCE(pg.avatar_url, u.avatar_url) AS avatar_url,
              (SELECT COUNT(*) FROM reactions r WHERE r.post_id = p.id) AS reaction_count,
              (SELECT type FROM reactions r WHERE r.post_id = p.id AND r.user_id = ?) AS my_reaction,
              (SELECT COUNT(*) FROM comments c WHERE c.post_id = p.id) AS comment_count
       FROM posts p
       JOIN users u ON u.id = p.author_id
       LEFT JOIN pages pg ON pg.id = p.page_id
       LEFT JOIN page_followers pf ON pf.page_id = p.page_id AND pf.user_id = ?
       ${followJoin}
       WHERE (
         p.author_id = ?
         OR (p.page_id IS NOT NULL AND (p.privacy = 'public' OR pf.user_id IS NOT NULL))
         OR (p.group_id IS NOT NULL AND EXISTS (
           SELECT 1 FROM group_members gm WHERE gm.group_id = p.group_id AND gm.user_id = ? AND gm.status = 'approved'
         ))
         OR (p.group_id IS NULL AND p.page_id IS NULL AND (
           p.privacy = 'public'
           OR (p.privacy = 'friends' AND (
             EXISTS (
               SELECT 1 FROM friendships f
               WHERE ((f.user_id = ? AND f.friend_id = p.author_id) OR (f.user_id = p.author_id AND f.friend_id = ?))
                 AND f.status = 'accepted'
             )
             ${hasFollows ? 'OR uf.follower_id IS NOT NULL' : ''}
           ))
         ))
       )
       ${blockFilter}
       ORDER BY p.created_at DESC LIMIT 100`,
      params
    );
    res.json(rows);
  } catch (err) { next(err); }
});

app.get('/api/users/:id/timeline', authMiddleware, async (req, res, next) => {
  try {
    const targetId = Number(req.params.id);
    const hasFollows = await tableExists('user_follows');
    const [targetRows] = await pool.query('SELECT allow_tagged_on_profile FROM users WHERE id = ?', [targetId]);
    const allowTagged = targetRows[0]?.allow_tagged_on_profile === 0 ? 0 : 1;

    const isSelf = Number(req.user.id) === targetId;
    const [frRows] = await pool.query(
      "SELECT 1 FROM friendships WHERE ((user_id = ? AND friend_id = ?) OR (user_id = ? AND friend_id = ?)) AND status = 'accepted' LIMIT 1",
      [req.user.id, targetId, targetId, req.user.id]
    );
    const isFriend = frRows.length > 0;

    let isFollower = false;
    if (hasFollows) {
      const [folRows] = await pool.query(
        'SELECT 1 FROM user_follows WHERE follower_id = ? AND following_id = ? LIMIT 1',
        [req.user.id, targetId]
      );
      isFollower = folRows.length > 0;
    }

    const [rows] = await pool.query(
      `SELECT DISTINCT p.*, u.first_name, u.last_name, u.avatar_url
       FROM posts p
       JOIN users u ON u.id = p.author_id
       LEFT JOIN post_tags pt ON pt.post_id = p.id AND pt.target_user_id = ?
       WHERE p.group_id IS NULL
         AND (p.author_id = ? OR (pt.tag_type = 'mention') OR (? = 1 AND pt.tag_type = 'tag'))
         AND (
           ? = 1
           OR p.privacy = 'public'
           OR (p.privacy = 'friends' AND (? = 1 OR ? = 1))
         )
       ORDER BY p.created_at DESC`,
      [targetId, targetId, allowTagged, isSelf ? 1 : 0, isFriend ? 1 : 0, isFollower ? 1 : 0]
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
    const [pRows] = await pool.query('SELECT author_id FROM posts WHERE id = ?', [postId]);
    if (pRows[0]) await createNotification(pRows[0].author_id, req.user.id, 'reaction', postId, `reacted ${type} to your post.`);
    res.json({ reaction: type });
  } catch (err) { next(err); }
});

app.get('/api/posts/:postId/comments', authMiddleware, async (req, res, next) => {
  try {
    const [rows] = await pool.query(
      'SELECT c.*, u.first_name, u.last_name FROM comments c JOIN users u ON u.id = c.user_id WHERE c.post_id = ? ORDER BY c.created_at ASC',
      [Number(req.params.postId)]
    );
    res.json(rows);
  } catch (err) { next(err); }
});

app.post('/api/posts/:postId/comments', authMiddleware, async (req, res, next) => {
  try {
    const { content } = req.body;
    if (!content?.trim()) return res.status(400).json({ error: 'Comment required.' });
    const postId = Number(req.params.postId);
    await pool.query('INSERT INTO comments (post_id, user_id, content) VALUES (?, ?, ?)', [postId, req.user.id, content.trim()]);
    const [pRows] = await pool.query('SELECT author_id FROM posts WHERE id = ?', [postId]);
    if (pRows[0]) await createNotification(pRows[0].author_id, req.user.id, 'comment', postId, 'commented on your post.');
    res.status(201).json({ ok: true });
  } catch (err) { next(err); }
});

// -------------------- Stories (24h TTL + Author-Only Viewers List) --------------------
app.get('/api/stories', authMiddleware, async (req, res, next) => {
  try {
    const [rows] = await pool.query(
      `SELECT s.*, u.first_name, u.last_name, u.avatar_url,
              (SELECT COUNT(*) FROM story_views sv WHERE sv.story_id = s.id) AS viewer_count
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
    const storyId = Number(req.params.id);
    await pool.query('INSERT IGNORE INTO story_views (story_id, viewer_id) VALUES (?, ?)', [storyId, req.user.id]);
    const [[cnt]] = await pool.query('SELECT COUNT(*) AS viewer_count FROM story_views WHERE story_id = ?', [storyId]);
    res.json({ ok: true, viewer_count: cnt.viewer_count });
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
    res.json({ story_id: storyId, viewer_count: viewers.length, viewers });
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
    for (const uid of Array.from(new Set([req.user.id, ...memberIds.map(Number)]))) {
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
      'SELECT id, conversation_id, sender_id, body, media_url, media_type, is_e2ee, envelope_json, created_at FROM messages WHERE conversation_id = ? ORDER BY created_at ASC',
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
    const [rows] = await pool.query(
      'SELECT * FROM call_signals WHERE conversation_id = ? AND id > ? ORDER BY id ASC',
      [Number(req.query.conversationId), Number(req.query.sinceId || 0)]
    );
    res.json(rows);
  } catch (err) { next(err); }
});

// -------------------- Search & Reports --------------------
app.get('/api/search', authMiddleware, async (req, res, next) => {
  try {
    const q = `%${String(req.query.q || '').trim()}%`;
    const [friends] = await pool.query(
      "SELECT id, first_name, last_name, avatar_url FROM users WHERE (role = 'user' OR role IS NULL) AND (first_name LIKE ? OR last_name LIKE ? OR email LIKE ?) LIMIT 20",
      [q, q, q]
    );
    const [groups] = await pool.query('SELECT * FROM `groups` WHERE name LIKE ? OR description LIKE ? LIMIT 20', [q, q]);
    const [pages] = await pool.query('SELECT * FROM pages WHERE name LIKE ? OR description LIKE ? LIMIT 20', [q, q]);
    const [posts] = await pool.query(
      "SELECT * FROM posts WHERE privacy = 'public' AND content LIKE ? ORDER BY created_at DESC LIMIT 20",
      [q]
    );
    res.json({ friends, groups, pages, posts });
  } catch (err) { next(err); }
});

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
    res.json({ users: usersCount.count, posts: postsCount.count, groups: groupsCount.count, pages: pagesCount.count, openReports: openReports.count });
  } catch (err) { next(err); }
});

app.get('/api/admin/users', authMiddleware, adminOnly, async (_req, res, next) => {
  try {
    const [rows] = await pool.query('SELECT * FROM users ORDER BY id DESC');
    res.json(rows.map(({ password_hash, password, ...safe }) => safe));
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
    const cols = await getTableColumns('system_config');
    if (cols.has('config_key') && cols.has('config_value')) {
      const [rows] = await pool.query('SELECT config_key, config_value FROM system_config');
      return res.json(Object.fromEntries(rows.map((r) => [r.config_key, r.config_value])));
    }
    const [rows] = await pool.query('SELECT * FROM system_config LIMIT 1');
    res.json(rows[0] || {});
  } catch (err) { next(err); }
});

app.put('/api/admin/config', authMiddleware, adminOnly, async (req, res, next) => {
  try {
    const cols = await getTableColumns('system_config');
    if (!cols.has('config_key') || !cols.has('config_value')) {
      return res.status(409).json({ error: 'system_config table uses a custom schema; update it in SQL.' });
    }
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