const express = require('express');
const cors = require('cors');
const crypto = require('crypto');
const fs = require('fs');
const http = require('http');
const { WebSocketServer } = require('ws');
const mysql = require('mysql2/promise');
require('dotenv').config();

const app = express();
const server = http.createServer(app);
const wss = new WebSocketServer({ server, path: '/ws' });

const allowedOrigin = process.env.CLIENT_ORIGIN
  ? process.env.CLIENT_ORIGIN.split(',').map((s) => s.trim()).filter(Boolean)
  : true;
app.use(cors({ origin: allowedOrigin, credentials: true }));
app.use(express.json({ limit: '25mb' }));

// ============================================================================
// 1. TiDB CLOUD / MYSQL CONNECTION POOL (Render .env / Environment Variables)
// ============================================================================
function pickEnv(...names) {
  for (const name of names) {
    const val = process.env[name];
    if (val !== undefined && String(val).trim() !== '') {
      return String(val).trim();
    }
  }
  return null;
}

function getRequiredEnv(...names) {
  const val = pickEnv(...names);
  if (!val) {
    throw new Error(`Missing required Render environment variable (${names.join(' or ')})`);
  }
  return val;
}

function buildSslConfig() {
  const flag = (pickEnv('DB_ENABLE_SSL', 'TIDB_ENABLE_SSL', 'MYSQL_SSL') ?? 'true').toLowerCase();
  if (flag === 'false' || flag === '0') return undefined;

  const caPath = pickEnv('DB_CA_PATH', 'TIDB_CA_PATH', 'MYSQL_CA_PATH');
  const sslConfig = {
    minVersion: 'TLSv1.2',
    rejectUnauthorized: true,
  };
  if (caPath && fs.existsSync(caPath)) {
    sslConfig.ca = fs.readFileSync(caPath, 'utf8');
  }
  return sslConfig;
}

const pool = mysql.createPool({
  host: getRequiredEnv('DB_HOST', 'TIDB_HOST', 'MYSQL_HOST'),
  port: Number(pickEnv('DB_PORT', 'TIDB_PORT', 'MYSQL_PORT') || 4000),
  user: getRequiredEnv('DB_USER', 'TIDB_USER', 'MYSQL_USER'),
  password: getRequiredEnv('DB_PASSWORD', 'TIDB_PASSWORD', 'MYSQL_PASS'),
  database: getRequiredEnv('DB_NAME', 'TIDB_DATABASE', 'MYSQL_DATABASE'),
  waitForConnections: true,
  connectionLimit: Number(pickEnv('DB_CONNECTION_LIMIT') || 12),
  queueLimit: 0,
  charset: 'utf8mb4',
  ssl: buildSslConfig(),
});

const JWT_SECRET = getRequiredEnv('JWT_SECRET', 'SESSION_SECRET');
const SITE_ADMIN_EMAIL = pickEnv('SITE_ADMIN_EMAIL') || 'Admin';
const SITE_ADMIN_PASSWORD = pickEnv('SITE_ADMIN_PASSWORD') || 'Admin';

// ============================================================================
// 2. AUTH & CRYPTO HELPERS (SCRYPT + HMAC-SHA256 stateless token)
// ============================================================================
function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(String(password), salt, 64).toString('hex');
  return `${salt}:${derived}`;
}

function verifyPassword(password, stored) {
  if (!stored || !stored.includes(':')) return false;
  const [salt, key] = stored.split(':');
  const derived = crypto.scryptSync(String(password), salt, 64);
  const keyBuf = Buffer.from(key, 'hex');
  if (derived.length !== keyBuf.length) return false;
  return crypto.timingSafeEqual(derived, keyBuf);
}

function signToken(payload) {
  const header = Buffer.from(JSON.stringify({ alg: 'HS256', typ: 'JWT' })).toString('base64url');
  const body = Buffer.from(JSON.stringify({ ...payload, exp: Date.now() + 7 * 86400 * 1000 })).toString('base64url');
  const sig = crypto.createHmac('sha256', JWT_SECRET).update(`${header}.${body}`).digest('base64url');
  return `${header}.${body}.${sig}`;
}

function verifyToken(token) {
  if (!token) return null;
  const parts = String(token).split('.');
  if (parts.length !== 3) return null;
  const [header, body, sig] = parts;
  const expected = crypto.createHmac('sha256', JWT_SECRET).update(`${header}.${body}`).digest('base64url');
  const sigBuf = Buffer.from(sig);
  const expBuf = Buffer.from(expected);
  if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) return null;
  const payload = JSON.parse(Buffer.from(body, 'base64url').toString('utf8'));
  if (!payload.exp || Date.now() > payload.exp) return null;
  return payload;
}

async function authMiddleware(req, res, next) {
  try {
    const auth = req.headers.authorization || '';
    const raw = auth.startsWith('Bearer ') ? auth.slice(7).trim() : '';
    const decoded = verifyToken(raw);
    if (!decoded) return res.status(401).json({ error: 'Unauthorized' });

    if (decoded.isSiteAdmin) {
      req.user = {
        id: 0,
        email: SITE_ADMIN_EMAIL,
        first_name: 'Site',
        last_name: 'Admin',
        role: 'site_admin',
        is_active: 1,
        active_page_id: null,
      };
      return next();
    }

    const [rows] = await pool.query('SELECT * FROM users WHERE id = ? LIMIT 1', [decoded.id]);
    const user = rows[0];
    if (!user) return res.status(401).json({ error: 'User not found' });
    if (Number(user.is_active) === 0) return res.status(403).json({ error: 'Account deactivated by administrator' });

    req.user = user;
    next();
  } catch (err) {
    res.status(401).json({ error: 'Invalid session' });
  }
}

function requireSiteAdmin(req, res, next) {
  if (req.user?.role !== 'site_admin') {
    return res.status(403).json({ error: 'Site admin access required' });
  }
  next();
}

function toInt(v, fallback = 0) {
  const n = Number(v);
  return Number.isFinite(n) ? Math.trunc(n) : fallback;
}

async function createNotification({ recipientId, actorId = null, actorType = 'user', eventType, postId = null, commentId = null, pageId = null, groupId = null, message }) {
  if (!recipientId) return;
  await pool.query(
    `INSERT INTO notifications (recipient_id, actor_id, actor_type, event_type, post_id, comment_id, page_id, group_id, message, is_read)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0)`,
    [recipientId, actorId, actorType, eventType, postId, commentId, pageId, groupId, message]
  );
}

// ============================================================================
// 3. TiDB-SAFE SCHEMA INITIALIZATION (Idempotent DDL)
// ============================================================================
async function ensureColumn(conn, table, column, definition) {
  const [cols] = await conn.query(
    `SELECT COLUMN_NAME FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ? AND COLUMN_NAME = ?`,
    [table, column]
  );
  if (!cols.length) {
    await conn.query(`ALTER TABLE ${table} ADD COLUMN ${column} ${definition}`);
  }
}

async function initSchema() {
  const conn = await pool.getConnection();
  try {
    await conn.query('SET FOREIGN_KEY_CHECKS = 0');

    const statements = [
      `CREATE TABLE IF NOT EXISTS users (
        id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
        email VARCHAR(190) NOT NULL UNIQUE,
        password_hash VARCHAR(255) NOT NULL,
        first_name VARCHAR(100) NOT NULL,
        last_name VARCHAR(100) NOT NULL,
        phone VARCHAR(40) DEFAULT NULL,
        bio TEXT,
        about TEXT,
        school VARCHAR(160) DEFAULT NULL,
        university VARCHAR(160) DEFAULT NULL,
        relationship_status VARCHAR(80) DEFAULT NULL,
        avatar_url LONGTEXT,
        cover_url LONGTEXT,
        role VARCHAR(32) NOT NULL DEFAULT 'user',
        is_active TINYINT(1) NOT NULL DEFAULT 1,
        is_online TINYINT(1) NOT NULL DEFAULT 0,
        last_seen_at TIMESTAMP NULL DEFAULT NULL,
        stats_visibility VARCHAR(24) NOT NULL DEFAULT 'everyone',
        allow_mentions_timeline TINYINT(1) NOT NULL DEFAULT 1,
        active_page_id BIGINT UNSIGNED DEFAULT NULL,
        contacts_consent TINYINT(1) DEFAULT NULL,
        referral_code VARCHAR(40) DEFAULT NULL,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        INDEX idx_users_role (role),
        INDEX idx_users_active (is_active)
      ) CHARACTER SET utf8mb4`,
      `CREATE TABLE IF NOT EXISTS system_config (
        config_key VARCHAR(100) PRIMARY KEY,
        config_value TEXT NOT NULL,
        updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
      ) CHARACTER SET utf8mb4`,
      `CREATE TABLE IF NOT EXISTS pages (
        id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
        owner_id BIGINT UNSIGNED NOT NULL,
        name VARCHAR(180) NOT NULL,
        category VARCHAR(100) NOT NULL DEFAULT 'Community',
        bio TEXT,
        website VARCHAR(255) DEFAULT NULL,
        phone VARCHAR(60) DEFAULT NULL,
        email VARCHAR(190) DEFAULT NULL,
        location VARCHAR(180) DEFAULT NULL,
        avatar_url LONGTEXT,
        cover_url LONGTEXT,
        is_published TINYINT(1) NOT NULL DEFAULT 1,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        INDEX idx_pages_owner (owner_id),
        INDEX idx_pages_name (name)
      ) CHARACTER SET utf8mb4`,
      `CREATE TABLE IF NOT EXISTS page_followers (
        id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
        page_id BIGINT UNSIGNED NOT NULL,
        user_id BIGINT UNSIGNED NOT NULL,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        UNIQUE KEY uq_page_follower (page_id, user_id),
        INDEX idx_page_followers_user (user_id)
      ) CHARACTER SET utf8mb4`,
      `CREATE TABLE IF NOT EXISTS groups_table (
        id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
        creator_id BIGINT UNSIGNED NOT NULL,
        name VARCHAR(180) NOT NULL,
        description TEXT,
        privacy VARCHAR(24) NOT NULL DEFAULT 'public',
        require_approval TINYINT(1) NOT NULL DEFAULT 1,
        cover_url LONGTEXT,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        INDEX idx_groups_creator (creator_id),
        INDEX idx_groups_name (name)
      ) CHARACTER SET utf8mb4`,
      `CREATE TABLE IF NOT EXISTS group_members (
        id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
        group_id BIGINT UNSIGNED NOT NULL,
        user_id BIGINT UNSIGNED NOT NULL,
        role ENUM('admin','moderator','member') NOT NULL DEFAULT 'member',
        status ENUM('invited','pending','approved') NOT NULL DEFAULT 'pending',
        invited_by BIGINT UNSIGNED DEFAULT NULL,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        UNIQUE KEY uq_group_member (group_id, user_id),
        INDEX idx_group_members_status (group_id, status)
      ) CHARACTER SET utf8mb4`,
      `CREATE TABLE IF NOT EXISTS posts (
        id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
        author_id BIGINT UNSIGNED NOT NULL,
        author_type ENUM('user','page') NOT NULL DEFAULT 'user',
        page_id BIGINT UNSIGNED DEFAULT NULL,
        group_id BIGINT UNSIGNED DEFAULT NULL,
        content LONGTEXT,
        media_url LONGTEXT,
        media_type VARCHAR(32) DEFAULT NULL,
        privacy VARCHAR(24) NOT NULL DEFAULT 'public',
        shared_post_id BIGINT UNSIGNED DEFAULT NULL,
        is_removed TINYINT(1) NOT NULL DEFAULT 0,
        removed_reason VARCHAR(255) DEFAULT NULL,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        INDEX idx_posts_author (author_id, author_type),
        INDEX idx_posts_page (page_id),
        INDEX idx_posts_group (group_id),
        INDEX idx_posts_created (created_at)
      ) CHARACTER SET utf8mb4`,
      `CREATE TABLE IF NOT EXISTS post_tags (
        id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
        post_id BIGINT UNSIGNED NOT NULL,
        tagged_user_id BIGINT UNSIGNED NOT NULL,
        tag_type ENUM('friend_tag','mention') NOT NULL DEFAULT 'friend_tag',
        show_on_timeline TINYINT(1) NOT NULL DEFAULT 1,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        UNIQUE KEY uq_post_tag (post_id, tagged_user_id, tag_type),
        INDEX idx_post_tags_user (tagged_user_id, show_on_timeline)
      ) CHARACTER SET utf8mb4`,
      `CREATE TABLE IF NOT EXISTS post_reactions (
        id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
        post_id BIGINT UNSIGNED NOT NULL,
        user_id BIGINT UNSIGNED NOT NULL,
        reaction_type VARCHAR(32) NOT NULL,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        UNIQUE KEY uq_post_reaction (post_id, user_id),
        INDEX idx_post_reactions_user (user_id)
      ) CHARACTER SET utf8mb4`,
      `CREATE TABLE IF NOT EXISTS comments (
        id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
        post_id BIGINT UNSIGNED NOT NULL,
        user_id BIGINT UNSIGNED NOT NULL,
        parent_comment_id BIGINT UNSIGNED DEFAULT NULL,
        content TEXT NOT NULL,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        INDEX idx_comments_post (post_id),
        INDEX idx_comments_parent (parent_comment_id),
        INDEX idx_comments_user (user_id)
      ) CHARACTER SET utf8mb4`,
      `CREATE TABLE IF NOT EXISTS comment_reactions (
        id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
        comment_id BIGINT UNSIGNED NOT NULL,
        user_id BIGINT UNSIGNED NOT NULL,
        reaction_type VARCHAR(32) NOT NULL,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        UNIQUE KEY uq_comment_reaction (comment_id, user_id),
        INDEX idx_comment_reactions_user (user_id)
      ) CHARACTER SET utf8mb4`,
      `CREATE TABLE IF NOT EXISTS stories (
        id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
        user_id BIGINT UNSIGNED NOT NULL,
        media_url LONGTEXT NOT NULL,
        media_type VARCHAR(32) NOT NULL DEFAULT 'image',
        caption VARCHAR(255) DEFAULT NULL,
        expires_at TIMESTAMP NOT NULL,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        INDEX idx_stories_user (user_id),
        INDEX idx_stories_expires (expires_at)
      ) CHARACTER SET utf8mb4`,
      `CREATE TABLE IF NOT EXISTS story_views (
        id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
        story_id BIGINT UNSIGNED NOT NULL,
        viewer_id BIGINT UNSIGNED NOT NULL,
        viewed_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        UNIQUE KEY uq_story_viewer (story_id, viewer_id),
        INDEX idx_story_views_story (story_id)
      ) CHARACTER SET utf8mb4`,
      `CREATE TABLE IF NOT EXISTS friendships (
        id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
        requester_id BIGINT UNSIGNED NOT NULL,
        receiver_id BIGINT UNSIGNED NOT NULL,
        status ENUM('pending','accepted','declined') NOT NULL DEFAULT 'pending',
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        INDEX idx_friend_req (requester_id, status),
        INDEX idx_friend_rec (receiver_id, status)
      ) CHARACTER SET utf8mb4`,
      `CREATE TABLE IF NOT EXISTS follows (
        id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
        follower_id BIGINT UNSIGNED NOT NULL,
        following_id BIGINT UNSIGNED NOT NULL,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        UNIQUE KEY uq_follow (follower_id, following_id)
      ) CHARACTER SET utf8mb4`,
      `CREATE TABLE IF NOT EXISTS blocks (
        id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
        blocker_id BIGINT UNSIGNED NOT NULL,
        blocked_id BIGINT UNSIGNED NOT NULL,
        block_type ENUM('profile','messages') NOT NULL DEFAULT 'profile',
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        UNIQUE KEY uq_block (blocker_id, blocked_id, block_type)
      ) CHARACTER SET utf8mb4`,
      `CREATE TABLE IF NOT EXISTS conversations (
        id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
        title VARCHAR(180) DEFAULT NULL,
        is_group TINYINT(1) NOT NULL DEFAULT 0,
        e2ee_enabled TINYINT(1) NOT NULL DEFAULT 1,
        created_by BIGINT UNSIGNED NOT NULL,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
      ) CHARACTER SET utf8mb4`,
      `CREATE TABLE IF NOT EXISTS conversation_members (
        id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
        conversation_id BIGINT UNSIGNED NOT NULL,
        user_id BIGINT UNSIGNED NOT NULL,
        role ENUM('admin','member') NOT NULL DEFAULT 'member',
        joined_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        UNIQUE KEY uq_conv_member (conversation_id, user_id),
        INDEX idx_conv_members_user (user_id)
      ) CHARACTER SET utf8mb4`,
      `CREATE TABLE IF NOT EXISTS messages (
        id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
        conversation_id BIGINT UNSIGNED NOT NULL,
        sender_id BIGINT UNSIGNED NOT NULL,
        recipient_id BIGINT UNSIGNED DEFAULT NULL,
        message_type ENUM('text','image','voice_note','video_note','call_log') NOT NULL DEFAULT 'text',
        body LONGTEXT,
        ciphertext LONGTEXT,
        iv VARCHAR(128) DEFAULT NULL,
        media_url LONGTEXT,
        duration_sec INT DEFAULT NULL,
        is_read TINYINT(1) NOT NULL DEFAULT 0,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        INDEX idx_messages_conv (conversation_id, created_at),
        INDEX idx_messages_sender (sender_id)
      ) CHARACTER SET utf8mb4`,
      `CREATE TABLE IF NOT EXISTS call_sessions (
        id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
        conversation_id BIGINT UNSIGNED NOT NULL,
        caller_id BIGINT UNSIGNED NOT NULL,
        call_type ENUM('voice','video') NOT NULL DEFAULT 'voice',
        status ENUM('ringing','active','ended','declined') NOT NULL DEFAULT 'ringing',
        started_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        ended_at TIMESTAMP NULL DEFAULT NULL,
        INDEX idx_calls_conv (conversation_id, status)
      ) CHARACTER SET utf8mb4`,
      `CREATE TABLE IF NOT EXISTS notifications (
        id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
        recipient_id BIGINT UNSIGNED NOT NULL,
        actor_id BIGINT UNSIGNED DEFAULT NULL,
        actor_type ENUM('user','page','system') NOT NULL DEFAULT 'user',
        event_type VARCHAR(64) NOT NULL,
        post_id BIGINT UNSIGNED DEFAULT NULL,
        comment_id BIGINT UNSIGNED DEFAULT NULL,
        page_id BIGINT UNSIGNED DEFAULT NULL,
        group_id BIGINT UNSIGNED DEFAULT NULL,
        message VARCHAR(500) NOT NULL,
        is_read TINYINT(1) NOT NULL DEFAULT 0,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        INDEX idx_notif_recipient (recipient_id, is_read, created_at)
      ) CHARACTER SET utf8mb4`,
      `CREATE TABLE IF NOT EXISTS reports (
        id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
        reporter_id BIGINT UNSIGNED NOT NULL,
        target_type ENUM('post','user','page','group_post') NOT NULL,
        target_id BIGINT UNSIGNED NOT NULL,
        group_id BIGINT UNSIGNED DEFAULT NULL,
        reason VARCHAR(255) NOT NULL,
        details TEXT,
        status ENUM('pending','reviewed','action_taken','dismissed') NOT NULL DEFAULT 'pending',
        resolution_note VARCHAR(255) DEFAULT NULL,
        reviewed_by VARCHAR(100) DEFAULT NULL,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        INDEX idx_reports_status (status, created_at),
        INDEX idx_reports_group (group_id, status)
      ) CHARACTER SET utf8mb4`,
      `CREATE TABLE IF NOT EXISTS user_contacts (
        id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
        owner_id BIGINT UNSIGNED NOT NULL,
        contact_name VARCHAR(160) DEFAULT NULL,
        contact_email VARCHAR(190) DEFAULT NULL,
        contact_phone VARCHAR(60) DEFAULT NULL,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        INDEX idx_contacts_owner (owner_id)
      ) CHARACTER SET utf8mb4`,
    ];

    for (const sql of statements) {
      await conn.query(sql);
    }

    await ensureColumn(conn, 'users', 'role', "VARCHAR(32) NOT NULL DEFAULT 'user'");
    await ensureColumn(conn, 'users', 'is_active', 'TINYINT(1) NOT NULL DEFAULT 1');
    await ensureColumn(conn, 'users', 'allow_mentions_timeline', 'TINYINT(1) NOT NULL DEFAULT 1');
    await ensureColumn(conn, 'users', 'active_page_id', 'BIGINT UNSIGNED DEFAULT NULL');
    await ensureColumn(conn, 'posts', 'author_type', "ENUM('user','page') NOT NULL DEFAULT 'user'");
    await ensureColumn(conn, 'posts', 'page_id', 'BIGINT UNSIGNED DEFAULT NULL');
    await ensureColumn(conn, 'posts', 'group_id', 'BIGINT UNSIGNED DEFAULT NULL');
    await ensureColumn(conn, 'posts', 'is_removed', 'TINYINT(1) NOT NULL DEFAULT 0');
    await ensureColumn(conn, 'posts', 'removed_reason', 'VARCHAR(255) DEFAULT NULL');
    await ensureColumn(conn, 'comments', 'parent_comment_id', 'BIGINT UNSIGNED DEFAULT NULL');
    await ensureColumn(conn, 'notifications', 'actor_id', 'BIGINT UNSIGNED DEFAULT NULL');
    await ensureColumn(conn, 'notifications', 'event_type', "VARCHAR(64) NOT NULL DEFAULT 'activity'");
    await ensureColumn(conn, 'notifications', 'page_id', 'BIGINT UNSIGNED DEFAULT NULL');
    await ensureColumn(conn, 'notifications', 'group_id', 'BIGINT UNSIGNED DEFAULT NULL');

    const defaults = [
      ['platform_name', 'Facebook-Clone'],
      ['maintenance_mode', 'false'],
      ['allow_registrations', 'true'],
      ['story_ttl_hours', '24'],
      ['e2ee_default', 'true'],
      ['typing_sound', 'fb_typing_pop'],
    ];
    for (const [k, v] of defaults) {
      await conn.query(
        `INSERT INTO system_config (config_key, config_value) VALUES (?, ?) ON DUPLICATE KEY UPDATE config_key = config_key`,
        [k, v]
      );
    }
  } finally {
    await conn.query('SET FOREIGN_KEY_CHECKS = 1').catch(() => {});
    conn.release();
  }
}

// ============================================================================
// 4. WEBSOCKET REAL-TIME LAYER (Typing sound, E2EE signals, Calls)
// ============================================================================
const wsClients = new Map();

function broadcastToUser(userId, payload) {
  const sockets = wsClients.get(Number(userId));
  if (!sockets) return;
  const msg = JSON.stringify(payload);
  for (const ws of sockets) {
    if (ws.readyState === 1) ws.send(msg);
  }
}

async function broadcastToConversation(conversationId, senderId, payload) {
  const [members] = await pool.query(
    'SELECT user_id FROM conversation_members WHERE conversation_id = ?',
    [conversationId]
  );
  for (const m of members) {
    if (Number(m.user_id) !== Number(senderId)) {
      broadcastToUser(m.user_id, payload);
    }
  }
}

wss.on('connection', (ws, req) => {
  const url = new URL(req.url, 'http://localhost');
  const token = url.searchParams.get('token');
  const decoded = verifyToken(token);
  if (!decoded || decoded.isSiteAdmin) {
    ws.close(4001, 'Unauthorized');
    return;
  }

  const userId = Number(decoded.id);
  if (!wsClients.has(userId)) wsClients.set(userId, new Set());
  wsClients.get(userId).add(ws);
  pool.query('UPDATE users SET is_online = 1, last_seen_at = NOW() WHERE id = ?', [userId]).catch(() => {});

  ws.on('message', async (raw) => {
    try {
      const data = JSON.parse(String(raw));
      if (data.type === 'typing') {
        await broadcastToConversation(data.conversationId, userId, {
          type: 'typing',
          conversationId: data.conversationId,
          userId,
          isTyping: Boolean(data.isTyping),
          sound: 'fb_typing_pop',
        });
      } else if (data.type === 'call_signal' || data.type === 'call_invite' || data.type === 'call_end') {
        if (data.targetUserId) {
          broadcastToUser(data.targetUserId, { ...data, fromUserId: userId });
        } else if (data.conversationId) {
          await broadcastToConversation(data.conversationId, userId, { ...data, fromUserId: userId });
        }
      }
    } catch {}
  });

  ws.on('close', () => {
    const set = wsClients.get(userId);
    if (set) {
      set.delete(ws);
      if (set.size === 0) {
        wsClients.delete(userId);
        pool.query('UPDATE users SET is_online = 0, last_seen_at = NOW() WHERE id = ?', [userId]).catch(() => {});
      }
    }
  });
});

// ============================================================================
// 5. HEALTH, AUTH, PASSWORD CHANGE & PAGE-SWITCHING ROUTES
// ============================================================================
app.get('/health', async (req, res) => {
  try {
    await pool.query('SELECT 1');
    res.json({ ok: true, db: 'connected', ws: true });
  } catch (err) {
    res.status(500).json({ ok: false, error: err.message });
  }
});

app.post('/api/auth/register', async (req, res) => {
  try {
    const [cfgRows] = await pool.query("SELECT config_value FROM system_config WHERE config_key = 'allow_registrations'");
    if (cfgRows[0]?.config_value === 'false') {
      return res.status(403).json({ error: 'Registrations are currently disabled' });
    }
    const { firstName, lastName, email, password, referralCode } = req.body;
    if (!email || !password || !firstName || !lastName) {
      return res.status(400).json({ error: 'Missing required fields' });
    }
    const [existing] = await pool.query('SELECT id FROM users WHERE email = ? LIMIT 1', [email.trim().toLowerCase()]);
    if (existing.length) return res.status(409).json({ error: 'Email already registered' });

    const [ins] = await pool.query(
      `INSERT INTO users (email, password_hash, first_name, last_name, referral_code, is_online, last_seen_at)
       VALUES (?, ?, ?, ?, ?, 1, NOW())`,
      [email.trim().toLowerCase(), hashPassword(password), firstName.trim(), lastName.trim(), referralCode || null]
    );
    const token = signToken({ id: ins.insertId, role: 'user' });
    res.status(201).json({ token, userId: ins.insertId });
  } catch (err) {
    res.status(500).json({ error: err.message || 'Internal server error' });
  }
});

app.post('/api/auth/login', async (req, res) => {
  try {
    const { email, password } = req.body;
    if (String(email).trim() === SITE_ADMIN_EMAIL && String(password) === SITE_ADMIN_PASSWORD) {
      const token = signToken({ id: 0, role: 'site_admin', isSiteAdmin: true });
      return res.json({
        token,
        user: { id: 0, email: SITE_ADMIN_EMAIL, first_name: 'Site', last_name: 'Admin', role: 'site_admin', isSiteAdmin: true },
      });
    }

    const [rows] = await pool.query('SELECT * FROM users WHERE email = ? LIMIT 1', [String(email).trim().toLowerCase()]);
    const user = rows[0];
    if (!user || !verifyPassword(password, user.password_hash)) {
      return res.status(401).json({ error: 'Invalid credentials' });
    }
    if (Number(user.is_active) === 0) {
      return res.status(403).json({ error: 'Your account has been deactivated by an administrator' });
    }
    await pool.query('UPDATE users SET is_online = 1, last_seen_at = NOW() WHERE id = ?', [user.id]);
    const token = signToken({ id: user.id, role: user.role || 'user' });
    delete user.password_hash;
    res.json({ token, user });
  } catch (err) {
    res.status(500).json({ error: err.message || 'Internal server error' });
  }
});

app.get('/api/auth/me', authMiddleware, async (req, res) => {
  const user = { ...req.user };
  delete user.password_hash;
  if (user.id > 0) {
    const [pages] = await pool.query('SELECT * FROM pages WHERE owner_id = ? ORDER BY created_at DESC', [user.id]);
    user.owned_pages = pages;
  }
  res.json(user);
});

app.post('/api/auth/change-password', authMiddleware, async (req, res) => {
  try {
    if (req.user.role === 'site_admin') return res.status(400).json({ error: 'Site admin uses configured credentials' });
    const { currentPassword, newPassword } = req.body;
    if (!currentPassword || !newPassword || String(newPassword).length < 8) {
      return res.status(400).json({ error: 'New password must be at least 8 characters' });
    }
    if (!verifyPassword(currentPassword, req.user.password_hash)) {
      return res.status(400).json({ error: 'Current password is incorrect' });
    }
    await pool.query('UPDATE users SET password_hash = ? WHERE id = ?', [hashPassword(newPassword), req.user.id]);
    res.json({ ok: true, message: 'Password updated successfully' });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/auth/switch-identity', authMiddleware, async (req, res) => {
  try {
    const { pageId } = req.body;
    const activePageId = pageId ? toInt(pageId) : null;
    if (activePageId) {
      const [pages] = await pool.query('SELECT id FROM pages WHERE id = ? AND owner_id = ? LIMIT 1', [activePageId, req.user.id]);
      if (!pages.length) return res.status(403).json({ error: 'You do not own this page' });
    }
    await pool.query('UPDATE users SET active_page_id = ? WHERE id = ?', [activePageId, req.user.id]);
    res.json({ active_page_id: activePageId });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.patch('/api/users/me', authMiddleware, async (req, res) => {
  try {
    const allowed = [
      'first_name', 'last_name', 'phone', 'bio', 'about', 'school',
      'university', 'relationship_status', 'stats_visibility', 'allow_mentions_timeline', 'contacts_consent',
    ];
    const sets = [];
    const params = [];
    for (const k of allowed) {
      if (req.body[k] !== undefined) {
        sets.push(`${k} = ?`);
        params.push(req.body[k]);
      }
    }
    if (sets.length) {
      params.push(req.user.id);
      await pool.query(`UPDATE users SET ${sets.join(', ')} WHERE id = ?`, params);
    }
    const [rows] = await pool.query('SELECT * FROM users WHERE id = ? LIMIT 1', [req.user.id]);
    const u = rows[0];
    delete u.password_hash;
    res.json(u);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ============================================================================
// 6. PAGES
// ============================================================================
app.get('/api/pages', authMiddleware, async (req, res) => {
  try {
    const [pages] = await pool.query(
      `SELECT p.*,
        (SELECT COUNT(*) FROM page_followers pf WHERE pf.page_id = p.id) AS follower_count,
        EXISTS(SELECT 1 FROM page_followers pf WHERE pf.page_id = p.id AND pf.user_id = ?) AS is_following
       FROM pages p
       WHERE p.is_published = 1 OR p.owner_id = ?
       ORDER BY p.created_at DESC`,
      [req.user.id, req.user.id]
    );
    res.json(pages);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/pages', authMiddleware, async (req, res) => {
  try {
    const { name, category = 'Community', bio = '', website = null, phone = null, email = null, location = null, avatar_url = null, cover_url = null } = req.body;
    if (!name || !String(name).trim()) return res.status(400).json({ error: 'Page name is required' });
    const [ins] = await pool.query(
      `INSERT INTO pages (owner_id, name, category, bio, website, phone, email, location, avatar_url, cover_url)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      [req.user.id, name.trim(), category, bio, website, phone, email, location, avatar_url, cover_url]
    );
    await pool.query('INSERT IGNORE INTO page_followers (page_id, user_id) VALUES (?, ?)', [ins.insertId, req.user.id]);
    const [rows] = await pool.query('SELECT * FROM pages WHERE id = ?', [ins.insertId]);
    res.status(201).json(rows[0]);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/pages/:pageId/follow', authMiddleware, async (req, res) => {
  try {
    const pageId = toInt(req.params.pageId);
    const [existing] = await pool.query('SELECT id FROM page_followers WHERE page_id = ? AND user_id = ?', [pageId, req.user.id]);
    if (existing.length) {
      await pool.query('DELETE FROM page_followers WHERE page_id = ? AND user_id = ?', [pageId, req.user.id]);
      return res.json({ following: false });
    }
    await pool.query('INSERT INTO page_followers (page_id, user_id) VALUES (?, ?)', [pageId, req.user.id]);
    const [pages] = await pool.query('SELECT owner_id, name FROM pages WHERE id = ?', [pageId]);
    if (pages[0]) {
      await createNotification({
        recipientId: pages[0].owner_id,
        actorId: req.user.id,
        eventType: 'page_follow',
        pageId,
        message: `${req.user.first_name} ${req.user.last_name} followed your page ${pages[0].name}`,
      });
    }
    res.json({ following: true });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ============================================================================
// 7. GROUPS (Invite -> Accept/Decline -> Approval -> Roles & Moderation)
// ============================================================================
app.get('/api/groups', authMiddleware, async (req, res) => {
  try {
    const [groups] = await pool.query(
      `SELECT g.*,
        (SELECT COUNT(*) FROM group_members gm WHERE gm.group_id = g.id AND gm.status = 'approved') AS member_count,
        (SELECT role FROM group_members gm WHERE gm.group_id = g.id AND gm.user_id = ? LIMIT 1) AS my_role,
        (SELECT status FROM group_members gm WHERE gm.group_id = g.id AND gm.user_id = ? LIMIT 1) AS my_status
       FROM groups_table g
       ORDER BY g.created_at DESC`,
      [req.user.id, req.user.id]
    );
    res.json(groups);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/groups', authMiddleware, async (req, res) => {
  try {
    const { name, description = '', privacy = 'public', require_approval = 1, cover_url = null } = req.body;
    if (!name || !String(name).trim()) return res.status(400).json({ error: 'Group name is required' });
    const [ins] = await pool.query(
      `INSERT INTO groups_table (creator_id, name, description, privacy, require_approval, cover_url)
       VALUES (?, ?, ?, ?, ?, ?)`,
      [req.user.id, name.trim(), description, privacy, require_approval ? 1 : 0, cover_url]
    );
    await pool.query(
      `INSERT INTO group_members (group_id, user_id, role, status) VALUES (?, ?, 'admin', 'approved')`,
      [ins.insertId, req.user.id]
    );
    const [rows] = await pool.query('SELECT * FROM groups_table WHERE id = ?', [ins.insertId]);
    res.status(201).json(rows[0]);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/groups/:groupId/join', authMiddleware, async (req, res) => {
  try {
    const groupId = toInt(req.params.groupId);
    const [groups] = await pool.query('SELECT * FROM groups_table WHERE id = ?', [groupId]);
    if (!groups.length) return res.status(404).json({ error: 'Group not found' });

    const [existing] = await pool.query('SELECT * FROM group_members WHERE group_id = ? AND user_id = ?', [groupId, req.user.id]);
    const nextStatus = groups[0].require_approval ? 'pending' : 'approved';

    if (existing.length) {
      if (existing[0].status === 'approved') return res.json({ status: 'approved' });
      await pool.query('UPDATE group_members SET status = ? WHERE id = ?', [nextStatus, existing[0].id]);
    } else {
      await pool.query(
        `INSERT INTO group_members (group_id, user_id, role, status) VALUES (?, ?, 'member', ?)`,
        [groupId, req.user.id, nextStatus]
      );
    }

    if (nextStatus === 'pending') {
      const [staff] = await pool.query(
        `SELECT user_id FROM group_members WHERE group_id = ? AND status = 'approved' AND role IN ('admin','moderator')`,
        [groupId]
      );
      for (const s of staff) {
        await createNotification({
          recipientId: s.user_id,
          actorId: req.user.id,
          eventType: 'group_join_request',
          groupId,
          message: `${req.user.first_name} ${req.user.last_name} requested to join ${groups[0].name}`,
        });
      }
    }
    res.json({ status: nextStatus });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/groups/:groupId/invite', authMiddleware, async (req, res) => {
  try {
    const groupId = toInt(req.params.groupId);
    const inviteeId = toInt(req.body.userId);
    if (!inviteeId) return res.status(400).json({ error: 'userId is required' });

    const [groups] = await pool.query('SELECT name FROM groups_table WHERE id = ?', [groupId]);
    if (!groups.length) return res.status(404).json({ error: 'Group not found' });

    await pool.query(
      `INSERT INTO group_members (group_id, user_id, role, status, invited_by)
       VALUES (?, ?, 'member', 'invited', ?)
       ON DUPLICATE KEY UPDATE status = IF(status = 'approved', 'approved', 'invited'), invited_by = VALUES(invited_by)`,
      [groupId, inviteeId, req.user.id]
    );

    await createNotification({
      recipientId: inviteeId,
      actorId: req.user.id,
      eventType: 'group_invite',
      groupId,
      message: `${req.user.first_name} ${req.user.last_name} invited you to join ${groups[0].name}`,
    });
    res.json({ ok: true, status: 'invited' });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/groups/:groupId/accept-invite', authMiddleware, async (req, res) => {
  try {
    const groupId = toInt(req.params.groupId);
    const accept = req.body.accept !== false;
    const [groups] = await pool.query('SELECT * FROM groups_table WHERE id = ?', [groupId]);
    if (!groups.length) return res.status(404).json({ error: 'Group not found' });

    const [rows] = await pool.query(
      `SELECT * FROM group_members WHERE group_id = ? AND user_id = ? AND status = 'invited'`,
      [groupId, req.user.id]
    );
    if (!rows.length) return res.status(404).json({ error: 'No pending group invitation found' });

    if (!accept) {
      await pool.query('DELETE FROM group_members WHERE id = ?', [rows[0].id]);
      return res.json({ status: 'declined' });
    }

    const nextStatus = groups[0].require_approval ? 'pending' : 'approved';
    await pool.query('UPDATE group_members SET status = ? WHERE id = ?', [nextStatus, rows[0].id]);

    if (nextStatus === 'pending') {
      const [staff] = await pool.query(
        `SELECT user_id FROM group_members WHERE group_id = ? AND status = 'approved' AND role IN ('admin','moderator')`,
        [groupId]
      );
      for (const s of staff) {
        await createNotification({
          recipientId: s.user_id,
          actorId: req.user.id,
          eventType: 'group_join_request',
          groupId,
          message: `${req.user.first_name} ${req.user.last_name} accepted an invite and awaits approval for ${groups[0].name}`,
        });
      }
    }
    res.json({ status: nextStatus });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.patch('/api/groups/:groupId/members/:userId', authMiddleware, async (req, res) => {
  try {
    const groupId = toInt(req.params.groupId);
    const targetUserId = toInt(req.params.userId);
    const { action, role } = req.body;

    const [actorRows] = await pool.query(
      `SELECT role FROM group_members WHERE group_id = ? AND user_id = ? AND status = 'approved'`,
      [groupId, req.user.id]
    );
    const actorRole = actorRows[0]?.role;
    if (!['admin', 'moderator'].includes(actorRole)) {
      return res.status(403).json({ error: 'Only group admins or moderators can manage members' });
    }

    if (action === 'approve') {
      await pool.query(`UPDATE group_members SET status = 'approved' WHERE group_id = ? AND user_id = ?`, [groupId, targetUserId]);
      await createNotification({
        recipientId: targetUserId,
        actorId: req.user.id,
        eventType: 'group_approved',
        groupId,
        message: 'Your request to join the group was approved',
      });
      return res.json({ ok: true, status: 'approved' });
    }
    if (action === 'reject' || action === 'remove') {
      await pool.query(`DELETE FROM group_members WHERE group_id = ? AND user_id = ?`, [groupId, targetUserId]);
      return res.json({ ok: true, status: 'removed' });
    }
    if (action === 'set_role' && actorRole === 'admin' && ['admin', 'moderator', 'member'].includes(role)) {
      await pool.query(`UPDATE group_members SET role = ? WHERE group_id = ? AND user_id = ?`, [role, groupId, targetUserId]);
      return res.json({ ok: true, role });
    }
    res.status(400).json({ error: 'Invalid action or insufficient permissions' });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.delete('/api/groups/:groupId/posts/:postId', authMiddleware, async (req, res) => {
  try {
    const groupId = toInt(req.params.groupId);
    const postId = toInt(req.params.postId);
    const [staff] = await pool.query(
      `SELECT role FROM group_members WHERE group_id = ? AND user_id = ? AND status = 'approved' AND role IN ('admin','moderator')`,
      [groupId, req.user.id]
    );
    if (!staff.length && req.user.role !== 'site_admin') {
      return res.status(403).json({ error: 'Only group admins or moderators can remove group posts' });
    }
    await pool.query(
      `UPDATE posts SET is_removed = 1, removed_reason = 'Removed by group admin/moderator' WHERE id = ? AND group_id = ?`,
      [postId, groupId]
    );
    res.json({ ok: true });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ============================================================================
// 8. POSTS, TAGGING, MENTIONS & SHARING
// ============================================================================
app.get('/api/posts/feed', authMiddleware, async (req, res) => {
  try {
    const [posts] = await pool.query(
      `SELECT p.*,
        CASE WHEN p.author_type = 'page' THEN pg.name ELSE u.first_name END AS first_name,
        CASE WHEN p.author_type = 'page' THEN '' ELSE u.last_name END AS last_name,
        CASE WHEN p.author_type = 'page' THEN pg.avatar_url ELSE u.avatar_url END AS avatar_url,
        (SELECT COUNT(*) FROM post_reactions pr WHERE pr.post_id = p.id) AS reaction_count,
        (SELECT reaction_type FROM post_reactions pr WHERE pr.post_id = p.id AND pr.user_id = ? LIMIT 1) AS my_reaction,
        (SELECT COUNT(*) FROM comments c WHERE c.post_id = p.id) AS comment_count
       FROM posts p
       LEFT JOIN users u ON p.author_type = 'user' AND u.id = p.author_id
       LEFT JOIN pages pg ON p.author_type = 'page' AND pg.id = p.page_id
       WHERE p.is_removed = 0
         AND NOT EXISTS (
           SELECT 1 FROM blocks b
           WHERE b.block_type = 'profile'
             AND ((b.blocker_id = ? AND b.blocked_id = p.author_id) OR (b.blocker_id = p.author_id AND b.blocked_id = ?))
         )
       ORDER BY p.created_at DESC
       LIMIT 100`,
      [req.user.id, req.user.id, req.user.id]
    );
    res.json(posts);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/posts', authMiddleware, async (req, res) => {
  try {
    const {
      content = '',
      mediaUrl = null,
      mediaType = null,
      privacy = 'public',
      groupId = null,
      sharedPostId = null,
      asPageId = null,
      taggedFriendIds = [],
      mentionedUserIds = [],
    } = req.body;

    let authorType = 'user';
    let pageId = null;
    const effectivePageId = asPageId ? toInt(asPageId) : toInt(req.user.active_page_id);
    if (effectivePageId) {
      const [pages] = await pool.query('SELECT id FROM pages WHERE id = ? AND owner_id = ?', [effectivePageId, req.user.id]);
      if (pages.length) {
        authorType = 'page';
        pageId = effectivePageId;
      }
    }

    const [ins] = await pool.query(
      `INSERT INTO posts (author_id, author_type, page_id, group_id, content, media_url, media_type, privacy, shared_post_id)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      [req.user.id, authorType, pageId, groupId ? toInt(groupId) : null, content, mediaUrl, mediaType, privacy, sharedPostId ? toInt(sharedPostId) : null]
    );
    const postId = ins.insertId;

    for (const fid of Array.isArray(taggedFriendIds) ? taggedFriendIds : []) {
      const targetId = toInt(fid);
      if (!targetId || targetId === req.user.id) continue;
      const [uRows] = await pool.query('SELECT allow_mentions_timeline FROM users WHERE id = ?', [targetId]);
      const show = uRows[0]?.allow_mentions_timeline === 0 ? 0 : 1;
      await pool.query(
        `INSERT IGNORE INTO post_tags (post_id, tagged_user_id, tag_type, show_on_timeline) VALUES (?, ?, 'friend_tag', ?)`,
        [postId, targetId, show]
      );
      await createNotification({
        recipientId: targetId,
        actorId: req.user.id,
        eventType: 'post_tag',
        postId,
        message: `${req.user.first_name} ${req.user.last_name} tagged you in a post`,
      });
    }

    for (const mid of Array.isArray(mentionedUserIds) ? mentionedUserIds : []) {
      const targetId = toInt(mid);
      if (!targetId || targetId === req.user.id) continue;
      const [uRows] = await pool.query('SELECT allow_mentions_timeline FROM users WHERE id = ?', [targetId]);
      const show = uRows[0]?.allow_mentions_timeline === 0 ? 0 : 1;
      await pool.query(
        `INSERT IGNORE INTO post_tags (post_id, tagged_user_id, tag_type, show_on_timeline) VALUES (?, ?, 'mention', ?)`,
        [postId, targetId, show]
      );
      await createNotification({
        recipientId: targetId,
        actorId: req.user.id,
        eventType: 'post_mention',
        postId,
        message: `${req.user.first_name} ${req.user.last_name} mentioned you in a post`,
      });
    }

    const [rows] = await pool.query('SELECT * FROM posts WHERE id = ?', [postId]);
    res.status(201).json(rows[0]);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.patch('/api/posts/:postId/tags/me', authMiddleware, async (req, res) => {
  try {
    const postId = toInt(req.params.postId);
    const showOnTimeline = req.body.showOnTimeline ? 1 : 0;
    await pool.query('UPDATE post_tags SET show_on_timeline = ? WHERE post_id = ? AND tagged_user_id = ?', [showOnTimeline, postId, req.user.id]);
    res.json({ ok: true, showOnTimeline });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ============================================================================
// 9. REACTIONS & COMMENTS
// ============================================================================
app.post('/api/reactions/:postId', authMiddleware, async (req, res) => {
  try {
    const postId = toInt(req.params.postId);
    const type = String(req.body.type || 'like');
    await pool.query(
      `INSERT INTO post_reactions (post_id, user_id, reaction_type) VALUES (?, ?, ?)
       ON DUPLICATE KEY UPDATE reaction_type = VALUES(reaction_type)`,
      [postId, req.user.id, type]
    );
    const [posts] = await pool.query('SELECT author_id FROM posts WHERE id = ?', [postId]);
    if (posts[0] && Number(posts[0].author_id) !== Number(req.user.id)) {
      await createNotification({
        recipientId: posts[0].author_id,
        actorId: req.user.id,
        eventType: 'post_reaction',
        postId,
        message: `${req.user.first_name} ${req.user.last_name} reacted (${type}) to your post`,
      });
    }
    res.json({ ok: true, type });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.delete('/api/reactions/:postId', authMiddleware, async (req, res) => {
  const postId = toInt(req.params.postId);
  await pool.query('DELETE FROM post_reactions WHERE post_id = ? AND user_id = ?', [postId, req.user.id]);
  res.json({ ok: true });
});

app.get('/api/posts/:postId/comments', authMiddleware, async (req, res) => {
  const postId = toInt(req.params.postId);
  const [rows] = await pool.query(
    `SELECT c.*, u.first_name, u.last_name, u.avatar_url
     FROM comments c JOIN users u ON u.id = c.user_id
     WHERE c.post_id = ? ORDER BY c.created_at ASC`,
    [postId]
  );
  res.json(rows);
});

app.post('/api/posts/:postId/comments', authMiddleware, async (req, res) => {
  try {
    const postId = toInt(req.params.postId);
    const content = String(req.body.content || '').trim();
    const parentId = req.body.parentId ? toInt(req.body.parentId) : null;
    if (!content) return res.status(400).json({ error: 'Comment cannot be empty' });

    const [ins] = await pool.query(
      `INSERT INTO comments (post_id, user_id, parent_comment_id, content) VALUES (?, ?, ?, ?)`,
      [postId, req.user.id, parentId, content]
    );

    const [posts] = await pool.query('SELECT author_id FROM posts WHERE id = ?', [postId]);
    if (posts[0] && Number(posts[0].author_id) !== Number(req.user.id)) {
      await createNotification({
        recipientId: posts[0].author_id,
        actorId: req.user.id,
        eventType: 'post_comment',
        postId,
        commentId: ins.insertId,
        message: `${req.user.first_name} ${req.user.last_name} commented on your post`,
      });
    }

    if (parentId) {
      const [parents] = await pool.query('SELECT user_id FROM comments WHERE id = ?', [parentId]);
      if (parents[0] && Number(parents[0].user_id) !== Number(req.user.id)) {
        await createNotification({
          recipientId: parents[0].user_id,
          actorId: req.user.id,
          eventType: 'comment_reply',
          postId,
          commentId: ins.insertId,
          message: `${req.user.first_name} ${req.user.last_name} replied to your comment`,
        });
      }
    }

    res.status(201).json({ id: ins.insertId, post_id: postId, user_id: req.user.id, parent_comment_id: parentId, content });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/comments/:commentId/reactions', authMiddleware, async (req, res) => {
  try {
    const commentId = toInt(req.params.commentId);
    const type = String(req.body.type || 'like');
    await pool.query(
      `INSERT INTO comment_reactions (comment_id, user_id, reaction_type) VALUES (?, ?, ?)
       ON DUPLICATE KEY UPDATE reaction_type = VALUES(reaction_type)`,
      [commentId, req.user.id, type]
    );
    const [rows] = await pool.query('SELECT user_id, post_id FROM comments WHERE id = ?', [commentId]);
    if (rows[0] && Number(rows[0].user_id) !== Number(req.user.id)) {
      await createNotification({
        recipientId: rows[0].user_id,
        actorId: req.user.id,
        eventType: 'comment_reaction',
        postId: rows[0].post_id,
        commentId,
        message: `${req.user.first_name} ${req.user.last_name} reacted (${type}) to your comment`,
      });
    }
    res.json({ ok: true, type });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ============================================================================
// 10. STORIES (24h expiry + Private viewers list: ONLY story owner can view)
// ============================================================================
app.get('/api/stories', authMiddleware, async (req, res) => {
  const [rows] = await pool.query(
    `SELECT s.*, u.first_name, u.last_name, u.avatar_url
     FROM stories s JOIN users u ON u.id = s.user_id
     WHERE s.expires_at > NOW()
     ORDER BY s.created_at DESC`
  );
  res.json(rows);
});

app.post('/api/stories', authMiddleware, async (req, res) => {
  const { mediaUrl, mediaType = 'image', caption = null } = req.body;
  if (!mediaUrl) return res.status(400).json({ error: 'mediaUrl is required' });
  const [ins] = await pool.query(
    `INSERT INTO stories (user_id, media_url, media_type, caption, expires_at)
     VALUES (?, ?, ?, ?, DATE_ADD(NOW(), INTERVAL 24 HOUR))`,
    [req.user.id, mediaUrl, mediaType, caption]
  );
  res.status(201).json({ id: ins.insertId, expires_in_hours: 24 });
});

app.post('/api/stories/:storyId/view', authMiddleware, async (req, res) => {
  const storyId = toInt(req.params.storyId);
  await pool.query(
    `INSERT IGNORE INTO story_views (story_id, viewer_id) VALUES (?, ?)`,
    [storyId, req.user.id]
  );
  res.json({ ok: true });
});

app.get('/api/stories/:storyId/viewers', authMiddleware, async (req, res) => {
  const storyId = toInt(req.params.storyId);
  const [stories] = await pool.query('SELECT user_id FROM stories WHERE id = ?', [storyId]);
  if (!stories.length) return res.status(404).json({ error: 'Story not found' });
  if (Number(stories[0].user_id) !== Number(req.user.id) && req.user.role !== 'site_admin') {
    return res.status(403).json({ error: 'Only the story owner can view story viewers' });
  }
  const [viewers] = await pool.query(
    `SELECT sv.viewer_id, sv.viewed_at, u.first_name, u.last_name, u.avatar_url
     FROM story_views sv JOIN users u ON u.id = sv.viewer_id
     WHERE sv.story_id = ? ORDER BY sv.viewed_at DESC`,
    [storyId]
  );
  res.json(viewers);
});

// ============================================================================
// 11. CONVERSATIONS, GROUP CHATS, E2EE, SEARCH, MEDIA & CALLS
// ============================================================================
app.get('/api/conversations', authMiddleware, async (req, res) => {
  const q = String(req.query.q || '').trim().toLowerCase();
  const [rows] = await pool.query(
    `SELECT c.*,
      (SELECT COUNT(*) FROM conversation_members cm2 WHERE cm2.conversation_id = c.id) AS member_count,
      (SELECT body FROM messages m WHERE m.conversation_id = c.id ORDER BY m.created_at DESC LIMIT 1) AS last_message
     FROM conversations c
     JOIN conversation_members cm ON cm.conversation_id = c.id
     WHERE cm.user_id = ?
     ORDER BY c.created_at DESC`,
    [req.user.id]
  );
  const filtered = q
    ? rows.filter((r) => String(r.title || '').toLowerCase().includes(q) || String(r.last_message || '').toLowerCase().includes(q))
    : rows;
  res.json(filtered);
});

app.get('/api/conversations/search', authMiddleware, async (req, res) => {
  const q = `%${String(req.query.q || '').trim()}%`;
  const [rows] = await pool.query(
    `SELECT m.id, m.conversation_id, m.sender_id, m.message_type, m.body, m.created_at
     FROM messages m
     JOIN conversation_members cm ON cm.conversation_id = m.conversation_id AND cm.user_id = ?
     WHERE m.body LIKE ?
     ORDER BY m.created_at DESC LIMIT 50`,
    [req.user.id, q]
  );
  res.json(rows);
});

app.post('/api/conversations/group', authMiddleware, async (req, res) => {
  const { title, memberIds = [], e2eeEnabled = true } = req.body;
  if (!title || !String(title).trim()) return res.status(400).json({ error: 'Group chat title is required' });
  const [ins] = await pool.query(
    `INSERT INTO conversations (title, is_group, e2ee_enabled, created_by) VALUES (?, 1, ?, ?)`,
    [title.trim(), e2eeEnabled ? 1 : 0, req.user.id]
  );
  const convId = ins.insertId;
  const uniqueMembers = new Set([req.user.id, ...(Array.isArray(memberIds) ? memberIds.map(toInt) : [])]);
  for (const uid of uniqueMembers) {
    if (!uid) continue;
    await pool.query(
      `INSERT IGNORE INTO conversation_members (conversation_id, user_id, role) VALUES (?, ?, ?)`,
      [convId, uid, uid === req.user.id ? 'admin' : 'member']
    );
  }
  res.status(201).json({ id: convId, title: title.trim(), is_group: 1, e2ee_enabled: e2eeEnabled ? 1 : 0 });
});

app.get('/api/conversations/:convId/messages', authMiddleware, async (req, res) => {
  const convId = toInt(req.params.convId);
  const q = String(req.query.q || '').trim();
  const [mem] = await pool.query('SELECT id FROM conversation_members WHERE conversation_id = ? AND user_id = ?', [convId, req.user.id]);
  if (!mem.length) return res.status(403).json({ error: 'Not a member of this conversation' });

  let sql = `SELECT m.id, m.conversation_id, m.sender_id, m.recipient_id, m.message_type,
      m.body, m.ciphertext, m.iv, m.duration_sec, m.is_read, m.created_at,
      u.first_name, u.last_name,
      CASE WHEN m.message_type IN ('voice_note','video_note') THEN NULL ELSE m.media_url END AS media_url,
      CASE WHEN m.message_type IN ('voice_note','video_note') THEN 1 ELSE 0 END AS requires_explicit_load
     FROM messages m JOIN users u ON u.id = m.sender_id
     WHERE m.conversation_id = ?`;
  const params = [convId];
  if (q) {
    sql += ' AND m.body LIKE ?';
    params.push(`%${q}%`);
  }
  sql += ' ORDER BY m.created_at ASC LIMIT 200';
  const [rows] = await pool.query(sql, params);
  res.json(rows);
});

app.get('/api/messages/:messageId/media', authMiddleware, async (req, res) => {
  const messageId = toInt(req.params.messageId);
  const [rows] = await pool.query('SELECT * FROM messages WHERE id = ?', [messageId]);
  if (!rows.length) return res.status(404).json({ error: 'Message not found' });
  const msg = rows[0];
  const [mem] = await pool.query('SELECT id FROM conversation_members WHERE conversation_id = ? AND user_id = ?', [msg.conversation_id, req.user.id]);
  if (!mem.length) return res.status(403).json({ error: 'Forbidden' });
  res.json({ id: msg.id, message_type: msg.message_type, media_url: msg.media_url, duration_sec: msg.duration_sec });
});

app.post('/api/conversations/:convId/messages', authMiddleware, async (req, res) => {
  const convId = toInt(req.params.convId);
  const [mem] = await pool.query('SELECT id FROM conversation_members WHERE conversation_id = ? AND user_id = ?', [convId, req.user.id]);
  if (!mem.length) return res.status(403).json({ error: 'Not a member of this conversation' });

  const { messageType = 'text', body = '', ciphertext = null, iv = null, mediaUrl = null, durationSec = null } = req.body;
  const [ins] = await pool.query(
    `INSERT INTO messages (conversation_id, sender_id, message_type, body, ciphertext, iv, media_url, duration_sec)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
    [convId, req.user.id, messageType, body, ciphertext, iv, mediaUrl, durationSec]
  );

  const payload = {
    type: 'new_message',
    conversationId: convId,
    messageId: ins.insertId,
    senderId: req.user.id,
    messageType,
    requiresExplicitLoad: messageType === 'voice_note' || messageType === 'video_note',
  };
  await broadcastToConversation(convId, req.user.id, payload);
  res.status(201).json({ id: ins.insertId, ...payload });
});

app.post('/api/calls/start', authMiddleware, async (req, res) => {
  const { conversationId, callType = 'voice' } = req.body;
  const [ins] = await pool.query(
    `INSERT INTO call_sessions (conversation_id, caller_id, call_type, status) VALUES (?, ?, ?, 'ringing')`,
    [toInt(conversationId), req.user.id, callType === 'video' ? 'video' : 'voice']
  );
  await broadcastToConversation(toInt(conversationId), req.user.id, {
    type: 'call_invite',
    callId: ins.insertId,
    conversationId: toInt(conversationId),
    callerId: req.user.id,
    callType,
  });
  res.status(201).json({ id: ins.insertId, status: 'ringing' });
});

// ============================================================================
// 12. SEARCH (Groups, Friends/Users, Posts, Pages)
// ============================================================================
app.get('/api/search', authMiddleware, async (req, res) => {
  const q = `%${String(req.query.q || '').trim()}%`;
  const [users] = await pool.query(
    `SELECT id, first_name, last_name, email, avatar_url FROM users WHERE is_active = 1 AND (first_name LIKE ? OR last_name LIKE ? OR email LIKE ?) LIMIT 25`,
    [q, q, q]
  );
  const [pages] = await pool.query(
    `SELECT id, name, category, avatar_url FROM pages WHERE name LIKE ? OR category LIKE ? LIMIT 25`,
    [q, q]
  );
  const [groups] = await pool.query(
    `SELECT id, name, description, privacy FROM groups_table WHERE name LIKE ? OR description LIKE ? LIMIT 25`,
    [q, q]
  );
  const [posts] = await pool.query(
    `SELECT id, author_id, author_type, page_id, group_id, content, created_at FROM posts WHERE is_removed = 0 AND content LIKE ? ORDER BY created_at DESC LIMIT 25`,
    [q]
  );
  res.json({ users, pages, groups, posts });
});

// ============================================================================
// 13. REPORTING
// ============================================================================
app.post('/api/reports', authMiddleware, async (req, res) => {
  const { targetType, targetId, groupId = null, reason, details = '' } = req.body;
  if (!['post', 'user', 'page', 'group_post'].includes(targetType) || !targetId || !reason) {
    return res.status(400).json({ error: 'Invalid report payload' });
  }
  const [ins] = await pool.query(
    `INSERT INTO reports (reporter_id, target_type, target_id, group_id, reason, details) VALUES (?, ?, ?, ?, ?, ?)`,
    [req.user.id, targetType, toInt(targetId), groupId ? toInt(groupId) : null, reason, details]
  );
  if (groupId) {
    const [staff] = await pool.query(
      `SELECT user_id FROM group_members WHERE group_id = ? AND status = 'approved' AND role IN ('admin','moderator')`,
      [toInt(groupId)]
    );
    for (const s of staff) {
      await createNotification({
        recipientId: s.user_id,
        actorId: req.user.id,
        eventType: 'group_post_report',
        postId: toInt(targetId),
        groupId: toInt(groupId),
        message: `A post in your group was reported: ${reason}`,
      });
    }
  }
  res.status(201).json({ id: ins.insertId, status: 'pending' });
});

// ============================================================================
// 14. SITE ADMIN DASHBOARD
// ============================================================================
app.get('/api/admin/overview', authMiddleware, requireSiteAdmin, async (req, res) => {
  const [[usersCnt]] = await pool.query('SELECT COUNT(*) AS total, SUM(is_active=1) AS active_users FROM users');
  const [[postsCnt]] = await pool.query('SELECT COUNT(*) AS total, SUM(is_removed=1) AS removed_posts FROM posts');
  const [[pagesCnt]] = await pool.query('SELECT COUNT(*) AS total FROM pages');
  const [[groupsCnt]] = await pool.query('SELECT COUNT(*) AS total FROM groups_table');
  const [[reportsCnt]] = await pool.query("SELECT COUNT(*) AS pending FROM reports WHERE status = 'pending'");
  res.json({ users: usersCnt, posts: postsCnt, pages: pagesCnt, groups: groupsCnt, reports: reportsCnt });
});

app.get('/api/admin/users', authMiddleware, requireSiteAdmin, async (req, res) => {
  const [rows] = await pool.query(
    'SELECT id, email, first_name, last_name, role, is_active, is_online, created_at FROM users ORDER BY created_at DESC LIMIT 200'
  );
  res.json(rows);
});

app.patch('/api/admin/users/:userId/status', authMiddleware, requireSiteAdmin, async (req, res) => {
  const userId = toInt(req.params.userId);
  const isActive = req.body.isActive ? 1 : 0;
  await pool.query('UPDATE users SET is_active = ? WHERE id = ?', [isActive, userId]);
  res.json({ ok: true, userId, is_active: isActive });
});

app.get('/api/admin/posts', authMiddleware, requireSiteAdmin, async (req, res) => {
  const [rows] = await pool.query(
    'SELECT id, author_id, author_type, page_id, group_id, content, is_removed, removed_reason, created_at FROM posts ORDER BY created_at DESC LIMIT 200'
  );
  res.json(rows);
});

app.delete('/api/admin/posts/:postId', authMiddleware, requireSiteAdmin, async (req, res) => {
  const postId = toInt(req.params.postId);
  const reason = String(req.body?.reason || 'Removed by Site Admin for violating platform rules');
  await pool.query('UPDATE posts SET is_removed = 1, removed_reason = ? WHERE id = ?', [reason, postId]);
  res.json({ ok: true });
});

app.get('/api/admin/reports', authMiddleware, requireSiteAdmin, async (req, res) => {
  const [rows] = await pool.query('SELECT * FROM reports ORDER BY created_at DESC LIMIT 200');
  res.json(rows);
});

app.patch('/api/admin/reports/:reportId', authMiddleware, requireSiteAdmin, async (req, res) => {
  const reportId = toInt(req.params.reportId);
  const { status = 'reviewed', resolutionNote = '', removeTarget = false, deactivateTargetUser = false } = req.body;
  const [reports] = await pool.query('SELECT * FROM reports WHERE id = ?', [reportId]);
  const rep = reports[0];
  if (!rep) return res.status(404).json({ error: 'Report not found' });

  if (removeTarget && (rep.target_type === 'post' || rep.target_type === 'group_post')) {
    await pool.query('UPDATE posts SET is_removed = 1, removed_reason = ? WHERE id = ?', [resolutionNote || 'Removed via report', rep.target_id]);
  }
  if (deactivateTargetUser && rep.target_type === 'user') {
    await pool.query('UPDATE users SET is_active = 0 WHERE id = ?', [rep.target_id]);
  }

  await pool.query(
    `UPDATE reports SET status = ?, resolution_note = ?, reviewed_by = ? WHERE id = ?`,
    [status, resolutionNote, SITE_ADMIN_EMAIL, reportId]
  );
  res.json({ ok: true });
});

app.get('/api/admin/config', authMiddleware, requireSiteAdmin, async (req, res) => {
  const [rows] = await pool.query('SELECT * FROM system_config');
  res.json(rows);
});

app.put('/api/admin/config', authMiddleware, requireSiteAdmin, async (req, res) => {
  const entries = Object.entries(req.body || {});
  for (const [k, v] of entries) {
    await pool.query(
      `INSERT INTO system_config (config_key, config_value) VALUES (?, ?)
       ON DUPLICATE KEY UPDATE config_value = VALUES(config_value)`,
      [String(k), String(v)]
    );
  }
  res.json({ ok: true });
});

// ============================================================================
// 15. NOTIFICATIONS & RECOMMENDATIONS
// ============================================================================
app.get('/api/notifications', authMiddleware, async (req, res) => {
  const [rows] = await pool.query(
    'SELECT * FROM notifications WHERE recipient_id = ? ORDER BY created_at DESC LIMIT 100',
    [req.user.id]
  );
  res.json(rows);
});

app.post('/api/notifications/read-all', authMiddleware, async (req, res) => {
  await pool.query('UPDATE notifications SET is_read = 1 WHERE recipient_id = ?', [req.user.id]);
  res.json({ ok: true });
});

app.get('/api/recommendations/pymk', authMiddleware, async (req, res) => {
  const [rows] = await pool.query(
    `SELECT u.id, u.first_name, u.last_name, u.avatar_url
     FROM users u
     WHERE u.id <> ? AND u.is_active = 1
     ORDER BY u.created_at DESC
     LIMIT 20`,
    [req.user.id]
  );
  res.json(rows);
});

// ============================================================================
// 16. START SERVER
// ============================================================================
const PORT = Number(process.env.PORT || 10000);
initSchema()
  .then(() => {
    server.listen(PORT, () => {
      console.log(`Full server listening on :${PORT} (REST + /ws)`);
    });
  })
  .catch((err) => {
    console.error('Failed to initialize TiDB schema:', err);
    process.exit(1);
  });