'use strict';

require('dotenv').config();
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const express = require('express');
const cors = require('cors');
const multer = require('multer');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const mysql = require('mysql2/promise');

const app = express();
const PORT = Number(process.env.PORT || 10000);
const JWT_SECRET = process.env.JWT_SECRET || 'change-me-in-render-env';

const UPLOAD_DIR = path.join(__dirname, 'uploads');
fs.mkdirSync(UPLOAD_DIR, { recursive: true });

app.use(cors({ origin: true, credentials: true }));
app.use(express.json({ limit: '25mb' }));
app.use('/uploads', express.static(UPLOAD_DIR));

const storage = multer.diskStorage({
  destination: (_req, _file, cb) => cb(null, UPLOAD_DIR),
  filename: (_req, file, cb) => {
    const ext = path.extname(file.originalname || '').toLowerCase().slice(0, 10);
    cb(null, `${Date.now()}-${crypto.randomBytes(6).toString('hex')}${ext}`);
  }
});
const upload = multer({ storage, limits: { fileSize: 100 * 1024 * 1024 } });

// ==================== TIDB / MYSQL POOL ====================
const useSsl = String(process.env.TIDB_ENABLE_SSL ?? 'true').toLowerCase() !== 'false';
const pool = mysql.createPool({
  host: process.env.TIDB_HOST || process.env.DB_HOST || 'localhost',
  port: Number(process.env.TIDB_PORT || process.env.DB_PORT || 4000),
  user: process.env.TIDB_USER || process.env.DB_USER || 'root',
  password: process.env.TIDB_PASSWORD || process.env.DB_PASSWORD || '',
  database: process.env.TIDB_DATABASE || process.env.DB_NAME || 'twikky',
  waitForConnections: true,
  connectionLimit: 12,
  charset: 'utf8mb4',
  ssl: useSsl ? { minVersion: 'TLSv1.2', rejectUnauthorized: true } : undefined
});

// ==================== SCHEMA BOOTSTRAP ====================
async function initSchema() {
  const ddl = [
    `CREATE TABLE IF NOT EXISTS users (
      id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
      email VARCHAR(190) NOT NULL UNIQUE,
      password_hash VARCHAR(255) NOT NULL,
      first_name VARCHAR(100) NOT NULL,
      last_name VARCHAR(100) NOT NULL,
      phone VARCHAR(40) DEFAULT '',
      role ENUM('user','admin') NOT NULL DEFAULT 'user',
      is_active TINYINT(1) NOT NULL DEFAULT 1,
      avatar_url TEXT,
      cover_url TEXT,
      bio TEXT,
      about TEXT,
      school VARCHAR(190) DEFAULT '',
      university VARCHAR(190) DEFAULT '',
      relationship_status VARCHAR(100) DEFAULT '',
      stats_visibility ENUM('everyone','friends','only_me') NOT NULL DEFAULT 'everyone',
      allow_mentions TINYINT(1) NOT NULL DEFAULT 1,
      allow_tagged_posts TINYINT(1) NOT NULL DEFAULT 1,
      contacts_consent TINYINT(1) DEFAULT NULL,
      e2ee_public_key TEXT,
      is_online TINYINT(1) NOT NULL DEFAULT 0,
      last_seen_at DATETIME DEFAULT NULL,
      created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
    ) CHARACTER SET utf8mb4`,

    `CREATE TABLE IF NOT EXISTS system_config (
      config_key VARCHAR(120) NOT NULL PRIMARY KEY,
      config_value TEXT NOT NULL,
      updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
    ) CHARACTER SET utf8mb4`,

    `CREATE TABLE IF NOT EXISTS friendships (
      id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
      requester_id BIGINT UNSIGNED NOT NULL,
      receiver_id BIGINT UNSIGNED NOT NULL,
      status ENUM('pending','accepted','declined') NOT NULL DEFAULT 'pending',
      created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
      KEY idx_friend_req (requester_id, status),
      KEY idx_friend_rec (receiver_id, status)
    ) CHARACTER SET utf8mb4`,

    `CREATE TABLE IF NOT EXISTS follows (
      id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
      follower_id BIGINT UNSIGNED NOT NULL,
      following_id BIGINT UNSIGNED NOT NULL,
      created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
      UNIQUE KEY uq_follow (follower_id, following_id)
    ) CHARACTER SET utf8mb4`,

    `CREATE TABLE IF NOT EXISTS blocks (
      id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
      blocker_id BIGINT UNSIGNED NOT NULL,
      blocked_id BIGINT UNSIGNED NOT NULL,
      block_type ENUM('profile','messages') NOT NULL DEFAULT 'profile',
      created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
      KEY idx_blocker (blocker_id, blocked_id)
    ) CHARACTER SET utf8mb4`,

    `CREATE TABLE IF NOT EXISTS pages (
      id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
      owner_id BIGINT UNSIGNED NOT NULL,
      name VARCHAR(160) NOT NULL,
      category VARCHAR(100) NOT NULL DEFAULT 'Community',
      description TEXT,
      avatar_url TEXT,
      cover_url TEXT,
      created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
      KEY idx_page_owner (owner_id)
    ) CHARACTER SET utf8mb4`,

    `CREATE TABLE IF NOT EXISTS page_followers (
      id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
      page_id BIGINT UNSIGNED NOT NULL,
      user_id BIGINT UNSIGNED NOT NULL,
      created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
      UNIQUE KEY uq_page_follow (page_id, user_id)
    ) CHARACTER SET utf8mb4`,

    `CREATE TABLE IF NOT EXISTS groups_table (
      id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
      creator_id BIGINT UNSIGNED NOT NULL,
      name VARCHAR(160) NOT NULL,
      privacy ENUM('public','private') NOT NULL DEFAULT 'public',
      description TEXT,
      cover_url TEXT,
      created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
      KEY idx_group_creator (creator_id)
    ) CHARACTER SET utf8mb4`,

    `CREATE TABLE IF NOT EXISTS group_members (
      id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
      group_id BIGINT UNSIGNED NOT NULL,
      user_id BIGINT UNSIGNED NOT NULL,
      role ENUM('admin','moderator','member') NOT NULL DEFAULT 'member',
      status ENUM('invited','pending_approval','approved') NOT NULL DEFAULT 'pending_approval',
      invited_by BIGINT UNSIGNED DEFAULT NULL,
      created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
      UNIQUE KEY uq_group_member (group_id, user_id),
      KEY idx_group_status (group_id, status)
    ) CHARACTER SET utf8mb4`,

    `CREATE TABLE IF NOT EXISTS posts (
      id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
      author_id BIGINT UNSIGNED NOT NULL,
      author_type ENUM('user','page') NOT NULL DEFAULT 'user',
      page_id BIGINT UNSIGNED DEFAULT NULL,
      group_id BIGINT UNSIGNED DEFAULT NULL,
      content MEDIUMTEXT,
      media_url TEXT,
      media_type VARCHAR(32) DEFAULT NULL,
      privacy ENUM('public','friends','only_me') NOT NULL DEFAULT 'friends',
      is_hidden TINYINT(1) NOT NULL DEFAULT 0,
      created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
      KEY idx_posts_author (author_id),
      KEY idx_posts_group (group_id),
      KEY idx_posts_page (page_id)
    ) CHARACTER SET utf8mb4`,

    `CREATE TABLE IF NOT EXISTS post_tags_mentions (
      id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
      post_id BIGINT UNSIGNED NOT NULL,
      target_user_id BIGINT UNSIGNED NOT NULL,
      relation_type ENUM('tag','mention') NOT NULL,
      show_on_timeline TINYINT(1) NOT NULL DEFAULT 1,
      created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
      UNIQUE KEY uq_post_target (post_id, target_user_id, relation_type)
    ) CHARACTER SET utf8mb4`,

    `CREATE TABLE IF NOT EXISTS post_reactions (
      id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
      post_id BIGINT UNSIGNED NOT NULL,
      user_id BIGINT UNSIGNED NOT NULL,
      reaction_type VARCHAR(32) NOT NULL DEFAULT 'like',
      created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
      UNIQUE KEY uq_post_user_rx (post_id, user_id)
    ) CHARACTER SET utf8mb4`,

    `CREATE TABLE IF NOT EXISTS post_comments (
      id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
      post_id BIGINT UNSIGNED NOT NULL,
      user_id BIGINT UNSIGNED NOT NULL,
      parent_id BIGINT UNSIGNED DEFAULT NULL,
      content TEXT NOT NULL,
      created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
      KEY idx_comments_post (post_id)
    ) CHARACTER SET utf8mb4`,

    `CREATE TABLE IF NOT EXISTS stories (
      id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
      user_id BIGINT UNSIGNED NOT NULL,
      media_url TEXT NOT NULL,
      media_type VARCHAR(32) NOT NULL DEFAULT 'image',
      caption VARCHAR(255) DEFAULT '',
      expires_at DATETIME NOT NULL,
      created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
      KEY idx_story_exp (expires_at)
    ) CHARACTER SET utf8mb4`,

    `CREATE TABLE IF NOT EXISTS story_views (
      id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
      story_id BIGINT UNSIGNED NOT NULL,
      viewer_id BIGINT UNSIGNED NOT NULL,
      viewed_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
      UNIQUE KEY uq_story_viewer (story_id, viewer_id)
    ) CHARACTER SET utf8mb4`,

    `CREATE TABLE IF NOT EXISTS group_chats (
      id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
      title VARCHAR(160) NOT NULL,
      creator_id BIGINT UNSIGNED NOT NULL,
      e2ee_enabled TINYINT(1) NOT NULL DEFAULT 1,
      created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
    ) CHARACTER SET utf8mb4`,

    `CREATE TABLE IF NOT EXISTS group_chat_members (
      id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
      chat_id BIGINT UNSIGNED NOT NULL,
      user_id BIGINT UNSIGNED NOT NULL,
      joined_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
      UNIQUE KEY uq_chat_member (chat_id, user_id)
    ) CHARACTER SET utf8mb4`,

    `CREATE TABLE IF NOT EXISTS messages (
      id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
      sender_id BIGINT UNSIGNED NOT NULL,
      recipient_id BIGINT UNSIGNED DEFAULT NULL,
      chat_id BIGINT UNSIGNED DEFAULT NULL,
      body MEDIUMTEXT,
      ciphertext TEXT,
      is_encrypted TINYINT(1) NOT NULL DEFAULT 0,
      message_type ENUM('text','image','audio','video_note','call_signal') NOT NULL DEFAULT 'text',
      media_url TEXT,
      is_read TINYINT(1) NOT NULL DEFAULT 0,
      created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
      KEY idx_dm (sender_id, recipient_id),
      KEY idx_chat (chat_id)
    ) CHARACTER SET utf8mb4`,

    `CREATE TABLE IF NOT EXISTS call_sessions (
      id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
      caller_id BIGINT UNSIGNED NOT NULL,
      callee_id BIGINT UNSIGNED DEFAULT NULL,
      chat_id BIGINT UNSIGNED DEFAULT NULL,
      call_type ENUM('voice','video') NOT NULL DEFAULT 'voice',
      status ENUM('ringing','active','ended') NOT NULL DEFAULT 'ringing',
      sdp_offer MEDIUMTEXT,
      sdp_answer MEDIUMTEXT,
      created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
    ) CHARACTER SET utf8mb4`,

    `CREATE TABLE IF NOT EXISTS notifications (
      id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
      recipient_id BIGINT UNSIGNED NOT NULL,
      actor_id BIGINT UNSIGNED NOT NULL,
      post_id BIGINT UNSIGNED DEFAULT NULL,
      event_type VARCHAR(64) NOT NULL,
      message VARCHAR(500) NOT NULL,
      is_read TINYINT(1) NOT NULL DEFAULT 0,
      created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
      KEY idx_notif_recip (recipient_id, is_read)
    ) CHARACTER SET utf8mb4`,

    `CREATE TABLE IF NOT EXISTS reports (
      id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
      reporter_id BIGINT UNSIGNED NOT NULL,
      target_type ENUM('post','user','group_post') NOT NULL,
      target_id BIGINT UNSIGNED NOT NULL,
      group_id BIGINT UNSIGNED DEFAULT NULL,
      reason VARCHAR(255) NOT NULL,
      details TEXT,
      status ENUM('open','resolved','dismissed') NOT NULL DEFAULT 'open',
      reviewed_by BIGINT UNSIGNED DEFAULT NULL,
      created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
      KEY idx_reports_status (status, target_type)
    ) CHARACTER SET utf8mb4`
  ];

  for (const sql of ddl) {
    await pool.query(sql);
  }

  // Seed default Site Admin (email: 'Admin', password: 'Admin')
  const [existingAdmin] = await pool.query(`SELECT id FROM users WHERE email = 'Admin' LIMIT 1`);
  if (!existingAdmin.length) {
    const hash = await bcrypt.hash('Admin', 10);
    await pool.query(
      `INSERT INTO users (email, password_hash, first_name, last_name, role, is_active)
       VALUES ('Admin', ?, 'Site', 'Admin', 'admin', 1)`,
      [hash]
    );
  }
}

// ==================== AUTH & HELPERS ====================
function signToken(user) {
  return jwt.sign({ id: user.id, email: user.email, role: user.role }, JWT_SECRET, { expiresIn: '30d' });
}

async function authMiddleware(req, res, next) {
  try {
    const header = req.headers.authorization || '';
    const raw = header.startsWith('Bearer ') ? header.slice(7) : '';
    if (!raw) return res.status(401).json({ error: 'Unauthorized' });
    const payload = jwt.verify(raw, JWT_SECRET);
    const [rows] = await pool.query(
      `SELECT id, email, first_name, last_name, phone, role, is_active, avatar_url, cover_url,
              bio, about, school, university, relationship_status, stats_visibility,
              allow_mentions, allow_tagged_posts, contacts_consent, e2ee_public_key, is_online, last_seen_at
       FROM users WHERE id = ? LIMIT 1`,
      [payload.id]
    );
    if (!rows.length || !rows[0].is_active) return res.status(401).json({ error: 'Account inactive' });
    req.user = rows[0];
    next();
  } catch {
    res.status(401).json({ error: 'Invalid token' });
  }
}

function adminOnly(req, res, next) {
  if (req.user?.role !== 'admin') return res.status(403).json({ error: 'Admin access required' });
  next();
}

async function createNotification(recipientId, actorId, eventType, message, postId = null) {
  if (!recipientId || Number(recipientId) === Number(actorId)) return;
  await pool.query(
    `INSERT INTO notifications (recipient_id, actor_id, post_id, event_type, message) VALUES (?, ?, ?, ?, ?)`,
    [recipientId, actorId, postId, eventType, message]
  );
}

// ==================== AUTH & PASSWORD CHANGE ====================
app.post('/api/auth/login', async (req, res) => {
  try {
    const { email, password } = req.body || {};
    const [rows] = await pool.query(`SELECT * FROM users WHERE email = ? LIMIT 1`, [String(email || '').trim()]);
    if (!rows.length) return res.status(401).json({ error: 'Invalid credentials' });
    const user = rows[0];
    if (!user.is_active) return res.status(403).json({ error: 'Account deactivated by Admin' });
    const ok = await bcrypt.compare(String(password || ''), user.password_hash);
    if (!ok) return res.status(401).json({ error: 'Invalid credentials' });
    await pool.query(`UPDATE users SET is_online = 1, last_seen_at = NOW() WHERE id = ?`, [user.id]);
    delete user.password_hash;
    res.json({ token: signToken(user), user });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/auth/register', async (req, res) => {
  try {
    const { firstName, lastName, email, password } = req.body || {};
    const cleanEmail = String(email || '').trim();
    if (!cleanEmail || !password || String(password).length < 8) {
      return res.status(400).json({ error: 'Email and password (min 8 chars) required' });
    }
    const [dup] = await pool.query(`SELECT id FROM users WHERE email = ? LIMIT 1`, [cleanEmail]);
    if (dup.length) return res.status(409).json({ error: 'Email already registered' });
    const hash = await bcrypt.hash(String(password), 10);
    const [result] = await pool.query(
      `INSERT INTO users (email, password_hash, first_name, last_name, role, is_active) VALUES (?, ?, ?, ?, 'user', 1)`,
      [cleanEmail, hash, String(firstName || 'User').trim(), String(lastName || '').trim()]
    );
    const [rows] = await pool.query(`SELECT id, email, first_name, last_name, role FROM users WHERE id = ?`, [result.insertId]);
    res.status(201).json({ token: signToken(rows[0]), user: rows[0] });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.get('/api/auth/me', authMiddleware, (req, res) => res.json(req.user));

app.post('/api/auth/change-password', authMiddleware, async (req, res) => {
  try {
    const { currentPassword, newPassword } = req.body || {};
    if (!newPassword || String(newPassword).length < 6) {
      return res.status(400).json({ error: 'New password must be at least 6 characters' });
    }
    const [rows] = await pool.query(`SELECT password_hash FROM users WHERE id = ? LIMIT 1`, [req.user.id]);
    const ok = await bcrypt.compare(String(currentPassword || ''), rows[0].password_hash);
    if (!ok) return res.status(400).json({ error: 'Current password is incorrect' });
    const hash = await bcrypt.hash(String(newPassword), 10);
    await pool.query(`UPDATE users SET password_hash = ? WHERE id = ?`, [hash, req.user.id]);
    res.json({ ok: true, message: 'Password updated' });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ==================== UPLOAD ====================
app.post('/api/upload', authMiddleware, upload.single('file'), (req, res) => {
  if (!req.file) return res.status(400).json({ error: 'No file uploaded' });
  const mime = req.file.mimetype || '';
  const mediaType = mime.startsWith('video/') ? 'video' : mime.startsWith('audio/') ? 'audio' : 'image';
  res.json({ url: `/uploads/${req.file.filename}`, mediaType });
});

// ==================== RECOMMENDATIONS (FIXES 500) ====================
app.get('/api/recommendations/pymk', authMiddleware, async (req, res) => {
  try {
    const [rows] = await pool.query(
      `SELECT u.id, u.first_name, u.last_name, u.avatar_url, u.is_online, u.last_seen_at
       FROM users u
       WHERE u.id <> ? AND u.role <> 'admin' AND u.is_active = 1
         AND u.id NOT IN (
           SELECT CASE WHEN requester_id = ? THEN receiver_id ELSE requester_id END
           FROM friendships WHERE (requester_id = ? OR receiver_id = ?) AND status IN ('accepted','pending')
         )
         AND u.id NOT IN (
           SELECT blocked_id FROM blocks WHERE blocker_id = ?
         )
       LIMIT 20`,
      [req.user.id, req.user.id, req.user.id, req.user.id, req.user.id]
    );
    res.json(rows);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ==================== PAGES (CREATE, FOLLOW, SWITCH IDENTITY) ====================
app.post('/api/pages', authMiddleware, async (req, res) => {
  try {
    const { name, category, description, avatarUrl, coverUrl } = req.body || {};
    if (!name) return res.status(400).json({ error: 'Page name required' });
    const [r] = await pool.query(
      `INSERT INTO pages (owner_id, name, category, description, avatar_url, cover_url) VALUES (?, ?, ?, ?, ?, ?)`,
      [req.user.id, String(name).trim(), category || 'Community', description || '', avatarUrl || null, coverUrl || null]
    );
    await pool.query(`INSERT IGNORE INTO page_followers (page_id, user_id) VALUES (?, ?)`, [r.insertId, req.user.id]);
    const [rows] = await pool.query(`SELECT * FROM pages WHERE id = ?`, [r.insertId]);
    res.status(201).json(rows[0]);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.get('/api/pages', authMiddleware, async (req, res) => {
  try {
    const [rows] = await pool.query(
      `SELECT p.*,
        (SELECT COUNT(*) FROM page_followers pf WHERE pf.page_id = p.id) AS follower_count,
        EXISTS(SELECT 1 FROM page_followers pf WHERE pf.page_id = p.id AND pf.user_id = ?) AS is_following
       FROM pages p ORDER BY p.created_at DESC`,
      [req.user.id]
    );
    res.json(rows);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/pages/:pageId/follow', authMiddleware, async (req, res) => {
  try {
    const pageId = Number(req.params.pageId);
    const [exists] = await pool.query(`SELECT id FROM page_followers WHERE page_id = ? AND user_id = ?`, [pageId, req.user.id]);
    if (exists.length) {
      await pool.query(`DELETE FROM page_followers WHERE page_id = ? AND user_id = ?`, [pageId, req.user.id]);
      return res.json({ following: false });
    }
    await pool.query(`INSERT INTO page_followers (page_id, user_id) VALUES (?, ?)`, [pageId, req.user.id]);
    res.json({ following: true });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ==================== GROUPS (FIXES 500 + ROLES + INVITE -> JOIN -> APPROVE) ====================
app.post('/api/groups', authMiddleware, async (req, res) => {
  const conn = await pool.getConnection();
  try {
    const { name, privacy, description, coverUrl } = req.body || {};
    if (!name) return res.status(400).json({ error: 'Group name required' });
    await conn.beginTransaction();
    const [r] = await conn.query(
      `INSERT INTO groups_table (creator_id, name, privacy, description, cover_url) VALUES (?, ?, ?, ?, ?)`,
      [req.user.id, String(name).trim(), privacy === 'private' ? 'private' : 'public', description || '', coverUrl || null]
    );
    await conn.query(
      `INSERT INTO group_members (group_id, user_id, role, status) VALUES (?, ?, 'admin', 'approved')`,
      [r.insertId, req.user.id]
    );
    await conn.commit();
    const [rows] = await pool.query(`SELECT * FROM groups_table WHERE id = ?`, [r.insertId]);
    res.status(201).json(rows[0]);
  } catch (err) {
    await conn.rollback();
    res.status(500).json({ error: err.message });
  } finally {
    conn.release();
  }
});

app.get('/api/groups', authMiddleware, async (req, res) => {
  try {
    const [rows] = await pool.query(
      `SELECT g.*,
        (SELECT COUNT(*) FROM group_members gm WHERE gm.group_id = g.id AND gm.status = 'approved') AS member_count,
        (SELECT gm.status FROM group_members gm WHERE gm.group_id = g.id AND gm.user_id = ? LIMIT 1) AS my_status,
        (SELECT gm.role FROM group_members gm WHERE gm.group_id = g.id AND gm.user_id = ? LIMIT 1) AS my_role
       FROM groups_table g ORDER BY g.created_at DESC`,
      [req.user.id, req.user.id]
    );
    res.json(rows);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/groups/:groupId/invite', authMiddleware, async (req, res) => {
  try {
    const groupId = Number(req.params.groupId);
    const targetUserId = Number(req.body?.userId);
    if (!targetUserId) return res.status(400).json({ error: 'userId required' });
    await pool.query(
      `INSERT INTO group_members (group_id, user_id, role, status, invited_by)
       VALUES (?, ?, 'member', 'invited', ?)
       ON DUPLICATE KEY UPDATE status = IF(status = 'approved', 'approved', 'invited'), invited_by = VALUES(invited_by)`,
      [groupId, targetUserId, req.user.id]
    );
    await createNotification(targetUserId, req.user.id, 'group_invite', 'invited you to join a group.');
    res.json({ ok: true, status: 'invited' });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/groups/:groupId/join', authMiddleware, async (req, res) => {
  try {
    const groupId = Number(req.params.groupId);
    const [existing] = await pool.query(`SELECT status FROM group_members WHERE group_id = ? AND user_id = ?`, [groupId, req.user.id]);
    if (existing.length && existing[0].status === 'approved') return res.json({ status: 'approved' });
    await pool.query(
      `INSERT INTO group_members (group_id, user_id, role, status)
       VALUES (?, ?, 'member', 'pending_approval')
       ON DUPLICATE KEY UPDATE status = 'pending_approval'`,
      [groupId, req.user.id]
    );
    const [staff] = await pool.query(
      `SELECT user_id FROM group_members WHERE group_id = ? AND status = 'approved' AND role IN ('admin','moderator')`,
      [groupId]
    );
    for (const s of staff) {
      await createNotification(s.user_id, req.user.id, 'group_join_request', 'requested to join your group.');
    }
    res.json({ status: 'pending_approval' });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.patch('/api/groups/:groupId/members/:userId', authMiddleware, async (req, res) => {
  try {
    const groupId = Number(req.params.groupId);
    const userId = Number(req.params.userId);
    const { action, role } = req.body || {};
    const [staff] = await pool.query(
      `SELECT role FROM group_members WHERE group_id = ? AND user_id = ? AND status = 'approved'`,
      [groupId, req.user.id]
    );
    if (!staff.length || !['admin', 'moderator'].includes(staff[0].role)) {
      return res.status(403).json({ error: 'Moderator or admin required' });
    }
    if (action === 'approve') {
      await pool.query(`UPDATE group_members SET status = 'approved' WHERE group_id = ? AND user_id = ?`, [groupId, userId]);
    } else if (action === 'remove') {
      await pool.query(`DELETE FROM group_members WHERE group_id = ? AND user_id = ?`, [groupId, userId]);
    }
    if (role && ['admin', 'moderator', 'member'].includes(role) && staff[0].role === 'admin') {
      await pool.query(`UPDATE group_members SET role = ? WHERE group_id = ? AND user_id = ?`, [role, groupId, userId]);
    }
    res.json({ ok: true });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ==================== POSTS, TAGS, MENTIONS, PAGES & GROUPS ====================
app.post('/api/posts', authMiddleware, async (req, res) => {
  try {
    const { content, mediaUrl, mediaType, privacy, pageId, groupId, taggedUserIds = [], mentionedUserIds = [] } = req.body || {};
    let authorType = 'user';
    let effectivePageId = null;
    if (pageId) {
      const [pages] = await pool.query(`SELECT id FROM pages WHERE id = ? AND owner_id = ?`, [Number(pageId), req.user.id]);
      if (!pages.length) return res.status(403).json({ error: 'Not page owner' });
      authorType = 'page';
      effectivePageId = Number(pageId);
    }
    if (groupId) {
      const [m] = await pool.query(
        `SELECT id FROM group_members WHERE group_id = ? AND user_id = ? AND status = 'approved'`,
        [Number(groupId), req.user.id]
      );
      if (!m.length) return res.status(403).json({ error: 'Approved group membership required' });
    }

    const [r] = await pool.query(
      `INSERT INTO posts (author_id, author_type, page_id, group_id, content, media_url, media_type, privacy)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
      [req.user.id, authorType, effectivePageId, groupId ? Number(groupId) : null, content || '', mediaUrl || null, mediaType || null, privacy || 'friends']
    );
    const postId = r.insertId;

    for (const uid of taggedUserIds) {
      const [u] = await pool.query(`SELECT allow_tagged_posts FROM users WHERE id = ?`, [Number(uid)]);
      const show = u.length ? (u[0].allow_tagged_posts ? 1 : 0) : 1;
      await pool.query(
        `INSERT IGNORE INTO post_tags_mentions (post_id, target_user_id, relation_type, show_on_timeline) VALUES (?, ?, 'tag', ?)`,
        [postId, Number(uid), show]
      );
      await createNotification(Number(uid), req.user.id, 'post_tag', 'tagged you in a post.', postId);
    }

    for (const uid of mentionedUserIds) {
      const [u] = await pool.query(`SELECT allow_mentions FROM users WHERE id = ?`, [Number(uid)]);
      const show = u.length ? (u[0].allow_mentions ? 1 : 0) : 1;
      await pool.query(
        `INSERT IGNORE INTO post_tags_mentions (post_id, target_user_id, relation_type, show_on_timeline) VALUES (?, ?, 'mention', ?)`,
        [postId, Number(uid), show]
      );
      await createNotification(Number(uid), req.user.id, 'post_mention', 'mentioned you in a post.', postId);
    }

    const [rows] = await pool.query(`SELECT * FROM posts WHERE id = ?`, [postId]);
    res.status(201).json(rows[0]);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.get('/api/posts/feed', authMiddleware, async (req, res) => {
  try {
    const [rows] = await pool.query(
      `SELECT p.*,
        CASE WHEN p.author_type = 'page' THEN pg.name ELSE u.first_name END AS first_name,
        CASE WHEN p.author_type = 'page' THEN '' ELSE u.last_name END AS last_name,
        CASE WHEN p.author_type = 'page' THEN pg.avatar_url ELSE u.avatar_url END AS avatar_url,
        (SELECT COUNT(*) FROM post_reactions pr WHERE pr.post_id = p.id) AS reaction_count,
        (SELECT COUNT(*) FROM post_comments pc WHERE pc.post_id = p.id) AS comment_count,
        (SELECT pr.reaction_type FROM post_reactions pr WHERE pr.post_id = p.id AND pr.user_id = ? LIMIT 1) AS my_reaction
       FROM posts p
       JOIN users u ON u.id = p.author_id
       LEFT JOIN pages pg ON pg.id = p.page_id
       WHERE p.is_hidden = 0 AND u.is_active = 1
         AND p.author_id NOT IN (SELECT blocked_id FROM blocks WHERE blocker_id = ? AND block_type = 'profile')
       ORDER BY p.created_at DESC LIMIT 100`,
      [req.user.id, req.user.id]
    );
    res.json(rows);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.delete('/api/posts/:postId', authMiddleware, async (req, res) => {
  try {
    const postId = Number(req.params.postId);
    const [rows] = await pool.query(`SELECT * FROM posts WHERE id = ?`, [postId]);
    if (!rows.length) return res.status(404).json({ error: 'Not found' });
    const post = rows[0];
    let isGroupStaff = false;
    if (post.group_id) {
      const [gm] = await pool.query(
        `SELECT role FROM group_members WHERE group_id = ? AND user_id = ? AND status = 'approved' AND role IN ('admin','moderator')`,
        [post.group_id, req.user.id]
      );
      isGroupStaff = gm.length > 0;
    }
    if (Number(post.author_id) !== Number(req.user.id) && !isGroupStaff && req.user.role !== 'admin') {
      return res.status(403).json({ error: 'Forbidden' });
    }
    await pool.query(`DELETE FROM posts WHERE id = ?`, [postId]);
    res.json({ ok: true });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ==================== STORIES (24H EXPIRY & OWNER-ONLY VIEWERS) ====================
app.post('/api/stories', authMiddleware, async (req, res) => {
  try {
    const { mediaUrl, mediaType, caption } = req.body || {};
    const [r] = await pool.query(
      `INSERT INTO stories (user_id, media_url, media_type, caption, expires_at)
       VALUES (?, ?, ?, ?, DATE_ADD(NOW(), INTERVAL 24 HOUR))`,
      [req.user.id, mediaUrl, mediaType || 'image', caption || '']
    );
    const [rows] = await pool.query(`SELECT * FROM stories WHERE id = ?`, [r.insertId]);
    res.status(201).json(rows[0]);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.get('/api/stories', authMiddleware, async (req, res) => {
  try {
    const [rows] = await pool.query(
      `SELECT s.*, u.first_name, u.last_name, u.avatar_url
       FROM stories s JOIN users u ON u.id = s.user_id
       WHERE s.expires_at > NOW() AND u.is_active = 1
       ORDER BY s.created_at DESC`
    );
    res.json(rows);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/stories/:storyId/view', authMiddleware, async (req, res) => {
  try {
    await pool.query(
      `INSERT IGNORE INTO story_views (story_id, viewer_id) VALUES (?, ?)`,
      [Number(req.params.storyId), req.user.id]
    );
    res.json({ ok: true });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.get('/api/stories/:storyId/viewers', authMiddleware, async (req, res) => {
  try {
    const storyId = Number(req.params.storyId);
    const [story] = await pool.query(`SELECT user_id FROM stories WHERE id = ?`, [storyId]);
    if (!story.length) return res.status(404).json({ error: 'Story not found' });
    if (Number(story[0].user_id) !== Number(req.user.id)) {
      return res.status(403).json({ error: 'Only the story author can view viewers' });
    }
    const [rows] = await pool.query(
      `SELECT sv.viewer_id AS id, u.first_name, u.last_name, u.avatar_url, sv.viewed_at
       FROM story_views sv JOIN users u ON u.id = sv.viewer_id
       WHERE sv.story_id = ? ORDER BY sv.viewed_at DESC`,
      [storyId]
    );
    res.json(rows);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ==================== GROUP CHATS, SEARCH, E2EE, TYPING & CALLS ====================
app.post('/api/group-chats', authMiddleware, async (req, res) => {
  try {
    const { title, memberIds = [], e2eeEnabled = true } = req.body || {};
    const [r] = await pool.query(
      `INSERT INTO group_chats (title, creator_id, e2ee_enabled) VALUES (?, ?, ?)`,
      [String(title || 'Group Chat').trim(), req.user.id, e2eeEnabled ? 1 : 0]
    );
    const chatId = r.insertId;
    const allIds = new Set([req.user.id, ...memberIds.map(Number).filter(Boolean)]);
    for (const uid of allIds) {
      await pool.query(`INSERT IGNORE INTO group_chat_members (chat_id, user_id) VALUES (?, ?)`, [chatId, uid]);
    }
    res.status(201).json({ id: chatId, title, e2ee_enabled: e2eeEnabled ? 1 : 0 });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.get('/api/conversations/search', authMiddleware, async (req, res) => {
  try {
    const q = `%${String(req.query.q || '').trim()}%`;
    const [rows] = await pool.query(
      `SELECT * FROM messages
       WHERE (sender_id = ? OR recipient_id = ? OR chat_id IN (SELECT chat_id FROM group_chat_members WHERE user_id = ?))
         AND body LIKE ?
       ORDER BY created_at DESC LIMIT 50`,
      [req.user.id, req.user.id, req.user.id, q]
    );
    res.json(rows);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/signals/typing', authMiddleware, async (req, res) => {
  const { recipientId, chatId, isTyping } = req.body || {};
  res.json({ ok: true, actorId: req.user.id, recipientId, chatId, isTyping: Boolean(isTyping), sound: 'facebook_typing' });
});

app.post('/api/calls', authMiddleware, async (req, res) => {
  try {
    const { calleeId, chatId, callType, sdpOffer } = req.body || {};
    const [r] = await pool.query(
      `INSERT INTO call_sessions (caller_id, callee_id, chat_id, call_type, status, sdp_offer)
       VALUES (?, ?, ?, ?, 'ringing', ?)`,
      [req.user.id, calleeId || null, chatId || null, callType === 'video' ? 'video' : 'voice', sdpOffer || null]
    );
    res.status(201).json({ id: r.insertId, status: 'ringing' });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ==================== SEARCH (GROUPS, FRIENDS/USERS, POSTS, PAGES) ====================
app.get('/api/search', authMiddleware, async (req, res) => {
  try {
    const q = `%${String(req.query.q || '').trim()}%`;
    const [users] = await pool.query(
      `SELECT id, first_name, last_name, email, avatar_url FROM users WHERE is_active = 1 AND role <> 'admin' AND (first_name LIKE ? OR last_name LIKE ? OR email LIKE ?) LIMIT 25`,
      [q, q, q]
    );
    const [groups] = await pool.query(`SELECT * FROM groups_table WHERE name LIKE ? OR description LIKE ? LIMIT 25`, [q, q]);
    const [pages] = await pool.query(`SELECT * FROM pages WHERE name LIKE ? OR category LIKE ? OR description LIKE ? LIMIT 25`, [q, q, q]);
    const [posts] = await pool.query(`SELECT * FROM posts WHERE is_hidden = 0 AND content LIKE ? ORDER BY created_at DESC LIMIT 30`, [q]);
    res.json({ users, groups, pages, posts });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ==================== REPORTS & SITE ADMIN DASHBOARD ====================
app.post('/api/reports', authMiddleware, async (req, res) => {
  try {
    const { targetType, targetId, groupId, reason, details } = req.body || {};
    const [r] = await pool.query(
      `INSERT INTO reports (reporter_id, target_type, target_id, group_id, reason, details)
       VALUES (?, ?, ?, ?, ?, ?)`,
      [req.user.id, targetType, Number(targetId), groupId ? Number(groupId) : null, String(reason || 'Policy violation'), details || '']
    );
    res.status(201).json({ id: r.insertId, status: 'open' });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.get('/api/admin/overview', authMiddleware, adminOnly, async (_req, res) => {
  try {
    const [[usersCnt]] = await pool.query(`SELECT COUNT(*) AS total FROM users WHERE role <> 'admin'`);
    const [[postsCnt]] = await pool.query(`SELECT COUNT(*) AS total FROM posts`);
    const [[groupsCnt]] = await pool.query(`SELECT COUNT(*) AS total FROM groups_table`);
    const [[pagesCnt]] = await pool.query(`SELECT COUNT(*) AS total FROM pages`);
    const [[openReports]] = await pool.query(`SELECT COUNT(*) AS total FROM reports WHERE status = 'open'`);
    const [users] = await pool.query(`SELECT id, email, first_name, last_name, role, is_active, created_at FROM users ORDER BY id DESC LIMIT 100`);
    const [reports] = await pool.query(`SELECT * FROM reports ORDER BY created_at DESC LIMIT 100`);
    const [configs] = await pool.query(`SELECT * FROM system_config`);
    res.json({
      metrics: {
        users: usersCnt.total,
        posts: postsCnt.total,
        groups: groupsCnt.total,
        pages: pagesCnt.total,
        openReports: openReports.total
      },
      users,
      reports,
      configs
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.patch('/api/admin/users/:userId/status', authMiddleware, adminOnly, async (req, res) => {
  try {
    const isActive = req.body?.isActive ? 1 : 0;
    await pool.query(`UPDATE users SET is_active = ? WHERE id = ? AND role <> 'admin'`, [isActive, Number(req.params.userId)]);
    res.json({ ok: true, is_active: isActive });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.patch('/api/admin/reports/:reportId', authMiddleware, adminOnly, async (req, res) => {
  try {
    const { status, removeContent } = req.body || {};
    const reportId = Number(req.params.reportId);
    const [rows] = await pool.query(`SELECT * FROM reports WHERE id = ?`, [reportId]);
    if (!rows.length) return res.status(404).json({ error: 'Report not found' });
    const rep = rows[0];
    if (removeContent && (rep.target_type === 'post' || rep.target_type === 'group_post')) {
      await pool.query(`DELETE FROM posts WHERE id = ?`, [rep.target_id]);
    }
    await pool.query(
      `UPDATE reports SET status = ?, reviewed_by = ? WHERE id = ?`,
      [status === 'dismissed' ? 'dismissed' : 'resolved', req.user.id, reportId]
    );
    res.json({ ok: true });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.put('/api/admin/config', authMiddleware, adminOnly, async (req, res) => {
  try {
    const { key, value } = req.body || {};
    await pool.query(
      `INSERT INTO system_config (config_key, config_value) VALUES (?, ?)
       ON DUPLICATE KEY UPDATE config_value = VALUES(config_value)`,
      [String(key), String(value)]
    );
    res.json({ ok: true });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ==================== START ====================
initSchema()
  .then(() => {
    app.listen(PORT, () => console.log(`Twikky server listening on :${PORT}`));
  })
  .catch((err) => {
    console.error('Failed to initialize TiDB schema:', err);
    process.exit(1);
  });