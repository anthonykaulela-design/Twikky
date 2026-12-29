/**
 * Twikky Complete Backend Server (Node.js / Express / MySQL & TiDB Cloud)
 * Single-file or modular entry point implementing:
 * - Fixes for GET /api/recommendations/pymk (500) & POST /api/groups (500)
 * - Auth + password change + Site Admin login (email: Admin, password: Admin)
 * - Pages (create, follow, switch profile <-> page, posts, search)
 * - Groups (create, invite -> accept/decline -> admin/mod approval, roles: admin/moderator/member, share posts, remove posts/members, report group posts)
 * - Group Chats + E2E encrypted messaging (key exchange/envelope storage), conversation search, voice/video call signaling, voice/video notes (media upload without blocking message opens)
 * - Tagging friends (respecting tag-review/deactivation) & mentioning non-friends (timeline visibility toggle)
 * - Reporting posts & accounts, 24h stories with owner-only viewer tracking
 * - Site Admin Dashboard APIs (platform, users, content, moderation, reports, system config)
 */

const express = require('express');
const cors = require('cors');
const helmet = require('helmet');
const mysql = require('mysql2/promise');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const multer = require('multer');
const path = require('path');
const fs = require('fs');
const http = require('http');
const crypto = require('crypto');

const PORT = process.env.PORT || 10000;
const JWT_SECRET = process.env.JWT_SECRET || 'twikky-super-secret-change-in-prod';
const ADMIN_EMAIL = process.env.ADMIN_EMAIL || 'Admin';
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || 'Admin';
const UPLOAD_DIR = path.join(__dirname, 'uploads');
fs.mkdirSync(UPLOAD_DIR, { recursive: true });

const dbHost = process.env.DB_HOST || 'localhost';
const sslEnv = String(process.env.DB_SSL || '').toLowerCase();
const useSsl =
  sslEnv === 'true' ||
  sslEnv === '1' ||
  (sslEnv !== 'false' && /tidbcloud\.com$/i.test(dbHost));

const pool = mysql.createPool({
  host: dbHost,
  port: Number(process.env.DB_PORT || 4000),
  user: process.env.DB_USER || 'root',
  password: process.env.DB_PASSWORD || '',
  database: process.env.DB_NAME || 'twikky',
  waitForConnections: true,
  connectionLimit: 12,
  enableKeepAlive: true,
  ssl: useSsl ? { minVersion: 'TLSv1.2', rejectUnauthorized: true } : undefined,
});

const app = express();
app.use(helmet({ crossOriginResourcePolicy: { policy: 'cross-origin' } }));
app.use(cors({ origin: true, credentials: true }));
app.use(express.json({ limit: '25mb' }));
app.use('/uploads', express.static(UPLOAD_DIR));

const storage = multer.diskStorage({
  destination: (_, __, cb) => cb(null, UPLOAD_DIR),
  filename: (_, file, cb) => {
    const ext = path.extname(file.originalname || '').toLowerCase() || '.bin';
    cb(null, `${Date.now()}-${crypto.randomBytes(6).toString('hex')}${ext}`);
  },
});
const upload = multer({ storage, limits: { fileSize: 100 * 1024 * 1024 } });

// ---- SCHEMA INITIALIZATION (Idempotent for MySQL & TiDB Cloud) ----
async function initSchema() {
  const conn = await pool.getConnection();
  try {
    // TiDB Cloud / legacy tables can reject altering/recreating `users.id` when an existing
    // FK (`fk_2`, etc.) has a mismatched type. Temporarily relax FK checks during bootstrap
    // and handle ER_FK_INCOMPATIBLE_COLUMNS (3780) safely if the table already exists.
    await conn.query('SET FOREIGN_KEY_CHECKS = 0').catch(() => {});
    const ddl = [
      `CREATE TABLE IF NOT EXISTS users (
        id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
        first_name VARCHAR(80) NOT NULL,
        last_name VARCHAR(80) NOT NULL,
        email VARCHAR(190) NOT NULL UNIQUE,
        password_hash VARCHAR(255) NOT NULL,
        phone VARCHAR(40) NULL,
        role ENUM('user','admin') NOT NULL DEFAULT 'user',
        is_active TINYINT(1) NOT NULL DEFAULT 1,
        avatar_url VARCHAR(512) NULL,
        cover_url VARCHAR(512) NULL,
        bio TEXT NULL,
        about TEXT NULL,
        school VARCHAR(160) NULL,
        university VARCHAR(160) NULL,
        relationship_status VARCHAR(80) NULL,
        stats_visibility ENUM('everyone','friends','only_me') NOT NULL DEFAULT 'everyone',
        tag_review_enabled TINYINT(1) NOT NULL DEFAULT 0,
        timeline_mentions_enabled TINYINT(1) NOT NULL DEFAULT 1,
        contacts_consent TINYINT(1) NULL,
        e2e_public_key TEXT NULL,
        is_online TINYINT(1) NOT NULL DEFAULT 0,
        last_seen_at DATETIME NULL,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
      )`,
      `CREATE TABLE IF NOT EXISTS system_config (
        cfg_key VARCHAR(100) PRIMARY KEY,
        cfg_value TEXT NOT NULL,
        updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
      )`,
      `CREATE TABLE IF NOT EXISTS friendships (
        id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
        requester_id BIGINT UNSIGNED NOT NULL,
        receiver_id BIGINT UNSIGNED NOT NULL,
        status ENUM('pending','accepted','declined') NOT NULL DEFAULT 'pending',
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        UNIQUE KEY uq_friend_pair (requester_id, receiver_id)
      )`,
      `CREATE TABLE IF NOT EXISTS follows (
        id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
        follower_id BIGINT UNSIGNED NOT NULL,
        following_id BIGINT UNSIGNED NOT NULL,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        UNIQUE KEY uq_follow_pair (follower_id, following_id)
      )`,
      `CREATE TABLE IF NOT EXISTS blocks (
        id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
        blocker_id BIGINT UNSIGNED NOT NULL,
        blocked_id BIGINT UNSIGNED NOT NULL,
        block_type ENUM('profile','messages') NOT NULL DEFAULT 'profile',
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        UNIQUE KEY uq_block (blocker_id, blocked_id, block_type)
      )`,
      `CREATE TABLE IF NOT EXISTS pages (
        id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
        owner_id BIGINT UNSIGNED NOT NULL,
        name VARCHAR(160) NOT NULL,
        category VARCHAR(100) NOT NULL DEFAULT 'Community',
        about TEXT NULL,
        avatar_url VARCHAR(512) NULL,
        cover_url VARCHAR(512) NULL,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
      )`,
      `CREATE TABLE IF NOT EXISTS page_followers (
        id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
        page_id BIGINT UNSIGNED NOT NULL,
        user_id BIGINT UNSIGNED NOT NULL,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        UNIQUE KEY uq_page_follower (page_id, user_id)
      )`,
      `CREATE TABLE IF NOT EXISTS fb_groups (
        id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
        owner_id BIGINT UNSIGNED NOT NULL,
        name VARCHAR(160) NOT NULL,
        description TEXT NULL,
        privacy ENUM('public','private') NOT NULL DEFAULT 'public',
        cover_url VARCHAR(512) NULL,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
      )`,
      `CREATE TABLE IF NOT EXISTS group_members (
        id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
        group_id BIGINT UNSIGNED NOT NULL,
        user_id BIGINT UNSIGNED NOT NULL,
        role ENUM('admin','moderator','member') NOT NULL DEFAULT 'member',
        status ENUM('invited','pending_approval','approved','declined') NOT NULL DEFAULT 'pending_approval',
        invited_by BIGINT UNSIGNED NULL,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        UNIQUE KEY uq_group_member (group_id, user_id)
      )`,
      `CREATE TABLE IF NOT EXISTS posts (
        id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
        author_id BIGINT UNSIGNED NOT NULL,
        page_id BIGINT UNSIGNED NULL,
        group_id BIGINT UNSIGNED NULL,
        content MEDIUMTEXT NOT NULL,
        media_url VARCHAR(512) NULL,
        media_type VARCHAR(32) NULL,
        privacy ENUM('public','friends','only_me') NOT NULL DEFAULT 'public',
        is_removed TINYINT(1) NOT NULL DEFAULT 0,
        removed_reason VARCHAR(255) NULL,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
      )`,
      `CREATE TABLE IF NOT EXISTS post_tags (
        id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
        post_id BIGINT UNSIGNED NOT NULL,
        tagged_user_id BIGINT UNSIGNED NOT NULL,
        tag_type ENUM('friend_tag','mention') NOT NULL DEFAULT 'friend_tag',
        status ENUM('approved','pending_review','hidden') NOT NULL DEFAULT 'approved',
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        UNIQUE KEY uq_post_tag (post_id, tagged_user_id, tag_type)
      )`,
      `CREATE TABLE IF NOT EXISTS post_reactions (
        id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
        post_id BIGINT UNSIGNED NOT NULL,
        user_id BIGINT UNSIGNED NOT NULL,
        type VARCHAR(32) NOT NULL DEFAULT 'like',
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        UNIQUE KEY uq_post_rx (post_id, user_id)
      )`,
      `CREATE TABLE IF NOT EXISTS post_comments (
        id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
        post_id BIGINT UNSIGNED NOT NULL,
        user_id BIGINT UNSIGNED NOT NULL,
        parent_id BIGINT UNSIGNED NULL,
        content TEXT NOT NULL,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
      )`,
      `CREATE TABLE IF NOT EXISTS stories (
        id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
        user_id BIGINT UNSIGNED NOT NULL,
        media_url VARCHAR(512) NOT NULL,
        media_type VARCHAR(32) NOT NULL DEFAULT 'image',
        caption VARCHAR(255) NULL,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        expires_at DATETIME NOT NULL
      )`,
      `CREATE TABLE IF NOT EXISTS story_views (
        id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
        story_id BIGINT UNSIGNED NOT NULL,
        viewer_id BIGINT UNSIGNED NOT NULL,
        viewed_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        UNIQUE KEY uq_story_viewer (story_id, viewer_id)
      )`,
      `CREATE TABLE IF NOT EXISTS reports (
        id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
        reporter_id BIGINT UNSIGNED NOT NULL,
        target_type ENUM('post','group_post','account','page','group') NOT NULL,
        target_id BIGINT UNSIGNED NOT NULL,
        group_id BIGINT UNSIGNED NULL,
        reason VARCHAR(255) NOT NULL,
        details TEXT NULL,
        status ENUM('open','resolved','dismissed') NOT NULL DEFAULT 'open',
        resolved_by BIGINT UNSIGNED NULL,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
      )`,
      `CREATE TABLE IF NOT EXISTS notifications (
        id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
        recipient_id BIGINT UNSIGNED NOT NULL,
        actor_id BIGINT UNSIGNED NULL,
        event_type VARCHAR(64) NOT NULL,
        post_id BIGINT UNSIGNED NULL,
        text VARCHAR(255) NOT NULL,
        is_read TINYINT(1) NOT NULL DEFAULT 0,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
      )`,
      `CREATE TABLE IF NOT EXISTS chat_threads (
        id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
        title VARCHAR(160) NULL,
        is_group TINYINT(1) NOT NULL DEFAULT 0,
        created_by BIGINT UNSIGNED NOT NULL,
        e2e_enabled TINYINT(1) NOT NULL DEFAULT 1,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
      )`,
      `CREATE TABLE IF NOT EXISTS chat_members (
        id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
        thread_id BIGINT UNSIGNED NOT NULL,
        user_id BIGINT UNSIGNED NOT NULL,
        role ENUM('admin','member') NOT NULL DEFAULT 'member',
        last_read_at DATETIME NULL,
        UNIQUE KEY uq_thread_member (thread_id, user_id)
      )`,
      `CREATE TABLE IF NOT EXISTS chat_messages (
        id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
        thread_id BIGINT UNSIGNED NOT NULL,
        sender_id BIGINT UNSIGNED NOT NULL,
        body TEXT NULL,
        ciphertext TEXT NULL,
        iv VARCHAR(128) NULL,
        message_type ENUM('text','image','voice_note','video_note','call_event') NOT NULL DEFAULT 'text',
        media_url VARCHAR(512) NULL,
        duration_sec INT NULL,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
      )`,
      `CREATE TABLE IF NOT EXISTS call_sessions (
        id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
        thread_id BIGINT UNSIGNED NOT NULL,
        caller_id BIGINT UNSIGNED NOT NULL,
        call_type ENUM('voice','video') NOT NULL,
        status ENUM('ringing','active','ended','missed') NOT NULL DEFAULT 'ringing',
        sdp_offer MEDIUMTEXT NULL,
        sdp_answer MEDIUMTEXT NULL,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
      )`,
      `CREATE TABLE IF NOT EXISTS user_contacts_sync (
        id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
        owner_id BIGINT UNSIGNED NOT NULL,
        contact_name VARCHAR(160) NULL,
        contact_email VARCHAR(190) NULL,
        contact_phone VARCHAR(40) NULL,
        matched_user_id BIGINT UNSIGNED NULL,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
      )`,
    ];
    for (const sql of ddl) {
      try {
        await conn.query(sql);
      } catch (err) {
        const isExistingUsersFkConflict =
          (err && (err.errno === 3780 || err.code === 'ER_FK_INCOMPATIBLE_COLUMNS')) &&
          /CREATE TABLE IF NOT EXISTS users/i.test(sql);
        if (!isExistingUsersFkConflict) throw err;
        console.warn('Skipping users DDL conflict with existing FK constraint (3780); continuing bootstrap.');
      }
    }

    // Seed default site admin (email: Admin, password: Admin)
    const [admins] = await conn.query('SELECT id FROM users WHERE email = ?', [ADMIN_EMAIL]);
    if (!admins.length) {
      const hash = await bcrypt.hash(ADMIN_PASSWORD, 10);
      await conn.query(
        `INSERT INTO users (first_name, last_name, email, password_hash, role, is_active) VALUES ('Site', 'Admin', ?, ?, 'admin', 1)`,
        [ADMIN_EMAIL, hash]
      );
    }

    const defaults = [
      ['site_name', 'Twikky'],
      ['e2e_default', 'true'],
      ['story_ttl_hours', '24'],
      ['maintenance_mode', 'false'],
    ];
    for (const [k, v] of defaults) {
      await conn.query(`INSERT IGNORE INTO system_config (cfg_key, cfg_value) VALUES (?, ?)`, [k, v]);
    }
  } finally {
    await conn.query('SET FOREIGN_KEY_CHECKS = 1').catch(() => {});
    conn.release();
  }
}

// ---- AUTH & ACT-AS (PROFILE vs PAGE) MIDDLEWARE ----
function signToken(user) {
  return jwt.sign({ id: user.id, role: user.role || 'user' }, JWT_SECRET, { expiresIn: '30d' });
}

async function authRequired(req, res, next) {
  try {
    const header = req.headers.authorization || '';
    const token = header.startsWith('Bearer ') ? header.slice(7) : null;
    if (!token) return res.status(401).json({ error: 'Unauthorized' });
    const decoded = jwt.verify(token, JWT_SECRET);
    const [rows] = await pool.query('SELECT * FROM users WHERE id = ?', [decoded.id]);
    if (!rows.length) return res.status(401).json({ error: 'User not found' });
    const user = rows[0];
    if (!user.is_active && user.role !== 'admin') {
      return res.status(403).json({ error: 'Account has been deactivated by platform admin' });
    }
    req.user = user;
    const actAsPageId = Number(req.headers['x-act-as-page-id'] || 0);
    req.actAsPage = null;
    if (actAsPageId > 0) {
      const [pages] = await pool.query('SELECT * FROM pages WHERE id = ? AND owner_id = ?', [actAsPageId, user.id]);
      if (pages.length) req.actAsPage = pages[0];
    }
    next();
  } catch {
    return res.status(401).json({ error: 'Invalid token' });
  }
}

function adminRequired(req, res, next) {
  if (req.user?.role !== 'admin') return res.status(403).json({ error: 'Admin access required' });
  next();
}

// ---- AUTH & PASSWORD CHANGE ----
app.post('/api/auth/register', async (req, res) => {
  try {
    const { firstName, lastName, email, password, phone } = req.body;
    if (!firstName || !lastName || !email || !password) return res.status(400).json({ error: 'Missing required fields' });
    const [existing] = await pool.query('SELECT id FROM users WHERE email = ?', [email.trim()]);
    if (existing.length) return res.status(409).json({ error: 'Email already registered' });
    const hash = await bcrypt.hash(password, 10);
    const [result] = await pool.query(
      `INSERT INTO users (first_name, last_name, email, password_hash, phone, role) VALUES (?, ?, ?, ?, ?, 'user')`,
      [firstName.trim(), lastName.trim(), email.trim(), hash, phone || null]
    );
    const [rows] = await pool.query('SELECT id, first_name, last_name, email, role FROM users WHERE id = ?', [result.insertId]);
    res.json({ token: signToken(rows[0]), user: rows[0] });
  } catch (err) {
    console.error('register error:', err);
    res.status(500).json({ error: 'Internal server error' });
  }
});

app.post('/api/auth/login', async (req, res) => {
  try {
    const { email, password } = req.body;
    const [rows] = await pool.query('SELECT * FROM users WHERE email = ?', [String(email || '').trim()]);
    if (!rows.length) return res.status(401).json({ error: 'Invalid credentials' });
    const user = rows[0];
    const ok = await bcrypt.compare(String(password || ''), user.password_hash);
    if (!ok) return res.status(401).json({ error: 'Invalid credentials' });
    if (!user.is_active && user.role !== 'admin') return res.status(403).json({ error: 'Account deactivated' });
    await pool.query('UPDATE users SET is_online = 1, last_seen_at = NOW() WHERE id = ?', [user.id]);
    res.json({ token: signToken(user), user });
  } catch (err) {
    console.error('login error:', err);
    res.status(500).json({ error: 'Internal server error' });
  }
});

app.get('/api/auth/me', authRequired, (req, res) => res.json(req.user));

app.post('/api/auth/change-password', authRequired, async (req, res) => {
  try {
    const { currentPassword, newPassword } = req.body;
    if (!currentPassword || !newPassword || String(newPassword).length < 5) {
      return res.status(400).json({ error: 'Provide currentPassword and a newPassword (min 5 chars)' });
    }
    const ok = await bcrypt.compare(String(currentPassword), req.user.password_hash);
    if (!ok) return res.status(400).json({ error: 'Current password is incorrect' });
    const hash = await bcrypt.hash(String(newPassword), 10);
    await pool.query('UPDATE users SET password_hash = ? WHERE id = ?', [hash, req.user.id]);
    res.json({ ok: true, message: 'Password updated' });
  } catch (err) {
    console.error('change-password error:', err);
    res.status(500).json({ error: 'Internal server error' });
  }
});

// ---- UPLOAD (Supports Voice Notes, Video Notes, Photos, Videos) ----
app.post('/api/upload', authRequired, upload.single('file'), (req, res) => {
  if (!req.file) return res.status(400).json({ error: 'No file uploaded' });
  const mime = req.file.mimetype || '';
  const mediaType = mime.startsWith('video/') ? 'video' : mime.startsWith('audio/') ? 'audio' : 'image';
  res.json({ url: `/uploads/${req.file.filename}`, mediaType, size: req.file.size });
});

// ---- FIX: GET /api/recommendations/pymk (500) ----
app.get('/api/recommendations/pymk', authRequired, async (req, res) => {
  try {
    const uid = req.user.id;
    const [rows] = await pool.query(
      `SELECT u.id, u.first_name, u.last_name, u.avatar_url, u.is_online, u.last_seen_at,
              CASE WHEN uc.matched_user_id IS NOT NULL THEN 1 ELSE 0 END AS from_contacts
       FROM users u
       LEFT JOIN user_contacts_sync uc ON uc.owner_id = ? AND uc.matched_user_id = u.id
       WHERE u.id <> ? AND u.role = 'user' AND u.is_active = 1
         AND u.id NOT IN (
           SELECT blocked_id FROM blocks WHERE blocker_id = ? AND block_type = 'profile'
           UNION
           SELECT blocker_id FROM blocks WHERE blocked_id = ? AND block_type = 'profile'
         )
         AND u.id NOT IN (
           SELECT CASE WHEN requester_id = ? THEN receiver_id ELSE requester_id END
           FROM friendships WHERE (requester_id = ? OR receiver_id = ?) AND status = 'accepted'
         )
       ORDER BY from_contacts DESC, u.id DESC
       LIMIT 20`,
      [uid, uid, uid, uid, uid, uid, uid]
    );
    res.json(rows);
  } catch (err) {
    console.error('pymk error:', err);
    res.status(500).json({ error: 'Internal server error' });
  }
});

// ---- PAGES (Create, Follow, Switch Profile<->Page, Posts) ----
app.get('/api/pages', authRequired, async (req, res) => {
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
    console.error('get pages error:', err);
    res.status(500).json({ error: 'Internal server error' });
  }
});

app.post('/api/pages', authRequired, async (req, res) => {
  try {
    const { name, category, about, avatarUrl, coverUrl } = req.body;
    if (!name) return res.status(400).json({ error: 'Page name is required' });
    const [result] = await pool.query(
      `INSERT INTO pages (owner_id, name, category, about, avatar_url, cover_url) VALUES (?, ?, ?, ?, ?, ?)`,
      [req.user.id, name.trim(), category || 'Community', about || null, avatarUrl || null, coverUrl || null]
    );
    await pool.query(`INSERT IGNORE INTO page_followers (page_id, user_id) VALUES (?, ?)`, [result.insertId, req.user.id]);
    const [rows] = await pool.query('SELECT * FROM pages WHERE id = ?', [result.insertId]);
    res.status(201).json(rows[0]);
  } catch (err) {
    console.error('create page error:', err);
    res.status(500).json({ error: 'Internal server error' });
  }
});

app.post('/api/pages/:pageId/follow', authRequired, async (req, res) => {
  await pool.query(`INSERT IGNORE INTO page_followers (page_id, user_id) VALUES (?, ?)`, [req.params.pageId, req.user.id]);
  res.json({ following: true });
});

app.delete('/api/pages/:pageId/follow', authRequired, async (req, res) => {
  await pool.query(`DELETE FROM page_followers WHERE page_id = ? AND user_id = ?`, [req.params.pageId, req.user.id]);
  res.json({ following: false });
});

// ---- FIX: GROUPS (Create 500 fix, Roles, Invites, Approval, Share, Remove, Report) ----
app.get('/api/groups', authRequired, async (req, res) => {
  try {
    const [rows] = await pool.query(
      `SELECT g.*,
              (SELECT COUNT(*) FROM group_members gm WHERE gm.group_id = g.id AND gm.status = 'approved') AS member_count,
              (SELECT role FROM group_members gm WHERE gm.group_id = g.id AND gm.user_id = ? LIMIT 1) AS my_role,
              (SELECT status FROM group_members gm WHERE gm.group_id = g.id AND gm.user_id = ? LIMIT 1) AS my_status
       FROM fb_groups g ORDER BY g.created_at DESC`,
      [req.user.id, req.user.id]
    );
    res.json(rows);
  } catch (err) {
    console.error('get groups error:', err);
    res.status(500).json({ error: 'Internal server error' });
  }
});

app.post('/api/groups', authRequired, async (req, res) => {
  const conn = await pool.getConnection();
  try {
    const { name, description, privacy, coverUrl } = req.body;
    if (!name || !String(name).trim()) return res.status(400).json({ error: 'Group name is required' });
    await conn.beginTransaction();
    const [result] = await conn.query(
      `INSERT INTO fb_groups (owner_id, name, description, privacy, cover_url) VALUES (?, ?, ?, ?, ?)`,
      [req.user.id, String(name).trim(), description || null, privacy === 'private' ? 'private' : 'public', coverUrl || null]
    );
    const groupId = result.insertId;
    await conn.query(
      `INSERT INTO group_members (group_id, user_id, role, status) VALUES (?, ?, 'admin', 'approved')`,
      [groupId, req.user.id]
    );
    await conn.commit();
    const [rows] = await conn.query('SELECT * FROM fb_groups WHERE id = ?', [groupId]);
    res.status(201).json(rows[0]);
  } catch (err) {
    await conn.rollback();
    console.error('create group error:', err);
    res.status(500).json({ error: 'Internal server error' });
  } finally {
    conn.release();
  }
});

// Invite user to group -> user gets 'invited' status and must accept before admin/mod approval
app.post('/api/groups/:groupId/invite', authRequired, async (req, res) => {
  try {
    const { userId } = req.body;
    const gid = Number(req.params.groupId);
    if (!userId) return res.status(400).json({ error: 'userId is required' });
    await pool.query(
      `INSERT INTO group_members (group_id, user_id, role, status, invited_by)
       VALUES (?, ?, 'member', 'invited', ?)
       ON DUPLICATE KEY UPDATE status = IF(status = 'approved', 'approved', 'invited'), invited_by = VALUES(invited_by)`,
      [gid, Number(userId), req.user.id]
    );
    await pool.query(
      `INSERT INTO notifications (recipient_id, actor_id, event_type, text) VALUES (?, ?, 'group_invite', 'invited you to join a group')`,
      [Number(userId), req.user.id]
    );
    res.json({ ok: true, status: 'invited' });
  } catch (err) {
    console.error('group invite error:', err);
    res.status(500).json({ error: 'Internal server error' });
  }
});

// Invited user accepts -> moves to 'pending_approval' for admin/mod
app.post('/api/groups/:groupId/accept-invite', authRequired, async (req, res) => {
  const gid = Number(req.params.groupId);
  await pool.query(
    `UPDATE group_members SET status = 'pending_approval' WHERE group_id = ? AND user_id = ? AND status = 'invited'`,
    [gid, req.user.id]
  );
  res.json({ ok: true, status: 'pending_approval' });
});

// Request to join group -> 'pending_approval'
app.post('/api/groups/:groupId/join', authRequired, async (req, res) => {
  const gid = Number(req.params.groupId);
  await pool.query(
    `INSERT INTO group_members (group_id, user_id, role, status) VALUES (?, ?, 'member', 'pending_approval')
     ON DUPLICATE KEY UPDATE status = IF(status = 'approved', 'approved', 'pending_approval')`,
    [gid, req.user.id]
  );
  res.json({ ok: true, status: 'pending_approval' });
});

async function getGroupRole(groupId, userId) {
  const [rows] = await pool.query(
    `SELECT role FROM group_members WHERE group_id = ? AND user_id = ? AND status = 'approved'`,
    [groupId, userId]
  );
  return rows[0]?.role || null;
}

// Admin/Moderator approve or decline member
app.patch('/api/groups/:groupId/members/:userId/decision', authRequired, async (req, res) => {
  const gid = Number(req.params.groupId);
  const targetUserId = Number(req.params.userId);
  const myRole = await getGroupRole(gid, req.user.id);
  if (!['admin', 'moderator'].includes(myRole) && req.user.role !== 'admin') {
    return res.status(403).json({ error: 'Only group admin or moderator can approve members' });
  }
  const decision = req.body.decision === 'approve' ? 'approved' : 'declined';
  await pool.query(`UPDATE group_members SET status = ? WHERE group_id = ? AND user_id = ?`, [decision, gid, targetUserId]);
  res.json({ ok: true, status: decision });
});

// Admin promotes/demotes moderator
app.patch('/api/groups/:groupId/members/:userId/role', authRequired, async (req, res) => {
  const gid = Number(req.params.groupId);
  const myRole = await getGroupRole(gid, req.user.id);
  if (myRole !== 'admin' && req.user.role !== 'admin') {
    return res.status(403).json({ error: 'Only group admin can change roles' });
  }
  const role = ['admin', 'moderator', 'member'].includes(req.body.role) ? req.body.role : 'member';
  await pool.query(`UPDATE group_members SET role = ? WHERE group_id = ? AND user_id = ?`, [role, gid, Number(req.params.userId)]);
  res.json({ ok: true, role });
});

// Admin/Moderator removes member
app.delete('/api/groups/:groupId/members/:userId', authRequired, async (req, res) => {
  const gid = Number(req.params.groupId);
  const myRole = await getGroupRole(gid, req.user.id);
  if (!['admin', 'moderator'].includes(myRole) && req.user.role !== 'admin') {
    return res.status(403).json({ error: 'Only group admin or moderator can remove members' });
  }
  await pool.query(`DELETE FROM group_members WHERE group_id = ? AND user_id = ?`, [gid, Number(req.params.userId)]);
  res.json({ ok: true });
});

// Admin/Moderator removes group post
app.delete('/api/groups/:groupId/posts/:postId', authRequired, async (req, res) => {
  const gid = Number(req.params.groupId);
  const myRole = await getGroupRole(gid, req.user.id);
  if (!['admin', 'moderator'].includes(myRole) && req.user.role !== 'admin') {
    return res.status(403).json({ error: 'Only group admin or moderator can remove group posts' });
  }
  await pool.query(`UPDATE posts SET is_removed = 1, removed_reason = 'Removed by group admin/moderator' WHERE id = ? AND group_id = ?`, [req.params.postId, gid]);
  res.json({ ok: true });
});

// ---- POSTS, TAGGING (FRIENDS) & MENTIONS (NON-FRIENDS) ----
app.post('/api/posts', authRequired, async (req, res) => {
  const conn = await pool.getConnection();
  try {
    const { content, mediaUrl, mediaType, privacy, groupId, pageId, taggedFriendIds, mentionedUserIds } = req.body;
    const effectivePageId = req.actAsPage ? req.actAsPage.id : (pageId || null);
    if (groupId) {
      const role = await getGroupRole(Number(groupId), req.user.id);
      if (!role && req.user.role !== 'admin') return res.status(403).json({ error: 'Join and be approved in the group to post' });
    }
    await conn.beginTransaction();
    const [result] = await conn.query(
      `INSERT INTO posts (author_id, page_id, group_id, content, media_url, media_type, privacy) VALUES (?, ?, ?, ?, ?, ?, ?)`,
      [req.user.id, effectivePageId, groupId || null, content || ' ', mediaUrl || null, mediaType || null, privacy || 'public']
    );
    const postId = result.insertId;

    for (const fid of Array.isArray(taggedFriendIds) ? taggedFriendIds : []) {
      const [uRows] = await conn.query('SELECT tag_review_enabled FROM users WHERE id = ?', [Number(fid)]);
      const status = uRows[0]?.tag_review_enabled ? 'pending_review' : 'approved';
      await conn.query(
        `INSERT IGNORE INTO post_tags (post_id, tagged_user_id, tag_type, status) VALUES (?, ?, 'friend_tag', ?)`,
        [postId, Number(fid), status]
      );
    }

    for (const mid of Array.isArray(mentionedUserIds) ? mentionedUserIds : []) {
      const [uRows] = await conn.query('SELECT timeline_mentions_enabled FROM users WHERE id = ?', [Number(mid)]);
      const status = uRows[0]?.timeline_mentions_enabled === 0 ? 'hidden' : 'approved';
      await conn.query(
        `INSERT IGNORE INTO post_tags (post_id, tagged_user_id, tag_type, status) VALUES (?, ?, 'mention', ?)`,
        [postId, Number(mid), status]
      );
    }

    await conn.commit();
    const [rows] = await conn.query('SELECT * FROM posts WHERE id = ?', [postId]);
    res.status(201).json(rows[0]);
  } catch (err) {
    await conn.rollback();
    console.error('create post error:', err);
    res.status(500).json({ error: 'Internal server error' });
  } finally {
    conn.release();
  }
});

// Share an existing post to a group
app.post('/api/posts/:postId/share-to-group', authRequired, async (req, res) => {
  const { groupId, caption } = req.body;
  const role = await getGroupRole(Number(groupId), req.user.id);
  if (!role && req.user.role !== 'admin') return res.status(403).json({ error: 'Not an approved group member' });
  const [origRows] = await pool.query('SELECT * FROM posts WHERE id = ? AND is_removed = 0', [req.params.postId]);
  if (!origRows.length) return res.status(404).json({ error: 'Post not found' });
  const orig = origRows[0];
  const encoded = `${caption || ''}\n<!--TWK_SHARE:${JSON.stringify({ __sharedPost: orig })}-->`;
  const [result] = await pool.query(
    `INSERT INTO posts (author_id, group_id, content, privacy) VALUES (?, ?, ?, 'public')`,
    [req.user.id, Number(groupId), encoded]
  );
  res.status(201).json({ id: result.insertId, group_id: Number(groupId) });
});

// ---- REPORTING (POSTS, GROUP POSTS, ACCOUNTS) ----
app.post('/api/reports', authRequired, async (req, res) => {
  try {
    const { targetType, targetId, groupId, reason, details } = req.body;
    if (!targetType || !targetId || !reason) return res.status(400).json({ error: 'targetType, targetId, and reason are required' });
    const [result] = await pool.query(
      `INSERT INTO reports (reporter_id, target_type, target_id, group_id, reason, details) VALUES (?, ?, ?, ?, ?, ?)`,
      [req.user.id, targetType, Number(targetId), groupId ? Number(groupId) : null, String(reason).trim(), details || null]
    );
    res.status(201).json({ id: result.insertId, status: 'open' });
  } catch (err) {
    console.error('report error:', err);
    res.status(500).json({ error: 'Internal server error' });
  }
});

// ---- 24-HOUR STORIES & OWNER-ONLY VIEWERS ----
app.get('/api/stories', authRequired, async (req, res) => {
  const [rows] = await pool.query(
    `SELECT s.*, u.first_name, u.last_name, u.avatar_url
     FROM stories s JOIN users u ON u.id = s.user_id
     WHERE s.expires_at > NOW() AND u.is_active = 1
     ORDER BY s.created_at DESC`
  );
  res.json(rows);
});

app.post('/api/stories', authRequired, async (req, res) => {
  const { mediaUrl, mediaType, caption } = req.body;
  if (!mediaUrl) return res.status(400).json({ error: 'mediaUrl required' });
  const [result] = await pool.query(
    `INSERT INTO stories (user_id, media_url, media_type, caption, expires_at)
     VALUES (?, ?, ?, ?, DATE_ADD(NOW(), INTERVAL 24 HOUR))`,
    [req.user.id, mediaUrl, mediaType || 'image', caption || null]
  );
  res.status(201).json({ id: result.insertId, expires_in_hours: 24 });
});

app.post('/api/stories/:storyId/view', authRequired, async (req, res) => {
  await pool.query(
    `INSERT IGNORE INTO story_views (story_id, viewer_id) VALUES (?, ?)`,
    [Number(req.params.storyId), req.user.id]
  );
  res.json({ ok: true });
});

app.get('/api/stories/:storyId/viewers', authRequired, async (req, res) => {
  const [stories] = await pool.query('SELECT user_id FROM stories WHERE id = ?', [Number(req.params.storyId)]);
  if (!stories.length) return res.status(404).json({ error: 'Story not found' });
  if (Number(stories[0].user_id) !== Number(req.user.id) && req.user.role !== 'admin') {
    return res.status(403).json({ error: 'Only the story author can view story viewers' });
  }
  const [viewers] = await pool.query(
    `SELECT u.id, u.first_name, u.last_name, u.avatar_url, sv.viewed_at
     FROM story_views sv JOIN users u ON u.id = sv.viewer_id
     WHERE sv.story_id = ? ORDER BY sv.viewed_at DESC`,
    [Number(req.params.storyId)]
  );
  res.json(viewers);
});

// ---- GROUP CHATS, E2E ENCRYPTION, CONVERSATION SEARCH, VOICE/VIDEO CALLS & NOTES ----
app.post('/api/chats/groups', authRequired, async (req, res) => {
  const conn = await pool.getConnection();
  try {
    const { title, memberIds, e2eEnabled } = req.body;
    await conn.beginTransaction();
    const [tRes] = await conn.query(
      `INSERT INTO chat_threads (title, is_group, created_by, e2e_enabled) VALUES (?, 1, ?, ?)`,
      [title || 'Group Chat', req.user.id, e2eEnabled === false ? 0 : 1]
    );
    const threadId = tRes.insertId;
    await conn.query(`INSERT IGNORE INTO chat_members (thread_id, user_id, role) VALUES (?, ?, 'admin')`, [threadId, req.user.id]);
    for (const mid of Array.isArray(memberIds) ? memberIds : []) {
      await conn.query(`INSERT IGNORE INTO chat_members (thread_id, user_id, role) VALUES (?, ?, 'member')`, [threadId, Number(mid)]);
    }
    await conn.commit();
    res.status(201).json({ id: threadId, title: title || 'Group Chat', is_group: 1 });
  } catch (err) {
    await conn.rollback();
    res.status(500).json({ error: 'Internal server error' });
  } finally {
    conn.release();
  }
});

app.get('/api/chats/threads/:threadId/search', authRequired, async (req, res) => {
  const q = `%${String(req.query.q || '').trim()}%`;
  const [rows] = await pool.query(
    `SELECT m.*, u.first_name, u.last_name
     FROM chat_messages m JOIN users u ON u.id = m.sender_id
     WHERE m.thread_id = ? AND (m.body LIKE ? OR m.message_type LIKE ?)
     ORDER BY m.created_at DESC LIMIT 50`,
    [Number(req.params.threadId), q, q]
  );
  res.json(rows);
});

app.post('/api/chats/threads/:threadId/messages', authRequired, async (req, res) => {
  const { body, ciphertext, iv, messageType, mediaUrl, durationSec } = req.body;
  const [result] = await pool.query(
    `INSERT INTO chat_messages (thread_id, sender_id, body, ciphertext, iv, message_type, media_url, duration_sec)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
    [
      Number(req.params.threadId),
      req.user.id,
      body || null,
      ciphertext || null,
      iv || null,
      ['text', 'image', 'voice_note', 'video_note', 'call_event'].includes(messageType) ? messageType : 'text',
      mediaUrl || null,
      durationSec ? Number(durationSec) : null,
    ]
  );
  res.status(201).json({ id: result.insertId, ok: true });
});

app.post('/api/calls', authRequired, async (req, res) => {
  const { threadId, callType, sdpOffer } = req.body;
  const [result] = await pool.query(
    `INSERT INTO call_sessions (thread_id, caller_id, call_type, status, sdp_offer) VALUES (?, ?, ?, 'ringing', ?)`,
    [Number(threadId), req.user.id, callType === 'video' ? 'video' : 'voice', sdpOffer || null]
  );
  res.status(201).json({ id: result.insertId, status: 'ringing' });
});

app.patch('/api/calls/:callId', authRequired, async (req, res) => {
  const { status, sdpAnswer } = req.body;
  await pool.query(
    `UPDATE call_sessions SET status = COALESCE(?, status), sdp_answer = COALESCE(?, sdp_answer) WHERE id = ?`,
    [status || null, sdpAnswer || null, Number(req.params.callId)]
  );
  res.json({ ok: true });
});

// ---- SEARCH (Groups, Friends/Users, Posts, Pages) ----
app.get('/api/search', authRequired, async (req, res) => {
  const q = `%${String(req.query.q || '').trim()}%`;
  const [users] = await pool.query(
    `SELECT id, first_name, last_name, email, avatar_url FROM users WHERE is_active = 1 AND (first_name LIKE ? OR last_name LIKE ? OR email LIKE ?) LIMIT 20`,
    [q, q, q]
  );
  const [pages] = await pool.query(`SELECT * FROM pages WHERE name LIKE ? OR category LIKE ? LIMIT 20`, [q, q]);
  const [groups] = await pool.query(`SELECT * FROM fb_groups WHERE name LIKE ? OR description LIKE ? LIMIT 20`, [q, q]);
  const [posts] = await pool.query(`SELECT * FROM posts WHERE is_removed = 0 AND content LIKE ? ORDER BY created_at DESC LIMIT 30`, [q]);
  res.json({ users, pages, groups, posts });
});

// ---- SITE ADMIN DASHBOARD ----
app.get('/api/admin/overview', authRequired, adminRequired, async (req, res) => {
  const [[usersCnt]] = await pool.query('SELECT COUNT(*) AS c FROM users');
  const [[postsCnt]] = await pool.query('SELECT COUNT(*) AS c FROM posts WHERE is_removed = 0');
  const [[groupsCnt]] = await pool.query('SELECT COUNT(*) AS c FROM fb_groups');
  const [[pagesCnt]] = await pool.query('SELECT COUNT(*) AS c FROM pages');
  const [[openReports]] = await pool.query(`SELECT COUNT(*) AS c FROM reports WHERE status = 'open'`);
  res.json({
    users: usersCnt.c,
    posts: postsCnt.c,
    groups: groupsCnt.c,
    pages: pagesCnt.c,
    open_reports: openReports.c,
  });
});

app.get('/api/admin/users', authRequired, adminRequired, async (req, res) => {
  const [rows] = await pool.query('SELECT id, first_name, last_name, email, role, is_active, created_at FROM users ORDER BY id DESC LIMIT 200');
  res.json(rows);
});

app.patch('/api/admin/users/:userId/status', authRequired, adminRequired, async (req, res) => {
  const active = req.body.is_active ? 1 : 0;
  await pool.query('UPDATE users SET is_active = ? WHERE id = ?', [active, Number(req.params.userId)]);
  res.json({ ok: true, is_active: active });
});

app.delete('/api/admin/posts/:postId', authRequired, adminRequired, async (req, res) => {
  await pool.query(`UPDATE posts SET is_removed = 1, removed_reason = ? WHERE id = ?`, [req.body.reason || 'Removed by admin', Number(req.params.postId)]);
  res.json({ ok: true });
});

app.get('/api/admin/reports', authRequired, adminRequired, async (req, res) => {
  const [rows] = await pool.query('SELECT * FROM reports ORDER BY created_at DESC LIMIT 200');
  res.json(rows);
});

app.patch('/api/admin/reports/:reportId', authRequired, adminRequired, async (req, res) => {
  const status = ['open', 'resolved', 'dismissed'].includes(req.body.status) ? req.body.status : 'resolved';
  await pool.query(`UPDATE reports SET status = ?, resolved_by = ? WHERE id = ?`, [status, req.user.id, Number(req.params.reportId)]);
  res.json({ ok: true, status });
});

app.get('/api/admin/config', authRequired, adminRequired, async (req, res) => {
  const [rows] = await pool.query('SELECT cfg_key, cfg_value FROM system_config');
  const map = {};
  for (const r of rows) map[r.cfg_key] = r.cfg_value;
  res.json(map);
});

app.put('/api/admin/config', authRequired, adminRequired, async (req, res) => {
  const entries = Object.entries(req.body || {});
  for (const [k, v] of entries) {
    await pool.query(
      `INSERT INTO system_config (cfg_key, cfg_value) VALUES (?, ?) ON DUPLICATE KEY UPDATE cfg_value = VALUES(cfg_value)`,
      [String(k), String(v)]
    );
  }
  res.json({ ok: true });
});

// ---- FRONTEND-COMPATIBLE FEED, FRIENDS, THREADS & NOTIFICATIONS ----
app.get('/api/posts', authRequired, async (req, res) => {
  try {
    const groupId = req.query.groupId ? Number(req.query.groupId) : null;
    const pageId = req.query.pageId ? Number(req.query.pageId) : null;
    let sql = `
      SELECT p.*, u.first_name, u.last_name, u.avatar_url AS author_avatar,
             pg.name AS page_name, pg.avatar_url AS page_avatar,
             g.name AS group_name
      FROM posts p
      JOIN users u ON u.id = p.author_id
      LEFT JOIN pages pg ON pg.id = p.page_id
      LEFT JOIN fb_groups g ON g.id = p.group_id
      WHERE p.is_removed = 0 AND u.is_active = 1
    `;
    const params = [];
    if (groupId) { sql += ' AND p.group_id = ?'; params.push(groupId); }
    if (pageId) { sql += ' AND p.page_id = ?'; params.push(pageId); }
    sql += ' ORDER BY p.created_at DESC LIMIT 100';
    const [rows] = await pool.query(sql, params);
    res.json(rows);
  } catch (err) {
    console.error('get posts error:', err);
    res.status(500).json({ error: 'Internal server error' });
  }
});

app.get('/api/friends', authRequired, async (req, res) => {
  try {
    const uid = req.user.id;
    const [rows] = await pool.query(
      `SELECT u.id, u.first_name, u.last_name, u.avatar_url, u.is_online, u.last_seen_at
       FROM friendships f
       JOIN users u ON u.id = CASE WHEN f.requester_id = ? THEN f.receiver_id ELSE f.requester_id END
       WHERE (f.requester_id = ? OR f.receiver_id = ?) AND f.status = 'accepted' AND u.is_active = 1`,
      [uid, uid, uid]
    );
    res.json(rows);
  } catch (err) {
    console.error('get friends error:', err);
    res.status(500).json({ error: 'Internal server error' });
  }
});

app.get('/api/notifications', authRequired, async (req, res) => {
  try {
    const [rows] = await pool.query(
      `SELECT n.*, u.first_name AS actor_first_name, u.last_name AS actor_last_name, u.avatar_url AS actor_avatar
       FROM notifications n
       LEFT JOIN users u ON u.id = n.actor_id
       WHERE n.recipient_id = ? ORDER BY n.created_at DESC LIMIT 50`,
      [req.user.id]
    );
    res.json(rows);
  } catch (err) {
    console.error('get notifications error:', err);
    res.status(500).json({ error: 'Internal server error' });
  }
});

app.get('/api/chats/threads', authRequired, async (req, res) => {
  try {
    const [rows] = await pool.query(
      `SELECT t.*
       FROM chat_threads t
       JOIN chat_members cm ON cm.thread_id = t.id
       WHERE cm.user_id = ?
       ORDER BY t.created_at DESC LIMIT 50`,
      [req.user.id]
    );
    res.json(rows);
  } catch (err) {
    console.error('get threads error:', err);
    res.status(500).json({ error: 'Internal server error' });
  }
});

app.get('/api/chats/threads/:threadId/messages', authRequired, async (req, res) => {
  try {
    const [rows] = await pool.query(
      `SELECT m.*, u.first_name, u.last_name, u.avatar_url
       FROM chat_messages m
       JOIN users u ON u.id = m.sender_id
       WHERE m.thread_id = ?
       ORDER BY m.created_at ASC LIMIT 200`,
      [Number(req.params.threadId)]
    );
    res.json(rows);
  } catch (err) {
    console.error('get messages error:', err);
    res.status(500).json({ error: 'Internal server error' });
  }
});

app.use((err, _req, res, _next) => {
  console.error('Unhandled server error:', err);
  res.status(err.status || 500).json({ error: err.message || 'Internal server error' });
});

// ---- HEALTH & STARTUP ----
app.get('/health', (_, res) => res.json({ ok: true }));

const server = http.createServer(app);
initSchema()
  .then(() => {
    server.listen(PORT, () => console.log(`Twikky server listening on port ${PORT}`));
  })
  .catch((err) => {
    console.error('Failed to initialize schema:', err);
    process.exit(1);
  });