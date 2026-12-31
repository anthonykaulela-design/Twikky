// Twikky Backend Server (Node.js + Express + MySQL/TiDB + JWT + Socket.IO)
require('dotenv').config();

const express = require('express');
const http = require('http');
const cors = require('cors');
const cookieParser = require('cookie-parser');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const mysql = require('mysql2/promise');
const { Server } = require('socket.io');

const app = express();
const server = http.createServer(app);

// Environment configuration
const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET || 'change-me-in-render-env';
const JWT_EXPIRES_IN = process.env.JWT_EXPIRES_IN || '7d';
const FRONTEND_ORIGIN = process.env.FRONTEND_ORIGIN || '*';

const dbConfig = {
  host: process.env.DB_HOST,
  port: Number(process.env.DB_PORT || 4000),
  user: process.env.DB_USER,
  password: process.env.DB_PASSWORD,
  database: process.env.DB_NAME,
  ssl: process.env.DB_SSL === 'false' ? undefined : { rejectUnauthorized: true },
  waitForConnections: true,
  connectionLimit: 10,
  queueLimit: 0
};

const pool = mysql.createPool(dbConfig);

// Middleware
app.use(cors({
  origin: FRONTEND_ORIGIN === '*' ? true : FRONTEND_ORIGIN.split(',').map(s => s.trim()),
  credentials: true
}));
app.use(express.json({ limit: '50mb' }));
app.use(express.urlencoded({ extended: true, limit: '50mb' }));
app.use(cookieParser());

// Socket.IO for online presence, chat, and WebRTC voice/video call signaling
const io = new Server(server, {
  cors: {
    origin: FRONTEND_ORIGIN === '*' ? true : FRONTEND_ORIGIN.split(',').map(s => s.trim()),
    credentials: true
  }
});

const onlineUsers = new Map(); // userId -> Set(socketId)

function signToken(user) {
  return jwt.sign(
    { id: user.id, email: user.email, name: user.name },
    JWT_SECRET,
    { expiresIn: JWT_EXPIRES_IN }
  );
}

function getTokenFromRequest(req) {
  if (req.cookies && req.cookies.twikky_token) return req.cookies.twikky_token;
  const auth = req.headers.authorization || '';
  if (auth.startsWith('Bearer ')) return auth.slice(7);
  return null;
}

function setAuthCookie(res, token) {
  res.cookie('twikky_token', token, {
    httpOnly: true,
    secure: process.env.NODE_ENV === 'production',
    sameSite: process.env.NODE_ENV === 'production' ? 'none' : 'lax',
    maxAge: 7 * 24 * 60 * 60 * 1000
  });
}

async function requireAuth(req, res, next) {
  try {
    const token = getTokenFromRequest(req);
    if (!token) return res.status(401).json({ error: 'Authentication required' });
    const decoded = jwt.verify(token, JWT_SECRET);
    const [rows] = await pool.query(
      'SELECT id, name, email, bio, theme, active_page_id FROM users WHERE id = ? LIMIT 1',
      [decoded.id]
    );
    if (!rows.length) return res.status(401).json({ error: 'Account not found' });
    req.user = rows[0];
    next();
  } catch (err) {
    return res.status(401).json({ error: 'Invalid or expired session' });
  }
}

// Initialize TiDB / MySQL schema (no demo accounts or seed data)
async function initDatabase() {
  const statements = [
    `CREATE TABLE IF NOT EXISTS users (
      id BIGINT AUTO_INCREMENT PRIMARY KEY,
      name VARCHAR(150) NOT NULL,
      email VARCHAR(190) NOT NULL UNIQUE,
      password_hash VARCHAR(255) NOT NULL,
      bio TEXT,
      theme VARCHAR(20) DEFAULT 'light',
      active_page_id BIGINT NULL,
      created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    )`,
    `CREATE TABLE IF NOT EXISTS pages (
      id BIGINT AUTO_INCREMENT PRIMARY KEY,
      owner_id BIGINT NOT NULL,
      name VARCHAR(150) NOT NULL,
      category VARCHAR(100),
      description TEXT,
      created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    )`,
    `CREATE TABLE IF NOT EXISTS page_followers (
      page_id BIGINT NOT NULL,
      user_id BIGINT NOT NULL,
      PRIMARY KEY (page_id, user_id)
    )`,
    `CREATE TABLE IF NOT EXISTS groups_tbl (
      id BIGINT AUTO_INCREMENT PRIMARY KEY,
      name VARCHAR(150) NOT NULL,
      description TEXT,
      created_by BIGINT NOT NULL,
      created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    )`,
    `CREATE TABLE IF NOT EXISTS group_members (
      group_id BIGINT NOT NULL,
      user_id BIGINT NOT NULL,
      role ENUM('admin','moderator','member') DEFAULT 'member',
      joined_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
      PRIMARY KEY (group_id, user_id)
    )`,
    `CREATE TABLE IF NOT EXISTS posts (
      id BIGINT AUTO_INCREMENT PRIMARY KEY,
      author_id BIGINT NOT NULL,
      page_id BIGINT NULL,
      group_id BIGINT NULL,
      shared_post_id BIGINT NULL,
      text TEXT,
      media_url LONGTEXT,
      media_type VARCHAR(30),
      feeling VARCHAR(50),
      created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    )`,
    `CREATE TABLE IF NOT EXISTS post_reactions (
      post_id BIGINT NOT NULL,
      user_id BIGINT NOT NULL,
      emoji VARCHAR(20) NOT NULL,
      created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
      PRIMARY KEY (post_id, user_id)
    )`,
    `CREATE TABLE IF NOT EXISTS comments (
      id BIGINT AUTO_INCREMENT PRIMARY KEY,
      post_id BIGINT NOT NULL,
      parent_id BIGINT NULL,
      author_id BIGINT NOT NULL,
      text TEXT NOT NULL,
      created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    )`,
    `CREATE TABLE IF NOT EXISTS comment_reactions (
      comment_id BIGINT NOT NULL,
      user_id BIGINT NOT NULL,
      emoji VARCHAR(20) NOT NULL,
      PRIMARY KEY (comment_id, user_id)
    )`,
    `CREATE TABLE IF NOT EXISTS saved_posts (
      user_id BIGINT NOT NULL,
      post_id BIGINT NOT NULL,
      PRIMARY KEY (user_id, post_id)
    )`,
    `CREATE TABLE IF NOT EXISTS stories (
      id BIGINT AUTO_INCREMENT PRIMARY KEY,
      author_id BIGINT NOT NULL,
      caption TEXT,
      media_url LONGTEXT,
      media_type VARCHAR(30),
      created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    )`,
    `CREATE TABLE IF NOT EXISTS story_views (
      story_id BIGINT NOT NULL,
      viewer_id BIGINT NOT NULL,
      viewed_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
      PRIMARY KEY (story_id, viewer_id)
    )`,
    `CREATE TABLE IF NOT EXISTS friend_requests (
      id BIGINT AUTO_INCREMENT PRIMARY KEY,
      sender_id BIGINT NOT NULL,
      receiver_id BIGINT NOT NULL,
      status ENUM('pending','accepted','declined') DEFAULT 'pending',
      created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    )`,
    `CREATE TABLE IF NOT EXISTS messages (
      id BIGINT AUTO_INCREMENT PRIMARY KEY,
      sender_id BIGINT NOT NULL,
      receiver_id BIGINT NOT NULL,
      text TEXT,
      media_url LONGTEXT,
      media_type ENUM('text','image','video','voice','video_note') DEFAULT 'text',
      reaction VARCHAR(20) NULL,
      is_read BOOLEAN DEFAULT FALSE,
      created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    )`,
    `CREATE TABLE IF NOT EXISTS marketplace_items (
      id BIGINT AUTO_INCREMENT PRIMARY KEY,
      seller_id BIGINT NOT NULL,
      title VARCHAR(180) NOT NULL,
      price VARCHAR(60) NOT NULL,
      category VARCHAR(80),
      location VARCHAR(150),
      description TEXT,
      media_url LONGTEXT,
      created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    )`,
    `CREATE TABLE IF NOT EXISTS notifications (
      id BIGINT AUTO_INCREMENT PRIMARY KEY,
      user_id BIGINT NOT NULL,
      text TEXT NOT NULL,
      is_read BOOLEAN DEFAULT FALSE,
      created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    )`
  ];

  for (const sql of statements) {
    await pool.query(sql);
  }
}

// Health check
app.get('/api/health', async (_req, res) => {
  try {
    await pool.query('SELECT 1');
    res.json({ ok: true });
  } catch (err) {
    res.status(500).json({ ok: false, error: err.message });
  }
});

// ======================== AUTH ROUTES ========================
app.post('/api/auth/register', async (req, res) => {
  try {
    const name = String(req.body.name || '').trim();
    const email = String(req.body.email || '').trim().toLowerCase();
    const password = String(req.body.password || '');
    if (!name || !email || !password) {
      return res.status(400).json({ error: 'Name, email, and password are required' });
    }
    const [existing] = await pool.query('SELECT id FROM users WHERE email = ? LIMIT 1', [email]);
    if (existing.length) {
      return res.status(409).json({ error: 'An account with this email already exists' });
    }
    const passwordHash = await bcrypt.hash(password, 10);
    const [result] = await pool.query(
      'INSERT INTO users (name, email, password_hash) VALUES (?, ?, ?)',
      [name, email, passwordHash]
    );
    const user = { id: result.insertId, name, email, bio: '', theme: 'light', active_page_id: null };
    const token = signToken(user);
    setAuthCookie(res, token);
    res.status(201).json({ user, token });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/auth/login', async (req, res) => {
  try {
    const email = String(req.body.email || '').trim().toLowerCase();
    const password = String(req.body.password || '');
    if (!email || !password) {
      return res.status(400).json({ error: 'Email and password are required' });
    }
    const [rows] = await pool.query(
      'SELECT id, name, email, password_hash, bio, theme, active_page_id FROM users WHERE email = ? LIMIT 1',
      [email]
    );
    if (!rows.length) return res.status(401).json({ error: 'Invalid credentials' });
    const match = await bcrypt.compare(password, rows[0].password_hash);
    if (!match) return res.status(401).json({ error: 'Invalid credentials' });

    const user = {
      id: rows[0].id,
      name: rows[0].name,
      email: rows[0].email,
      bio: rows[0].bio,
      theme: rows[0].theme,
      active_page_id: rows[0].active_page_id
    };
    const token = signToken(user);
    setAuthCookie(res, token);
    res.json({ user, token });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/auth/logout', (_req, res) => {
  res.clearCookie('twikky_token', {
    httpOnly: true,
    secure: process.env.NODE_ENV === 'production',
    sameSite: process.env.NODE_ENV === 'production' ? 'none' : 'lax'
  });
  res.json({ ok: true });
});

app.get('/api/auth/me', requireAuth, (req, res) => {
  res.json({ user: req.user });
});

app.patch('/api/preferences', requireAuth, async (req, res) => {
  try {
    const theme = req.body.theme === 'dark' ? 'dark' : 'light';
    await pool.query('UPDATE users SET theme = ? WHERE id = ?', [theme, req.user.id]);
    res.json({ ok: true, theme });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// Switch between personal profile and a page created by the user
app.post('/api/profile/switch', requireAuth, async (req, res) => {
  try {
    const pageId = req.body.pageId || null;
    if (pageId) {
      const [pages] = await pool.query(
        'SELECT id FROM pages WHERE id = ? AND owner_id = ? LIMIT 1',
        [pageId, req.user.id]
      );
      if (!pages.length) return res.status(403).json({ error: 'Not authorized for this page' });
    }
    await pool.query('UPDATE users SET active_page_id = ? WHERE id = ?', [pageId, req.user.id]);
    res.json({ ok: true, active_page_id: pageId });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ======================== POSTS, COMMENTS, REACTIONS, SHARING ========================
async function hydratePosts(postRows, currentUserId) {
  if (!postRows.length) return [];
  const ids = postRows.map(p => p.id);

  const [reactionRows] = await pool.query(
    'SELECT post_id, user_id, emoji FROM post_reactions WHERE post_id IN (?)',
    [ids]
  );
  const [commentRows] = await pool.query(
    `SELECT c.id, c.post_id, c.parent_id, c.author_id, c.text, c.created_at, u.name AS author
     FROM comments c
     JOIN users u ON u.id = c.author_id
     WHERE c.post_id IN (?)
     ORDER BY c.created_at ASC`,
    [ids]
  );
  const [savedRows] = await pool.query(
    'SELECT post_id FROM saved_posts WHERE user_id = ? AND post_id IN (?)',
    [currentUserId, ids]
  );

  const savedSet = new Set(savedRows.map(r => r.post_id));

  return postRows.map(p => {
    const reactions = {};
    let myReaction = null;
    for (const r of reactionRows) {
      if (r.post_id === p.id) {
        reactions[r.emoji] = (reactions[r.emoji] || 0) + 1;
        if (r.user_id === currentUserId) myReaction = r.emoji;
      }
    }
    const comments = commentRows.filter(c => c.post_id === p.id);
    return {
      ...p,
      reactions,
      myReaction,
      comments,
      saved: savedSet.has(p.id)
    };
  });
}

app.get('/api/posts', requireAuth, async (req, res) => {
  try {
    const { groupId, pageId, userId } = req.query;
    const params = [];
    let where = 'WHERE 1=1';
    if (groupId) { where += ' AND p.group_id = ?'; params.push(groupId); }
    if (pageId) { where += ' AND p.page_id = ?'; params.push(pageId); }
    if (userId) { where += ' AND p.author_id = ?'; params.push(userId); }

    const [rows] = await pool.query(
      `SELECT p.*, u.name AS author
       FROM posts p
       JOIN users u ON u.id = p.author_id
       ${where}
       ORDER BY p.created_at DESC
       LIMIT 100`,
      params
    );
    const items = await hydratePosts(rows, req.user.id);
    res.json({ items });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/posts', requireAuth, async (req, res) => {
  try {
    const { text = '', mediaUrl = '', mediaType = null, feeling = '', groupId = null, pageId = null } = req.body;
    const [result] = await pool.query(
      `INSERT INTO posts (author_id, page_id, group_id, text, media_url, media_type, feeling)
       VALUES (?, ?, ?, ?, ?, ?, ?)`,
      [req.user.id, pageId || req.user.active_page_id || null, groupId, text, mediaUrl || null, mediaType, feeling]
    );
    const [rows] = await pool.query(
      `SELECT p.*, u.name AS author FROM posts p JOIN users u ON u.id = p.author_id WHERE p.id = ?`,
      [result.insertId]
    );
    const [post] = await hydratePosts(rows, req.user.id);
    res.status(201).json(post);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/posts/:id/reactions', requireAuth, async (req, res) => {
  try {
    const postId = Number(req.params.id);
    const emoji = String(req.body.emoji || '👍');
    const [existing] = await pool.query(
      'SELECT emoji FROM post_reactions WHERE post_id = ? AND user_id = ?',
      [postId, req.user.id]
    );
    if (existing.length && existing[0].emoji === emoji && req.body.toggleSame) {
      await pool.query('DELETE FROM post_reactions WHERE post_id = ? AND user_id = ?', [postId, req.user.id]);
    } else {
      await pool.query(
        'INSERT INTO post_reactions (post_id, user_id, emoji) VALUES (?, ?, ?) ON DUPLICATE KEY UPDATE emoji = VALUES(emoji)',
        [postId, req.user.id, emoji]
      );
    }
    const [rows] = await pool.query(
      'SELECT p.*, u.name AS author FROM posts p JOIN users u ON u.id = p.author_id WHERE p.id = ?',
      [postId]
    );
    const [post] = await hydratePosts(rows, req.user.id);
    res.json(post);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/posts/:id/comments', requireAuth, async (req, res) => {
  try {
    const postId = Number(req.params.id);
    const text = String(req.body.text || '').trim();
    const parentId = req.body.parentId || null;
    if (!text) return res.status(400).json({ error: 'Comment text is required' });
    await pool.query(
      'INSERT INTO comments (post_id, parent_id, author_id, text) VALUES (?, ?, ?, ?)',
      [postId, parentId, req.user.id, text]
    );
    const [rows] = await pool.query(
      'SELECT p.*, u.name AS author FROM posts p JOIN users u ON u.id = p.author_id WHERE p.id = ?',
      [postId]
    );
    const [post] = await hydratePosts(rows, req.user.id);
    res.json(post);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/comments/:id/reactions', requireAuth, async (req, res) => {
  try {
    const commentId = Number(req.params.id);
    const emoji = String(req.body.emoji || '👍');
    await pool.query(
      'INSERT INTO comment_reactions (comment_id, user_id, emoji) VALUES (?, ?, ?) ON DUPLICATE KEY UPDATE emoji = VALUES(emoji)',
      [commentId, req.user.id, emoji]
    );
    res.json({ ok: true });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/posts/:id/share', requireAuth, async (req, res) => {
  try {
    const sharedPostId = Number(req.params.id);
    const caption = String(req.body.caption || '').trim();
    const groupId = req.body.groupId || null;
    const [result] = await pool.query(
      'INSERT INTO posts (author_id, group_id, shared_post_id, text) VALUES (?, ?, ?, ?)',
      [req.user.id, groupId, sharedPostId, caption]
    );
    const [rows] = await pool.query(
      'SELECT p.*, u.name AS author FROM posts p JOIN users u ON u.id = p.author_id WHERE p.id = ?',
      [result.insertId]
    );
    const [post] = await hydratePosts(rows, req.user.id);
    res.status(201).json(post);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/posts/:id/save', requireAuth, async (req, res) => {
  try {
    const postId = Number(req.params.id);
    const [existing] = await pool.query(
      'SELECT 1 FROM saved_posts WHERE user_id = ? AND post_id = ?',
      [req.user.id, postId]
    );
    if (existing.length) {
      await pool.query('DELETE FROM saved_posts WHERE user_id = ? AND post_id = ?', [req.user.id, postId]);
    } else {
      await pool.query('INSERT INTO saved_posts (user_id, post_id) VALUES (?, ?)', [req.user.id, postId]);
    }
    res.json({ saved: !existing.length });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ======================== STORIES & VIEWERS ========================
app.get('/api/stories', requireAuth, async (_req, res) => {
  try {
    const [rows] = await pool.query(
      `SELECT s.*, u.name AS author
       FROM stories s
       JOIN users u ON u.id = s.author_id
       ORDER BY s.created_at DESC
       LIMIT 50`
    );
    res.json({ items: rows });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/stories', requireAuth, async (req, res) => {
  try {
    const { caption = '', mediaUrl = '', mediaType = 'image' } = req.body;
    const [result] = await pool.query(
      'INSERT INTO stories (author_id, caption, media_url, media_type) VALUES (?, ?, ?, ?)',
      [req.user.id, caption, mediaUrl || null, mediaType]
    );
    res.status(201).json({ id: result.insertId, author: req.user.name, caption, mediaUrl, mediaType });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/stories/:id/view', requireAuth, async (req, res) => {
  try {
    await pool.query(
      'INSERT IGNORE INTO story_views (story_id, viewer_id) VALUES (?, ?)',
      [Number(req.params.id), req.user.id]
    );
    res.json({ ok: true });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.get('/api/stories/:id/viewers', requireAuth, async (req, res) => {
  try {
    const [rows] = await pool.query(
      `SELECT u.id, u.name, sv.viewed_at
       FROM story_views sv
       JOIN users u ON u.id = sv.viewer_id
       WHERE sv.story_id = ?
       ORDER BY sv.viewed_at DESC`,
      [Number(req.params.id)]
    );
    res.json({ viewers: rows });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ======================== GROUPS ========================
app.get('/api/groups', requireAuth, async (req, res) => {
  try {
    const [rows] = await pool.query(
      `SELECT g.*, gm.role
       FROM groups_tbl g
       JOIN group_members gm ON gm.group_id = g.id
       WHERE gm.user_id = ?
       ORDER BY g.created_at DESC`,
      [req.user.id]
    );
    res.json({ items: rows });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/groups', requireAuth, async (req, res) => {
  try {
    const { name, description = '' } = req.body;
    if (!name) return res.status(400).json({ error: 'Group name is required' });
    const [result] = await pool.query(
      'INSERT INTO groups_tbl (name, description, created_by) VALUES (?, ?, ?)',
      [name, description, req.user.id]
    );
    await pool.query(
      'INSERT INTO group_members (group_id, user_id, role) VALUES (?, ?, "admin")',
      [result.insertId, req.user.id]
    );
    res.status(201).json({ id: result.insertId, name, description, role: 'admin' });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.get('/api/groups/:id/members', requireAuth, async (req, res) => {
  try {
    const [rows] = await pool.query(
      `SELECT u.id, u.name, gm.role, gm.joined_at
       FROM group_members gm
       JOIN users u ON u.id = gm.user_id
       WHERE gm.group_id = ?
       ORDER BY FIELD(gm.role, 'admin', 'moderator', 'member'), u.name ASC`,
      [Number(req.params.id)]
    );
    res.json({ members: rows });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ======================== PAGES ========================
app.get('/api/pages', requireAuth, async (req, res) => {
  try {
    const [created] = await pool.query('SELECT * FROM pages WHERE owner_id = ?', [req.user.id]);
    const [following] = await pool.query(
      `SELECT p.* FROM pages p
       JOIN page_followers pf ON pf.page_id = p.id
       WHERE pf.user_id = ?`,
      [req.user.id]
    );
    res.json({ created, following });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/pages', requireAuth, async (req, res) => {
  try {
    const { name, category = '', description = '' } = req.body;
    if (!name) return res.status(400).json({ error: 'Page name is required' });
    const [result] = await pool.query(
      'INSERT INTO pages (owner_id, name, category, description) VALUES (?, ?, ?, ?)',
      [req.user.id, name, category, description]
    );
    res.status(201).json({ id: result.insertId, owner_id: req.user.id, name, category, description });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ======================== FRIENDS, CONTACTS, SEARCH ========================
app.get('/api/friends', requireAuth, async (req, res) => {
  try {
    const [requests] = await pool.query(
      `SELECT fr.id, u.id AS user_id, u.name
       FROM friend_requests fr
       JOIN users u ON u.id = fr.sender_id
       WHERE fr.receiver_id = ? AND fr.status = 'pending'`,
      [req.user.id]
    );
    const [suggestions] = await pool.query(
      'SELECT id, name FROM users WHERE id != ? LIMIT 30',
      [req.user.id]
    );
    res.json({ requests, suggestions });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.get('/api/contacts', requireAuth, async (req, res) => {
  try {
    const [rows] = await pool.query('SELECT id, name FROM users WHERE id != ? ORDER BY name ASC', [req.user.id]);
    const items = rows.map(u => ({
      ...u,
      online: onlineUsers.has(String(u.id))
    }));
    res.json({ items });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.get('/api/search', requireAuth, async (req, res) => {
  try {
    const q = `%${String(req.query.q || '').trim()}%`;
    const [users] = await pool.query('SELECT id, name FROM users WHERE name LIKE ? LIMIT 20', [q]);
    const [groups] = await pool.query('SELECT id, name, description FROM groups_tbl WHERE name LIKE ? LIMIT 20', [q]);
    const [pages] = await pool.query('SELECT id, name, category FROM pages WHERE name LIKE ? LIMIT 20', [q]);
    const [posts] = await pool.query(
      `SELECT p.*, u.name AS author FROM posts p JOIN users u ON u.id = p.author_id WHERE p.text LIKE ? ORDER BY p.created_at DESC LIMIT 30`,
      [q]
    );
    res.json({ users, groups, pages, posts });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ======================== MESSAGES (TEXT, IMAGE, VIDEO, VOICE & VIDEO NOTES) ========================
app.get('/api/messages/:peerId', requireAuth, async (req, res) => {
  try {
    const peerId = Number(req.params.peerId);
    const [rows] = await pool.query(
      `SELECT * FROM messages
       WHERE (sender_id = ? AND receiver_id = ?) OR (sender_id = ? AND receiver_id = ?)
       ORDER BY created_at ASC`,
      [req.user.id, peerId, peerId, req.user.id]
    );
    res.json({ messages: rows });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/messages/:peerId', requireAuth, async (req, res) => {
  try {
    const peerId = Number(req.params.peerId);
    const { text = '', mediaUrl = null, mediaType = 'text' } = req.body;
    const [result] = await pool.query(
      'INSERT INTO messages (sender_id, receiver_id, text, media_url, media_type) VALUES (?, ?, ?, ?, ?)',
      [req.user.id, peerId, text, mediaUrl, mediaType]
    );
    const msg = {
      id: result.insertId,
      sender_id: req.user.id,
      receiver_id: peerId,
      text,
      media_url: mediaUrl,
      media_type: mediaType,
      reaction: null,
      created_at: new Date().toISOString()
    };
    const peerSockets = onlineUsers.get(String(peerId));
    if (peerSockets) {
      for (const sid of peerSockets) io.to(sid).emit('message:new', msg);
    }
    res.status(201).json(msg);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/messages/:id/reaction', requireAuth, async (req, res) => {
  try {
    const emoji = String(req.body.emoji || '');
    await pool.query('UPDATE messages SET reaction = ? WHERE id = ?', [emoji || null, Number(req.params.id)]);
    res.json({ ok: true, reaction: emoji });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ======================== MARKETPLACE & NOTIFICATIONS ========================
app.get('/api/marketplace', requireAuth, async (_req, res) => {
  try {
    const [rows] = await pool.query(
      `SELECT m.*, u.name AS seller_name
       FROM marketplace_items m
       JOIN users u ON u.id = m.seller_id
       ORDER BY m.created_at DESC`
    );
    res.json({ items: rows });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/marketplace', requireAuth, async (req, res) => {
  try {
    const { title, price, category = '', location = '', description = '', mediaUrl = null } = req.body;
    const [result] = await pool.query(
      `INSERT INTO marketplace_items (seller_id, title, price, category, location, description, media_url)
       VALUES (?, ?, ?, ?, ?, ?, ?)`,
      [req.user.id, title, price, category, location, description, mediaUrl]
    );
    res.status(201).json({ id: result.insertId, seller_id: req.user.id, title, price, category, location, description, mediaUrl });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.get('/api/notifications', requireAuth, async (req, res) => {
  try {
    const [rows] = await pool.query(
      'SELECT * FROM notifications WHERE user_id = ? ORDER BY created_at DESC LIMIT 50',
      [req.user.id]
    );
    res.json({ items: rows });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/notifications/read', requireAuth, async (req, res) => {
  try {
    await pool.query('UPDATE notifications SET is_read = TRUE WHERE user_id = ?', [req.user.id]);
    res.json({ ok: true });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ======================== SOCKET.IO PRESENCE & WEBRTC SIGNALING ========================
io.on('connection', (socket) => {
  socket.on('presence:join', (userId) => {
    const key = String(userId);
    if (!onlineUsers.has(key)) onlineUsers.set(key, new Set());
    onlineUsers.get(key).add(socket.id);
    socket.userId = key;
    io.emit('presence:update', Array.from(onlineUsers.keys()));
  });

  // WebRTC Voice & Video Call Signaling
  socket.on('call:offer', ({ to, offer, callType }) => {
    const targets = onlineUsers.get(String(to));
    if (targets) {
      for (const sid of targets) {
        io.to(sid).emit('call:offer', { from: socket.userId, offer, callType });
      }
    }
  });

  socket.on('call:answer', ({ to, answer }) => {
    const targets = onlineUsers.get(String(to));
    if (targets) {
      for (const sid of targets) {
        io.to(sid).emit('call:answer', { from: socket.userId, answer });
      }
    }
  });

  socket.on('call:ice-candidate', ({ to, candidate }) => {
    const targets = onlineUsers.get(String(to));
    if (targets) {
      for (const sid of targets) {
        io.to(sid).emit('call:ice-candidate', { from: socket.userId, candidate });
      }
    }
  });

  socket.on('call:end', ({ to }) => {
    const targets = onlineUsers.get(String(to));
    if (targets) {
      for (const sid of targets) {
        io.to(sid).emit('call:end', { from: socket.userId });
      }
    }
  });

  socket.on('disconnect', () => {
    if (socket.userId && onlineUsers.has(socket.userId)) {
      const set = onlineUsers.get(socket.userId);
      set.delete(socket.id);
      if (set.size === 0) onlineUsers.delete(socket.userId);
      io.emit('presence:update', Array.from(onlineUsers.keys()));
    }
  });
});

// Start server after initializing database schema
initDatabase()
  .then(() => {
    server.listen(PORT, () => {
      console.log(`Twikky server listening on port ${PORT}`);
    });
  })
  .catch((err) => {
    console.error('Database initialization failed:', err);
    process.exit(1);
  });