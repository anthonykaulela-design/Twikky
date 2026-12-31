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
  database: process.env.DB_NAME || 'twikky_db',
  ssl: process.env.DB_SSL === 'false' ? undefined : { rejectUnauthorized: true },
  waitForConnections: true,
  connectionLimit: 10,
  queueLimit: 0
};

const pool = mysql.createPool(dbConfig);

// Middleware
app.use(cors({
  origin: FRONTEND_ORIGIN === '*' ? true : FRONTEND_ORIGIN.split(',').map((s) => s.trim()),
  credentials: true
}));
app.use(express.json({ limit: '50mb' }));
app.use(express.urlencoded({ extended: true, limit: '50mb' }));
app.use(cookieParser());

// Socket.IO for online presence, chat, and WebRTC voice/video call signaling
const io = new Server(server, {
  cors: {
    origin: FRONTEND_ORIGIN === '*' ? true : FRONTEND_ORIGIN.split(',').map((s) => s.trim()),
    credentials: true
  }
});

const onlineUsers = new Map(); // userId -> Set(socketId)

function formatFullName(user) {
  return `${user.first_name || ''} ${user.last_name || ''}`.trim() || 'Member';
}

function signToken(user) {
  return jwt.sign(
    {
      id: user.id,
      email: user.email,
      first_name: user.first_name,
      last_name: user.last_name
    },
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
      `SELECT id, first_name, last_name, email, phone, avatar_url, cover_url, bio, about,
              relationship_status, school, university, stats_visibility, contacts_consent,
              dark_mode, is_online, last_seen_at
       FROM users WHERE id = ? LIMIT 1`,
      [decoded.id]
    );
    if (!rows.length) return res.status(401).json({ error: 'Account not found' });
    req.user = rows[0];
    next();
  } catch (_err) {
    return res.status(401).json({ error: 'Invalid or expired session' });
  }
}

// Safe DB check: avoids foreign-key mismatch errors against existing twikky_db schema
async function initDatabase() {
  await pool.query('SELECT 1');
  await pool.query(`
    CREATE TABLE IF NOT EXISTS users (
      id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
      first_name VARCHAR(80) NOT NULL,
      last_name VARCHAR(80) NOT NULL,
      email VARCHAR(190) NOT NULL UNIQUE,
      phone VARCHAR(40) NULL,
      password_hash VARCHAR(255) NOT NULL,
      referral_code VARCHAR(40) NULL,
      referred_by_user_id BIGINT UNSIGNED NULL,
      avatar_url VARCHAR(500) NULL,
      cover_url VARCHAR(500) NULL,
      bio VARCHAR(500) NULL,
      about TEXT NULL,
      relationship_status VARCHAR(80) NULL,
      school VARCHAR(160) NULL,
      university VARCHAR(160) NULL,
      birth_date DATE NULL,
      stats_visibility ENUM('everyone', 'friends', 'only_me') NOT NULL DEFAULT 'everyone',
      contacts_consent TINYINT(1) NULL DEFAULT NULL,
      dark_mode TINYINT(1) NOT NULL DEFAULT 0,
      is_online TINYINT(1) NOT NULL DEFAULT 0,
      last_seen_at DATETIME NULL,
      created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
      updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
    ) ENGINE=InnoDB
  `);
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
    const firstName = String(req.body.firstName || req.body.first_name || '').trim();
    const lastName = String(req.body.lastName || req.body.last_name || '').trim();
    const email = String(req.body.email || '').trim().toLowerCase();
    const password = String(req.body.password || '');
    const phone = req.body.phone ? String(req.body.phone).trim() : null;

    if (!firstName || !lastName || !email || !password) {
      return res.status(400).json({ error: 'First name, last name, email, and password are required' });
    }
    const [existing] = await pool.query('SELECT id FROM users WHERE email = ? LIMIT 1', [email]);
    if (existing.length) {
      return res.status(409).json({ error: 'An account with this email already exists' });
    }

    const passwordHash = await bcrypt.hash(password, 10);
    const [result] = await pool.query(
      'INSERT INTO users (first_name, last_name, email, phone, password_hash, is_online, last_seen_at) VALUES (?, ?, ?, ?, ?, 1, NOW())',
      [firstName, lastName, email, phone, passwordHash]
    );

    const user = {
      id: result.insertId,
      first_name: firstName,
      last_name: lastName,
      email,
      phone,
      dark_mode: 0,
      stats_visibility: 'everyone',
      contacts_consent: null,
      is_online: 1
    };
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
      `SELECT id, first_name, last_name, email, phone, password_hash, avatar_url, cover_url,
              bio, about, relationship_status, school, university, stats_visibility,
              contacts_consent, dark_mode
       FROM users WHERE email = ? LIMIT 1`,
      [email]
    );
    if (!rows.length) return res.status(401).json({ error: 'Invalid credentials' });
    const match = await bcrypt.compare(password, rows[0].password_hash);
    if (!match) return res.status(401).json({ error: 'Invalid credentials' });

    await pool.query('UPDATE users SET is_online = 1, last_seen_at = NOW() WHERE id = ?', [rows[0].id]);

    const user = { ...rows[0], is_online: 1 };
    delete user.password_hash;

    const token = signToken(user);
    setAuthCookie(res, token);
    res.json({ ...user, user, token });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/auth/logout', requireAuth, async (req, res) => {
  try {
    await pool.query('UPDATE users SET is_online = 0, last_seen_at = NOW() WHERE id = ?', [req.user.id]);
    res.clearCookie('twikky_token', {
      httpOnly: true,
      secure: process.env.NODE_ENV === 'production',
      sameSite: process.env.NODE_ENV === 'production' ? 'none' : 'lax'
    });
    res.json({ ok: true });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.get('/api/auth/me', requireAuth, (req, res) => {
  res.json(req.user);
});

app.patch('/api/auth/profile-media', requireAuth, async (req, res) => {
  try {
    const updates = [];
    const params = [];
    if (req.body.avatarUrl !== undefined) {
      updates.push('avatar_url = ?');
      params.push(req.body.avatarUrl || null);
    }
    if (req.body.coverUrl !== undefined) {
      updates.push('cover_url = ?');
      params.push(req.body.coverUrl || null);
    }
    if (updates.length) {
      params.push(req.user.id);
      await pool.query(`UPDATE users SET ${updates.join(', ')} WHERE id = ?`, params);
    }
    const [rows] = await pool.query(
      `SELECT id, first_name, last_name, email, phone, avatar_url, cover_url, bio, about,
              relationship_status, school, university, stats_visibility, contacts_consent, dark_mode
       FROM users WHERE id = ? LIMIT 1`,
      [req.user.id]
    );
    res.json(rows[0]);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.patch('/api/users/me', requireAuth, async (req, res) => {
  try {
    const allowed = [
      'first_name',
      'last_name',
      'phone',
      'bio',
      'about',
      'relationship_status',
      'school',
      'university',
      'stats_visibility',
      'dark_mode'
    ];
    const sets = [];
    const params = [];
    for (const key of allowed) {
      if (req.body[key] !== undefined) {
        sets.push(`${key} = ?`);
        params.push(req.body[key]);
      }
    }
    if (sets.length) {
      params.push(req.user.id);
      await pool.query(`UPDATE users SET ${sets.join(', ')} WHERE id = ?`, params);
    }
    const [rows] = await pool.query(
      `SELECT id, first_name, last_name, email, phone, avatar_url, cover_url, bio, about,
              relationship_status, school, university, stats_visibility, contacts_consent, dark_mode
       FROM users WHERE id = ? LIMIT 1`,
      [req.user.id]
    );
    res.json(rows[0]);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ======================== PRESENCE & CONTACTS ========================
app.post('/api/presence/heartbeat', requireAuth, async (req, res) => {
  try {
    await pool.query('UPDATE users SET is_online = 1, last_seen_at = NOW() WHERE id = ?', [req.user.id]);
    res.json({ ok: true });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/presence/offline', requireAuth, async (req, res) => {
  try {
    await pool.query('UPDATE users SET is_online = 0, last_seen_at = NOW() WHERE id = ?', [req.user.id]);
    res.json({ ok: true });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.get('/api/presence/unread-summary', requireAuth, async (req, res) => {
  try {
    const [bySender] = await pool.query(
      'SELECT sender_id, COUNT(*) AS unread_count FROM messages WHERE receiver_id = ? AND is_read = 0 GROUP BY sender_id',
      [req.user.id]
    );
    const totalUnread = bySender.reduce((sum, r) => sum + Number(r.unread_count || 0), 0);
    res.json({ total_unread: totalUnread, by_sender: bySender });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/presence/contacts-consent', requireAuth, async (req, res) => {
  try {
    const consent = req.body.allowed ? 1 : 0;
    await pool.query('UPDATE users SET contacts_consent = ? WHERE id = ?', [consent, req.user.id]);
    res.json({ ok: true, contacts_consent: consent });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/presence/contacts-sync', requireAuth, async (req, res) => {
  try {
    const contacts = Array.isArray(req.body.contacts) ? req.body.contacts : [];
    let matched = 0;
    for (const c of contacts) {
      const email = c.email ? String(c.email).trim().toLowerCase() : null;
      const phone = c.phone ? String(c.phone).trim() : null;
      let matchedUserId = null;
      if (email || phone) {
        const [found] = await pool.query(
          'SELECT id FROM users WHERE id != ? AND ((? IS NOT NULL AND email = ?) OR (? IS NOT NULL AND phone = ?)) LIMIT 1',
          [req.user.id, email, email, phone, phone]
        );
        if (found.length) {
          matchedUserId = found[0].id;
          matched += 1;
        }
      }
      await pool.query(
        'INSERT INTO user_contacts (owner_id, contact_name, contact_email, contact_phone, matched_user_id) VALUES (?, ?, ?, ?, ?)',
        [req.user.id, c.name || null, email, phone, matchedUserId]
      );
    }
    res.json({ synced: contacts.length, matched });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ======================== POSTS, COMMENTS, REACTIONS, SHARING ========================
async function hydratePosts(postRows, currentUserId) {
  if (!postRows.length) return [];
  const ids = postRows.map((p) => p.id);

  const [reactionRows] = await pool.query(
    'SELECT post_id, user_id, reaction_type FROM post_reactions WHERE post_id IN (?)',
    [ids]
  );
  const [commentRows] = await pool.query(
    `SELECT c.id, c.post_id, c.parent_comment_id, c.author_id, c.content, c.created_at,
            u.first_name, u.last_name
     FROM post_comments c
     JOIN users u ON u.id = c.author_id
     WHERE c.post_id IN (?)
     ORDER BY c.created_at ASC`,
    [ids]
  );
  const [savedRows] = await pool.query(
    'SELECT post_id FROM saved_items WHERE user_id = ? AND post_id IN (?)',
    [currentUserId, ids]
  );
  const savedSet = new Set(savedRows.map((r) => r.post_id));

  return postRows.map((p) => {
    const reactions = {};
    let myReaction = null;
    let reactionCount = 0;
    for (const r of reactionRows) {
      if (r.post_id === p.id) {
        reactions[r.reaction_type] = (reactions[r.reaction_type] || 0) + 1;
        reactionCount += 1;
        if (r.user_id === currentUserId) myReaction = r.reaction_type;
      }
    }
    const comments = commentRows.filter((c) => c.post_id === p.id);
    return {
      ...p,
      author: formatFullName(p),
      reactions,
      reaction_count: reactionCount,
      my_reaction: myReaction,
      comments,
      comment_count: comments.length,
      saved: savedSet.has(p.id)
    };
  });
}

app.get('/api/posts/feed', requireAuth, async (req, res) => {
  try {
    const [rows] = await pool.query(
      `SELECT p.*, u.first_name, u.last_name, u.avatar_url
       FROM posts p
       JOIN users u ON u.id = p.author_id
       WHERE p.author_id NOT IN (
         SELECT blocked_id FROM user_blocks WHERE blocker_id = ? AND block_type = 'profile'
       )
       ORDER BY p.created_at DESC
       LIMIT 100`,
      [req.user.id]
    );
    const hydrated = await hydratePosts(rows, req.user.id);
    res.json(hydrated);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/posts', requireAuth, async (req, res) => {
  try {
    const {
      content = '',
      mediaUrl = null,
      mediaType = null,
      privacy = 'friends',
      groupId = null,
      pageId = null
    } = req.body;
    const [result] = await pool.query(
      'INSERT INTO posts (author_id, page_id, group_id, content, media_url, media_type, privacy) VALUES (?, ?, ?, ?, ?, ?, ?)',
      [req.user.id, pageId || null, groupId || null, content, mediaUrl, mediaType, privacy]
    );
    const [rows] = await pool.query(
      `SELECT p.*, u.first_name, u.last_name, u.avatar_url
       FROM posts p JOIN users u ON u.id = p.author_id WHERE p.id = ?`,
      [result.insertId]
    );
    const [post] = await hydratePosts(rows, req.user.id);
    res.status(201).json(post);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.patch('/api/posts/:id', requireAuth, async (req, res) => {
  try {
    const postId = Number(req.params.id);
    const [rows] = await pool.query('SELECT author_id FROM posts WHERE id = ? LIMIT 1', [postId]);
    if (!rows.length) return res.status(404).json({ error: 'Post not found' });
    if (Number(rows[0].author_id) !== Number(req.user.id)) {
      return res.status(403).json({ error: 'Not allowed to edit this post' });
    }
    await pool.query('UPDATE posts SET content = ? WHERE id = ?', [String(req.body.content || ''), postId]);
    res.json({ ok: true });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.delete('/api/posts/:id', requireAuth, async (req, res) => {
  try {
    const postId = Number(req.params.id);
    const [rows] = await pool.query('SELECT author_id FROM posts WHERE id = ? LIMIT 1', [postId]);
    if (!rows.length) return res.status(404).json({ error: 'Post not found' });
    if (Number(rows[0].author_id) !== Number(req.user.id)) {
      return res.status(403).json({ error: 'Not allowed to delete this post' });
    }
    await pool.query('DELETE FROM posts WHERE id = ?', [postId]);
    res.json({ ok: true });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/reactions/:postId', requireAuth, async (req, res) => {
  try {
    const postId = Number(req.params.postId);
    const reactionType = req.body.type;
    if (!reactionType) {
      await pool.query('DELETE FROM post_reactions WHERE post_id = ? AND user_id = ?', [postId, req.user.id]);
    } else {
      await pool.query(
        'INSERT INTO post_reactions (post_id, user_id, reaction_type) VALUES (?, ?, ?) ON DUPLICATE KEY UPDATE reaction_type = VALUES(reaction_type)',
        [postId, req.user.id, reactionType]
      );
    }
    res.json({ ok: true });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.get('/api/posts/:id/comments', requireAuth, async (req, res) => {
  try {
    const [rows] = await pool.query(
      `SELECT c.id, c.post_id, c.parent_comment_id, c.author_id, c.content, c.created_at,
              u.first_name, u.last_name
       FROM post_comments c
       JOIN users u ON u.id = c.author_id
       WHERE c.post_id = ?
       ORDER BY c.created_at ASC`,
      [Number(req.params.id)]
    );
    res.json(rows);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/posts/:id/comments', requireAuth, async (req, res) => {
  try {
    const postId = Number(req.params.id);
    const content = String(req.body.content || '').trim();
    const parentCommentId = req.body.parentCommentId || null;
    if (!content) return res.status(400).json({ error: 'Comment content is required' });
    const [result] = await pool.query(
      'INSERT INTO post_comments (post_id, author_id, parent_comment_id, content) VALUES (?, ?, ?, ?)',
      [postId, req.user.id, parentCommentId, content]
    );
    res.status(201).json({ id: result.insertId, post_id: postId, author_id: req.user.id, content });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/posts/:id/share', requireAuth, async (req, res) => {
  try {
    const sharedPostId = Number(req.params.id);
    const content = String(req.body.caption || '').trim();
    const groupId = req.body.groupId || null;
    const [result] = await pool.query(
      'INSERT INTO posts (author_id, group_id, shared_post_id, content, privacy) VALUES (?, ?, ?, ?, ?)',
      [req.user.id, groupId, sharedPostId, content, 'public']
    );
    res.status(201).json({ id: result.insertId, shared_post_id: sharedPostId });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ======================== STORIES ========================
app.get('/api/stories', requireAuth, async (req, res) => {
  try {
    const [rows] = await pool.query(
      `SELECT s.*, u.first_name, u.last_name, u.avatar_url
       FROM stories s
       JOIN users u ON u.id = s.user_id
       WHERE s.expires_at > NOW()
         AND s.user_id NOT IN (
           SELECT blocked_id FROM user_blocks WHERE blocker_id = ? AND block_type = 'profile'
         )
       ORDER BY s.created_at DESC
       LIMIT 50`,
      [req.user.id]
    );
    res.json(rows);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/stories', requireAuth, async (req, res) => {
  try {
    const { caption = '', mediaUrl = '', mediaType = 'image' } = req.body;
    const [result] = await pool.query(
      'INSERT INTO stories (user_id, media_url, media_type, caption, expires_at) VALUES (?, ?, ?, ?, DATE_ADD(NOW(), INTERVAL 24 HOUR))',
      [req.user.id, mediaUrl, mediaType, caption]
    );
    res.status(201).json({ id: result.insertId });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ======================== GROUPS ========================
app.get('/api/groups', requireAuth, async (req, res) => {
  try {
    const [rows] = await pool.query(
      `SELECT g.*,
              CASE WHEN gm.user_id IS NULL THEN 0 ELSE 1 END AS is_member,
              gm.role
       FROM groups_tbl g
       LEFT JOIN group_members gm ON gm.group_id = g.id AND gm.user_id = ?
       ORDER BY g.created_at DESC`,
      [req.user.id]
    );
    res.json(rows);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/groups', requireAuth, async (req, res) => {
  try {
    const name = String(req.body.name || '').trim();
    const privacy = req.body.privacy === 'private' ? 'private' : 'public';
    const description = String(req.body.description || '').trim();
    if (!name) return res.status(400).json({ error: 'Group name is required' });
    const [result] = await pool.query(
      'INSERT INTO groups_tbl (owner_id, name, privacy, description) VALUES (?, ?, ?, ?)',
      [req.user.id, name, privacy, description]
    );
    await pool.query(
      "INSERT INTO group_members (group_id, user_id, role) VALUES (?, ?, 'admin')",
      [result.insertId, req.user.id]
    );
    res.status(201).json({ id: result.insertId, name, privacy, description, is_member: 1 });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/groups/:id/join', requireAuth, async (req, res) => {
  try {
    const groupId = Number(req.params.id);
    await pool.query(
      "INSERT IGNORE INTO group_members (group_id, user_id, role) VALUES (?, ?, 'member')",
      [groupId, req.user.id]
    );
    await pool.query(
      'UPDATE groups_tbl SET member_count = (SELECT COUNT(*) FROM group_members WHERE group_id = ?) WHERE id = ?',
      [groupId, groupId]
    );
    res.json({ ok: true });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ======================== USERS, FRIENDS, FOLLOWS, BLOCKS ========================
app.get('/api/users/:id', requireAuth, async (req, res) => {
  try {
    const targetId = Number(req.params.id);
    const [rows] = await pool.query(
      `SELECT id, first_name, last_name, email, phone, avatar_url, cover_url, bio, about,
              relationship_status, school, university, stats_visibility, is_online, last_seen_at
       FROM users WHERE id = ? LIMIT 1`,
      [targetId]
    );
    if (!rows.length) return res.status(404).json({ error: 'User not found' });

    const [friendRows] = await pool.query(
      'SELECT 1 FROM friendships WHERE user_id = ? AND friend_id = ? LIMIT 1',
      [req.user.id, targetId]
    );
    const [followRows] = await pool.query(
      'SELECT 1 FROM follows WHERE follower_id = ? AND following_id = ? LIMIT 1',
      [req.user.id, targetId]
    );
    const [blockRows] = await pool.query(
      'SELECT block_type FROM user_blocks WHERE blocker_id = ? AND blocked_id = ?',
      [req.user.id, targetId]
    );
    const [friendsCountRow] = await pool.query(
      'SELECT COUNT(*) AS cnt FROM friendships WHERE user_id = ?',
      [targetId]
    );
    const [followersCountRow] = await pool.query(
      'SELECT COUNT(*) AS cnt FROM follows WHERE following_id = ?',
      [targetId]
    );
    const [postRows] = await pool.query(
      `SELECT p.*, u.first_name, u.last_name, u.avatar_url
       FROM posts p JOIN users u ON u.id = p.author_id
       WHERE p.author_id = ? ORDER BY p.created_at DESC LIMIT 50`,
      [targetId]
    );

    const user = rows[0];
    const isFriend = friendRows.length > 0;
    const canSeeStats =
      user.stats_visibility === 'everyone' ||
      targetId === req.user.id ||
      (user.stats_visibility === 'friends' && isFriend);

    res.json({
      user,
      relationship: { is_friend: isFriend, is_following: followRows.length > 0 },
      block_state: {
        aBlockedProfile: blockRows.some((b) => b.block_type === 'profile'),
        aBlockedBMessages: blockRows.some((b) => b.block_type === 'messages')
      },
      stats: {
        can_see_stats: canSeeStats,
        friends_count: canSeeStats ? Number(friendsCountRow[0].cnt || 0) : null,
        followers_count: canSeeStats ? Number(followersCountRow[0].cnt || 0) : null
      },
      posts: await hydratePosts(postRows, req.user.id)
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.get('/api/friends', requireAuth, async (req, res) => {
  try {
    const [rows] = await pool.query(
      `SELECT u.id, u.first_name, u.last_name, u.avatar_url, u.is_online, u.last_seen_at
       FROM friendships f
       JOIN users u ON u.id = f.friend_id
       WHERE f.user_id = ?
       ORDER BY u.first_name ASC, u.last_name ASC`,
      [req.user.id]
    );
    res.json(rows);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.get('/api/friends/requests', requireAuth, async (req, res) => {
  try {
    const [rows] = await pool.query(
      `SELECT fr.id AS request_id, u.id, u.first_name, u.last_name, u.avatar_url
       FROM friend_requests fr
       JOIN users u ON u.id = fr.requester_id
       WHERE fr.receiver_id = ? AND fr.status = 'pending'`,
      [req.user.id]
    );
    res.json(rows);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.get('/api/friends/suggestions', requireAuth, async (req, res) => {
  try {
    const [rows] = await pool.query(
      `SELECT u.id, u.first_name, u.last_name, u.avatar_url,
              CASE WHEN uc.matched_user_id IS NULL THEN 0 ELSE 1 END AS from_contacts
       FROM users u
       LEFT JOIN user_contacts uc ON uc.owner_id = ? AND uc.matched_user_id = u.id
       WHERE u.id != ?
         AND u.id NOT IN (SELECT friend_id FROM friendships WHERE user_id = ?)
         AND u.id NOT IN (SELECT blocked_id FROM user_blocks WHERE blocker_id = ? AND block_type = 'profile')
       ORDER BY from_contacts DESC, u.id DESC
       LIMIT 24`,
      [req.user.id, req.user.id, req.user.id, req.user.id]
    );
    res.json(rows);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.get('/api/recommendations/pymk', requireAuth, async (req, res) => {
  const [rows] = await pool.query(
    `SELECT u.id, u.first_name, u.last_name, u.avatar_url,
            CASE WHEN uc.matched_user_id IS NULL THEN 0 ELSE 1 END AS from_contacts
     FROM users u
     LEFT JOIN user_contacts uc ON uc.owner_id = ? AND uc.matched_user_id = u.id
     WHERE u.id != ?
       AND u.id NOT IN (SELECT friend_id FROM friendships WHERE user_id = ?)
       AND u.id NOT IN (SELECT blocked_id FROM user_blocks WHERE blocker_id = ? AND block_type = 'profile')
     ORDER BY from_contacts DESC, u.id DESC
     LIMIT 24`,
    [req.user.id, req.user.id, req.user.id, req.user.id]
  );
  res.json(rows);
});

app.get('/api/recommendations/feed', requireAuth, async (req, res) => {
  try {
    const [rows] = await pool.query(
      `SELECT p.*, u.first_name, u.last_name, u.avatar_url,
              eu.first_name AS endorsed_by_first_name, eu.last_name AS endorsed_by_last_name,
              pr.reaction_type AS endorsed_reaction
       FROM post_reactions pr
       JOIN posts p ON p.id = pr.post_id
       JOIN users u ON u.id = p.author_id
       JOIN users eu ON eu.id = pr.user_id
       WHERE pr.user_id IN (SELECT friend_id FROM friendships WHERE user_id = ?)
         AND p.author_id != ?
       ORDER BY pr.created_at DESC
       LIMIT 15`,
      [req.user.id, req.user.id]
    );
    const shortVids = rows.filter((r) => r.media_type === 'video');
    res.json({ posts: rows, short_vids: shortVids });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/friends/request', requireAuth, async (req, res) => {
  try {
    const receiverId = Number(req.body.receiverId);
    if (!receiverId || receiverId === Number(req.user.id)) {
      return res.status(400).json({ error: 'Invalid receiver' });
    }
    await pool.query(
      "INSERT INTO friend_requests (requester_id, receiver_id, status) VALUES (?, ?, 'pending') ON DUPLICATE KEY UPDATE status = 'pending'",
      [req.user.id, receiverId]
    );
    res.status(201).json({ ok: true });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.patch('/api/friends/requests/:id', requireAuth, async (req, res) => {
  try {
    const requestId = Number(req.params.id);
    const action = req.body.action === 'accept' ? 'accepted' : 'declined';
    const [rows] = await pool.query(
      'SELECT requester_id, receiver_id FROM friend_requests WHERE id = ? AND receiver_id = ? LIMIT 1',
      [requestId, req.user.id]
    );
    if (!rows.length) return res.status(404).json({ error: 'Request not found' });
    await pool.query('UPDATE friend_requests SET status = ? WHERE id = ?', [action, requestId]);
    if (action === 'accepted') {
      const a = rows[0].requester_id;
      const b = rows[0].receiver_id;
      await pool.query('INSERT IGNORE INTO friendships (user_id, friend_id) VALUES (?, ?), (?, ?)', [a, b, b, a]);
    }
    res.json({ ok: true, status: action });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/follows/:userId', requireAuth, async (req, res) => {
  await pool.query(
    'INSERT IGNORE INTO follows (follower_id, following_id) VALUES (?, ?)',
    [req.user.id, Number(req.params.userId)]
  );
  res.json({ ok: true });
});

app.delete('/api/follows/:userId', requireAuth, async (req, res) => {
  await pool.query(
    'DELETE FROM follows WHERE follower_id = ? AND following_id = ?',
    [req.user.id, Number(req.params.userId)]
  );
  res.json({ ok: true });
});

app.get('/api/blocks', requireAuth, async (req, res) => {
  const [rows] = await pool.query(
    `SELECT ub.blocked_id, ub.block_type, u.first_name, u.last_name
     FROM user_blocks ub JOIN users u ON u.id = ub.blocked_id
     WHERE ub.blocker_id = ?`,
    [req.user.id]
  );
  res.json(rows);
});

app.post('/api/blocks', requireAuth, async (req, res) => {
  const blockedId = Number(req.body.userId);
  const blockType = req.body.blockType === 'messages' ? 'messages' : 'profile';
  await pool.query(
    'INSERT IGNORE INTO user_blocks (blocker_id, blocked_id, block_type) VALUES (?, ?, ?)',
    [req.user.id, blockedId, blockType]
  );
  if (blockType === 'profile') {
    await pool.query(
      'DELETE FROM friendships WHERE (user_id = ? AND friend_id = ?) OR (user_id = ? AND friend_id = ?)',
      [req.user.id, blockedId, blockedId, req.user.id]
    );
  }
  res.json({ ok: true });
});

app.delete('/api/blocks/:userId', requireAuth, async (req, res) => {
  const blockedId = Number(req.params.userId);
  const blockType = req.query.type === 'messages' ? 'messages' : 'profile';
  await pool.query(
    'DELETE FROM user_blocks WHERE blocker_id = ? AND blocked_id = ? AND block_type = ?',
    [req.user.id, blockedId, blockType]
  );
  res.json({ ok: true });
});

// ======================== SEARCH ========================
app.get('/api/search', requireAuth, async (req, res) => {
  try {
    const q = `%${String(req.query.q || '').trim()}%`;
    const [users] = await pool.query(
      `SELECT id, first_name, last_name, email, avatar_url
       FROM users
       WHERE CONCAT(first_name, ' ', last_name) LIKE ? OR email LIKE ?
       LIMIT 20`,
      [q, q]
    );
    const [groups] = await pool.query(
      `SELECT g.id, g.name, g.description,
              CASE WHEN gm.user_id IS NULL THEN 0 ELSE 1 END AS is_member
       FROM groups_tbl g
       LEFT JOIN group_members gm ON gm.group_id = g.id AND gm.user_id = ?
       WHERE g.name LIKE ? LIMIT 20`,
      [req.user.id, q]
    );
    const [postRows] = await pool.query(
      `SELECT p.*, u.first_name, u.last_name, u.avatar_url
       FROM posts p JOIN users u ON u.id = p.author_id
       WHERE p.content LIKE ? ORDER BY p.created_at DESC LIMIT 30`,
      [q]
    );
    res.json({
      users,
      groups,
      posts: await hydratePosts(postRows, req.user.id)
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ======================== MESSAGES ========================
app.get('/api/messages/:peerId', requireAuth, async (req, res) => {
  try {
    const peerId = Number(req.params.peerId);
    const [rows] = await pool.query(
      `SELECT * FROM messages
       WHERE (sender_id = ? AND receiver_id = ?) OR (sender_id = ? AND receiver_id = ?)
       ORDER BY created_at ASC`,
      [req.user.id, peerId, peerId, req.user.id]
    );
    await pool.query(
      'UPDATE messages SET is_read = 1, read_at = NOW() WHERE sender_id = ? AND receiver_id = ? AND is_read = 0',
      [peerId, req.user.id]
    );
    res.json(rows);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/messages/:peerId', requireAuth, async (req, res) => {
  try {
    const peerId = Number(req.params.peerId);
    const [blocked] = await pool.query(
      "SELECT 1 FROM user_blocks WHERE blocker_id = ? AND blocked_id = ? AND block_type IN ('messages','profile') LIMIT 1",
      [peerId, req.user.id]
    );
    if (blocked.length) {
      return res.status(403).json({ error: 'You cannot message this user' });
    }
    const { body = '', mediaUrl = null, messageType = 'text', durationSec = null } = req.body;
    const [result] = await pool.query(
      'INSERT INTO messages (sender_id, receiver_id, message_type, body, media_url, duration_sec) VALUES (?, ?, ?, ?, ?, ?)',
      [req.user.id, peerId, messageType, body, mediaUrl, durationSec]
    );
    const msg = {
      id: result.insertId,
      sender_id: req.user.id,
      receiver_id: peerId,
      message_type: messageType,
      body,
      media_url: mediaUrl,
      duration_sec: durationSec,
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

// ======================== SOCKET.IO PRESENCE & WEBRTC SIGNALING ========================
io.on('connection', (socket) => {
  socket.on('presence:join', (userId) => {
    const key = String(userId);
    if (!onlineUsers.has(key)) onlineUsers.set(key, new Set());
    onlineUsers.get(key).add(socket.id);
    socket.userId = key;
    io.emit('presence:update', Array.from(onlineUsers.keys()));
  });

  socket.on('call:offer', ({ to, offer, callType }) => {
    const targets = onlineUsers.get(String(to));
    if (targets) {
      for (const sid of targets) io.to(sid).emit('call:offer', { from: socket.userId, offer, callType });
    }
  });

  socket.on('call:answer', ({ to, answer }) => {
    const targets = onlineUsers.get(String(to));
    if (targets) {
      for (const sid of targets) io.to(sid).emit('call:answer', { from: socket.userId, answer });
    }
  });

  socket.on('call:ice-candidate', ({ to, candidate }) => {
    const targets = onlineUsers.get(String(to));
    if (targets) {
      for (const sid of targets) io.to(sid).emit('call:ice-candidate', { from: socket.userId, candidate });
    }
  });

  socket.on('call:end', ({ to }) => {
    const targets = onlineUsers.get(String(to));
    if (targets) {
      for (const sid of targets) io.to(sid).emit('call:end', { from: socket.userId });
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

// Start server after checking database connectivity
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