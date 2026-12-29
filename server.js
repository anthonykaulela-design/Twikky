require('dotenv').config();
const express = require('express');
const cors = require('cors');
const helmet = require('helmet');
const multer = require('multer');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const mysql = require('mysql2/promise');
const path = require('path');
const fs = require('fs');

const app = express();
const PORT = process.env.PORT || 10000;
const JWT_SECRET = process.env.JWT_SECRET || 'change-me-in-render-env';

const uploadDir = path.join(__dirname, 'uploads');
fs.mkdirSync(uploadDir, { recursive: true });

app.use(helmet({ crossOriginResourcePolicy: { policy: 'cross-origin' } }));
app.use(cors({ origin: true, credentials: true }));
app.use(express.json({ limit: '15mb' }));
app.use('/uploads', express.static(uploadDir));

const pool = mysql.createPool({
  host: process.env.DB_HOST,
  port: Number(process.env.DB_PORT || 4000),
  user: process.env.DB_USER,
  password: process.env.DB_PASSWORD,
  database: process.env.DB_NAME || 'twikky',
  waitForConnections: true,
  connectionLimit: 10,
  ssl: process.env.DB_SSL === 'false' ? undefined : { minVersion: 'TLSv1.2' }
});

const storage = multer.diskStorage({
  destination: (_, __, cb) => cb(null, uploadDir),
  filename: (_, file, cb) => {
    const ext = path.extname(file.originalname || '').toLowerCase() || '.bin';
    cb(null, `${Date.now()}-${Math.random().toString(36).slice(2, 8)}${ext}`);
  }
});
const upload = multer({ storage, limits: { fileSize: 50 * 1024 * 1024 } });

/* -------------------- AUTH HELPERS -------------------- */
function authRequired(req, res, next) {
  const hdr = req.headers.authorization || '';
  const token = hdr.startsWith('Bearer ') ? hdr.slice(7) : null;
  if (!token) return res.status(401).json({ error: 'Unauthorized' });
  try {
    req.user = jwt.verify(token, JWT_SECRET);
    next();
  } catch {
    return res.status(401).json({ error: 'Invalid or expired token' });
  }
}

async function requireAdmin(req, res, next) {
  const [rows] = await pool.query('SELECT is_admin FROM users WHERE id = ?', [req.user.id]);
  if (!rows[0]?.is_admin) return res.status(403).json({ error: 'Admin access required' });
  next();
}

async function getFriendIds(userId) {
  const [rows] = await pool.query(
    `SELECT CASE WHEN requester_id = ? THEN receiver_id ELSE requester_id END AS friend_id
     FROM friendships
     WHERE status = 'accepted' AND (requester_id = ? OR receiver_id = ?)`,
    [userId, userId, userId]
  );
  return rows.map((r) => Number(r.friend_id));
}

async function getProfileBlockedIds(userId) {
  const [rows] = await pool.query(
    `SELECT blocker_id, blocked_id FROM blocks
     WHERE block_type = 'profile' AND (blocker_id = ? OR blocked_id = ?)`,
    [userId, userId]
  );
  const set = new Set();
  for (const r of rows) {
    if (Number(r.blocker_id) !== userId) set.add(Number(r.blocker_id));
    if (Number(r.blocked_id) !== userId) set.add(Number(r.blocked_id));
  }
  return Array.from(set);
}

async function getGroupRole(groupId, userId) {
  const [rows] = await pool.query(
    'SELECT role FROM group_members WHERE group_id = ? AND user_id = ?',
    [groupId, userId]
  );
  return rows[0]?.role || null;
}

/* -------------------- HEALTH -------------------- */
app.get('/api/health', (_, res) => res.json({ ok: true }));

/* -------------------- AUTH -------------------- */
app.post('/api/auth/register', async (req, res) => {
  try {
    const { firstName, lastName, email, password } = req.body;
    if (!firstName || !lastName || !email || !password || String(password).length < 8) {
      return res.status(400).json({ error: 'All fields are required (password min 8 chars).' });
    }
    const [existing] = await pool.query('SELECT id FROM users WHERE email = ?', [email.toLowerCase()]);
    if (existing.length) return res.status(409).json({ error: 'Email already registered.' });

    const hash = await bcrypt.hash(password, 10);
    const [result] = await pool.query(
      `INSERT INTO users (first_name, last_name, email, password_hash, is_online, last_seen_at)
       VALUES (?, ?, ?, ?, 1, NOW())`,
      [firstName, lastName, email.toLowerCase(), hash]
    );
    const token = jwt.sign({ id: result.insertId, email: email.toLowerCase() }, JWT_SECRET, { expiresIn: '30d' });
    res.json({ token });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/auth/login', async (req, res) => {
  try {
    const { email, password } = req.body;
    const [rows] = await pool.query('SELECT * FROM users WHERE email = ?', [String(email || '').toLowerCase()]);
    const user = rows[0];
    if (!user || user.is_deactivated) return res.status(401).json({ error: 'Invalid credentials.' });

    const ok = await bcrypt.compare(password || '', user.password_hash);
    if (!ok) return res.status(401).json({ error: 'Invalid credentials.' });

    await pool.query('UPDATE users SET is_online = 1, last_seen_at = NOW() WHERE id = ?', [user.id]);
    const token = jwt.sign(
      { id: user.id, email: user.email, isAdmin: !!user.is_admin },
      JWT_SECRET,
      { expiresIn: '30d' }
    );
    res.json({ token });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.get('/api/auth/me', authRequired, async (req, res) => {
  const [rows] = await pool.query(
    `SELECT id, first_name, last_name, email, phone, avatar_url, cover_url, bio, about,
            school, university, relationship_status, stats_visibility, contacts_consent,
            is_online, last_seen_at, is_admin, allow_mentions, hide_tagged_posts
     FROM users WHERE id = ?`,
    [req.user.id]
  );
  if (!rows[0]) return res.status(404).json({ error: 'User not found' });
  res.json(rows[0]);
});

app.post('/api/auth/change-password', authRequired, async (req, res) => {
  try {
    const { currentPassword, newPassword } = req.body;
    if (!newPassword || String(newPassword).length < 8) {
      return res.status(400).json({ error: 'New password must be at least 8 characters' });
    }
    const [rows] = await pool.query('SELECT password_hash FROM users WHERE id = ?', [req.user.id]);
    if (!rows[0]) return res.status(404).json({ error: 'User not found' });
    const ok = await bcrypt.compare(currentPassword || '', rows[0].password_hash);
    if (!ok) return res.status(401).json({ error: 'Current password is incorrect' });
    const hash = await bcrypt.hash(newPassword, 10);
    await pool.query('UPDATE users SET password_hash = ? WHERE id = ?', [hash, req.user.id]);
    res.json({ ok: true });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.patch('/api/auth/profile-media', authRequired, async (req, res) => {
  const { avatarUrl, coverUrl } = req.body;
  if (avatarUrl) await pool.query('UPDATE users SET avatar_url = ? WHERE id = ?', [avatarUrl, req.user.id]);
  if (coverUrl) await pool.query('UPDATE users SET cover_url = ? WHERE id = ?', [coverUrl, req.user.id]);
  const [rows] = await pool.query(
    `SELECT id, first_name, last_name, email, phone, avatar_url, cover_url, bio, about,
            school, university, relationship_status, stats_visibility, contacts_consent,
            is_online, last_seen_at, is_admin FROM users WHERE id = ?`,
    [req.user.id]
  );
  res.json(rows[0]);
});

/* -------------------- UPLOAD -------------------- */
app.post('/api/upload', authRequired, upload.single('file'), (req, res) => {
  if (!req.file) return res.status(400).json({ error: 'No file uploaded' });
  const isVideo = /^video\//.test(req.file.mimetype);
  const isAudio = /^audio\//.test(req.file.mimetype);
  let mediaType = 'image';
  if (isVideo) mediaType = 'video';
  if (isAudio) mediaType = 'audio'; // voice notes
  res.json({ url: `/uploads/${req.file.filename}`, mediaType });
});

/* -------------------- USERS -------------------- */
app.patch('/api/users/me', authRequired, async (req, res) => {
  const allowed = [
    'first_name', 'last_name', 'phone', 'relationship_status', 'school', 'university',
    'bio', 'about', 'stats_visibility', 'allow_mentions', 'hide_tagged_posts'
  ];
  const sets = [];
  const vals = [];
  for (const k of allowed) {
    if (req.body[k] !== undefined) {
      sets.push(`${k} = ?`);
      vals.push(req.body[k]);
    }
  }
  if (sets.length) {
    vals.push(req.user.id);
    await pool.query(`UPDATE users SET ${sets.join(', ')} WHERE id = ?`, vals);
  }
  const [rows] = await pool.query(
    `SELECT id, first_name, last_name, email, phone, avatar_url, cover_url, bio, about,
            school, university, relationship_status, stats_visibility, contacts_consent,
            is_online, last_seen_at, allow_mentions, hide_tagged_posts
     FROM users WHERE id = ?`,
    [req.user.id]
  );
  res.json(rows[0]);
});

app.get('/api/users/:id', authRequired, async (req, res) => {
  const targetId = Number(req.params.id);
  const blocked = await getProfileBlockedIds(req.user.id);
  if (blocked.includes(targetId)) return res.status(403).json({ error: 'Profile unavailable.' });

  const [rows] = await pool.query(
    `SELECT id, first_name, last_name, email, avatar_url, cover_url, bio, about,
            school, university, relationship_status, stats_visibility, is_online, last_seen_at
     FROM users WHERE id = ? AND is_deactivated = 0`,
    [targetId]
  );
  const user = rows[0];
  if (!user) return res.status(404).json({ error: 'User not found' });

  const friendIds = await getFriendIds(req.user.id);
  const isFriend = friendIds.includes(targetId);
  const [followRows] = await pool.query(
    'SELECT id FROM follows WHERE follower_id = ? AND following_id = ?',
    [req.user.id, targetId]
  );
  const [msgBlockRows] = await pool.query(
    'SELECT id FROM blocks WHERE blocker_id = ? AND blocked_id = ? AND block_type = "messages"',
    [req.user.id, targetId]
  );
  const targetFriends = await getFriendIds(targetId);
  const [followerCnt] = await pool.query(
    'SELECT COUNT(*) AS cnt FROM follows WHERE following_id = ?',
    [targetId]
  );

  const canSeeStats =
    user.stats_visibility === 'everyone' ||
    (user.stats_visibility === 'friends' && isFriend) ||
    targetId === req.user.id;

  const [posts] = await pool.query(
    `SELECT p.*, u.first_name, u.last_name, u.avatar_url,
            (SELECT COUNT(*) FROM post_reactions r WHERE r.post_id = p.id) AS reaction_count,
            (SELECT COUNT(*) FROM post_comments c WHERE c.post_id = p.id) AS comment_count,
            (SELECT r.reaction_type FROM post_reactions r WHERE r.post_id = p.id AND r.user_id = ? LIMIT 1) AS my_reaction
     FROM posts p JOIN users u ON u.id = p.author_id
     WHERE p.author_id = ? AND p.is_removed = 0
       AND (p.privacy = 'public' OR (p.privacy = 'friends' AND ?) OR p.author_id = ?)
     ORDER BY p.created_at DESC`,
    [req.user.id, targetId, isFriend ? 1 : 0, req.user.id]
  );

  res.json({
    user,
    relationship: { is_friend: isFriend, is_following: followRows.length > 0 },
    stats: {
      can_see_stats: canSeeStats,
      friends_count: canSeeStats ? targetFriends.length : null,
      followers_count: canSeeStats ? Number(followerCnt[0].cnt) : null
    },
    block_state: { aBlockedBMessages: msgBlockRows.length > 0 },
    posts
  });
});

/* -------------------- PRESENCE & CONTACTS -------------------- */
app.post('/api/presence/heartbeat', authRequired, async (req, res) => {
  await pool.query('UPDATE users SET is_online = 1, last_seen_at = NOW() WHERE id = ?', [req.user.id]);
  res.json({ ok: true });
});

app.post('/api/presence/offline', authRequired, async (req, res) => {
  await pool.query('UPDATE users SET is_online = 0, last_seen_at = NOW() WHERE id = ?', [req.user.id]);
  res.json({ ok: true });
});

app.get('/api/presence/unread-summary', authRequired, async (req, res) => {
  const [totalRows] = await pool.query(
    'SELECT COUNT(*) AS total_unread FROM messages WHERE receiver_id = ? AND is_read = 0',
    [req.user.id]
  );
  const [bySender] = await pool.query(
    'SELECT sender_id, COUNT(*) AS unread_count FROM messages WHERE receiver_id = ? AND is_read = 0 GROUP BY sender_id',
    [req.user.id]
  );
  res.json({ total_unread: Number(totalRows[0].total_unread || 0), by_sender: bySender });
});

app.post('/api/presence/contacts-consent', authRequired, async (req, res) => {
  await pool.query('UPDATE users SET contacts_consent = ? WHERE id = ?', [req.body.allowed ? 1 : 0, req.user.id]);
  res.json({ ok: true });
});

app.post('/api/presence/contacts-sync', authRequired, async (req, res) => {
  const contacts = Array.isArray(req.body.contacts) ? req.body.contacts : [];
  for (const c of contacts) {
    if (!c.email && !c.phone) continue;
    await pool.query(
      'INSERT INTO user_contacts (owner_id, contact_name, contact_email, contact_phone) VALUES (?, ?, ?, ?)',
      [req.user.id, c.name || '', (c.email || '').toLowerCase(), c.phone || '']
    );
  }
  const [matches] = await pool.query(
    `SELECT DISTINCT u.id FROM users u
     JOIN user_contacts uc ON (u.email = uc.contact_email OR (u.phone IS NOT NULL AND u.phone <> '' AND u.phone = uc.contact_phone))
     WHERE uc.owner_id = ? AND u.id <> ?`,
    [req.user.id, req.user.id]
  );
  res.json({ synced: contacts.length, matched: matches.length });
});

/* -------------------- SEARCH -------------------- */
app.get('/api/search', authRequired, async (req, res) => {
  const q = `%${String(req.query.q || '').trim()}%`;
  const blocked = await getProfileBlockedIds(req.user.id);
  const blockClause = blocked.length ? `AND id NOT IN (${blocked.map(() => '?').join(',')})` : '';

  const [users] = await pool.query(
    `SELECT id, first_name, last_name, email, avatar_url FROM users
     WHERE (first_name LIKE ? OR last_name LIKE ? OR email LIKE ?) AND id <> ? ${blockClause} LIMIT 20`,
    [q, q, q, req.user.id, ...blocked]
  );

  const [groups] = await pool.query(
    'SELECT id, name, privacy, description FROM groups_table WHERE name LIKE ? LIMIT 20',
    [q]
  );

  const [pages] = await pool.query(
    'SELECT id, name, category, bio, avatar_url FROM pages WHERE name LIKE ? OR category LIKE ? LIMIT 20',
    [q, q]
  );

  const [posts] = await pool.query(
    `SELECT p.*, u.first_name, u.last_name, u.avatar_url,
            (SELECT COUNT(*) FROM post_reactions r WHERE r.post_id = p.id) AS reaction_count,
            (SELECT COUNT(*) FROM post_comments c WHERE c.post_id = p.id) AS comment_count
     FROM posts p JOIN users u ON u.id = p.author_id
     WHERE p.is_removed = 0 AND p.privacy = 'public' AND p.content LIKE ?
     ORDER BY p.created_at DESC LIMIT 20`,
    [q]
  );

  res.json({
    users,
    groups: groups.map((g) => ({ ...g, is_member: false })),
    pages,
    posts
  });
});

/* -------------------- FRIENDS, FOLLOWS & BLOCKS -------------------- */
app.get('/api/friends', authRequired, async (req, res) => {
  const [rows] = await pool.query(
    `SELECT u.id, u.first_name, u.last_name, u.avatar_url, u.is_online, u.last_seen_at
     FROM friendships f
     JOIN users u ON u.id = CASE WHEN f.requester_id = ? THEN f.receiver_id ELSE f.requester_id END
     WHERE f.status = 'accepted' AND (f.requester_id = ? OR f.receiver_id = ?)`,
    [req.user.id, req.user.id, req.user.id]
  );
  res.json(rows);
});

app.get('/api/friends/requests', authRequired, async (req, res) => {
  const [rows] = await pool.query(
    `SELECT f.id AS request_id, u.id, u.first_name, u.last_name, u.avatar_url
     FROM friendships f JOIN users u ON u.id = f.requester_id
     WHERE f.receiver_id = ? AND f.status = 'pending'`,
    [req.user.id]
  );
  res.json(rows);
});

app.post('/api/friends/request', authRequired, async (req, res) => {
  const receiverId = Number(req.body.receiverId);
  if (!receiverId || receiverId === req.user.id) return res.status(400).json({ error: 'Invalid user' });
  await pool.query(
    'INSERT IGNORE INTO friendships (requester_id, receiver_id, status) VALUES (?, ?, "pending")',
    [req.user.id, receiverId]
  );
  res.json({ ok: true });
});

app.patch('/api/friends/requests/:id', authRequired, async (req, res) => {
  const status = req.body.action === 'accept' ? 'accepted' : 'declined';
  await pool.query(
    'UPDATE friendships SET status = ? WHERE id = ? AND receiver_id = ?',
    [status, req.params.id, req.user.id]
  );
  res.json({ ok: true });
});

app.post('/api/follows/:userId', authRequired, async (req, res) => {
  await pool.query(
    'INSERT IGNORE INTO follows (follower_id, following_id) VALUES (?, ?)',
    [req.user.id, req.params.userId]
  );
  res.json({ ok: true });
});

app.delete('/api/follows/:userId', authRequired, async (req, res) => {
  await pool.query(
    'DELETE FROM follows WHERE follower_id = ? AND following_id = ?',
    [req.user.id, req.params.userId]
  );
  res.json({ ok: true });
});

app.get('/api/blocks', authRequired, async (req, res) => {
  const [rows] = await pool.query(
    `SELECT b.blocked_id, b.block_type, u.first_name, u.last_name
     FROM blocks b JOIN users u ON u.id = b.blocked_id WHERE b.blocker_id = ?`,
    [req.user.id]
  );
  res.json(rows);
});

app.post('/api/blocks', authRequired, async (req, res) => {
  const blockedId = Number(req.body.userId);
  const blockType = req.body.blockType === 'messages' ? 'messages' : 'profile';
  await pool.query(
    'INSERT IGNORE INTO blocks (blocker_id, blocked_id, block_type) VALUES (?, ?, ?)',
    [req.user.id, blockedId, blockType]
  );
  if (blockType === 'profile') {
    await pool.query(
      'DELETE FROM friendships WHERE (requester_id = ? AND receiver_id = ?) OR (requester_id = ? AND receiver_id = ?)',
      [req.user.id, blockedId, blockedId, req.user.id]
    );
  }
  res.json({ ok: true });
});

app.delete('/api/blocks/:userId', authRequired, async (req, res) => {
  const type = req.query.type === 'messages' ? 'messages' : 'profile';
  await pool.query(
    'DELETE FROM blocks WHERE blocker_id = ? AND blocked_id = ? AND block_type = ?',
    [req.user.id, req.params.userId, type]
  );
  res.json({ ok: true });
});

/* -------------------- RECOMMENDATIONS -------------------- */
app.get('/api/recommendations/pymk', authRequired, async (req, res) => {
  const friendIds = await getFriendIds(req.user.id);
  const blockedIds = await getProfileBlockedIds(req.user.id);
  const exclude = [req.user.id, ...friendIds, ...blockedIds];
  const ph = exclude.map(() => '?').join(',');
  const [rows] = await pool.query(
    `SELECT u.id, u.first_name, u.last_name, u.avatar_url,
            EXISTS(
              SELECT 1 FROM user_contacts uc
              WHERE uc.owner_id = ? AND (uc.contact_email = u.email OR
                    (u.phone IS NOT NULL AND u.phone <> '' AND uc.contact_phone = u.phone))
            ) AS from_contacts
     FROM users u
     WHERE u.is_deactivated = 0 ${exclude.length ? `AND u.id NOT IN (${ph})` : ''}
     ORDER BY from_contacts DESC, u.created_at DESC LIMIT 20`,
    [req.user.id, ...exclude]
  );
  res.json(rows);
});

app.get('/api/recommendations/feed', authRequired, async (req, res) => {
  const friendIds = await getFriendIds(req.user.id);
  if (!friendIds.length) return res.json({ posts: [], short_vids: [] });
  const ph = friendIds.map(() => '?').join(',');
  const [posts] = await pool.query(
    `SELECT p.*, u.first_name, u.last_name, u.avatar_url,
            eu.first_name AS endorsed_by_first_name, eu.last_name AS endorsed_by_last_name,
            r.reaction_type AS endorsed_reaction,
            (SELECT COUNT(*) FROM post_reactions pr WHERE pr.post_id = p.id) AS reaction_count,
            (SELECT COUNT(*) FROM post_comments pc WHERE pc.post_id = p.id) AS comment_count
     FROM post_reactions r
     JOIN posts p ON p.id = r.post_id
     JOIN users u ON u.id = p.author_id
     JOIN users eu ON eu.id = r.user_id
     WHERE r.user_id IN (${ph}) AND p.is_removed = 0 AND p.privacy = 'public'
     ORDER BY r.created_at DESC LIMIT 15`,
    friendIds
  );
  const shortVids = posts.filter((p) => p.media_type === 'video');
  res.json({ posts, short_vids: shortVids });
});

/* -------------------- POSTS, REACTIONS, COMMENTS, MENTIONS -------------------- */
app.get('/api/posts/feed', authRequired, async (req, res) => {
  const friendIds = await getFriendIds(req.user.id);
  const blockedIds = await getProfileBlockedIds(req.user.id);
  const friendSet = new Set(friendIds);
  const [rows] = await pool.query(
    `SELECT p.*, u.first_name, u.last_name, u.avatar_url,
            (SELECT COUNT(*) FROM post_reactions r WHERE r.post_id = p.id) AS reaction_count,
            (SELECT COUNT(*) FROM post_comments c WHERE c.post_id = p.id) AS comment_count,
            (SELECT r.reaction_type FROM post_reactions r WHERE r.post_id = p.id AND r.user_id = ? LIMIT 1) AS my_reaction
     FROM posts p JOIN users u ON u.id = p.author_id
     WHERE p.is_removed = 0
     ORDER BY p.created_at DESC LIMIT 100`,
    [req.user.id]
  );
  const visible = rows.filter((p) => {
    const aid = Number(p.author_id);
    if (blockedIds.includes(aid)) return false;
    if (aid === req.user.id) return true;
    if (p.privacy === 'public') return true;
    if (p.privacy === 'friends' && friendSet.has(aid)) return true;
    return false;
  });
  res.json(visible);
});

app.post('/api/posts', authRequired, async (req, res) => {
  const { content, mediaUrl, mediaType, privacy, pageId, groupId, mentions = [], tags = [] } = req.body;
  const [result] = await pool.query(
    `INSERT INTO posts (author_id, page_id, group_id, content, media_url, media_type, privacy)
     VALUES (?, ?, ?, ?, ?, ?, ?)`,
    [req.user.id, pageId || null, groupId || null, content || '', mediaUrl || null, mediaType || null, privacy || 'public']
  );
  const postId = result.insertId;

  // mentions (non-friends allowed)
  for (const uid of mentions) {
    await pool.query(
      'INSERT IGNORE INTO post_mentions (post_id, mentioned_user_id) VALUES (?, ?)',
      [postId, uid]
    );
  }
  // tags (friends)
  for (const uid of tags) {
    await pool.query(
      'INSERT IGNORE INTO post_tags (post_id, tagged_user_id) VALUES (?, ?)',
      [postId, uid]
    );
  }

  res.json({ id: postId });
});

app.patch('/api/posts/:id', authRequired, async (req, res) => {
  await pool.query(
    'UPDATE posts SET content = ? WHERE id = ? AND author_id = ?',
    [req.body.content || '', req.params.id, req.user.id]
  );
  res.json({ ok: true });
});

app.delete('/api/posts/:id', authRequired, async (req, res) => {
  await pool.query(
    'UPDATE posts SET is_removed = 1 WHERE id = ? AND author_id = ?',
    [req.params.id, req.user.id]
  );
  res.json({ ok: true });
});

app.post('/api/reactions/:postId', authRequired, async (req, res) => {
  const type = req.body.type || 'like';
  await pool.query(
    `INSERT INTO post_reactions (post_id, user_id, reaction_type) VALUES (?, ?, ?)
     ON DUPLICATE KEY UPDATE reaction_type = VALUES(reaction_type)`,
    [req.params.postId, req.user.id, type]
  );
  res.json({ ok: true });
});

app.delete('/api/reactions/:postId', authRequired, async (req, res) => {
  await pool.query(
    'DELETE FROM post_reactions WHERE post_id = ? AND user_id = ?',
    [req.params.postId, req.user.id]
  );
  res.json({ ok: true });
});

app.get('/api/posts/:postId/comments', authRequired, async (req, res) => {
  const [rows] = await pool.query(
    `SELECT c.*, u.first_name, u.last_name
     FROM post_comments c JOIN users u ON u.id = c.user_id
     WHERE c.post_id = ? ORDER BY c.created_at ASC`,
    [req.params.postId]
  );
  res.json(rows);
});

app.post('/api/posts/:postId/comments', authRequired, async (req, res) => {
  const [result] = await pool.query(
    'INSERT INTO post_comments (post_id, user_id, parent_id, content) VALUES (?, ?, ?, ?)',
    [req.params.postId, req.user.id, req.body.parentId || null, req.body.content]
  );
  res.json({ id: result.insertId });
});

/* -------------------- STORIES (24h + owner-only viewers) -------------------- */
app.get('/api/stories', authRequired, async (req, res) => {
  const [rows] = await pool.query(
    `SELECT s.*, u.first_name, u.last_name, u.avatar_url
     FROM stories s JOIN users u ON u.id = s.user_id
     WHERE s.expires_at > NOW() ORDER BY s.created_at DESC`
  );
  res.json(rows);
});

app.post('/api/stories', authRequired, async (req, res) => {
  const { mediaUrl, mediaType, caption } = req.body;
  const [result] = await pool.query(
    `INSERT INTO stories (user_id, media_url, media_type, caption, expires_at)
     VALUES (?, ?, ?, ?, DATE_ADD(NOW(), INTERVAL 24 HOUR))`,
    [req.user.id, mediaUrl, mediaType || 'image', caption || null]
  );
  res.json({ id: result.insertId });
});

app.post('/api/stories/:id/view', authRequired, async (req, res) => {
  await pool.query(
    'INSERT IGNORE INTO story_views (story_id, viewer_id) VALUES (?, ?)',
    [req.params.id, req.user.id]
  );

  // Only the story owner can see the viewer list
  const [story] = await pool.query('SELECT user_id FROM stories WHERE id = ?', [req.params.id]);
  if (!story[0] || Number(story[0].user_id) !== req.user.id) {
    return res.json([]); // non-owners get empty list
  }

  const [rows] = await pool.query(
    `SELECT v.viewer_id AS id, u.first_name, u.last_name, v.viewed_at
     FROM story_views v JOIN users u ON u.id = v.viewer_id
     WHERE v.story_id = ? ORDER BY v.viewed_at DESC`,
    [req.params.id]
  );
  res.json(rows);
});

/* -------------------- GROUPS (with roles, join requests, invites) -------------------- */
app.get('/api/groups', authRequired, async (req, res) => {
  const [rows] = await pool.query(
    `SELECT g.*,
            (SELECT COUNT(*) FROM group_members gm WHERE gm.group_id = g.id) AS member_count,
            EXISTS(SELECT 1 FROM group_members gm WHERE gm.group_id = g.id AND gm.user_id = ?) AS is_member
     FROM groups_table g ORDER BY g.created_at DESC`,
    [req.user.id]
  );
  res.json(rows);
});

app.post('/api/groups', authRequired, async (req, res) => {
  const { name, privacy, description } = req.body;
  const [result] = await pool.query(
    'INSERT INTO groups_table (owner_id, name, privacy, description) VALUES (?, ?, ?, ?)',
    [req.user.id, name, privacy || 'public', description || null]
  );
  await pool.query(
    'INSERT INTO group_members (group_id, user_id, role) VALUES (?, ?, "admin")',
    [result.insertId, req.user.id]
  );
  res.json({ id: result.insertId });
});

// Request to join (approval flow)
app.post('/api/groups/:id/join-request', authRequired, async (req, res) => {
  await pool.query(
    'INSERT IGNORE INTO group_join_requests (group_id, user_id, status) VALUES (?, ?, "pending")',
    [req.params.id, req.user.id]
  );
  res.json({ ok: true, status: 'pending' });
});

// Direct join for public groups (optional)
app.post('/api/groups/:id/join', authRequired, async (req, res) => {
  const role = await getGroupRole(req.params.id, req.user.id);
  if (role) return res.json({ ok: true, already_member: true });

  const [g] = await pool.query('SELECT privacy FROM groups_table WHERE id = ?', [req.params.id]);
  if (g[0]?.privacy === 'public') {
    await pool.query(
      'INSERT IGNORE INTO group_members (group_id, user_id, role) VALUES (?, ?, "member")',
      [req.params.id, req.user.id]
    );
    return res.json({ ok: true });
  }
  // otherwise create join request
  await pool.query(
    'INSERT IGNORE INTO group_join_requests (group_id, user_id, status) VALUES (?, ?, "pending")',
    [req.params.id, req.user.id]
  );
  res.json({ ok: true, status: 'pending' });
});

// Approve / decline join request (admin or moderator)
app.patch('/api/groups/:id/join-requests/:requestId', authRequired, async (req, res) => {
  const role = await getGroupRole(req.params.id, req.user.id);
  if (!['admin', 'moderator'].includes(role)) return res.status(403).json({ error: 'Not allowed' });

  const status = req.body.action === 'approve' ? 'approved' : 'declined';
  const [reqRow] = await pool.query(
    'SELECT user_id FROM group_join_requests WHERE id = ? AND group_id = ?',
    [req.params.requestId, req.params.id]
  );
  if (!reqRow[0]) return res.status(404).json({ error: 'Request not found' });

  await pool.query(
    'UPDATE group_join_requests SET status = ? WHERE id = ?',
    [status, req.params.requestId]
  );
  if (status === 'approved') {
    await pool.query(
      'INSERT IGNORE INTO group_members (group_id, user_id, role) VALUES (?, ?, "member")',
      [req.params.id, reqRow[0].user_id]
    );
  }
  res.json({ ok: true });
});

// Invite user
app.post('/api/groups/:id/invite', authRequired, async (req, res) => {
  const inviteeId = Number(req.body.userId);
  const role = await getGroupRole(req.params.id, req.user.id);
  if (!role) return res.status(403).json({ error: 'You must be a member to invite' });

  await pool.query(
    'INSERT IGNORE INTO group_invites (group_id, inviter_id, invitee_id, status) VALUES (?, ?, ?, "pending")',
    [req.params.id, req.user.id, inviteeId]
  );
  res.json({ ok: true });
});

// Accept invite (user decides before becoming a pending member)
app.post('/api/groups/invites/:inviteId/accept', authRequired, async (req, res) => {
  const [inv] = await pool.query(
    'SELECT * FROM group_invites WHERE id = ? AND invitee_id = ? AND status = "pending"',
    [req.params.inviteId, req.user.id]
  );
  if (!inv[0]) return res.status(404).json({ error: 'Invite not found' });

  await pool.query('UPDATE group_invites SET status = "accepted" WHERE id = ?', [req.params.inviteId]);
  await pool.query(
    'INSERT IGNORE INTO group_members (group_id, user_id, role) VALUES (?, ?, "member")',
    [inv[0].group_id, req.user.id]
  );
  res.json({ ok: true });
});

// Promote / demote / remove member
app.patch('/api/groups/:id/members/:userId', authRequired, async (req, res) => {
  const myRole = await getGroupRole(req.params.id, req.user.id);
  if (myRole !== 'admin') return res.status(403).json({ error: 'Only admins can change roles' });

  const { role, action } = req.body; // role = 'moderator'|'member' or action = 'remove'
  if (action === 'remove') {
    await pool.query(
      'DELETE FROM group_members WHERE group_id = ? AND user_id = ?',
      [req.params.id, req.params.userId]
    );
  } else if (['moderator', 'member', 'admin'].includes(role)) {
    await pool.query(
      'UPDATE group_members SET role = ? WHERE group_id = ? AND user_id = ?',
      [role, req.params.id, req.params.userId]
    );
  }
  res.json({ ok: true });
});

// Remove a post from a group (admin/mod)
app.delete('/api/groups/:groupId/posts/:postId', authRequired, async (req, res) => {
  const role = await getGroupRole(req.params.groupId, req.user.id);
  if (!['admin', 'moderator'].includes(role)) return res.status(403).json({ error: 'Not allowed' });
  await pool.query(
    'UPDATE posts SET is_removed = 1 WHERE id = ? AND group_id = ?',
    [req.params.postId, req.params.groupId]
  );
  res.json({ ok: true });
});

// Report a group post to admins/mods
app.post('/api/groups/:groupId/posts/:postId/report', authRequired, async (req, res) => {
  const { reason, details } = req.body;
  await pool.query(
    `INSERT INTO reports (reporter_id, target_kind, target_id, reason, details, group_id)
     VALUES (?, 'group_post', ?, ?, ?, ?)`,
    [req.user.id, req.params.postId, reason, details || null, req.params.groupId]
  );
  res.json({ ok: true });
});

/* -------------------- PAGES -------------------- */
app.get('/api/pages', authRequired, async (req, res) => {
  const [rows] = await pool.query(
    `SELECT p.*,
            (SELECT COUNT(*) FROM page_followers pf WHERE pf.page_id = p.id) AS followers_count,
            EXISTS(SELECT 1 FROM page_followers pf WHERE pf.page_id = p.id AND pf.user_id = ?) AS is_following
     FROM pages p ORDER BY p.created_at DESC`,
    [req.user.id]
  );
  res.json(rows);
});

app.post('/api/pages', authRequired, async (req, res) => {
  const { name, category, bio } = req.body;
  const [result] = await pool.query(
    'INSERT INTO pages (owner_id, name, category, bio) VALUES (?, ?, ?, ?)',
    [req.user.id, name, category, bio || null]
  );
  await pool.query(
    'INSERT IGNORE INTO page_followers (page_id, user_id) VALUES (?, ?)',
    [result.insertId, req.user.id]
  );
  res.json({ id: result.insertId });
});

app.post('/api/pages/:id/follow', authRequired, async (req, res) => {
  await pool.query(
    'INSERT IGNORE INTO page_followers (page_id, user_id) VALUES (?, ?)',
    [req.params.id, req.user.id]
  );
  res.json({ ok: true });
});

app.delete('/api/pages/:id/follow', authRequired, async (req, res) => {
  await pool.query(
    'DELETE FROM page_followers WHERE page_id = ? AND user_id = ?',
    [req.params.id, req.user.id]
  );
  res.json({ ok: true });
});

/* -------------------- GROUP CHATS (separate from community Groups) -------------------- */
app.post('/api/chats', authRequired, async (req, res) => {
  const { name, memberIds = [] } = req.body;
  const [result] = await pool.query(
    'INSERT INTO chat_rooms (name, created_by) VALUES (?, ?)',
    [name || null, req.user.id]
  );
  const roomId = result.insertId;
  const allMembers = [...new Set([req.user.id, ...memberIds.map(Number)])];
  for (const uid of allMembers) {
    await pool.query(
      'INSERT IGNORE INTO chat_members (room_id, user_id) VALUES (?, ?)',
      [roomId, uid]
    );
  }
  res.json({ id: roomId });
});

app.get('/api/chats', authRequired, async (req, res) => {
  const [rows] = await pool.query(
    `SELECT r.* FROM chat_rooms r
     JOIN chat_members m ON m.room_id = r.id
     WHERE m.user_id = ? ORDER BY r.updated_at DESC`,
    [req.user.id]
  );
  res.json(rows);
});

app.get('/api/chats/:roomId/messages', authRequired, async (req, res) => {
  // verify membership
  const [mem] = await pool.query(
    'SELECT 1 FROM chat_members WHERE room_id = ? AND user_id = ?',
    [req.params.roomId, req.user.id]
  );
  if (!mem.length) return res.status(403).json({ error: 'Not a member' });

  const [rows] = await pool.query(
    `SELECT * FROM chat_messages WHERE room_id = ? ORDER BY created_at ASC LIMIT 200`,
    [req.params.roomId]
  );
  res.json(rows);
});

app.post('/api/chats/:roomId/messages', authRequired, async (req, res) => {
  const [mem] = await pool.query(
    'SELECT 1 FROM chat_members WHERE room_id = ? AND user_id = ?',
    [req.params.roomId, req.user.id]
  );
  if (!mem.length) return res.status(403).json({ error: 'Not a member' });

  const { body, messageType, mediaUrl } = req.body;
  const [result] = await pool.query(
    `INSERT INTO chat_messages (room_id, sender_id, body, message_type, media_url)
     VALUES (?, ?, ?, ?, ?)`,
    [req.params.roomId, req.user.id, body || '', messageType || 'text', mediaUrl || null]
  );
  await pool.query('UPDATE chat_rooms SET updated_at = NOW() WHERE id = ?', [req.params.roomId]);
  res.json({ id: result.insertId });
});

/* -------------------- DIRECT MESSAGES + SEARCH -------------------- */
app.get('/api/messages/:peerId', authRequired, async (req, res) => {
  const peerId = Number(req.params.peerId);
  await pool.query(
    'UPDATE messages SET is_read = 1 WHERE sender_id = ? AND receiver_id = ? AND is_read = 0',
    [peerId, req.user.id]
  );
  const [rows] = await pool.query(
    `SELECT * FROM messages
     WHERE (sender_id = ? AND receiver_id = ?) OR (sender_id = ? AND receiver_id = ?)
     ORDER BY created_at ASC LIMIT 200`,
    [req.user.id, peerId, peerId, req.user.id]
  );
  res.json(rows);
});

app.post('/api/messages/:peerId', authRequired, async (req, res) => {
  const peerId = Number(req.params.peerId);
  const [blocked] = await pool.query(
    'SELECT id FROM blocks WHERE blocker_id = ? AND blocked_id = ? AND block_type = "messages"',
    [peerId, req.user.id]
  );
  if (blocked.length) return res.status(403).json({ error: 'You are blocked from messaging this user.' });

  const { body, messageType, mediaUrl } = req.body; // messageType can be 'voice_note', 'video_note', etc.
  const [result] = await pool.query(
    `INSERT INTO messages (sender_id, receiver_id, body, message_type, media_url)
     VALUES (?, ?, ?, ?, ?)`,
    [req.user.id, peerId, body || '', messageType || 'text', mediaUrl || null]
  );
  res.json({ id: result.insertId });
});

// Search conversations (like WhatsApp)
app.get('/api/messages/search', authRequired, async (req, res) => {
  const q = `%${String(req.query.q || '').trim()}%`;
  const [rows] = await pool.query(
    `SELECT m.*, 
            CASE WHEN m.sender_id = ? THEN m.receiver_id ELSE m.sender_id END AS peer_id
     FROM messages m
     WHERE (m.sender_id = ? OR m.receiver_id = ?) AND m.body LIKE ?
     ORDER BY m.created_at DESC LIMIT 50`,
    [req.user.id, req.user.id, req.user.id, q]
  );
  res.json(rows);
});

/* -------------------- MARKETPLACE -------------------- */
app.get('/api/marketplace', authRequired, async (req, res) => {
  const [rows] = await pool.query(
    `SELECT m.*, CONCAT(u.first_name, ' ', u.last_name) AS seller_name, u.avatar_url AS seller_avatar
     FROM marketplace_items m JOIN users u ON u.id = m.seller_id
     ORDER BY m.created_at DESC`
  );
  res.json(rows);
});

app.post('/api/marketplace', authRequired, async (req, res) => {
  const { title, price, category, condition, location, availability, description, photos } = req.body;
  const [result] = await pool.query(
    `INSERT INTO marketplace_items
     (seller_id, title, price, category, item_condition, location, availability, description, photos_json)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    [
      req.user.id, title, price, category, condition, location,
      availability || 'Available', description, JSON.stringify(photos || [])
    ]
  );
  res.json({ id: result.insertId });
});

/* -------------------- NOTIFICATIONS & REPORTS -------------------- */
app.get('/api/notifications', authRequired, async (req, res) => {
  const [rows] = await pool.query(
    'SELECT * FROM notifications WHERE recipient_id = ? ORDER BY created_at DESC LIMIT 100',
    [req.user.id]
  );
  res.json(rows);
});

app.post('/api/notifications', authRequired, async (req, res) => {
  const recipientId = Number(req.body.recipientId || req.user.id);
  const { postId, type, emoji, text } = req.body;
  await pool.query(
    `INSERT INTO notifications (recipient_id, actor_id, post_id, event_type, icon, body)
     VALUES (?, ?, ?, ?, ?, ?)`,
    [recipientId, req.user.id, postId || null, type || 'activity', emoji || '🔔', text || 'interacted with your content.']
  );
  res.json({ ok: true });
});

app.post('/api/reports', authRequired, async (req, res) => {
  const { kind, targetId, reason, details } = req.body;
  const [result] = await pool.query(
    `INSERT INTO reports (reporter_id, target_kind, target_id, reason, details)
     VALUES (?, ?, ?, ?, ?)`,
    [req.user.id, kind === 'account' ? 'account' : 'post', String(targetId), reason, details || null]
  );
  res.json({ id: result.insertId });
});

/* -------------------- ADMIN DASHBOARD -------------------- */
app.get('/api/admin/overview', authRequired, requireAdmin, async (req, res) => {
  const [reports] = await pool.query('SELECT * FROM reports ORDER BY created_at DESC LIMIT 100');
  const [users] = await pool.query(
    'SELECT id, first_name, last_name, email, is_deactivated, is_admin FROM users ORDER BY id DESC LIMIT 100'
  );
  const [postCount] = await pool.query('SELECT COUNT(*) AS cnt FROM posts WHERE is_removed = 0');
  const [userCount] = await pool.query('SELECT COUNT(*) AS cnt FROM users WHERE is_deactivated = 0');
  res.json({
    reports,
    users,
    stats: {
      total_users: userCount[0].cnt,
      total_posts: postCount[0].cnt
    }
  });
});

app.post('/api/admin/users/:id/deactivate', authRequired, requireAdmin, async (req, res) => {
  await pool.query('UPDATE users SET is_deactivated = 1 WHERE id = ?', [req.params.id]);
  res.json({ ok: true });
});

app.post('/api/admin/users/:id/activate', authRequired, requireAdmin, async (req, res) => {
  await pool.query('UPDATE users SET is_deactivated = 0 WHERE id = ?', [req.params.id]);
  res.json({ ok: true });
});

app.post('/api/admin/content/:type/:id/remove', authRequired, requireAdmin, async (req, res) => {
  const { type, id } = req.params;
  if (type === 'post') {
    await pool.query('UPDATE posts SET is_removed = 1 WHERE id = ?', [id]);
  } else if (type === 'story') {
    await pool.query('DELETE FROM stories WHERE id = ?', [id]);
  }
  res.json({ ok: true });
});

app.patch('/api/admin/reports/:id', authRequired, requireAdmin, async (req, res) => {
  await pool.query(
    'UPDATE reports SET status = ? WHERE id = ?',
    [req.body.status || 'resolved', req.params.id]
  );
  res.json({ ok: true });
});

/* -------------------- START -------------------- */
app.listen(PORT, () => {
  console.log(`Twikky backend listening on ${PORT}`);
  console.log('Remember to create the extra tables listed in the comments at the top of this file.');
});