const express = require('express');
const { pool } = require('../db');
const { auth } = require('../middleware/auth');

const router = express.Router();

router.post('/presence/heartbeat', auth, async (req, res) => {
  await pool.query('UPDATE users SET is_online = 1, last_seen_at = NOW() WHERE id = ?', [req.user.id]);
  res.json({ ok: true });
});

router.post('/presence/offline', auth, async (req, res) => {
  await pool.query('UPDATE users SET is_online = 0, last_seen_at = NOW() WHERE id = ?', [req.user.id]);
  res.json({ ok: true });
});

router.get('/presence/unread-summary', auth, async (req, res) => {
  const [bySender] = await pool.query(
    `SELECT sender_id, COUNT(*) AS unread_count FROM messages
     WHERE receiver_id = ? AND is_read = 0 GROUP BY sender_id`,
    [req.user.id]
  );
  const totalUnread = bySender.reduce((sum, r) => sum + Number(r.unread_count), 0);
  res.json({ total_unread: totalUnread, by_sender: bySender });
});

router.post('/presence/contacts-consent', auth, async (req, res) => {
  await pool.query('UPDATE users SET contacts_consent = ? WHERE id = ?', [req.body.allowed ? 1 : 0, req.user.id]);
  res.json({ ok: true });
});

router.post('/presence/contacts-sync', auth, async (req, res) => {
  const contacts = Array.isArray(req.body.contacts) ? req.body.contacts : [];
  let matched = 0;
  for (const c of contacts) {
    await pool.query(
      'INSERT INTO user_contacts (user_id, name, email, phone) VALUES (?, ?, ?, ?)',
      [req.user.id, c.name || '', c.email || '', c.phone || '']
    );
    if (c.email || c.phone) {
      const [[hit]] = await pool.query(
        'SELECT COUNT(*) AS cnt FROM users WHERE (email = ? AND ? != "") OR (phone = ? AND ? != "")',
        [c.email || '', c.email || '', c.phone || '', c.phone || '']
      );
      if (hit.cnt > 0) matched++;
    }
  }
  res.json({ synced: contacts.length, matched });
});

router.get('/messages/:peerId', auth, async (req, res) => {
  const peerId = Number(req.params.peerId);
  const me = req.user.id;
  await pool.query('UPDATE messages SET is_read = 1 WHERE sender_id = ? AND receiver_id = ? AND is_read = 0', [peerId, me]);
  const [rows] = await pool.query(
    `SELECT * FROM messages
     WHERE (sender_id = ? AND receiver_id = ?) OR (sender_id = ? AND receiver_id = ?)
     ORDER BY created_at ASC LIMIT 200`,
    [me, peerId, peerId, me]
  );
  res.json(rows);
});

router.post('/messages/:peerId', auth, async (req, res) => {
  const peerId = Number(req.params.peerId);
  const { body, messageType, mediaUrl } = req.body;
  const [[blk]] = await pool.query(
    `SELECT COUNT(*) AS cnt FROM blocks WHERE blocker_id=? AND blocked_id=? AND block_type='messages'`,
    [peerId, req.user.id]
  );
  if (blk.cnt > 0) return res.status(403).json({ error: 'You cannot message this user.' });

  const [result] = await pool.query(
    'INSERT INTO messages (sender_id, receiver_id, body, message_type, media_url) VALUES (?, ?, ?, ?, ?)',
    [req.user.id, peerId, body || '', messageType || 'text', mediaUrl || null]
  );
  res.json({ id: result.insertId });
});

module.exports = router;