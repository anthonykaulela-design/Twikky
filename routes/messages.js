const express = require('express');
const pool = require('../config/db');
const requireAuth = require('../middleware/auth');
const { sendPushNotification } = require('../config/firebase');

const router = express.Router();
router.use(requireAuth);

// GET /api/messages/:peerId
router.get('/:peerId', async (req, res) => {
  try {
    const peerId = req.params.peerId;
    const [messages] = await pool.execute(
      `SELECT id, sender_id, receiver_id, body, is_read, created_at
       FROM messages
       WHERE (sender_id = ? AND receiver_id = ?)
          OR (sender_id = ? AND receiver_id = ?)
       ORDER BY created_at ASC`,
      [req.user.id, peerId, peerId, req.user.id]
    );
    res.json(messages);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// POST /api/messages/:receiverId
router.post('/:receiverId', async (req, res) => {
  try {
    const receiverId = Number(req.params.receiverId);
    const { body } = req.body;
    if (!body || !body.trim()) {
      return res.status(400).json({ error: 'Message body cannot be empty.' });
    }

    const [result] = await pool.execute(
      'INSERT INTO messages (sender_id, receiver_id, body) VALUES (?, ?, ?)',
      [req.user.id, receiverId, body.trim()]
    );

    await pool.execute(
      'INSERT INTO notifications (user_id, actor_id, type, reference_id) VALUES (?, ?, "message", ?)',
      [receiverId, req.user.id, result.insertId]
    );

    const [tokenRows] = await pool.execute('SELECT fcm_token FROM user_tokens WHERE user_id = ?', [receiverId]);
    await sendPushNotification(
      tokenRows.map((r) => r.fcm_token),
      `${req.user.firstName} ${req.user.lastName}`,
      body.trim(),
      { type: 'message', senderId: req.user.id, messageId: result.insertId }
    );

    res.status(201).json({
      id: result.insertId,
      sender_id: req.user.id,
      receiver_id: receiverId,
      body: body.trim()
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

module.exports = router;