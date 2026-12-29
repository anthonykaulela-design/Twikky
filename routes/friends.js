const express = require('express');
const pool = require('../config/db');
const requireAuth = require('../middleware/auth');
const { sendPushNotification } = require('../config/firebase');

const router = express.Router();
router.use(requireAuth);

// POST /api/friends/request/:userId
router.post('/request/:userId', async (req, res) => {
  try {
    const addresseeId = Number(req.params.userId);
    if (addresseeId === req.user.id) {
      return res.status(400).json({ error: 'You cannot add yourself.' });
    }

    await pool.execute(
      'INSERT IGNORE INTO friendships (requester_id, addressee_id, status) VALUES (?, ?, "pending")',
      [req.user.id, addresseeId]
    );

    await pool.execute(
      'INSERT INTO notifications (user_id, actor_id, type, reference_id) VALUES (?, ?, "friend_request", ?)',
      [addresseeId, req.user.id, req.user.id]
    );

    const [tokens] = await pool.execute('SELECT fcm_token FROM user_tokens WHERE user_id = ?', [addresseeId]);
    await sendPushNotification(
      tokens.map((t) => t.fcm_token),
      'Twikky Friend Request',
      `${req.user.firstName} ${req.user.lastName} sent you a friend request.`,
      { type: 'friend_request', requesterId: req.user.id }
    );

    res.status(201).json({ status: 'pending' });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// PATCH /api/friends/respond/:requesterId
router.patch('/respond/:requesterId', async (req, res) => {
  try {
    const { action } = req.body; // 'accepted' or 'declined'
    if (!['accepted', 'declined'].includes(action)) {
      return res.status(400).json({ error: 'Invalid action.' });
    }

    await pool.execute(
      'UPDATE friendships SET status = ? WHERE requester_id = ? AND addressee_id = ?',
      [action, req.params.requesterId, req.user.id]
    );

    res.json({ status: action });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// GET /api/friends
router.get('/', async (req, res) => {
  try {
    const [friends] = await pool.execute(
      `SELECT u.id, u.first_name, u.last_name, u.avatar_url
       FROM friendships f
       JOIN users u ON (CASE WHEN f.requester_id = ? THEN f.addressee_id ELSE f.requester_id END) = u.id
       WHERE f.status = 'accepted' AND (f.requester_id = ? OR f.addressee_id = ?)`,
      [req.user.id, req.user.id, req.user.id]
    );
    res.json(friends);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

module.exports = router;