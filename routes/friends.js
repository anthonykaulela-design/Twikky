const express = require('express');
const db = require('../db');
const authMiddleware = require('../middleware/auth');

const router = express.Router();

// GET /api/friends — Accepted friends
router.get('/', authMiddleware, async (req, res) => {
  try {
    const userId = req.user.id;
    const [rows] = await db.query(
      `SELECT u.id, u.first_name, u.last_name, u.email, u.avatar_url, fr.id AS friendship_id
       FROM friend_requests fr
       JOIN users u ON u.id = CASE WHEN fr.sender_id = ? THEN fr.receiver_id ELSE fr.sender_id END
       WHERE fr.status = 'accepted'
         AND (fr.sender_id = ? OR fr.receiver_id = ?)
       ORDER BY u.first_name ASC`,
      [userId, userId, userId]
    );
    return res.json(rows);
  } catch (err) {
    console.error('Get friends error:', err);
    return res.status(500).json({ error: 'Failed to load friends.' });
  }
});

// GET /api/friends/requests — Incoming pending requests
router.get('/requests', authMiddleware, async (req, res) => {
  try {
    const [rows] = await db.query(
      `SELECT fr.id AS request_id, fr.created_at,
              u.id, u.first_name, u.last_name, u.email, u.avatar_url
       FROM friend_requests fr
       JOIN users u ON u.id = fr.sender_id
       WHERE fr.receiver_id = ? AND fr.status = 'pending'
       ORDER BY fr.created_at DESC`,
      [req.user.id]
    );
    return res.json(rows);
  } catch (err) {
    console.error('Get friend requests error:', err);
    return res.status(500).json({ error: 'Failed to load friend requests.' });
  }
});

// GET /api/friends/suggestions — People you may know
router.get('/suggestions', authMiddleware, async (req, res) => {
  try {
    const userId = req.user.id;
    const [rows] = await db.query(
      `SELECT u.id, u.first_name, u.last_name, u.email, u.avatar_url
       FROM users u
       WHERE u.id != ?
         AND NOT EXISTS (
           SELECT 1 FROM friend_requests fr
           WHERE (fr.sender_id = ? AND fr.receiver_id = u.id)
              OR (fr.sender_id = u.id AND fr.receiver_id = ?)
         )
       ORDER BY u.created_at DESC
       LIMIT 20`,
      [userId, userId, userId]
    );
    return res.json(rows);
  } catch (err) {
    console.error('Get suggestions error:', err);
    return res.status(500).json({ error: 'Failed to load suggestions.' });
  }
});

// POST /api/friends/request — Send friend request
router.post('/request', authMiddleware, async (req, res) => {
  try {
    const senderId = Number(req.user.id);
    const receiverId = Number(req.body.receiverId);
    if (!receiverId || receiverId === senderId) {
      return res.status(400).json({ error: 'Valid receiverId is required.' });
    }

    const [existing] = await db.query(
      `SELECT id, status FROM friend_requests
       WHERE (sender_id = ? AND receiver_id = ?)
          OR (sender_id = ? AND receiver_id = ?)`,
      [senderId, receiverId, receiverId, senderId]
    );
    if (existing.length > 0) {
      return res.status(409).json({ error: `Friend request already exists (${existing[0].status}).` });
    }

    const [result] = await db.query(
      `INSERT INTO friend_requests (sender_id, receiver_id, status) VALUES (?, ?, 'pending')`,
      [senderId, receiverId]
    );
    return res.status(201).json({ id: result.insertId, status: 'pending' });
  } catch (err) {
    console.error('Send friend request error:', err);
    return res.status(500).json({ error: 'Failed to send friend request.' });
  }
});

// PATCH /api/friends/requests/:id — Accept or decline
router.patch('/requests/:id', authMiddleware, async (req, res) => {
  try {
    const requestId = Number(req.params.id);
    const action = String(req.body.action || '').toLowerCase(); // 'accept' | 'decline'
    if (!['accept', 'decline'].includes(action)) {
      return res.status(400).json({ error: "Action must be 'accept' or 'decline'." });
    }

    const [rows] = await db.query(
      'SELECT id, receiver_id, status FROM friend_requests WHERE id = ?',
      [requestId]
    );
    if (rows.length === 0) {
      return res.status(404).json({ error: 'Friend request not found.' });
    }
    if (Number(rows[0].receiver_id) !== Number(req.user.id)) {
      return res.status(403).json({ error: 'Not authorized to respond to this request.' });
    }

    if (action === 'accept') {
      await db.query("UPDATE friend_requests SET status = 'accepted' WHERE id = ?", [requestId]);
      return res.json({ id: requestId, status: 'accepted' });
    }

    await db.query('DELETE FROM friend_requests WHERE id = ?', [requestId]);
    return res.json({ id: requestId, status: 'declined' });
  } catch (err) {
    console.error('Respond friend request error:', err);
    return res.status(500).json({ error: 'Failed to update friend request.' });
  }
});

// DELETE /api/friends/requests/:id — Cancel sent request or unfriend
router.delete('/requests/:id', authMiddleware, async (req, res) => {
  try {
    const requestId = Number(req.params.id);
    const userId = Number(req.user.id);
    const [rows] = await db.query(
      'SELECT id, sender_id, receiver_id FROM friend_requests WHERE id = ?',
      [requestId]
    );
    if (rows.length === 0) {
      return res.status(404).json({ error: 'Record not found.' });
    }
    if (Number(rows[0].sender_id) !== userId && Number(rows[0].receiver_id) !== userId) {
      return res.status(403).json({ error: 'Not authorized.' });
    }
    await db.query('DELETE FROM friend_requests WHERE id = ?', [requestId]);
    return res.json({ deleted: true });
  } catch (err) {
    console.error('Delete friend request error:', err);
    return res.status(500).json({ error: 'Failed to remove friend/request.' });
  }
});

module.exports = router;