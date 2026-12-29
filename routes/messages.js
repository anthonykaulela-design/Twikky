const express = require('express');
const db = require('../db');
const authMiddleware = require('../middleware/auth');

const router = express.Router();

async function safeGetBlockState(userId, peerId) {
  try {
    const { getBlockState } = require('../utils/blocks');
    return await getBlockState(userId, peerId);
  } catch {
    return { anyProfileBlock: false, bBlockedAMessages: false };
  }
}

// GET /api/messages/:peerId
router.get('/:peerId', authMiddleware, async (req, res) => {
  try {
    const userId = Number(req.user.id);
    const peerId = Number(req.params.peerId);
    if (!peerId) {
      return res.status(400).json({ error: 'Invalid peer ID.' });
    }

    const blockState = await safeGetBlockState(userId, peerId);
    if (blockState.anyProfileBlock) {
      return res.status(403).json({ error: 'Conversation unavailable.' });
    }

    const [rows] = await db.query(
      `SELECT * FROM messages
       WHERE (sender_id = ? AND receiver_id = ?)
          OR (sender_id = ? AND receiver_id = ?)
       ORDER BY created_at ASC, id ASC
       LIMIT 200`,
      [userId, peerId, peerId, userId]
    );

    await db.query(
      `UPDATE messages
       SET is_read = 1, read_at = NOW()
       WHERE sender_id = ? AND receiver_id = ? AND is_read = 0`,
      [peerId, userId]
    ).catch(() => {});

    return res.json(rows);
  } catch (err) {
    console.error('Get messages error:', err);
    return res.status(500).json({ error: err.message || 'Failed to load messages.' });
  }
});

// POST /api/messages/:peerId
router.post('/:peerId', authMiddleware, async (req, res) => {
  try {
    const senderId = Number(req.user.id);
    const receiverId = Number(req.params.peerId);
    if (!receiverId || receiverId === senderId) {
      return res.status(400).json({ error: 'Invalid recipient.' });
    }

    const blockState = await safeGetBlockState(senderId, receiverId);
    if (blockState.anyProfileBlock) {
      return res.status(403).json({ error: 'Cannot message this user.' });
    }
    if (blockState.bBlockedAMessages) {
      return res.status(403).json({ error: 'You are blocked from sending messages to this user.' });
    }

    const rawType = req.body.messageType ?? req.body.message_type ?? 'text';
    const messageType = ['text', 'voice', 'video'].includes(rawType) ? rawType : 'text';

    const body = String(req.body.body || '').trim();
    const rawMediaUrl = req.body.mediaUrl ?? req.body.media_url ?? '';
    const mediaUrl = String(rawMediaUrl || '').trim() || null;

    const rawDuration = req.body.durationSec ?? req.body.duration_sec ?? null;
    const durationNum = Number(rawDuration);
    const durationSec = Number.isFinite(durationNum) && durationNum > 0 ? Math.round(durationNum) : null;

    if (messageType === 'text' && !body) {
      return res.status(400).json({ error: 'Message body is required.' });
    }
    if ((messageType === 'voice' || messageType === 'video') && !mediaUrl) {
      return res.status(400).json({ error: 'mediaUrl is required for voice or video notes.' });
    }

    const fallbackBody =
      messageType === 'voice' ? 'Voice note' : messageType === 'video' ? 'Video note' : '';

    let insertId;
    try {
      const [result] = await db.query(
        `INSERT INTO messages (sender_id, receiver_id, body, message_type, media_url, duration_sec, is_read)
         VALUES (?, ?, ?, ?, ?, ?, 0)`,
        [senderId, receiverId, body || fallbackBody, messageType, mediaUrl, durationSec]
      );
      insertId = result.insertId;
    } catch (schemaErr) {
      // Fallback if your messages table does not have duration_sec yet
      const [result] = await db.query(
        `INSERT INTO messages (sender_id, receiver_id, body, message_type, media_url, is_read)
         VALUES (?, ?, ?, ?, ?, 0)`,
        [senderId, receiverId, body || fallbackBody, messageType, mediaUrl]
      );
      insertId = result.insertId;
    }

    const [rows] = await db.query(`SELECT * FROM messages WHERE id = ?`, [insertId]);
    return res.status(201).json(rows[0]);
  } catch (err) {
    console.error('Send message error:', err);
    return res.status(500).json({ error: err.message || 'Failed to send message.' });
  }
});

module.exports = router;