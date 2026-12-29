const express = require('express');
const db = require('../db');
const authMiddleware = require('../middleware/auth');

const router = express.Router();

// GET /api/blocks — List users blocked by current user (for Menu -> Blocked Users)
router.get('/', authMiddleware, async (req, res) => {
  try {
    const userId = Number(req.user.id);
    const [rows] = await db.query(
      `SELECT b.id AS block_id,
              b.blocked_id,
              b.block_type,
              b.created_at,
              u.first_name,
              u.last_name,
              u.email,
              u.avatar_url
       FROM blocks b
       JOIN users u ON u.id = b.blocked_id
       WHERE b.blocker_id = ?
       ORDER BY b.created_at DESC`,
      [userId]
    );
    return res.json(rows);
  } catch (err) {
    console.error('List blocks error:', err);
    return res.status(500).json({ error: 'Failed to load blocked users.' });
  }
});

// POST /api/blocks — Block a user for 'profile' or 'messages'
router.post('/', authMiddleware, async (req, res) => {
  try {
    const blockerId = Number(req.user.id);
    const blockedId = Number(req.body.userId ?? req.body.blockedId);
    const blockType = req.body.blockType === 'messages' ? 'messages' : 'profile';

    if (!blockedId || blockedId === blockerId) {
      return res.status(400).json({ error: 'Invalid user ID.' });
    }

    await db.query(
      `INSERT IGNORE INTO blocks (blocker_id, blocked_id, block_type)
       VALUES (?, ?, ?)`,
      [blockerId, blockedId, blockType]
    );

    // Profile block automatically unfriends both users & removes follow links between them
    if (blockType === 'profile') {
      await db.query(
        `DELETE FROM friend_requests
         WHERE (sender_id = ? AND receiver_id = ?)
            OR (sender_id = ? AND receiver_id = ?)`,
        [blockerId, blockedId, blockedId, blockerId]
      );
      await db.query(
        `DELETE FROM follows
         WHERE (follower_id = ? AND following_id = ?)
            OR (follower_id = ? AND following_id = ?)`,
        [blockerId, blockedId, blockedId, blockerId]
      );
    }

    return res.status(201).json({
      blocked: true,
      userId: blockedId,
      blockType,
      autoUnfriended: blockType === 'profile',
    });
  } catch (err) {
    console.error('Create block error:', err);
    return res.status(500).json({ error: 'Failed to block user.' });
  }
});

// DELETE /api/blocks/:userId?type=profile|messages — Unblock a user
router.delete('/:userId', authMiddleware, async (req, res) => {
  try {
    const blockerId = Number(req.user.id);
    const blockedId = Number(req.params.userId);
    const blockType = req.query.type;

    if (!blockedId) {
      return res.status(400).json({ error: 'Invalid user ID.' });
    }

    if (blockType === 'profile' || blockType === 'messages') {
      await db.query(
        `DELETE FROM blocks WHERE blocker_id = ? AND blocked_id = ? AND block_type = ?`,
        [blockerId, blockedId, blockType]
      );
    } else {
      await db.query(
        `DELETE FROM blocks WHERE blocker_id = ? AND blocked_id = ?`,
        [blockerId, blockedId]
      );
    }

    return res.json({ unblocked: true, userId: blockedId, blockType: blockType || 'all' });
  } catch (err) {
    console.error('Unblock error:', err);
    return res.status(500).json({ error: 'Failed to unblock user.' });
  }
});

module.exports = router;