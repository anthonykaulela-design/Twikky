const express = require('express');
const pool = require('../config/db');
const requireAuth = require('../middleware/auth');
const { sendPushNotification } = require('../config/firebase');

const router = express.Router();
router.use(requireAuth);

const VALID_TYPES = ['like', 'love', 'haha', 'wow', 'sad', 'angry'];

// POST /api/reactions/:postId (Upsert or remove reaction)
router.post('/:postId', async (req, res) => {
  try {
    const { type } = req.body;
    const postId = req.params.postId;

    if (!type) {
      await pool.execute('DELETE FROM reactions WHERE post_id = ? AND user_id = ?', [postId, req.user.id]);
      return res.json({ status: 'removed' });
    }

    if (!VALID_TYPES.includes(type)) {
      return res.status(400).json({ error: 'Invalid reaction type.' });
    }

    await pool.execute(
      `INSERT INTO reactions (post_id, user_id, type) VALUES (?, ?, ?)
       ON DUPLICATE KEY UPDATE type = VALUES(type)`,
      [postId, req.user.id, type]
    );

    const [postRows] = await pool.execute('SELECT user_id FROM posts WHERE id = ?', [postId]);
    if (postRows.length > 0 && postRows[0].user_id !== req.user.id) {
      const authorId = postRows[0].user_id;
      await pool.execute(
        'INSERT INTO notifications (user_id, actor_id, type, reference_id) VALUES (?, ?, "reaction", ?)',
        [authorId, req.user.id, postId]
      );
      const [tokenRows] = await pool.execute('SELECT fcm_token FROM user_tokens WHERE user_id = ?', [authorId]);
      await sendPushNotification(
        tokenRows.map((r) => r.fcm_token),
        'Twikky',
        `${req.user.firstName} reacted (${type}) to your post.`,
        { type: 'reaction', postId }
      );
    }

    res.json({ status: 'saved', type });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

module.exports = router;