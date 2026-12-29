const express = require('express');
const db = require('../db');
const authMiddleware = require('../middleware/auth');

const router = express.Router();

// Feed
router.get('/feed', authMiddleware, async (req, res) => {
  try {
    const userId = req.user.id;
    const [rows] = await db.query(
      `SELECT p.*, u.first_name, u.last_name, u.avatar_url,
              (SELECT COUNT(*) FROM reactions r WHERE r.post_id = p.id) AS reaction_count,
              (SELECT COUNT(*) FROM comments c WHERE c.post_id = p.id) AS comment_count,
              (SELECT r.type FROM reactions r WHERE r.post_id = p.id AND r.user_id = ? LIMIT 1) AS my_reaction
       FROM posts p
       JOIN users u ON u.id = p.author_id
       WHERE p.privacy = 'public'
          OR p.author_id = ?
          OR (
            p.privacy = 'friends'
            AND EXISTS (
              SELECT 1 FROM friend_requests fr
              WHERE fr.status = 'accepted'
                AND ((fr.sender_id = ? AND fr.receiver_id = p.author_id)
                  OR (fr.receiver_id = ? AND fr.sender_id = p.author_id))
            )
          )
       ORDER BY p.created_at DESC
       LIMIT 100`,
      [userId, userId, userId, userId]
    );
    return res.json(rows);
  } catch (err) {
    console.error('Feed error:', err);
    return res.status(500).json({ error: 'Failed to load feed.' });
  }
});

// Create post
router.post('/', authMiddleware, async (req, res) => {
  try {
    const content = String(req.body.content || '').trim();
    const mediaUrl = req.body.mediaUrl ? String(req.body.mediaUrl).trim() : null;
    const mediaType = req.body.mediaType ? String(req.body.mediaType).trim() : null;
    const allowedPrivacy = ['public', 'friends', 'only_me'];
    const privacy = allowedPrivacy.includes(req.body.privacy) ? req.body.privacy : 'friends';

    if (!content && !mediaUrl) {
      return res.status(400).json({ error: 'Post content or media is required.' });
    }

    const [result] = await db.query(
      `INSERT INTO posts (author_id, content, media_url, media_type, privacy)
       VALUES (?, ?, ?, ?, ?)`,
      [req.user.id, content || '', mediaUrl, mediaType, privacy]
    );

    const [rows] = await db.query(
      `SELECT p.*, u.first_name, u.last_name, u.avatar_url
       FROM posts p JOIN users u ON u.id = p.author_id
       WHERE p.id = ?`,
      [result.insertId]
    );
    return res.status(201).json(rows[0]);
  } catch (err) {
    console.error('Create post error:', err);
    return res.status(500).json({ error: 'Failed to create post.' });
  }
});

// Edit post (author only)
router.patch('/:id', authMiddleware, async (req, res) => {
  try {
    const postId = Number(req.params.id);
    const content = typeof req.body.content === 'string' ? req.body.content.trim() : null;
    const allowedPrivacy = ['public', 'friends', 'only_me'];
    const privacy = allowedPrivacy.includes(req.body.privacy) ? req.body.privacy : null;

    const [existing] = await db.query('SELECT id, author_id FROM posts WHERE id = ?', [postId]);
    if (existing.length === 0) {
      return res.status(404).json({ error: 'Post not found.' });
    }
    if (Number(existing[0].author_id) !== Number(req.user.id)) {
      return res.status(403).json({ error: 'You can only edit your own posts.' });
    }

    const updates = [];
    const params = [];
    if (content !== null) {
      updates.push('content = ?');
      params.push(content);
    }
    if (privacy !== null) {
      updates.push('privacy = ?');
      params.push(privacy);
    }
    if (updates.length === 0) {
      return res.status(400).json({ error: 'Nothing to update.' });
    }

    params.push(postId);
    await db.query(`UPDATE posts SET ${updates.join(', ')} WHERE id = ?`, params);

    const [rows] = await db.query(
      `SELECT p.*, u.first_name, u.last_name, u.avatar_url,
              (SELECT COUNT(*) FROM reactions r WHERE r.post_id = p.id) AS reaction_count,
              (SELECT COUNT(*) FROM comments c WHERE c.post_id = p.id) AS comment_count,
              (SELECT r.type FROM reactions r WHERE r.post_id = p.id AND r.user_id = ? LIMIT 1) AS my_reaction
       FROM posts p JOIN users u ON u.id = p.author_id
       WHERE p.id = ?`,
      [req.user.id, postId]
    );
    return res.json(rows[0]);
  } catch (err) {
    console.error('Edit post error:', err);
    return res.status(500).json({ error: 'Failed to update post.' });
  }
});

// Delete post (author only)
router.delete('/:id', authMiddleware, async (req, res) => {
  try {
    const postId = Number(req.params.id);
    const [existing] = await db.query('SELECT id, author_id FROM posts WHERE id = ?', [postId]);
    if (existing.length === 0) {
      return res.status(404).json({ error: 'Post not found.' });
    }
    if (Number(existing[0].author_id) !== Number(req.user.id)) {
      return res.status(403).json({ error: 'You can only delete your own posts.' });
    }

    await db.query('DELETE FROM comments WHERE post_id = ?', [postId]).catch(() => {});
    await db.query('DELETE FROM reactions WHERE post_id = ?', [postId]).catch(() => {});
    await db.query('DELETE FROM posts WHERE id = ?', [postId]);

    return res.json({ deleted: true, id: postId });
  } catch (err) {
    console.error('Delete post error:', err);
    return res.status(500).json({ error: 'Failed to delete post.' });
  }
});

// Get comments
router.get('/:id/comments', authMiddleware, async (req, res) => {
  try {
    const [rows] = await db.query(
      `SELECT c.*, u.first_name, u.last_name, u.avatar_url
       FROM comments c
       JOIN users u ON u.id = c.user_id
       WHERE c.post_id = ?
       ORDER BY c.created_at ASC`,
      [Number(req.params.id)]
    );
    return res.json(rows);
  } catch (err) {
    console.error('Get comments error:', err);
    return res.status(500).json({ error: 'Failed to load comments.' });
  }
});

// Add comment
router.post('/:id/comments', authMiddleware, async (req, res) => {
  try {
    const content = String(req.body.content || '').trim();
    if (!content) {
      return res.status(400).json({ error: 'Comment content is required.' });
    }
    const [result] = await db.query(
      `INSERT INTO comments (post_id, user_id, content) VALUES (?, ?, ?)`,
      [Number(req.params.id), req.user.id, content]
    );
    return res.status(201).json({ id: result.insertId, content });
  } catch (err) {
    console.error('Add comment error:', err);
    return res.status(500).json({ error: 'Failed to add comment.' });
  }
});

module.exports = router;