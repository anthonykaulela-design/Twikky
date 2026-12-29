const express = require('express');
const db = require('../db');
const auth = require('../middleware/auth');

const router = express.Router();

router.get('/', auth, async (req, res) => {
  try {
    const userId = Number(req.user.id);
    const [rows] = await db.query(
      `SELECT p.*,
              (SELECT COUNT(*) FROM page_followers pf WHERE pf.page_id = p.id) AS follower_count,
              EXISTS(SELECT 1 FROM page_followers pf WHERE pf.page_id = p.id AND pf.user_id = ?) AS is_following,
              (p.owner_id = ?) AS is_owner
       FROM pages p
       ORDER BY p.created_at DESC`,
      [userId, userId]
    );
    res.json(rows);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

router.post('/', auth, async (req, res) => {
  try {
    const name = String(req.body.name || '').trim();
    const category = String(req.body.category || 'Community').trim();
    const bio = String(req.body.bio || '').trim();
    const avatarUrl = req.body.avatarUrl || null;
    const coverUrl = req.body.coverUrl || null;
    if (!name) return res.status(400).json({ error: 'Page name is required.' });

    const [result] = await db.query(
      'INSERT INTO pages (owner_id, name, category, bio, avatar_url, cover_url) VALUES (?, ?, ?, ?, ?, ?)',
      [req.user.id, name, category, bio, avatarUrl, coverUrl]
    );
    await db.query('INSERT IGNORE INTO page_followers (page_id, user_id) VALUES (?, ?)', [result.insertId, req.user.id]);
    const [rows] = await db.query('SELECT * FROM pages WHERE id = ?', [result.insertId]);
    res.status(201).json(rows[0]);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

router.post('/:id/follow', auth, async (req, res) => {
  try {
    const pageId = Number(req.params.id);
    const userId = Number(req.user.id);
    const [existing] = await db.query('SELECT 1 FROM page_followers WHERE page_id = ? AND user_id = ?', [pageId, userId]);
    if (existing.length) {
      await db.query('DELETE FROM page_followers WHERE page_id = ? AND user_id = ?', [pageId, userId]);
      return res.json({ following: false });
    }
    await db.query('INSERT IGNORE INTO page_followers (page_id, user_id) VALUES (?, ?)', [pageId, userId]);
    res.json({ following: true });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

router.get('/:id/posts', auth, async (req, res) => {
  try {
    const pageId = Number(req.params.id);
    const userId = Number(req.user.id);
    const [rows] = await db.query(
      `SELECT p.*, pg.name AS page_name, pg.avatar_url AS page_avatar, pg.category AS page_category,
              (SELECT COUNT(*) FROM reactions r WHERE r.post_id = p.id) AS reaction_count,
              (SELECT COUNT(*) FROM comments c WHERE c.post_id = p.id) AS comment_count,
              (SELECT r.type FROM reactions r WHERE r.post_id = p.id AND r.user_id = ? LIMIT 1) AS my_reaction
       FROM posts p
       JOIN pages pg ON pg.id = p.actor_page_id
       WHERE p.actor_page_id = ? AND p.is_removed = 0
       ORDER BY p.created_at DESC LIMIT 100`,
      [userId, pageId]
    );
    res.json(rows);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

module.exports = router;
