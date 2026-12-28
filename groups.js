const express = require('express');
const db = require('../db');
const authMiddleware = require('../middleware/auth');

const router = express.Router();

router.get('/', authMiddleware, async (req, res) => {
  const [rows] = await db.query(
    `SELECT g.*,
            COUNT(gm.user_id) AS member_count,
            MAX(CASE WHEN gm.user_id = ? THEN 1 ELSE 0 END) AS is_member
     FROM \`groups\` g
     LEFT JOIN group_members gm ON gm.group_id = g.id
     GROUP BY g.id
     ORDER BY g.created_at DESC`,
    [req.user.id]
  );
  res.json(rows);
});

router.post('/', authMiddleware, async (req, res) => {
  const { name, description = '', coverUrl = null, privacy = 'public' } = req.body;
  if (!name || !name.trim()) return res.status(400).json({ error: 'Group name is required.' });

  const [result] = await db.query(
    `INSERT INTO \`groups\` (creator_id, name, description, cover_url, privacy)
     VALUES (?, ?, ?, ?, ?)`,
    [req.user.id, name.trim(), description.trim(), coverUrl, privacy === 'private' ? 'private' : 'public']
  );

  await db.query(
    `INSERT INTO group_members (group_id, user_id, role) VALUES (?, ?, 'admin')`,
    [result.insertId, req.user.id]
  );

  res.status(201).json({ id: result.insertId, name: name.trim() });
});

router.post('/:id/join', authMiddleware, async (req, res) => {
  const groupId = Number(req.params.id);
  const [existing] = await db.query(
    'SELECT 1 FROM group_members WHERE group_id = ? AND user_id = ?',
    [groupId, req.user.id]
  );

  if (existing.length) {
    await db.query('DELETE FROM group_members WHERE group_id = ? AND user_id = ?', [groupId, req.user.id]);
    return res.json({ joined: false });
  }

  await db.query(
    'INSERT INTO group_members (group_id, user_id, role) VALUES (?, ?, ?)',
    [groupId, req.user.id, 'member']
  );
  return res.json({ joined: true });
});

module.exports = router;