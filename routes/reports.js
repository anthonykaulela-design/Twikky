const express = require('express');
const db = require('../db');
const auth = require('../middleware/auth');

const router = express.Router();

router.post('/', auth, async (req, res) => {
  try {
    const targetType = ['post', 'account', 'group_post'].includes(req.body.targetType) ? req.body.targetType : 'post';
    const targetId = Number(req.body.targetId);
    const groupId = req.body.groupId ? Number(req.body.groupId) : null;
    const reason = String(req.body.reason || 'Violates platform rules').trim();
    const details = String(req.body.details || '').trim();
    if (!targetId) return res.status(400).json({ error: 'targetId is required.' });

    const [result] = await db.query(
      'INSERT INTO reports (reporter_id, target_type, target_id, group_id, reason, details) VALUES (?, ?, ?, ?, ?, ?)',
      [req.user.id, targetType, targetId, groupId, reason, details]
    );
    res.status(201).json({ id: result.insertId, status: 'open' });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

router.get('/group/:groupId', auth, async (req, res) => {
  try {
    const groupId = Number(req.params.groupId);
    const [mem] = await db.query(
      "SELECT role FROM group_members WHERE group_id = ? AND user_id = ? AND status = 'active'",
      [groupId, req.user.id]
    );
    if (!mem.length || !['admin', 'moderator'].includes(mem[0].role)) {
      return res.status(403).json({ error: 'Only group admins and moderators can view group reports.' });
    }
    const [rows] = await db.query(
      `SELECT r.*, u.first_name, u.last_name, p.content AS post_content
       FROM reports r
       JOIN users u ON u.id = r.reporter_id
       LEFT JOIN posts p ON p.id = r.target_id
       WHERE r.group_id = ?
       ORDER BY r.created_at DESC`,
      [groupId]
    );
    res.json(rows);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

module.exports = router;
