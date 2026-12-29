const express = require('express');
const jwt = require('jsonwebtoken');
const db = require('../db');
const auth = require('../middleware/auth');

const router = express.Router();

function requireAdmin(req, res, next) {
  if (!req.isSiteAdmin && req.user?.role !== 'admin') {
    return res.status(403).json({ error: 'Site administrator access required.' });
  }
  next();
}

router.post('/login', (req, res) => {
  const email = String(req.body.email || '').trim();
  const password = String(req.body.password || '');
  if (email === 'Admin' && password === 'Admin') {
    const secret = process.env.JWT_SECRET || 'twikky_dev_secret_change_me';
    const token = jwt.sign({ id: 0, sub: 'site-admin', email: 'Admin', role: 'admin', firstName: 'Site', lastName: 'Admin' }, secret, { expiresIn: '24h' });
    return res.json({
      token,
      user: { id: 0, email: 'Admin', first_name: 'Site', last_name: 'Admin', role: 'admin', is_admin: true }
    });
  }
  return res.status(401).json({ error: 'Invalid site admin credentials.' });
});

router.get('/overview', auth, requireAdmin, async (req, res) => {
  try {
    const [[u]] = await db.query('SELECT COUNT(*) AS total FROM users');
    const [[p]] = await db.query('SELECT COUNT(*) AS total FROM posts WHERE is_removed = 0');
    const [[g]] = await db.query('SELECT COUNT(*) AS total FROM `groups`');
    const [[pg]] = await db.query('SELECT COUNT(*) AS total FROM pages');
    const [[r]] = await db.query("SELECT COUNT(*) AS total FROM reports WHERE status = 'open'");
    res.json({ users: u.total, posts: p.total, groups: g.total, pages: pg.total, openReports: r.total });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

router.get('/users', auth, requireAdmin, async (req, res) => {
  const [rows] = await db.query('SELECT id, first_name, last_name, email, role, is_deactivated, is_online, created_at FROM users ORDER BY id DESC LIMIT 200');
  res.json(rows);
});

router.patch('/users/:id/deactivate', auth, requireAdmin, async (req, res) => {
  const deactivated = req.body.is_deactivated ? 1 : 0;
  await db.query('UPDATE users SET is_deactivated = ? WHERE id = ?', [deactivated, Number(req.params.id)]);
  res.json({ ok: true, is_deactivated: deactivated });
});

router.get('/posts', auth, requireAdmin, async (req, res) => {
  const [rows] = await db.query(
    `SELECT p.*, u.first_name, u.last_name, u.email
     FROM posts p JOIN users u ON u.id = p.author_id
     ORDER BY p.created_at DESC LIMIT 200`
  );
  res.json(rows);
});

router.delete('/posts/:id', auth, requireAdmin, async (req, res) => {
  await db.query('UPDATE posts SET is_removed = 1 WHERE id = ?', [Number(req.params.id)]);
  res.json({ ok: true, removed: true });
});

router.get('/reports', auth, requireAdmin, async (req, res) => {
  const [rows] = await db.query(
    `SELECT r.*, u.first_name AS reporter_first, u.last_name AS reporter_last
     FROM reports r JOIN users u ON u.id = r.reporter_id
     ORDER BY r.created_at DESC LIMIT 200`
  );
  res.json(rows);
});

router.patch('/reports/:id', auth, requireAdmin, async (req, res) => {
  const status = ['open', 'resolved', 'dismissed'].includes(req.body.status) ? req.body.status : 'resolved';
  await db.query("UPDATE reports SET status = ?, resolved_at = NOW() WHERE id = ?", [status, Number(req.params.id)]);
  if (req.body.removeContent && req.body.targetType === 'post' && req.body.targetId) {
    await db.query('UPDATE posts SET is_removed = 1 WHERE id = ?', [Number(req.body.targetId)]);
  }
  res.json({ ok: true, status });
});

router.get('/config', auth, requireAdmin, async (req, res) => {
  const [rows] = await db.query('SELECT config_key, config_value FROM system_config');
  res.json(rows);
});

router.put('/config', auth, requireAdmin, async (req, res) => {
  const entries = Object.entries(req.body || {});
  for (const [k, v] of entries) {
    await db.query(
      'INSERT INTO system_config (config_key, config_value) VALUES (?, ?) ON DUPLICATE KEY UPDATE config_value = VALUES(config_value)',
      [String(k), String(v)]
    );
  }
  res.json({ ok: true });
});

module.exports = router;
