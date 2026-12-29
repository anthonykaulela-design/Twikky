const express = require('express');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const { pool } = require('../db');
const { auth, JWT_SECRET } = require('../middleware/auth');

const router = express.Router();

const safeUserCols = `id, first_name, last_name, email, phone, bio, about, school, university,
  relationship_status, avatar_url, cover_url, stats_visibility, contacts_consent, is_online, last_seen_at`;

router.post('/register', async (req, res) => {
  try {
    const { firstName, lastName, email, password } = req.body;
    if (!firstName || !lastName || !email || !password) {
      return res.status(400).json({ error: 'All fields are required' });
    }
    const hash = await bcrypt.hash(password, 10);
    const [result] = await pool.query(
      'INSERT INTO users (first_name, last_name, email, password_hash) VALUES (?, ?, ?, ?)',
      [firstName.trim(), lastName.trim(), email.trim().toLowerCase(), hash]
    );
    const token = jwt.sign({ id: result.insertId }, JWT_SECRET, { expiresIn: '30d' });
    res.json({ token });
  } catch (err) {
    if (err.code === 'ER_DUP_ENTRY') return res.status(409).json({ error: 'Email already exists' });
    res.status(500).json({ error: err.message });
  }
});

router.post('/login', async (req, res) => {
  try {
    const { email, password } = req.body;
    const [rows] = await pool.query('SELECT * FROM users WHERE email = ?', [String(email || '').trim().toLowerCase()]);
    const user = rows[0];
    if (!user || !(await bcrypt.compare(password || '', user.password_hash))) {
      return res.status(401).json({ error: 'Invalid email or password' });
    }
    const token = jwt.sign({ id: user.id }, JWT_SECRET, { expiresIn: '30d' });
    res.json({ token });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

router.get('/me', auth, async (req, res) => {
  const [rows] = await pool.query(`SELECT ${safeUserCols} FROM users WHERE id = ?`, [req.user.id]);
  if (!rows[0]) return res.status(404).json({ error: 'User not found' });
  res.json(rows[0]);
});

router.patch('/profile-media', auth, async (req, res) => {
  const { avatarUrl, coverUrl } = req.body;
  if (avatarUrl) await pool.query('UPDATE users SET avatar_url = ? WHERE id = ?', [avatarUrl, req.user.id]);
  if (coverUrl) await pool.query('UPDATE users SET cover_url = ? WHERE id = ?', [coverUrl, req.user.id]);
  const [rows] = await pool.query(`SELECT ${safeUserCols} FROM users WHERE id = ?`, [req.user.id]);
  res.json(rows[0]);
});

module.exports = router;