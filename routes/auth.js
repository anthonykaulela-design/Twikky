const express = require('express');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const db = require('../db');
const authMiddleware = require('../middleware/auth');

const router = express.Router();

function signToken(userId) {
  const secret = process.env.JWT_SECRET;
  if (!secret) {
    throw new Error('JWT_SECRET is not configured.');
  }
  return jwt.sign({ id: userId }, secret, { expiresIn: '7d' });
}

// Register
router.post('/register', async (req, res) => {
  try {
    const firstName = String(req.body.firstName || '').trim();
    const lastName = String(req.body.lastName || '').trim();
    const email = String(req.body.email || '').trim().toLowerCase();
    const password = String(req.body.password || '');

    if (!firstName || !lastName || !email || password.length < 8) {
      return res.status(400).json({
        error: 'First name, last name, valid email, and password (min 8 chars) are required.',
      });
    }

    const [existing] = await db.query('SELECT id FROM users WHERE email = ?', [email]);
    if (existing.length > 0) {
      return res.status(409).json({ error: 'An account with that email already exists.' });
    }

    const passwordHash = await bcrypt.hash(password, 10);
    const [result] = await db.query(
      `INSERT INTO users (first_name, last_name, email, password_hash)
       VALUES (?, ?, ?, ?)`,
      [firstName, lastName, email, passwordHash]
    );

    const token = signToken(result.insertId);
    return res.status(201).json({
      token,
      user: {
        id: result.insertId,
        first_name: firstName,
        last_name: lastName,
        email,
        avatar_url: null,
        cover_url: null,
      },
    });
  } catch (err) {
    console.error('Register error:', err);
    return res.status(500).json({ error: 'Failed to register user.' });
  }
});

// Login
router.post('/login', async (req, res) => {
  try {
    const email = String(req.body.email || '').trim().toLowerCase();
    const password = String(req.body.password || '');

    if (!email || !password) {
      return res.status(400).json({ error: 'Email and password are required.' });
    }

    const [rows] = await db.query(
      `SELECT id, first_name, last_name, email, password_hash, avatar_url, cover_url
       FROM users WHERE email = ?`,
      [email]
    );
    if (rows.length === 0) {
      return res.status(401).json({ error: 'Invalid email or password.' });
    }

    const user = rows[0];
    const valid = await bcrypt.compare(password, user.password_hash);
    if (!valid) {
      return res.status(401).json({ error: 'Invalid email or password.' });
    }

    const token = signToken(user.id);
    return res.json({
      token,
      user: {
        id: user.id,
        first_name: user.first_name,
        last_name: user.last_name,
        email: user.email,
        avatar_url: user.avatar_url || null,
        cover_url: user.cover_url || null,
      },
    });
  } catch (err) {
    console.error('Login error:', err);
    return res.status(500).json({ error: 'Failed to log in.' });
  }
});

// Current user
router.get('/me', authMiddleware, async (req, res) => {
  try {
    const [rows] = await db.query(
      `SELECT id, first_name, last_name, email, avatar_url, cover_url, created_at
       FROM users WHERE id = ?`,
      [req.user.id]
    );
    if (rows.length === 0) {
      return res.status(404).json({ error: 'User not found.' });
    }
    return res.json(rows[0]);
  } catch (err) {
    console.error('Get /me error:', err);
    return res.status(500).json({ error: 'Failed to load profile.' });
  }
});

// Update avatar / cover photo URLs (uploaded via /api/upload)
router.patch('/profile-media', authMiddleware, async (req, res) => {
  try {
    const { avatarUrl, coverUrl } = req.body || {};
    const updates = [];
    const params = [];

    if (typeof avatarUrl === 'string' && avatarUrl.trim()) {
      updates.push('avatar_url = ?');
      params.push(avatarUrl.trim());
    }
    if (typeof coverUrl === 'string' && coverUrl.trim()) {
      updates.push('cover_url = ?');
      params.push(coverUrl.trim());
    }

    if (updates.length === 0) {
      return res.status(400).json({ error: 'Provide avatarUrl or coverUrl.' });
    }

    params.push(req.user.id);
    await db.query(`UPDATE users SET ${updates.join(', ')} WHERE id = ?`, params);

    const [rows] = await db.query(
      `SELECT id, first_name, last_name, email, avatar_url, cover_url, created_at
       FROM users WHERE id = ?`,
      [req.user.id]
    );
    return res.json(rows[0]);
  } catch (err) {
    console.error('Profile media update error:', err);
    return res.status(500).json({ error: 'Failed to update profile photos.' });
  }
});

module.exports = router;