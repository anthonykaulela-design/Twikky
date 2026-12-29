const express = require('express');
const db = require('../db');
const authMiddleware = require('../middleware/auth');
const { normalizePhone } = require('../utils/schemaHelper');

const router = express.Router();

// POST /api/presence/heartbeat — Marks current user online & updates last_seen_at
router.post('/heartbeat', authMiddleware, async (req, res) => {
  try {
    const userId = Number(req.user.id);
    await db.query(
      `UPDATE users SET is_online = 1, last_seen_at = NOW() WHERE id = ?`,
      [userId]
    );
    return res.json({ online: true, last_seen_at: new Date().toISOString() });
  } catch (err) {
    console.error('Heartbeat error:', err);
    return res.status(500).json({ error: 'Failed to update presence.' });
  }
});

// POST /api/presence/offline — Marks current user offline (e.g. logout / pagehide)
router.post('/offline', authMiddleware, async (req, res) => {
  try {
    const userId = Number(req.user.id);
    await db.query(
      `UPDATE users SET is_online = 0, last_seen_at = NOW() WHERE id = ?`,
      [userId]
    );
    return res.json({ online: false });
  } catch (err) {
    console.error('Offline presence error:', err);
    return res.status(500).json({ error: 'Failed to update presence.' });
  }
});

// GET /api/presence/unread-summary — Total unread messages + per-sender counts
router.get('/unread-summary', authMiddleware, async (req, res) => {
  try {
    const userId = Number(req.user.id);
    const [rows] = await db.query(
      `SELECT m.sender_id,
              COUNT(*) AS unread_count,
              MAX(m.id) AS latest_message_id,
              MAX(m.created_at) AS latest_at
       FROM messages m
       WHERE m.receiver_id = ? AND m.is_read = 0
         AND NOT EXISTS (
           SELECT 1 FROM blocks b
           WHERE b.blocker_id = ? AND b.blocked_id = m.sender_id AND b.block_type = 'profile'
         )
       GROUP BY m.sender_id`,
      [userId, userId]
    );

    const totalUnread = rows.reduce((sum, r) => sum + Number(r.unread_count || 0), 0);
    return res.json({ total_unread: totalUnread, by_sender: rows });
  } catch (err) {
    console.error('Unread summary error:', err);
    return res.status(500).json({ error: 'Failed to load unread summary.' });
  }
});

// POST /api/presence/contacts-consent — Optional consent toggle (decline sets 0 & clears contacts)
router.post('/contacts-consent', authMiddleware, async (req, res) => {
  try {
    const userId = Number(req.user.id);
    const allowed = Boolean(req.body.allowed);

    if (!allowed) {
      await db.query(
        `UPDATE users SET contacts_consent = 0 WHERE id = ?`,
        [userId]
      );
      await db.query(`DELETE FROM user_contacts WHERE owner_id = ?`, [userId]);
      return res.json({ contacts_consent: false, cleared: true });
    }

    await db.query(
      `UPDATE users SET contacts_consent = 1, contacts_updated_at = NOW() WHERE id = ?`,
      [userId]
    );
    return res.json({ contacts_consent: true });
  } catch (err) {
    console.error('Contacts consent error:', err);
    return res.status(500).json({ error: 'Failed to update contacts consent.' });
  }
});

// POST /api/presence/contacts-sync — Sync user's optional address book for unique PYMK
router.post('/contacts-sync', authMiddleware, async (req, res) => {
  try {
    const userId = Number(req.user.id);
    const [uRows] = await db.query(
      `SELECT contacts_consent FROM users WHERE id = ?`,
      [userId]
    );
    if (!uRows.length || !uRows[0].contacts_consent) {
      return res.status(403).json({ error: 'Contacts permission not granted.' });
    }

    const contacts = Array.isArray(req.body.contacts) ? req.body.contacts.slice(0, 500) : [];
    await db.query(`DELETE FROM user_contacts WHERE owner_id = ?`, [userId]);

    let matchedCount = 0;
    for (const c of contacts) {
      const name = c?.name ? String(c.name).trim().slice(0, 160) : null;
      const email = c?.email ? String(c.email).trim().toLowerCase().slice(0, 255) : null;
      const phone = c?.phone ? normalizePhone(c.phone).slice(0, 32) : null;
      if (!email && !phone) continue;

      let matchedUserId = null;
      if (email) {
        const [mEmail] = await db.query(
          `SELECT id FROM users WHERE LOWER(email) = ? AND id != ? LIMIT 1`,
          [email, userId]
        );
        if (mEmail.length) matchedUserId = mEmail[0].id;
      }
      if (!matchedUserId && phone) {
        const [mPhone] = await db.query(
          `SELECT id FROM users WHERE phone = ? AND id != ? LIMIT 1`,
          [phone, userId]
        );
        if (mPhone.length) matchedUserId = mPhone[0].id;
      }
      if (matchedUserId) matchedCount += 1;

      await db.query(
        `INSERT INTO user_contacts (owner_id, contact_name, contact_email, contact_phone, matched_user_id)
         VALUES (?, ?, ?, ?, ?)`,
        [userId, name, email, phone, matchedUserId]
      );
    }

    await db.query(
      `UPDATE users SET contacts_updated_at = NOW() WHERE id = ?`,
      [userId]
    );

    return res.json({ synced: contacts.length, matched: matchedCount });
  } catch (err) {
    console.error('Contacts sync error:', err);
    return res.status(500).json({ error: 'Failed to sync contacts.' });
  }
});

module.exports = router;