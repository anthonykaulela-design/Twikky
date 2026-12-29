const express = require('express');
const db = require('../db');
const auth = require('../middleware/auth');

const router = express.Router();

router.get('/', auth, async (req, res) => {
  try {
    const userId = Number(req.user.id);
    const [rows] = await db.query(
      `SELECT gc.*,
              (SELECT COUNT(*) FROM group_chat_members gcm2 WHERE gcm2.chat_id = gc.id) AS member_count,
              (SELECT body FROM group_chat_messages m WHERE m.chat_id = gc.id ORDER BY m.id DESC LIMIT 1) AS last_message
       FROM group_chats gc
       JOIN group_chat_members gcm ON gcm.chat_id = gc.id
       WHERE gcm.user_id = ?
       ORDER BY gc.created_at DESC`,
      [userId]
    );
    res.json(rows);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

router.post('/', auth, async (req, res) => {
  try {
    const name = String(req.body.name || '').trim();
    const memberIds = Array.isArray(req.body.memberIds) ? req.body.memberIds.map(Number).filter(Boolean) : [];
    if (!name) return res.status(400).json({ error: 'Group chat name is required.' });

    const [result] = await db.query('INSERT INTO group_chats (name, created_by) VALUES (?, ?)', [name, req.user.id]);
    const chatId = result.insertId;
    const uniqueMembers = Array.from(new Set([Number(req.user.id), ...memberIds]));
    for (const uid of uniqueMembers) {
      await db.query('INSERT IGNORE INTO group_chat_members (chat_id, user_id) VALUES (?, ?)', [chatId, uid]);
    }
    res.status(201).json({ id: chatId, name, members: uniqueMembers });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

router.get('/:id/messages', auth, async (req, res) => {
  try {
    const chatId = Number(req.params.id);
    const [mem] = await db.query('SELECT 1 FROM group_chat_members WHERE chat_id = ? AND user_id = ?', [chatId, req.user.id]);
    if (!mem.length) return res.status(403).json({ error: 'Not a member of this group chat.' });
    const [rows] = await db.query(
      `SELECT m.*, u.first_name, u.last_name, u.avatar_url
       FROM group_chat_messages m
       JOIN users u ON u.id = m.sender_id
       WHERE m.chat_id = ?
       ORDER BY m.id ASC LIMIT 200`,
      [chatId]
    );
    res.json(rows);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

router.post('/:id/messages', auth, async (req, res) => {
  try {
    const chatId = Number(req.params.id);
    const [mem] = await db.query('SELECT 1 FROM group_chat_members WHERE chat_id = ? AND user_id = ?', [chatId, req.user.id]);
    if (!mem.length) return res.status(403).json({ error: 'Not a member of this group chat.' });
    const body = String(req.body.body || '').trim();
    const messageType = ['text', 'voice', 'video', 'image'].includes(req.body.messageType) ? req.body.messageType : 'text';
    const mediaUrl = req.body.mediaUrl || null;
    const isE2ee = req.body.isE2ee === false ? 0 : 1;
    if (!body && !mediaUrl) return res.status(400).json({ error: 'Message body or media required.' });

    const [result] = await db.query(
      'INSERT INTO group_chat_messages (chat_id, sender_id, body, is_e2ee, message_type, media_url) VALUES (?, ?, ?, ?, ?, ?)',
      [chatId, req.user.id, body, isE2ee, messageType, mediaUrl]
    );
    res.status(201).json({ id: result.insertId, chat_id: chatId, sender_id: req.user.id, body, is_e2ee: isE2ee, message_type: messageType, media_url: mediaUrl });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

module.exports = router;
