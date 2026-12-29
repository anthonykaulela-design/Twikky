const express = require('express');
const db = require('../db');
const authMiddleware = require('../middleware/auth');
const { getBlockState } = require('../utils/blocks');
const { getPostAuthorColumn, normalizePhone } = require('../utils/schemaHelper');

const router = express.Router();

const ALLOWED_VISIBILITY = new Set(['everyone', 'friends', 'only_me']);

// PATCH /api/users/me — Update name, phone, bio, about, school, university, relationship, stats visibility
router.patch('/me', authMiddleware, async (req, res) => {
  try {
    const userId = Number(req.user.id);
    const [existingRows] = await db.query(`SELECT * FROM users WHERE id = ?`, [userId]);
    if (!existingRows.length) {
      return res.status(404).json({ error: 'User not found.' });
    }
    const cur = existingRows[0];

    const firstName = req.body.first_name !== undefined
      ? String(req.body.first_name).trim()
      : req.body.firstName !== undefined ? String(req.body.firstName).trim() : cur.first_name;
    const lastName = req.body.last_name !== undefined
      ? String(req.body.last_name).trim()
      : req.body.lastName !== undefined ? String(req.body.lastName).trim() : cur.last_name;

    if (!firstName || !lastName) {
      return res.status(400).json({ error: 'First and last name are required.' });
    }

    const phone = req.body.phone !== undefined ? normalizePhone(req.body.phone) || null : cur.phone;
    const bio = req.body.bio !== undefined ? String(req.body.bio).trim() || null : cur.bio;
    const about = req.body.about !== undefined ? String(req.body.about).trim() || null : cur.about;
    const school = req.body.school !== undefined ? String(req.body.school).trim() || null : cur.school;
    const university = req.body.university !== undefined ? String(req.body.university).trim() || null : cur.university;
    const relationshipStatus = req.body.relationship_status !== undefined
      ? String(req.body.relationship_status).trim() || null
      : cur.relationship_status;

    let statsVisibility = cur.stats_visibility || 'everyone';
    if (req.body.stats_visibility !== undefined) {
      if (!ALLOWED_VISIBILITY.has(req.body.stats_visibility)) {
        return res.status(400).json({ error: 'Invalid stats visibility option.' });
      }
      statsVisibility = req.body.stats_visibility;
    }

    await db.query(
      `UPDATE users
       SET first_name = ?, last_name = ?, phone = ?, bio = ?, about = ?,
           school = ?, university = ?, relationship_status = ?, stats_visibility = ?
       WHERE id = ?`,
      [firstName, lastName, phone, bio, about, school, university, relationshipStatus, statsVisibility, userId]
    );

    const [updated] = await db.query(
      `SELECT id, first_name, last_name, email, phone, avatar_url, cover_url,
              bio, about, school, university, relationship_status, stats_visibility,
              is_online, last_seen_at, contacts_consent, created_at
       FROM users WHERE id = ?`,
      [userId]
    );
    return res.json(updated[0]);
  } catch (err) {
    console.error('Update profile error:', err);
    return res.status(500).json({ error: 'Failed to update profile.' });
  }
});

// GET /api/users/:id — Profile, active status, privacy-gated counts, relationship, blocks & posts
router.get('/:id', authMiddleware, async (req, res) => {
  try {
    const viewerId = Number(req.user.id);
    const targetId = Number(req.params.id);
    if (!targetId) {
      return res.status(400).json({ error: 'Invalid user ID.' });
    }

    const [users] = await db.query(
      `SELECT id, first_name, last_name, email, phone, avatar_url, cover_url,
              bio, about, school, university, relationship_status, stats_visibility,
              is_online, last_seen_at, created_at
       FROM users WHERE id = ?`,
      [targetId]
    );
    if (!users.length) {
      return res.status(404).json({ error: 'User not found.' });
    }

    const blockState = await getBlockState(viewerId, targetId);
    const isSelf = viewerId === targetId;

    const [friends] = await db.query(
      `SELECT id, sender_id, status FROM friend_requests
       WHERE (sender_id = ? AND receiver_id = ?)
          OR (sender_id = ? AND receiver_id = ?)
       LIMIT 1`,
      [viewerId, targetId, targetId, viewerId]
    );
    const isFriend = friends.length > 0 && friends[0].status === 'accepted';

    const [followRows] = await db.query(
      `SELECT 1 FROM follows WHERE follower_id = ? AND following_id = ? LIMIT 1`,
      [viewerId, targetId]
    );

    // If profile-blocked in either direction, hide profile & non-group posts
    if (!isSelf && blockState.anyProfileBlock) {
      return res.status(403).json({
        error: 'Profile unavailable.',
        blocked: true,
        block_state: blockState,
      });
    }

    const target = users[0];
    const visibility = target.stats_visibility || 'everyone';
    const canSeeStats =
      isSelf ||
      visibility === 'everyone' ||
      (visibility === 'friends' && isFriend);

    const [[friendCountRow]] = await db.query(
      `SELECT COUNT(*) AS cnt FROM friend_requests
       WHERE status = 'accepted' AND (sender_id = ? OR receiver_id = ?)`,
      [targetId, targetId]
    );
    const [[followerCountRow]] = await db.query(
      `SELECT COUNT(*) AS cnt FROM follows WHERE following_id = ?`,
      [targetId]
    );

    const authorCol = await getPostAuthorColumn();
    const [posts] = await db.query(
      `SELECT p.*, p.${authorCol} AS author_id, u.first_name, u.last_name, u.avatar_url,
              (SELECT COUNT(*) FROM reactions r WHERE r.post_id = p.id) AS reaction_count,
              (SELECT COUNT(*) FROM comments c WHERE c.post_id = p.id) AS comment_count,
              (SELECT r.type FROM reactions r WHERE r.post_id = p.id AND r.user_id = ? LIMIT 1) AS my_reaction
       FROM posts p
       JOIN users u ON u.id = p.${authorCol}
       WHERE p.${authorCol} = ?
         AND (
           ? = 1
           OR p.privacy = 'public'
           OR (p.privacy = 'friends' AND ? = 1)
         )
       ORDER BY p.created_at DESC
       LIMIT 50`,
      [viewerId, targetId, isSelf ? 1 : 0, isFriend ? 1 : 0]
    );

    return res.json({
      user: {
        ...target,
        phone: isSelf ? target.phone : null,
      },
      stats: {
        visibility,
        can_see_stats: canSeeStats,
        friends_count: canSeeStats ? Number(friendCountRow.cnt) : null,
        followers_count: canSeeStats ? Number(followerCountRow.cnt) : null,
      },
      relationship: {
        is_self: isSelf,
        is_friend: isFriend,
        friend_request: friends[0] || null,
        is_following: followRows.length > 0,
      },
      block_state: blockState,
      posts,
    });
  } catch (err) {
    console.error('Get user profile error:', err);
    return res.status(500).json({ error: 'Failed to load user profile.' });
  }
});

module.exports = router;