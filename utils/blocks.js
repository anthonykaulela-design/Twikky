const db = require('../db');

async function getBlockState(userA, userB) {
  const a = Number(userA);
  const b = Number(userB);
  const [rows] = await db.query(
    `SELECT blocker_id, blocked_id, block_type
     FROM blocks
     WHERE (blocker_id = ? AND blocked_id = ?)
        OR (blocker_id = ? AND blocked_id = ?)`,
    [a, b, b, a]
  );

  const state = {
    aBlockedBProfile: false,
    bBlockedAProfile: false,
    aBlockedBMessages: false,
    bBlockedAMessages: false,
    anyProfileBlock: false,
    canViewProfile: true,
    canSendMessage: true,
  };

  for (const r of rows) {
    const blocker = Number(r.blocker_id);
    const blocked = Number(r.blocked_id);
    if (r.block_type === 'profile') {
      if (blocker === a && blocked === b) state.aBlockedBProfile = true;
      if (blocker === b && blocked === a) state.bBlockedAProfile = true;
    } else if (r.block_type === 'messages') {
      if (blocker === a && blocked === b) state.aBlockedBMessages = true;
      if (blocker === b && blocked === a) state.bBlockedAMessages = true;
    }
  }

  state.anyProfileBlock = state.aBlockedBProfile || state.bBlockedAProfile;
  state.canViewProfile = !state.anyProfileBlock;
  // Message blocks are directional: if B blocked A from messaging, A cannot message B,
  // while B can still see A's profile/posts if there is no profile block.
  state.canSendMessage = !state.anyProfileBlock && !state.bBlockedAMessages;

  return state;
}

module.exports = { getBlockState };