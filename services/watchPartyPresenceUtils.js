/**
 * Pure Watch Party host/member presence helpers shared by websocket.js and unit tests.
 */

function isSameUserId(a, b) {
  return Boolean(a && b && String(a) === String(b));
}

function isHostOnlineInConnections(roomConns, hostId) {
  if (!roomConns || !hostId) return false;
  for (const [uid, conn] of roomConns.entries()) {
    if (isSameUserId(uid, hostId) && Boolean(conn?.socketId)) {
      return true;
    }
  }
  return false;
}

function buildActiveMembersList(roomConns, hostId) {
  if (!roomConns) return [];
  const membersList = [];
  for (const [uid, conn] of roomConns.entries()) {
    if (!conn?.socketId) continue;
    membersList.push({
      user_id: uid,
      username: conn.username,
      avatar: conn.avatar || '',
      is_host: isSameUserId(uid, hostId),
    });
  }
  return membersList;
}

function shouldPauseRoomOnUserLeave({ roomStatus, isHostUser, remainingMemberCount }) {
  return roomStatus === 'PLAYING' && (Boolean(isHostUser) || Number(remainingMemberCount) <= 0);
}

module.exports = {
  isSameUserId,
  isHostOnlineInConnections,
  buildActiveMembersList,
  shouldPauseRoomOnUserLeave,
};

