/**
 * WebSocket Server — Watch Party + Global Chat
 * 
 * Namespace /watch-party  → Room-based, JWT authenticated
 * Default namespace /      → Global chat (legacy, giữ nguyên)
 */

const { Server } = require('socket.io');
const jwt = require('jsonwebtoken');
const roomService = require('./services/roomService');
const streamHistoryService = require('./services/streamHistoryService');
const bilingualRoomRefreshService = require('./services/bilingualRoomRefreshService');
const { allowedOrigins } = require('./config/cors');
const {
  isSameUserId,
  isHostOnlineInConnections,
  buildActiveMembersList,
} = require('./services/watchPartyPresenceUtils');

function deriveWsServerOrigin(socket, room = null) {
  if (process.env.PUBLIC_SERVER_URL) {
    return String(process.env.PUBLIC_SERVER_URL).replace(/\/+$/, '');
  }
  const candidates = [
    room?.stream_url,
    room?.bilingual_data?.viCandidates?.[0]?.proxiedUrl,
    room?.bilingual_data?.enCandidates?.[0]?.proxiedUrl,
  ];
  for (const raw of candidates) {
    if (typeof raw === 'string' && raw.includes('/api/bilingual/')) {
      try {
        return new URL(raw).origin;
      } catch {
        // ignore invalid URL
      }
    }
  }
  const host = socket?.handshake?.headers?.['x-forwarded-host'] || socket?.handshake?.headers?.host || 'localhost:3001';
  const protoRaw = socket?.handshake?.headers?.['x-forwarded-proto'] || 'http';
  const proto = String(protoRaw).split(',')[0].trim() || 'http';
  return `${proto}://${host}`;
}

const GRACE_PERIOD_MS = 30000;   // 30 seconds
const HEARTBEAT_TIMEOUT_MS = 45000; // 45 seconds (3 missed heartbeats)

// ─── Tracking Maps ──────────────────────────────────────────

// Global chat
const onlineUsers = new Map(); // socketId → username

// Watch Party: track connections per room
// roomId → Map<userId, { socketId, username, heartbeatTimer, graceTimer }>
const roomConnections = new Map();

// ─── Chat Content Filtering & Sanitization ─────────────────────
const BAD_WORDS_REGEX = /\b(đụ|địt|lồn|cặc|buồi|đm|dcm|đcm|vcl|vl|clmm|vđ|chó đẻ|óc chó|fuck|fucking|bitch|asshole|bastard|cunt|dick|pussy)\b/gi;

function filterProfanity(text) {
  if (typeof text !== 'string') return '';
  return text.replace(BAD_WORDS_REGEX, '***');
}

function sanitizeChatMessage(text, maxLength = 500) {
  if (typeof text !== 'string') return '';
  const trimmed = text.trim().slice(0, maxLength);
  const escaped = trimmed
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#039;');
  return filterProfanity(escaped);
}

function initializeWebSocket(server) {
  const io = new Server(server, {
    cors: {
      origin: allowedOrigins,
      methods: ["GET", "POST"],
      credentials: true
    }
  });

  // ════════════════════════════════════════════════════════════
  //  DEFAULT NAMESPACE — Global Chat (legacy, giữ nguyên)
  // ════════════════════════════════════════════════════════════

  io.on('connection', (socket) => {
    console.log('Chat user connected:', socket.id);

    socket.on('user_join', (username) => {
      onlineUsers.set(socket.id, username);
      io.emit('user_list', Array.from(onlineUsers.values()));
      io.emit('chat_message', {
        type: 'system',
        content: `${username} joined the chat room`,
        timestamp: new Date().toISOString()
      });
    });

    socket.on('chat_message', (message) => {
      const username = onlineUsers.get(socket.id);
      if (!username) return;

      // Rate limit: 1 message per 1.5 seconds per socket
      const now = Date.now();
      if (socket.lastGlobalMsgTime && now - socket.lastGlobalMsgTime < 1500) {
        socket.emit('chat_error', { message: 'Bạn đang gửi tin nhắn quá nhanh. Vui lòng chậm lại 1-2 giây!' });
        return;
      }
      socket.lastGlobalMsgTime = now;

      const cleanContent = sanitizeChatMessage(message, 500);
      if (!cleanContent) return;

      io.emit('chat_message', {
        type: 'user',
        username: username,
        content: cleanContent,
        timestamp: new Date().toISOString()
      });
    });

    socket.on('image_message', (imageData) => {
      const username = onlineUsers.get(socket.id);
      if (!username) return;

      // Rate limit: 1 image per 3 seconds per socket
      const now = Date.now();
      if (socket.lastGlobalImgTime && now - socket.lastGlobalImgTime < 3000) {
        socket.emit('chat_error', { message: 'Vui lòng chờ ít giây trước khi gửi thêm ảnh!' });
        return;
      }
      socket.lastGlobalImgTime = now;

      // Validate base64 image data (max ~500KB)
      if (typeof imageData !== 'string' || !imageData.startsWith('data:image/') || imageData.length > 700000) {
        socket.emit('chat_error', { message: 'Ảnh không hợp lệ hoặc dung lượng vượt quá 500KB!' });
        return;
      }

      io.emit('chat_message', {
        type: 'image',
        username: username,
        content: imageData,
        timestamp: new Date().toISOString()
      });
    });

    socket.on('disconnect', () => {
      const username = onlineUsers.get(socket.id);
      if (username) {
        onlineUsers.delete(socket.id);
        io.emit('user_list', Array.from(onlineUsers.values()));
        io.emit('chat_message', {
          type: 'system',
          content: `${username} left the chat room`,
          timestamp: new Date().toISOString()
        });
      }
      console.log('Chat user disconnected:', socket.id);
    });
  });

  // ════════════════════════════════════════════════════════════
  //  WATCH PARTY NAMESPACE — /watch-party
  // ════════════════════════════════════════════════════════════

  const wpNamespace = io.of('/watch-party');

  // ─── JWT Authentication Middleware ────────────────────────

  wpNamespace.use(async (socket, next) => {
    const token = socket.handshake.auth?.token || socket.handshake.query?.token;

    if (!token) {
      return next(new Error('AUTH_ERROR: No token provided'));
    }

    try {
      const decoded = jwt.verify(token, process.env.JWT_SECRET);
      socket.userId = decoded.userId;
      socket.username = decoded.name || decoded.username || 'User';
      socket.avatar = '';

      // Fetch name and avatar from database to ensure fresh and correct details
      try {
        const User = require('./models/User');
        const user = await User.findById(decoded.userId).select('name avatar');
        if (user) {
          if (user.name) socket.username = user.name;
          if (user.avatar) socket.avatar = user.avatar;
        }
      } catch (err) {
        console.error('Failed to fetch user details in WS auth middleware:', err);
      }

      next();
    } catch (err) {
      console.error('WS Auth error:', err.message);
      return next(new Error('AUTH_ERROR: Invalid or expired token'));
    }
  });

  // ─── Connection Handler ──────────────────────────────────

  wpNamespace.on('connection', (socket) => {
    console.log(`[WP] User connected: ${socket.username} (${socket.userId})`);

    let currentRoomId = null;

    // ─── JOIN_ROOM ──────────────────────────────────────────

    socket.on('JOIN_ROOM', async ({ room_id, password }) => {
      if (!room_id) {
        socket.emit('ERROR', { message: 'Room ID is required.' });
        return;
      }

      const roomId = room_id.toUpperCase();

      // Check room exists
      const room = await roomService.getRoom(roomId);
      if (!room) {
        socket.emit('ROOM_EXPIRED', {
          message: 'Room not found or has expired.'
        });
        return;
      }

      // Check password if room is protected and joining user is not host
      const isHostUser = Boolean(room.host_id && socket.userId && String(room.host_id) === String(socket.userId));
      if (room.has_password && !isHostUser) {
        const identifier = socket.userId || socket.handshake?.address || socket.id;
        if (!password) {
          socket.emit('PASSWORD_REQUIRED', {
            code: 'PASSWORD_REQUIRED',
            message: 'Phòng này yêu cầu mã PIN 6 số để tham gia.',
          });
          return;
        }
        const verifyRes = await roomService.verifyRoomPassword(roomId, password, identifier);
        if (!verifyRes.success) {
          socket.emit('INVALID_PASSWORD', {
            code: verifyRes.locked ? 'PASSWORD_LOCKED' : 'INVALID_PASSWORD',
            message: verifyRes.error || 'Mã PIN phòng không chính xác.',
            locked: Boolean(verifyRes.locked),
            remaining_seconds: verifyRes.remaining_seconds || 0,
            attempts_left: verifyRes.attempts_left !== undefined ? verifyRes.attempts_left : 0,
          });
          return;
        }
      }

      // Check if reconnecting from grace period
      const inGrace = await roomService.isInGracePeriod(roomId, socket.userId);
      if (inGrace) {
        // Cancel grace timer
        const roomConns = roomConnections.get(roomId);
        if (roomConns && roomConns.has(socket.userId)) {
          const connInfo = roomConns.get(socket.userId);
          if (connInfo.graceTimer) clearTimeout(connInfo.graceTimer);
        }
        await roomService.endGracePeriod(roomId, socket.userId);
        console.log(`[WP] User ${socket.username} reconnected to ${roomId} (grace period cancelled)`);
      }

      // Atomic join
      const joinResult = await roomService.joinRoom(roomId, socket.userId);
      if (!joinResult.success) {
        socket.emit('ERROR', {
          message: `This room is full (${room.max_users}/${room.max_users}). Please wait for someone to leave.`
        });
        return;
      }

      // Join Socket.IO room
      socket.join(`room:${roomId}`);
      currentRoomId = roomId;

      // Track connection
      if (!roomConnections.has(roomId)) {
        roomConnections.set(roomId, new Map());
      }
      const roomConns = roomConnections.get(roomId);
      
      // Clear old heartbeat timer if reconnecting
      if (roomConns.has(socket.userId)) {
        const old = roomConns.get(socket.userId);
        if (old.heartbeatTimer) clearTimeout(old.heartbeatTimer);
      }

      roomConns.set(socket.userId, {
        socketId: socket.id,
        username: socket.username,
        avatar: socket.avatar || '',
        heartbeatTimer: startHeartbeatTimer(socket, roomId),
        graceTimer: null,
      });

      // Get updated member count
      const memberCount = await roomService.getRoomMembers(roomId);
      const isUserHost = isSameUserId(room.host_id, socket.userId);
      const membersList = buildActiveMembersList(roomConns, room.host_id);
      const hostOnline = isHostOnlineInConnections(roomConns, room.host_id);

      let effectiveStatus = room.status;
      if (!hostOnline && effectiveStatus === 'PLAYING') {
        await roomService.updateStatus(roomId, 'PAUSED');
        effectiveStatus = 'PAUSED';
      }

      // Send room status to the joining user
      const roomStatus = {
        status: effectiveStatus,
        position_sec: room.current_pos,
        force_sync: room.force_sync,
        member_count: memberCount.length,
        max_users: room.max_users,
        title: room.title,
        host_name: room.host_name,
        is_host: isUserHost,
        host_online: hostOnline,
        has_password: Boolean(room.has_password),
        pin: isUserHost ? (room.pin || '') : undefined,
        members: membersList,
        audio: room.audio || '',
        content_type: room.content_type || '',
        season: room.season || null,
        current_episode: room.current_episode || null,
        episode_playlist: room.episode_playlist || [],
        movie_id: room.movie_id || '',
      };

      // Host gets stream_url, viewer gets it via WebSocket (needed for HLS.js)
      roomStatus.stream_url = room.stream_url;
      roomStatus.bilingual_data = room.bilingual_data || null;

      socket.emit('ROOM_STATUS', roomStatus);

      // Notify others in room (always notify, including reconnects from grace period)
      socket.to(`room:${roomId}`).emit('USER_JOINED', {
        user_id: socket.userId,
        username: socket.username,
        avatar: socket.avatar || '',
        member_count: memberCount.length,
        is_host: isUserHost,
        host_online: hostOnline,
      });

      console.log(`[WP] ${socket.username} joined ${roomId} (${joinResult.reason})`);
    });

    // ─── HOST-ONLY: PLAY / PAUSE / SEEK ─────────────────────

    socket.on('PLAY', async ({ position_sec }) => {
      if (!currentRoomId) return;
      if (!await roomService.isHost(currentRoomId, socket.userId)) return;

      await roomService.updateStatus(currentRoomId, 'PLAYING');
      await roomService.updatePosition(currentRoomId, position_sec || 0);

      wpNamespace.to(`room:${currentRoomId}`).emit('PLAY', {
        position_sec: position_sec || 0,
      });
    });

    socket.on('PAUSE', async ({ position_sec }) => {
      if (!currentRoomId) return;
      if (!await roomService.isHost(currentRoomId, socket.userId)) return;

      await roomService.updateStatus(currentRoomId, 'PAUSED');
      await roomService.updatePosition(currentRoomId, position_sec || 0);

      wpNamespace.to(`room:${currentRoomId}`).emit('PAUSE', {
        position_sec: position_sec || 0,
      });
    });

    socket.on('SEEK', async ({ position_sec }) => {
      if (!currentRoomId) return;

      const room = await roomService.getRoom(currentRoomId);
      if (!room) return;

      const isUserHost = isSameUserId(room.host_id, socket.userId);

      if (isUserHost) {
        // Host seek → broadcast to all
        await roomService.updatePosition(currentRoomId, position_sec);
        wpNamespace.to(`room:${currentRoomId}`).emit('SEEK', { position_sec });
      } else if (!room.force_sync) {
        // Viewer seek (only when force_sync is off AND host is online) → only applies to themselves
        const roomConns = roomConnections.get(currentRoomId);
        if (!isHostOnlineInConnections(roomConns, room.host_id)) return;
        socket.emit('SEEK', { position_sec });
      }
      // If force_sync is true and viewer tries to seek → ignore
    });

    // ─── HOST-ONLY: SYNC_TOGGLE ─────────────────────────────

    socket.on('SYNC_TOGGLE', async ({ force_sync }) => {
      if (!currentRoomId) return;
      if (!await roomService.isHost(currentRoomId, socket.userId)) return;

      await roomService.updateRoom(currentRoomId, { force_sync: force_sync ? 'true' : 'false' });

      wpNamespace.to(`room:${currentRoomId}`).emit('SYNC_TOGGLE', {
        force_sync: !!force_sync,
      });
    });

    // ─── HOST-ONLY: CHANGE (stream URL) ─────────────────────

    socket.on('CHANGE', async ({ stream_url, title, current_episode, bilingual_data }) => {
      if (!currentRoomId) return;
      if (!await roomService.isHost(currentRoomId, socket.userId)) return;

      const room = await roomService.getRoom(currentRoomId);
      if (!room) return;

      if (stream_url && !roomService.isValidStreamUrl(stream_url)) {
        socket.emit('ERROR', {
          message: 'Invalid stream URL. Please provide a valid .m3u8 link.'
        });
        return;
      }

      let effectiveStreamUrl = stream_url;
      let effectiveBilingualData = room.audio === 'bilingual' && bilingual_data !== undefined
        ? roomService.sanitizeBilingualData(bilingual_data)
        : undefined;

      if (room.audio === 'bilingual' && effectiveBilingualData?.bilingualMeta?.needsProxy) {
        try {
          const wrapped = bilingualRoomRefreshService.wrapRoomBilingualStream({
            roomId: currentRoomId,
            streamUrl: effectiveStreamUrl,
            bilingualData: effectiveBilingualData,
            movieId: room.movie_id || '',
            contentType: room.content_type || '',
            season: room.season,
            episode: current_episode || room.current_episode,
            serverOrigin: deriveWsServerOrigin(socket, room),
            io,
          });
          effectiveStreamUrl = wrapped.streamUrl;
          effectiveBilingualData = wrapped.bilingualData;
        } catch (wrapErr) {
          console.warn('[WP] Failed to wrap changed bilingual stream:', wrapErr?.message || wrapErr);
        }
      }

      await roomService.updateStream(currentRoomId, effectiveStreamUrl, title, {
        currentEpisode: current_episode,
        ...(effectiveBilingualData !== undefined ? { bilingualData: effectiveBilingualData } : {}),
      });

      try {
        await streamHistoryService.recordCreatedStream({
          hostId: socket.userId,
          roomId: currentRoomId,
          title: title || room.title,
          streamUrl: stream_url,
          movieId: room.movie_id || '',
          audio: room.audio || '',
          contentType: room.content_type || '',
          season: room.season,
          episode: current_episode || room.current_episode,
          episodePlaylist: room.episode_playlist || [],
          bilingualMeta: effectiveBilingualData?.bilingualMeta || null,
        });
      } catch (historyError) {
        console.error('[WP] Record stream history error:', historyError);
      }

      wpNamespace.to(`room:${currentRoomId}`).emit('CHANGE', {
        stream_url: effectiveStreamUrl,
        title: title || '',
        current_episode: current_episode || null,
        ...(effectiveBilingualData !== undefined ? { bilingual_data: effectiveBilingualData } : {}),
      });
    });

    // ─── ALL MEMBERS: REFRESH_STREAM (silent bilingual renewal) ──

    socket.on('REFRESH_STREAM', async (payload = {}) => {
      if (!currentRoomId) return;
      try {
        const room = await roomService.getRoom(currentRoomId);
        if (!room || room.audio !== 'bilingual') return;
        const isHostUser = String(room.host_id) === String(socket.userId);
        const forceDifferentProvider = isHostUser && Boolean(payload?.force_different_provider);
        const reason = typeof payload?.reason === 'string' ? payload.reason.slice(0, 60) : 'client_refresh';
        await bilingualRoomRefreshService.refreshBilingualRoomStream({
          roomId: currentRoomId,
          serverOrigin: deriveWsServerOrigin(socket, room),
          io,
          reason,
          forceDifferentProvider,
        });
      } catch (refreshError) {
        console.error('[WP] REFRESH_STREAM error:', refreshError?.message || refreshError);
      }
    });

    // ─── HOST-ONLY: KICK ────────────────────────────────────

    socket.on('KICK', async ({ target_user_id }) => {
      if (!currentRoomId) return;
      if (!await roomService.isHost(currentRoomId, socket.userId)) return;
      if (target_user_id === socket.userId) return; // Can't kick yourself

      // Remove from Redis
      await roomService.leaveRoom(currentRoomId, target_user_id);

      // Find target socket and kick
      const roomConns = roomConnections.get(currentRoomId);
      if (roomConns && roomConns.has(target_user_id)) {
        const targetConn = roomConns.get(target_user_id);
        const targetSocket = wpNamespace.sockets.get(targetConn.socketId);
        if (targetSocket) {
          targetSocket.emit('KICK', {
            user_id: target_user_id,
            message: 'You have been removed from the room.'
          });
          targetSocket.leave(`room:${currentRoomId}`);
        }
        if (targetConn.heartbeatTimer) clearTimeout(targetConn.heartbeatTimer);
        roomConns.delete(target_user_id);
      }

      // Notify remaining members
      const members = await roomService.getRoomMembers(currentRoomId);
      const room = await roomService.getRoom(currentRoomId);
      wpNamespace.to(`room:${currentRoomId}`).emit('USER_LEFT', {
        user_id: target_user_id,
        username: 'User',
        member_count: members.length,
        is_host: false,
        host_online: room ? isHostOnlineInConnections(roomConnections.get(currentRoomId), room.host_id) : true,
      });
    });

    // ─── ALL: SYNC_POSITION (host sends every 10s) ──────────

    socket.on('SYNC_POSITION', async ({ position_sec }) => {
      if (!currentRoomId) return;
      if (!await roomService.isHost(currentRoomId, socket.userId)) return;

      await roomService.updatePosition(currentRoomId, position_sec);

      // Broadcast to viewers for drift correction
      socket.to(`room:${currentRoomId}`).emit('SYNC_POSITION', {
        position_sec,
      });
    });

    // ─── HOST-ONLY: BUFFERING / BUFFER_END ──────────────────

    socket.on('HOST_BUFFERING', async () => {
      if (!currentRoomId) return;
      if (!await roomService.isHost(currentRoomId, socket.userId)) return;

      socket.to(`room:${currentRoomId}`).emit('HOST_BUFFERING');
    });

    socket.on('HOST_BUFFER_END', async ({ position_sec }) => {
      if (!currentRoomId) return;
      if (!await roomService.isHost(currentRoomId, socket.userId)) return;

      if (position_sec !== undefined) {
        await roomService.updatePosition(currentRoomId, position_sec);
      }

      socket.to(`room:${currentRoomId}`).emit('HOST_BUFFER_END', {
        position_sec: position_sec || 0,
      });
    });

    // ─── ALL: HEARTBEAT ─────────────────────────────────────

    socket.on('HEARTBEAT', () => {
      if (!currentRoomId) return;

      const roomConns = roomConnections.get(currentRoomId);
      if (roomConns && roomConns.has(socket.userId)) {
        const connInfo = roomConns.get(socket.userId);
        // Reset heartbeat timer
        if (connInfo.heartbeatTimer) clearTimeout(connInfo.heartbeatTimer);
        connInfo.heartbeatTimer = startHeartbeatTimer(socket, currentRoomId);
      }
    });

    // ─── ALL: CHAT ──────────────────────────────────────────

    socket.on('CHAT', ({ message }) => {
      if (!currentRoomId) return;
      if (!message || typeof message !== 'string' || message.trim().length === 0) return;

      // Rate limit: tối đa 3 tin nhắn trong 2 giây
      const now = Date.now();
      if (!socket.chatRateLimit || now > socket.chatRateLimit.resetTime) {
        socket.chatRateLimit = { count: 1, resetTime: now + 2000 };
      } else {
        socket.chatRateLimit.count += 1;
        if (socket.chatRateLimit.count > 3) {
          socket.emit('ERROR', { message: 'Bạn đang gửi tin nhắn quá nhanh. Vui lòng chậm lại một chút!' });
          return;
        }
      }

      const cleanMessage = sanitizeChatMessage(message, 500);
      if (!cleanMessage) return;

      wpNamespace.to(`room:${currentRoomId}`).emit('CHAT', {
        user_id: socket.userId,
        username: socket.username,
        message: cleanMessage,
        sent_at: new Date().toISOString(),
      });
    });

    // ─── ALL: EMOJI_REACTION ────────────────────────────────

    socket.on('EMOJI_REACTION', ({ emoji }) => {
      if (!currentRoomId) return;
      if (!emoji) return;

      // Rate limit: tối đa 5 emoji trong 2 giây
      const now = Date.now();
      if (!socket.emojiRateLimit || now > socket.emojiRateLimit.resetTime) {
        socket.emojiRateLimit = { count: 1, resetTime: now + 2000 };
      } else {
        socket.emojiRateLimit.count += 1;
        if (socket.emojiRateLimit.count > 5) {
          socket.emit('ERROR', { message: 'Thả cảm xúc chậm lại một chút nhé!' });
          return;
        }
      }

      wpNamespace.to(`room:${currentRoomId}`).emit('EMOJI_REACTION', {
        user_id: socket.userId,
        username: socket.username,
        emoji,
        sent_at: new Date().toISOString(),
      });
    });

    // ─── LEAVE_ROOM (intentional exit — skip grace period) ────

    let leftIntentionally = false;

    socket.on('LEAVE_ROOM', async (payload = {}) => {
      if (!currentRoomId) return;

      const roomId = currentRoomId;
      const roomConns = roomConnections.get(roomId);
      const existingConn = roomConns?.get(socket.userId);
      if (existingConn && existingConn.socketId && existingConn.socketId !== socket.id) {
        socket.leave(`room:${roomId}`);
        currentRoomId = null;
        return;
      }

      leftIntentionally = true;
      console.log(`[WP] ${socket.username} intentionally left ${roomId}`);

      const room = await roomService.getRoom(roomId);
      const isHostUser = isSameUserId(room?.host_id, socket.userId);
      let pausePositionSec = room?.current_pos || 0;
      if (
        isHostUser &&
        typeof payload?.position_sec === 'number' &&
        Number.isFinite(payload.position_sec) &&
        payload.position_sec >= 0
      ) {
        await roomService.updatePosition(roomId, payload.position_sec);
        pausePositionSec = payload.position_sec;
      }

      // Immediately remove from room (no grace period) and pause if host left while PLAYING
      await roomService.leaveRoom(roomId, socket.userId);

      // Clean up connection tracking BEFORE computing hostOnline
      if (roomConns) {
        const connInfo = roomConns.get(socket.userId);
        if (connInfo) {
          if (connInfo.heartbeatTimer) clearTimeout(connInfo.heartbeatTimer);
          if (connInfo.graceTimer) clearTimeout(connInfo.graceTimer);
        }
        roomConns.delete(socket.userId);
        if (roomConns.size === 0) {
          roomConnections.delete(roomId);
        }
      }

      const hostOnline = isHostOnlineInConnections(roomConnections.get(roomId), room?.host_id);
      const members = await roomService.getRoomMembers(roomId);
      socket.to(`room:${roomId}`).emit('USER_LEFT', {
        user_id: socket.userId,
        username: socket.username,
        member_count: members.length,
        is_host: isHostUser,
        host_online: hostOnline,
        ...(isHostUser ? { position_sec: pausePositionSec, status: 'PAUSED' } : {}),
      });

      socket.leave(`room:${roomId}`);
      currentRoomId = null;
    });

    // ─── DISCONNECT ─────────────────────────────────────────

    socket.on('disconnect', async () => {
      console.log(`[WP] User disconnected: ${socket.username} (${socket.userId})`);

      if (!currentRoomId) return;

      // If user already left intentionally, skip grace period
      if (leftIntentionally) {
        console.log(`[WP] ${socket.username} disconnected after intentional leave — no grace period`);
        return;
      }

      const roomId = currentRoomId;
      const roomConns = roomConnections.get(roomId);
      if (!roomConns || !roomConns.has(socket.userId)) return;

      const connInfo = roomConns.get(socket.userId);
      if (connInfo.socketId && connInfo.socketId !== socket.id) {
        return;
      }

      if (connInfo.heartbeatTimer) clearTimeout(connInfo.heartbeatTimer);
      connInfo.socketId = null; // Socket is gone BEFORE computing hostOnline

      const room = await roomService.getRoom(roomId);
      const isHostUser = isSameUserId(room?.host_id, socket.userId);
      if (isHostUser && room?.status === 'PLAYING') {
        await roomService.updateStatus(roomId, 'PAUSED');
      }

      // Start grace period (keep slot reserved for reconnection)
      await roomService.startGracePeriod(roomId, socket.userId);

      // ★ Immediately notify others that user left (no delay!)
      const members = await roomService.getRoomMembers(roomId);
      const hostOnline = isHostOnlineInConnections(roomConns, room?.host_id);
      socket.to(`room:${roomId}`).emit('USER_LEFT', {
        user_id: socket.userId,
        username: socket.username,
        member_count: Math.max(0, members.length - 1), // -1 because user is still in Redis during grace
        is_host: isHostUser,
        host_online: hostOnline,
        ...(isHostUser ? { position_sec: room?.current_pos || 0, status: 'PAUSED' } : {}),
      });

      const graceTimer = setTimeout(async () => {
        await handleGraceExpired(roomId, socket.userId, socket.username);
      }, GRACE_PERIOD_MS);

      connInfo.graceTimer = graceTimer;

      console.log(`[WP] Grace period started for ${socket.username} in ${roomId} (30s)`);
    });
  });

  // ─── Grace Period Expiry Handler ──────────────────────────

  async function handleGraceExpired(roomId, userId, username) {
    console.log(`[WP] Grace period expired for ${username} in ${roomId}`);

    await roomService.endGracePeriod(roomId, userId);

    // Remove user from room (both host and viewer)
    await roomService.leaveRoom(roomId, userId);

    // Clean up connection tracking
    const roomConns = roomConnections.get(roomId);
    if (roomConns) {
      roomConns.delete(userId);
      if (roomConns.size === 0) {
        roomConnections.delete(roomId);
      }
    }

    console.log(`[WP] ${username} permanently left ${roomId}`);
  }

  // ─── Heartbeat Timer ──────────────────────────────────────

  function startHeartbeatTimer(socket, roomId) {
    return setTimeout(async () => {
      console.log(`[WP] Heartbeat timeout for ${socket.username} in ${roomId}`);
      // Treat as disconnect → trigger grace period
      socket.disconnect(true);
    }, HEARTBEAT_TIMEOUT_MS);
  }

  return io;
}

module.exports = initializeWebSocket;
