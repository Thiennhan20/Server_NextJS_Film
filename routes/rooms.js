/**
 * REST API Routes — Watch Party Rooms
 * 
 * POST   /api/rooms            → Tạo phòng mới
 * GET    /api/rooms/:id        → Lấy thông tin phòng
 * DELETE /api/rooms/:id        → Host kết thúc phòng
 * PATCH  /api/rooms/:id/stream → Host đổi link phim
 */

const express = require('express');
const router = express.Router();
const auth = require('../middleware/auth');
const roomService = require('../services/roomService');
const streamHistoryService = require('../services/streamHistoryService');
const redisClient = require('../config/redis');
const notificationService = require('../services/notificationService');
const bilingualRoomRefreshService = require('../services/bilingualRoomRefreshService');
const User = require('../models/User');

const COMMUNITY_PICKS_CACHE_KEY = 'cache:community_picks_v2';
const COMMUNITY_PICKS_TTL = 8 * 3600; // 8 hours (28,800 seconds)

function getServerOrigin(req) {
  return `${req.protocol || 'http'}://${req.get('host') || 'localhost:3001'}`;
}

function normalizeAudioFlag(audio) {
  const clean = String(audio || '').trim();
  return /^bilingual(?:-|$)/i.test(clean) ? 'bilingual' : clean;
}

// ─── GET /api/rooms/public — Public listing (no auth required) ──
router.get('/public', async (req, res) => {
  try {
    const rooms = await roomService.listActiveRooms();
    // Return limited info for public view (no stream_url)
    const publicRooms = rooms.map(r => ({
      room_id: r.room_id,
      title: r.title,
      poster: r.poster || '',
      host_name: r.host_name,
      host_avatar: r.host_avatar,
      host_id: r.host_id,
      status: r.status,
      member_count: r.member_count,
      max_users: r.max_users,
      created_at: r.created_at,
      ttl_seconds: r.ttl_seconds,
      content_type: r.content_type || '',
      audio: r.audio || '',
      season: r.season || null,
      current_episode: r.current_episode || null,
      movie_id: r.movie_id || '',
      has_password: Boolean(r.has_password),
    }));
    res.json({
      rooms: publicRooms,
      total_rooms: publicRooms.length,
    });
  } catch (error) {
    console.error('Public list rooms error:', error);
    res.status(500).json({ error: 'Failed to list rooms.' });
  }
});

// ─── GET /api/rooms/community-picks — 10 random community movies for Quick Pick & Create (Public & Secure) ──
router.get('/community-picks', async (req, res) => {
  try {
    const isRefresh = req.query.refresh === 'true';

    // 1. Check Redis cache first (if not force-refreshing)
    if (!isRefresh) {
      try {
        const cached = await redisClient.get(COMMUNITY_PICKS_CACHE_KEY);
        if (cached) {
          const items = typeof cached === 'string' ? JSON.parse(cached) : cached;
          if (Array.isArray(items) && items.length > 0) {
            return res.json({
              success: true,
              items,
              cached: true,
            });
          }
        }
      } catch (redisErr) {
        console.warn('Redis GET community-picks cache error:', redisErr.message);
      }
    }

    const WatchProgress = require('../models/WatchProgress');
    const StreamHistory = require('../models/StreamHistory');

    // 1. Sample from WatchProgress grouped by title to ensure distinct movies from different users
    const wpPicks = await WatchProgress.aggregate([
      { 
        $match: { 
          watchUrl: { $regex: '^https?://' },
          title: { $exists: true, $ne: '' }
        } 
      },
      { $sample: { size: 35 } },
      {
        $group: {
          _id: { $toLower: '$title' },
          contentId: { $first: '$contentId' },
          title: { $first: '$title' },
          poster: { $first: '$poster' },
          streamUrl: { $first: '$watchUrl' },
          type: { $first: { $cond: [{ $eq: ['$isTVShow', true] }, 'tvshow', 'movie'] } },
          season: { $first: '$season' },
          episode: { $first: '$episode' },
          audio: { $first: '$audio' },
          bilingualMeta: { $first: '$bilingualMeta' }
        }
      },
      { $sample: { size: 10 } }
    ]);

    const cleanPoster = (url) => {
      if (!url) return '';
      if (url.lastIndexOf('http') > 0) {
        return url.substring(url.lastIndexOf('http'));
      }
      return url;
    };

    const normalizeCommunityPick = (p, rawId) => {
      const audio = normalizeAudioFlag(p.audio);
      const movieId = String(rawId || '');
      if (audio === 'bilingual' && !/^\d+$/.test(movieId)) {
        return null;
      }
      return {
        id: `pick-${movieId || p.title}`,
        movieId,
        title: p.title,
        poster: cleanPoster(p.poster),
        streamUrl: p.streamUrl,
        type: p.type || 'movie',
        season: p.season ?? null,
        episode: p.episode ?? null,
        audio,
        bilingualMeta: audio === 'bilingual' ? (p.bilingualMeta || null) : null,
      };
    };

    let combined = wpPicks
      .map(p => normalizeCommunityPick(p, p.contentId))
      .filter(Boolean);

    // 2. If fewer than 10, fill in from StreamHistory
    if (combined.length < 10) {
      const seenTitles = new Set(combined.map(c => c.title.toLowerCase()));
      const shPicks = await StreamHistory.aggregate([
        {
          $match: {
            streamUrl: { $regex: '^https?://' },
            title: { $exists: true, $ne: '' }
          }
        },
        { $sample: { size: 25 } },
        {
          $group: {
            _id: { $toLower: '$title' },
            movieId: { $first: '$movieId' },
            title: { $first: '$title' },
            poster: { $first: '$poster' },
            streamUrl: { $first: '$streamUrl' },
            type: { $first: { $cond: [{ $eq: ['$contentType', 'tvshow'] }, 'tvshow', 'movie'] } },
            season: { $first: '$season' },
            episode: { $first: '$episode' },
            audio: { $first: '$audio' },
            bilingualMeta: { $first: '$bilingualMeta' }
          }
        }
      ]);

      for (const sh of shPicks) {
        if (!seenTitles.has(sh.title.toLowerCase()) && combined.length < 10) {
          const item = normalizeCommunityPick(sh, sh.movieId);
          if (item) {
            seenTitles.add(sh.title.toLowerCase());
            combined.push(item);
          }
        }
      }
    }

    // 3. Save to Redis cache for 8 hours
    if (Array.isArray(combined) && combined.length > 0) {
      try {
        await redisClient.set(COMMUNITY_PICKS_CACHE_KEY, combined, COMMUNITY_PICKS_TTL);
      } catch (redisErr) {
        console.warn('Redis SET community-picks cache error:', redisErr.message);
      }
    }

    res.json({
      success: true,
      items: combined,
      cached: false,
    });
  } catch (error) {
    console.error('Community picks error:', error);
    res.status(500).json({ error: 'Failed to get community picks.' });
  }
});

// ─── GET /api/rooms — Danh sách phòng đang hoạt động ────────

router.get('/', auth, async (req, res) => {
  try {
    const rooms = await roomService.listActiveRooms();
    res.json({
      rooms,
      total_rooms: rooms.length,
      max_rooms: roomService.MAX_CONCURRENT_ROOMS,
    });
  } catch (error) {
    console.error('List rooms error:', error);
    res.status(500).json({ error: 'Failed to list rooms.' });
  }
});

// ─── GET /api/rooms/check-duplicate — Check if user already has room for same movie+audio ──
router.get('/check-duplicate', auth, async (req, res) => {
  try {
    const userId = req.user;
    const { movieId, audio, season } = req.query;

    if (!movieId) {
      return res.status(400).json({ error: 'movieId is required.' });
    }

    const duplicate = await roomService.checkDuplicateRoom(
      userId,
      String(movieId),
      audio ? String(audio) : '',
      season ? String(season) : ''
    );
    if (duplicate) {
      return res.json({
        duplicate: true,
        existing_room_id: duplicate.room_id,
        title: duplicate.title,
        audio: duplicate.audio,
        season: duplicate.season,
      });
    }

    res.json({ duplicate: false });
  } catch (error) {
    console.error('Check duplicate error:', error);
    res.status(500).json({ error: 'Failed to check for duplicates.' });
  }
});

router.get('/history', auth, async (req, res) => {
  try {
    const limit = req.query.limit ? Number(req.query.limit) : 20;
    const items = await streamHistoryService.listUserStreams(req.user, limit);
    res.json({ items });
  } catch (error) {
    console.error('List stream history error:', error);
    res.status(500).json({ error: 'Failed to list stream history.' });
  }
});

router.delete('/history/:historyId', auth, async (req, res) => {
  try {
    const deleted = await streamHistoryService.deleteUserStream(req.user, req.params.historyId);
    if (!deleted) {
      return res.status(404).json({ error: 'Saved stream not found.' });
    }
    res.json({ ok: true });
  } catch (error) {
    console.error('Delete stream history error:', error);
    res.status(500).json({ error: 'Failed to delete saved stream.' });
  }
});

// ─── POST /api/rooms — Tạo phòng mới ───────────────────────

router.post('/', auth, async (req, res) => {
  try {
    const { title, stream_url, movie_id, audio, content_type, season, episode, episode_playlist, bilingual_data, poster, password } = req.body;
    const userId = req.user; // From auth middleware
    const normalizedAudio = normalizeAudioFlag(audio);

    // Validate stream URL if provided
    if (stream_url && !roomService.isValidStreamUrl(stream_url)) {
      return res.status(400).json({
        error: 'Invalid stream URL. Please provide a valid .m3u8 link.'
      });
    }

    // Get user info for host_name and avatar
    const User = require('../models/User');
    const user = await User.findById(userId).select('name avatar');
    const hostName = user?.name || 'Host';
    const hostAvatar = user?.avatar || '';
    const sanitizedBilingualData = normalizedAudio === 'bilingual'
      ? roomService.sanitizeBilingualData(bilingual_data)
      : null;

    const result = await roomService.createRoom({
      hostId: userId,
      hostName,
      hostAvatar,
      streamUrl: stream_url || '',
      title: title || '',
      movieId: movie_id || '',
      audio: normalizedAudio,
      contentType: content_type || '',
      season: season || '',
      episode: episode || '',
      episodePlaylist: episode_playlist || [],
      bilingualData: sanitizedBilingualData,
      poster: poster || '',
      password: password ? String(password).trim() : null,
    });

    if (!result.success) {
      const status = result.code === 'CAPACITY_FULL' ? 503
        : result.code === 'DUPLICATE_ROOM' ? 409
        : (result.error && result.error.includes('PIN')) ? 400
        : 500;
      return res.status(status).json({
        error: result.error,
        code: result.code,
        active_count: result.activeCount,
        max_rooms: result.maxRooms,
        existing_room_id: result.existingRoomId,
      });
    }

    let effectiveStreamUrl = stream_url || '';
    let effectiveBilingualData = sanitizedBilingualData;
    if (normalizedAudio === 'bilingual' && sanitizedBilingualData?.bilingualMeta?.needsProxy) {
      try {
        const wrapped = bilingualRoomRefreshService.wrapRoomBilingualStream({
          roomId: result.roomId,
          streamUrl: effectiveStreamUrl,
          bilingualData: sanitizedBilingualData,
          movieId: movie_id || '',
          contentType: content_type || '',
          season,
          episode,
          serverOrigin: getServerOrigin(req),
          io: req.app.get('io'),
        });
        effectiveStreamUrl = wrapped.streamUrl;
        effectiveBilingualData = wrapped.bilingualData;
        await roomService.refreshStream(result.roomId, effectiveStreamUrl, effectiveBilingualData);
      } catch (wrapErr) {
        console.warn('Unable to wrap bilingual stream in session proxy:', wrapErr?.message || wrapErr);
      }
    }

    try {
      await streamHistoryService.recordCreatedStream({
        hostId: userId,
        roomId: result.roomId,
        title: title || '',
        streamUrl: stream_url || effectiveStreamUrl || '',
        movieId: movie_id || '',
        audio: normalizedAudio,
        contentType: content_type || '',
        season,
        episode,
        episodePlaylist: episode_playlist || [],
        poster: poster || '',
        bilingualMeta: effectiveBilingualData?.bilingualMeta || null,
      });
    } catch (historyError) {
      console.error('Record stream history error:', historyError);
    }

    res.status(201).json({
      room_id: result.roomId,
      room_link: `/streaming-room?room=${result.roomId}`,
      stream_url: effectiveStreamUrl,
      expires_at: result.expiresAt,
      has_password: Boolean(result.hasPassword),
    });
  } catch (error) {
    console.error('Create room error:', error);
    res.status(500).json({ error: 'Unable to create room. Please try again.' });
  }
});

// ─── GET /api/rooms/:id — Lấy thông tin phòng ──────────────

router.get('/:id', auth, async (req, res) => {
  try {
    const roomId = req.params.id.toUpperCase();
    const userId = req.user;

    const room = await roomService.getRoom(roomId);
    if (!room) {
      return res.status(404).json({
        error: 'Room not found or has expired.'
      });
    }

    // Build response — viewer doesn't get stream_url
    const response = {
      room_id: room.room_id,
      title: room.title,
      status: room.status,
      member_count: room.member_count,
      max_users: room.max_users,
      force_sync: room.force_sync,
      created_at: room.created_at,
      expires_at: room.expires_at,
      current_pos: room.current_pos,
      host_name: room.host_name,
      audio: room.audio,
      content_type: room.content_type,
      season: room.season,
      current_episode: room.current_episode,
      episode_playlist: room.episode_playlist || [],
      movie_id: room.movie_id || '',
      has_password: Boolean(room.has_password),
    };

    // Only host can see stream_url and room PIN via REST
    const isHostUser = Boolean(room.host_id && userId && String(room.host_id) === String(userId));
    if (isHostUser) {
      response.stream_url = room.stream_url;
      response.bilingual_data = room.bilingual_data || null;
      response.is_host = true;
      if (room.has_password && room.pin) {
        response.pin = room.pin;
      }
    } else {
      response.is_host = false;
    }

    res.json(response);
  } catch (error) {
    console.error('Get room error:', error);
    res.status(500).json({ error: 'Failed to get room info.' });
  }
});

// ─── POST /api/rooms/:id/verify-password ─────────────────────
router.post('/:id/verify-password', auth, async (req, res) => {
  try {
    const roomId = req.params.id.toUpperCase();
    const { password } = req.body;
    const identifier = req.user || req.ip || req.headers['x-forwarded-for'] || 'client';
    const result = await roomService.verifyRoomPassword(roomId, password, identifier);
    if (!result.success) {
      const status = result.locked ? 429 : 403;
      return res.status(status).json({
        success: false,
        error: result.error || 'Mã PIN phòng không chính xác.',
        locked: Boolean(result.locked),
        remaining_seconds: result.remaining_seconds || 0,
        attempts_left: result.attempts_left !== undefined ? result.attempts_left : 0,
      });
    }
    res.json({ success: true, is_protected: result.isProtected });
  } catch (error) {
    console.error('Verify room password error:', error);
    res.status(500).json({ success: false, error: 'Failed to verify password.' });
  }
});

// ─── DELETE /api/rooms/:id — Host kết thúc phòng ────────────

router.delete('/:id', auth, async (req, res) => {
  try {
    const roomId = req.params.id.toUpperCase();
    const userId = req.user;

    // Check room exists
    const room = await roomService.getRoom(roomId);
    if (!room) {
      return res.status(404).json({
        error: 'Room not found or has expired.'
      });
    }

    // Only host can delete
    if (room.host_id !== userId) {
      return res.status(403).json({
        error: 'Only the host can close this room.'
      });
    }

    // Delete room from Redis
    await roomService.deleteRoom(roomId);

    // Notify WebSocket clients (if io instance is available)
    const io = req.app.get('io');
    if (io) {
      const watchPartyNamespace = io.of ? io.of('/watch-party') : io;
      watchPartyNamespace.to(`room:${roomId}`).emit('ROOM_CLOSED', {
        message: 'Host ended the session. Redirecting in 5 seconds...'
      });
    }

    res.json({ message: 'Room closed successfully.' });
  } catch (error) {
    console.error('Delete room error:', error);
    res.status(500).json({ error: 'Failed to close room.' });
  }
});

// ─── PATCH /api/rooms/:id/stream — Host đổi link phim ──────

router.patch('/:id/stream', auth, async (req, res) => {
  try {
    const roomId = req.params.id.toUpperCase();
    const userId = req.user;
    const { stream_url, title, current_episode, bilingual_data } = req.body;

    // Validate stream URL
    if (!stream_url || !roomService.isValidStreamUrl(stream_url)) {
      return res.status(400).json({
        error: 'Invalid stream URL. Please provide a valid .m3u8 link.'
      });
    }

    // Check room exists
    const room = await roomService.getRoom(roomId);
    if (!room) {
      return res.status(404).json({
        error: 'Room not found or has expired.'
      });
    }

    // Only host can change stream
    if (room.host_id !== userId) {
      return res.status(403).json({
        error: 'Only the host can change the stream.'
      });
    }

    let effectiveStreamUrl = stream_url;
    let effectiveBilingualData = room.audio === 'bilingual' && bilingual_data !== undefined
      ? roomService.sanitizeBilingualData(bilingual_data)
      : undefined;

    if (room.audio === 'bilingual' && effectiveBilingualData?.bilingualMeta?.needsProxy) {
      try {
        const wrapped = bilingualRoomRefreshService.wrapRoomBilingualStream({
          roomId,
          streamUrl: effectiveStreamUrl,
          bilingualData: effectiveBilingualData,
          movieId: room.movie_id || '',
          contentType: room.content_type || '',
          season: room.season,
          episode: current_episode || room.current_episode,
          serverOrigin: getServerOrigin(req),
          io: req.app.get('io'),
        });
        effectiveStreamUrl = wrapped.streamUrl;
        effectiveBilingualData = wrapped.bilingualData;
      } catch (wrapErr) {
        console.warn('Unable to wrap updated bilingual stream:', wrapErr?.message || wrapErr);
      }
    }

    // Update stream in Redis
    await roomService.updateStream(roomId, effectiveStreamUrl, title, {
      currentEpisode: current_episode,
      ...(effectiveBilingualData !== undefined ? { bilingualData: effectiveBilingualData } : {}),
    });

    try {
      await streamHistoryService.recordCreatedStream({
        hostId: userId,
        roomId,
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
      console.error('Record stream history error:', historyError);
    }

    // Notify WebSocket clients
    const io = req.app.get('io');
    if (io) {
      const watchPartyNamespace = io.of ? io.of('/watch-party') : io;
      watchPartyNamespace.to(`room:${roomId}`).emit('CHANGE', {
        stream_url: effectiveStreamUrl,
        title: title || room.title,
        current_episode: current_episode || room.current_episode,
        ...(effectiveBilingualData !== undefined ? { bilingual_data: effectiveBilingualData } : {}),
      });
    }

    res.json({ message: 'Stream updated successfully.', stream_url: effectiveStreamUrl });
  } catch (error) {
    console.error('Update stream error:', error);
    res.status(500).json({ error: 'Failed to update stream.' });
  }
});

// ─── POST /api/rooms/:id/refresh-stream — Gia hạn link song ngữ không ngắt quãng ──

router.post('/:id/refresh-stream', auth, async (req, res) => {
  try {
    const roomId = req.params.id.toUpperCase();
    const userId = String(req.user || '');
    const room = await roomService.getRoom(roomId);
    if (!room) {
      return res.status(404).json({ error: 'Room not found or has expired.' });
    }
    const members = await roomService.getRoomMembers(roomId);
    const isHostUser = String(room.host_id) === userId;
    const isMember = isHostUser || members.some((m) => String(m) === userId);
    if (!isMember) {
      return res.status(403).json({ error: 'You are not a member of this room.' });
    }

    const forceDifferentProvider = isHostUser && Boolean(req.body?.force_different_provider);
    const reason = typeof req.body?.reason === 'string' ? req.body.reason.slice(0, 60) : 'client_refresh';
    const result = await bilingualRoomRefreshService.refreshBilingualRoomStream({
      roomId,
      serverOrigin: getServerOrigin(req),
      io: req.app.get('io'),
      reason,
      forceDifferentProvider,
    });
    if (!result.ok) {
      return res.status(502).json({ ok: false, error: result.error || 'Refresh failed' });
    }
    return res.json(result);
  } catch (error) {
    console.error('Refresh room stream error:', error);
    return res.status(500).json({ ok: false, error: 'Failed to refresh room stream.' });
  }
});

// ─── PATCH /api/rooms/:id/episode-playlist — Host lưu danh sách tập TV ──

router.patch('/:id/episode-playlist', auth, async (req, res) => {
  try {
    const roomId = req.params.id.toUpperCase();
    const userId = req.user;
    const { content_type, season, current_episode, episode_playlist } = req.body;

    const room = await roomService.getRoom(roomId);
    if (!room) {
      return res.status(404).json({
        error: 'Room not found or has expired.'
      });
    }

    if (room.host_id !== userId) {
      return res.status(403).json({
        error: 'Only the host can update the episode playlist.'
      });
    }

    const sanitizedPlaylist = await roomService.updateEpisodePlaylist(roomId, {
      contentType: content_type,
      season,
      currentEpisode: current_episode,
      episodePlaylist: episode_playlist || [],
    });

    try {
      await streamHistoryService.updateStreamHistoryMetadata({
        userId,
        streamUrl: room.stream_url,
        season: season || room.season,
        episode: current_episode || room.current_episode,
        episodePlaylist: sanitizedPlaylist,
      });
    } catch (historyError) {
      // Silent check
    }
    const io = req.app.get('io');
    if (io && sanitizedPlaylist.length > 0) {
      const watchPartyNamespace = io.of ? io.of('/watch-party') : io;
      watchPartyNamespace.to(`room:${roomId}`).emit('EPISODE_PLAYLIST', {
        content_type: content_type === 'tvshow' ? 'tvshow' : room.content_type,
        season: season || room.season,
        current_episode: current_episode || room.current_episode,
        episode_playlist: sanitizedPlaylist,
      });
    }

    res.json({
      message: 'Episode playlist updated successfully.',
      episode_count: sanitizedPlaylist.length,
    });
  } catch (error) {
    console.error('Update episode playlist error:', error);
    res.status(500).json({ error: 'Failed to update episode playlist.' });
  }
});

// ─── POST /api/rooms/:id/invite — Mời bạn bè vào phòng xem chung ──
router.post('/:id/invite', auth, async (req, res) => {
  try {
    const roomId = req.params.id.toUpperCase();
    const currentUserId = req.user;
    const { friendId } = req.body;

    if (!friendId) {
      return res.status(400).json({ error: 'friendId is required.' });
    }

    if (String(friendId) === String(currentUserId)) {
      return res.status(400).json({ error: 'Cannot invite yourself.' });
    }

    const room = await roomService.getRoom(roomId);
    if (!room) {
      return res.status(404).json({ error: 'Room not found or has expired.' });
    }

    // Verify room is not already full
    const maxUsers = parseInt(room.max_users) || 2;
    const currentMembers = await roomService.getRoomMembers(roomId);
    if (currentMembers.length >= maxUsers) {
      return res.status(400).json({
        error: `Phòng đã đủ số người tối đa (${currentMembers.length}/${maxUsers}), không thể mời thêm.`
      });
    }

    // Verify recipient user exists
    const recipient = await User.findById(friendId).select('_id name username').lean();
    if (!recipient) {
      return res.status(404).json({ error: 'User not found.' });
    }

    // Create notification with room expiresAt
    const roomExpiresAt = room.expires_at ? new Date(room.expires_at) : new Date(Date.now() + 6 * 3600 * 1000);
    const notification = await notificationService.createNotification({
      recipientId: friendId,
      actorId: currentUserId,
      type: 'room_invite',
      expiresAt: roomExpiresAt,
      metadata: {
        roomId: room.room_id,
        roomTitle: room.title || 'Phòng xem phim',
        roomPin: room.has_password && room.pin ? room.pin : undefined,
        poster: room.poster || '',
        contentType: room.content_type || 'movie',
        movieId: room.movie_id ? Number(room.movie_id) || undefined : undefined,
        expiresAt: roomExpiresAt
      }
    });

    // Broadcast real-time notification to socket if available
    const io = req.app.get('io');
    if (io) {
      const watchPartyNamespace = io.of ? io.of('/watch-party') : io;
      watchPartyNamespace.emit(`notification:${friendId}`, {
        type: 'room_invite',
        notification
      });
      io.emit(`notification:${friendId}`, {
        type: 'room_invite',
        notification
      });
    }

    res.json({
      success: true,
      message: 'Invitation sent successfully.',
      notificationId: notification?._id
    });
  } catch (error) {
    console.error('Invite friend to room error:', error);
    res.status(500).json({ error: 'Failed to send invite.' });
  }
});

module.exports = router;

