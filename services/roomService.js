/**
 * Room Service — Quản lý phòng Watch Party trên Redis
 * 
 * Cấu trúc key:
 *   room:{room_id}         → Hash: thông tin phòng
 *   room:{room_id}:users   → Set: danh sách user_id trong phòng
 *   room:{room_id}:grace   → Hash: user_id đang trong grace period
 * 
 * TTL: 21600 giây (6 tiếng)
 */

const redis = require('../config/redis');
const bcrypt = require('bcrypt');
const bilingualSessionProxyService = require('./bilingualSessionProxyService');

const ROOM_TTL = 21600; // 6 hours in seconds
const MAX_USERS = 2;
const ROOM_ID_LENGTH = 6;
const MAX_ROOM_ID_RETRIES = 5;
const MAX_CONCURRENT_ROOMS = 30; // Render Free tier capacity limit

// ─── Helpers ────────────────────────────────────────────────

/**
 * Generate random ROOM-XXXXXX ID
 */
function generateRoomId() {
  const chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789';
  let result = 'ROOM-';
  for (let i = 0; i < ROOM_ID_LENGTH; i++) {
    result += chars.charAt(Math.floor(Math.random() * chars.length));
  }
  return result;
}

/**
 * Validate .m3u8 URL
 */
function isValidStreamUrl(url) {
  if (!url || typeof url !== 'string') return false;
  try {
    const parsed = new URL(url);
    return parsed.protocol === 'https:' || parsed.protocol === 'http:';
  } catch {
    return false;
  }
}

function safeDecodeUrl(value) {
  try {
    return decodeURIComponent(value);
  } catch {
    return value;
  }
}

function normalizeStreamUrl(value) {
  let current = sanitizeShortText(value, 2000).replace(/&amp;/g, '&');
  if (!current) return '';

  for (let index = 0; index < 2; index += 1) {
    const decoded = safeDecodeUrl(current).trim().replace(/&amp;/g, '&');
    if (/^https?:\/\//i.test(decoded)) {
      current = decoded;
    }

    try {
      const parsed = new URL(current);
      const wrappedUrl = parsed.searchParams.get('url') || parsed.searchParams.get('source');
      const decodedWrappedUrl = wrappedUrl ? safeDecodeUrl(wrappedUrl).trim().replace(/&amp;/g, '&') : '';

      if (decodedWrappedUrl && /^https?:\/\//i.test(decodedWrappedUrl)) {
        current = decodedWrappedUrl;
        continue;
      }

      parsed.hash = '';
      return parsed.protocol === 'http:' || parsed.protocol === 'https:' ? parsed.toString() : '';
    } catch {
      return '';
    }
  }

  return isValidStreamUrl(current) ? current : '';
}

function sanitizeShortText(value, maxLength = 200) {
  if (value === undefined || value === null) return '';
  return String(value).trim().slice(0, maxLength);
}

function sanitizeEpisodePlaylist(playlist) {
  if (!Array.isArray(playlist)) return [];

  return playlist
    .slice(0, 120)
    .map((item) => {
      const episodeNumber = Number(item?.episode_number);
      if (!Number.isFinite(episodeNumber) || episodeNumber <= 0) return null;

      const vietsub = normalizeStreamUrl(item?.vietsub);
      const dubbed = normalizeStreamUrl(item?.dubbed);
      const m3u8 = normalizeStreamUrl(item?.m3u8);

      const episode = {
        id: item?.id !== undefined && item?.id !== null ? String(item.id).slice(0, 64) : '',
        name: sanitizeShortText(item?.name || item?.title, 200),
        episode_number: episodeNumber,
        season_number: Number.isFinite(Number(item?.season_number)) ? Number(item.season_number) : null,
        still_path: sanitizeShortText(item?.still_path, 300),
        air_date: sanitizeShortText(item?.air_date, 40),
        vietsub,
        dubbed,
        m3u8,
      };

      return episode;
    })
    .filter(Boolean)
    .sort((a, b) => a.episode_number - b.episode_number);
}

function sanitizeSubtitleCandidate(item) {
  if (!item || typeof item !== 'object') return null;
  const rawUrl = sanitizeShortText(item.url, 2000);
  if (!rawUrl || !isValidStreamUrl(rawUrl)) return null;
  const proxiedUrl = sanitizeShortText(item.proxiedUrl, 2500);
  const lang = item.lang === 'vi' ? 'vi' : 'en';
  return {
    id: sanitizeShortText(item.id, 120),
    lang,
    label: sanitizeShortText(item.label, 120),
    url: rawUrl,
    ...(proxiedUrl && isValidStreamUrl(proxiedUrl) ? { proxiedUrl } : {}),
    referer: sanitizeShortText(item.referer, 500),
    ...(Number.isFinite(Number(item.expiresAt)) && Number(item.expiresAt) > 0
      ? { expiresAt: Number(item.expiresAt) }
      : {}),
    ...(Number.isFinite(Number(item.autoOffsetSec))
      ? { autoOffsetSec: Number(item.autoOffsetSec) }
      : {}),
    ...(item.sourceSig ? { sourceSig: sanitizeShortText(item.sourceSig, 128) } : {}),
  };
}

function sanitizeSavedSubMeta(item) {
  if (!item || typeof item !== 'object') return null;
  const url = sanitizeShortText(item.url, 2000);
  if (!url || !isValidStreamUrl(url)) return null;
  return {
    id: sanitizeShortText(item.id, 120),
    label: sanitizeShortText(item.label, 120),
    url,
    referer: sanitizeShortText(item.referer, 500),
    autoOffsetSec: Number.isFinite(Number(item.autoOffsetSec)) ? Number(item.autoOffsetSec) : 0,
    ...(item.sourceSig ? { sourceSig: sanitizeShortText(item.sourceSig, 128) } : {}),
  };
}

function sanitizeBilingualMeta(meta) {
  if (!meta || typeof meta !== 'object') return null;
  const rawUrl = sanitizeShortText(meta.rawUrl, 2000);
  if (!rawUrl || !isValidStreamUrl(rawUrl)) return null;
  return {
    rawUrl,
    referer: sanitizeShortText(meta.referer, 500),
    needsProxy: Boolean(meta.needsProxy),
    apid: Number.isFinite(Number(meta.apid)) ? Number(meta.apid) : 0,
    ...(meta.sourceSig ? { sourceSig: sanitizeShortText(meta.sourceSig, 128) } : {}),
    quality: sanitizeShortText(meta.quality, 40),
    provider: sanitizeShortText(meta.provider, 60),
    originGroup: sanitizeShortText(meta.originGroup, 60),
    originalLanguage: sanitizeShortText(meta.originalLanguage, 20),
    expiresAt: Number.isFinite(Number(meta.expiresAt)) ? Number(meta.expiresAt) : 0,
    viSub: sanitizeSavedSubMeta(meta.viSub),
    enSub: sanitizeSavedSubMeta(meta.enSub),
  };
}

function sanitizeBilingualData(raw) {
  if (!raw || typeof raw !== 'object') return null;
  const viCandidates = Array.isArray(raw.viCandidates)
    ? raw.viCandidates.slice(0, 6).map(sanitizeSubtitleCandidate).filter(Boolean)
    : [];
  const enCandidates = Array.isArray(raw.enCandidates)
    ? raw.enCandidates.slice(0, 6).map(sanitizeSubtitleCandidate).filter(Boolean)
    : [];
  const bilingualMeta = sanitizeBilingualMeta(raw.bilingualMeta);
  const expiresAt = Number.isFinite(Number(raw.expiresAt)) && Number(raw.expiresAt) > 0
    ? Number(raw.expiresAt)
    : (bilingualMeta?.expiresAt || 0);

  if (viCandidates.length === 0 && enCandidates.length === 0 && !bilingualMeta) {
    return null;
  }

  return {
    viCandidates,
    enCandidates,
    bilingualMeta,
    ...(expiresAt > 0 ? { expiresAt } : {}),
    ...(raw.originalLanguage ? { originalLanguage: sanitizeShortText(raw.originalLanguage, 20) } : {}),
    ...(raw.sessionId ? { sessionId: sanitizeShortText(raw.sessionId, 80) } : {}),
    ...(raw.cutKey ? { cutKey: sanitizeShortText(raw.cutKey, 120) } : {}),
  };
}

function parseBilingualData(value) {
  if (!value) return null;
  if (typeof value === 'object') return sanitizeBilingualData(value);
  if (typeof value !== 'string') return null;
  try {
    return sanitizeBilingualData(JSON.parse(value));
  } catch {
    return null;
  }
}

function parseEpisodePlaylist(value) {
  if (!value) return [];
  if (Array.isArray(value)) return sanitizeEpisodePlaylist(value);
  if (typeof value !== 'string') return [];
  try {
    const parsed = JSON.parse(value);
    return Array.isArray(parsed) ? sanitizeEpisodePlaylist(parsed) : [];
  } catch {
    return [];
  }
}

function inferContentType(contentType, title, season, episode, playlist) {
  if (contentType === 'tvshow') return 'tvshow';
  if (contentType === 'movie') return 'movie';
  const hasSeason = Number.isFinite(Number(season)) && Number(season) > 0;
  const hasEpisode = Number.isFinite(Number(episode)) && Number(episode) > 0;
  const hasPlaylist = Array.isArray(playlist) && playlist.length > 0;
  const matchTvPattern = /\b(s\d+\s*e\d+|s\d+|e\d+|ep\s*\d+|ep\.\d+|season\s*\d+|tập\s*\d+|episode\s*\d+|ss\d+|ss\s*\d+)\b/i.test(title || '') ||
    /[-_\s](s\d+|e\d+|ep\d+|tập\s*\d+)/i.test(title || '');

  if (hasSeason || hasEpisode || hasPlaylist || matchTvPattern) {
    return 'tvshow';
  }
  return 'movie';
}

function hasRoomPlayed(data) {
  const status = data?.status || 'WAITING';
  return data?.has_played === 'true' ||
    status === 'PLAYING' ||
    status === 'PAUSED' ||
    status === 'ENDED' ||
    (parseFloat(data?.current_pos) || 0) > 0;
}

async function normalizeEmptyRoomStatus(roomId, roomData = null, memberCount = null) {
  const roomKey = `room:${roomId}`;
  const data = roomData || await redis.hgetall(roomKey);
  if (!data || Object.keys(data).length === 0) return null;

  const count = memberCount !== null
    ? memberCount
    : await redis.scard(`room:${roomId}:users`);

  if (count > 0) {
    return {
      status: data.status || 'WAITING',
      hasPlayed: hasRoomPlayed(data),
      memberCount: count,
      changed: false,
    };
  }

  const hasPlayed = hasRoomPlayed(data);
  const nextStatus = hasPlayed ? 'PAUSED' : 'WAITING';
  const updates = {};

  if ((data.status || 'WAITING') !== nextStatus) {
    updates.status = nextStatus;
  }
  if (hasPlayed && data.has_played !== 'true') {
    updates.has_played = 'true';
  }

  if (Object.keys(updates).length > 0) {
    await redis.hmset(roomKey, updates);
  }

  return {
    status: nextStatus,
    hasPlayed,
    memberCount: 0,
    changed: Object.keys(updates).length > 0,
  };
}

// ─── Room CRUD ──────────────────────────────────────────────

/**
 * Create a new room
 * @param {Object} params
 * @param {string} params.hostId - User ID of the host
 * @param {string} params.hostName - Display name of the host
 * @param {string} params.hostAvatar - Avatar URL of the host
 * @param {string} params.streamUrl - HLS stream URL
 * @param {string} params.title - Movie/show title
 * @returns {{ success: boolean, roomId?: string, error?: string }}
 */
async function createRoom({ hostId, hostName, hostAvatar, streamUrl, title, movieId, audio, contentType, season, episode, episodePlaylist, bilingualData, poster, password }) {
  // Check capacity limit
  const activeCount = await countActiveRooms();
  if (activeCount >= MAX_CONCURRENT_ROOMS) {
    return {
      success: false,
      error: `Server is at full capacity (${MAX_CONCURRENT_ROOMS} rooms). Please wait for a room to close and try again.`,
      code: 'CAPACITY_FULL',
      activeCount,
      maxRooms: MAX_CONCURRENT_ROOMS,
    };
  }

  // Check duplicate: same user + same movieId + same audio (even if audio is empty)
  if (movieId) {
    const duplicate = await checkDuplicateRoom(hostId, movieId, audio || '', season || '');
    if (duplicate) {
      return {
        success: false,
        error: `You already have an active room for this content with the same audio track.`,
        code: 'DUPLICATE_ROOM',
        existingRoomId: duplicate.room_id,
      };
    }
  }

  // Generate unique Room ID with collision check
  let roomId = null;
  for (let i = 0; i < MAX_ROOM_ID_RETRIES; i++) {
    const candidate = generateRoomId();
    const exists = await redis.exists(`room:${candidate}`);
    if (!exists) {
      roomId = candidate;
      break;
    }
  }

  if (!roomId) {
    return { success: false, error: 'Unable to create room. Please try again.' };
  }

  const now = Date.now();
  const sanitizedSeason = Number.isFinite(Number(season)) && Number(season) > 0 ? String(Number(season)) : '';
  const sanitizedEpisode = Number.isFinite(Number(episode)) && Number(episode) > 0 ? String(Number(episode)) : '';
  const sanitizedPlaylist = sanitizeEpisodePlaylist(episodePlaylist);
  const sanitizedBilingualData = sanitizeBilingualData(bilingualData);
  const sanitizedContentType = inferContentType(contentType, title, sanitizedSeason, sanitizedEpisode, sanitizedPlaylist);
  const roomData = {
    host_id: hostId,
    host_name: hostName,
    host_avatar: hostAvatar || '',
    stream_url: streamUrl || '',
    title: title || '',
    movie_id: movieId || '',
    poster: poster || '',
    audio: audio || '',
    content_type: sanitizedContentType,
    season: sanitizedSeason,
    current_episode: sanitizedEpisode,
    episode_playlist: JSON.stringify(sanitizedPlaylist),
    bilingual_data: sanitizedBilingualData ? JSON.stringify(sanitizedBilingualData) : '',
    status: 'WAITING',
    created_at: String(now),
    max_users: String(MAX_USERS),
    current_pos: '0',
    force_sync: 'true',
    has_played: 'false',
  };

  // If password provided, validate 6-digit PIN format and hash with bcrypt
  if (password && typeof password === 'string' && password.trim().length > 0) {
    const cleanPin = password.trim();
    if (!/^\d{6}$/.test(cleanPin)) {
      return { success: false, error: 'Mã PIN phòng phải gồm đúng 6 chữ số.' };
    }
    const passwordHash = await bcrypt.hash(cleanPin, 10);
    roomData.password_hash = passwordHash;
    roomData.pin = cleanPin;
  }

  // Create room hash
  await redis.hmset(`room:${roomId}`, roomData);
  await redis.expire(`room:${roomId}`, ROOM_TTL);

  // Host joins only after pressing Enter Room in the lobby.
  return {
    success: true,
    roomId,
    expiresAt: now + ROOM_TTL * 1000,
    hasPassword: Boolean(roomData.password_hash),
  };
}

/**
 * Get room info (returns null if room doesn't exist)
 * @param {string} roomId
 * @returns {Object|null}
 */
async function getRoom(roomId) {
  const data = await redis.hgetall(`room:${roomId}`);
  if (!data || Object.keys(data).length === 0) return null;

  const memberCount = await redis.scard(`room:${roomId}:users`);
  const normalized = await normalizeEmptyRoomStatus(roomId, data, memberCount || 0);

  return {
    room_id: roomId,
    host_id: data.host_id,
    host_name: data.host_name,
    stream_url: data.stream_url,
    title: data.title,
    movie_id: data.movie_id || '',
    poster: data.poster || '',
    audio: data.audio || '',
    content_type: inferContentType(data.content_type, data.title, data.season, data.current_episode, data.episode_playlist),
    season: data.season ? parseInt(data.season) || null : null,
    current_episode: data.current_episode ? parseInt(data.current_episode) || null : null,
    episode_playlist: parseEpisodePlaylist(data.episode_playlist),
    bilingual_data: parseBilingualData(data.bilingual_data),
    status: normalized?.status || data.status || 'WAITING',
    created_at: parseInt(data.created_at) || 0,
    max_users: parseInt(data.max_users) || MAX_USERS,
    current_pos: parseFloat(data.current_pos) || 0,
    force_sync: data.force_sync === 'true' || data.force_sync === true,
    member_count: memberCount || 0,
    has_played: normalized?.hasPlayed || hasRoomPlayed(data),
    expires_at: (parseInt(data.created_at) || 0) + ROOM_TTL * 1000,
    has_password: Boolean(data.password_hash),
    pin: data.pin || '',
  };
}

/**
 * Delete a room entirely (host ends session)
 * @param {string} roomId
 */
async function deleteRoom(roomId) {
  bilingualSessionProxyService.deleteSessionByRoom(roomId);
  await redis.del(`room:${roomId}`);
  await redis.del(`room:${roomId}:users`);
  await redis.del(`room:${roomId}:grace`);

  // Clean up any pending room_invite notifications for this room
  try {
    const Notification = require('../models/Notification');
    await Notification.deleteMany({
      type: 'room_invite',
      'metadata.roomId': String(roomId).toUpperCase()
    });
  } catch (err) {
    console.error('Failed to cleanup room invite notifications on deleteRoom:', err);
  }
}

/**
 * Update room fields
 * @param {string} roomId
 * @param {Object} fields - key-value pairs to update
 */
async function updateRoom(roomId, fields) {
  const stringFields = {};
  for (const [key, value] of Object.entries(fields)) {
    stringFields[key] = String(value);
  }
  await redis.hmset(`room:${roomId}`, stringFields);
}

// ─── User Management ────────────────────────────────────────

/**
 * Atomic join: check capacity + add user (avoids race condition)
 * Since Upstash doesn't support EVAL with Lua, we use SISMEMBER + SCARD + SADD
 * with optimistic approach (acceptable for max 2 users)
 * 
 * @param {string} roomId
 * @param {string} userId
 * @returns {{ success: boolean, reason?: string }}
 */
async function joinRoom(roomId, userId) {
  const roomKey = `room:${roomId}:users`;
  const roomHashKey = `room:${roomId}`;
  const userIdStr = String(userId);

  // Check if user already in room (reconnect case)
  const isMember = await redis.sismember(roomKey, userIdStr);
  if (isMember) {
    return { success: true, reason: 'reconnect' };
  }

  // Check room capacity
  const count = await redis.scard(roomKey);
  const room = await redis.hgetall(roomHashKey);
  const maxUsers = parseInt(room?.max_users) || MAX_USERS;
  const hostId = room?.host_id ? String(room.host_id) : '';
  const isHost = hostId === userIdStr;
  const hostIsMember = hostId ? await redis.sismember(roomKey, hostId) : false;
  const capacityLimit = !isHost && hostId && !hostIsMember
    ? Math.max(0, maxUsers - 1)
    : maxUsers;

  if (count >= capacityLimit) {
    return { success: false, reason: 'Room is full' };
  }

  // Add user
  await redis.sadd(roomKey, userIdStr);
  const roomTtl = await redis.ttl(roomHashKey);
  if (roomTtl > 0) {
    await redis.expire(roomKey, roomTtl);
  }
  return { success: true, reason: 'joined' };
}

/**
 * Remove user from room
 * @param {string} roomId
 * @param {string} userId
 */
async function leaveRoom(roomId, userId) {
  await redis.srem(`room:${roomId}:users`, userId);
  const roomData = await redis.hgetall(`room:${roomId}`);
  if (
    roomData &&
    Object.keys(roomData).length > 0 &&
    roomData.host_id &&
    String(roomData.host_id) === String(userId) &&
    (roomData.status || 'WAITING') === 'PLAYING'
  ) {
    await redis.hmset(`room:${roomId}`, {
      status: 'PAUSED',
      has_played: 'true',
    });
  }
  return await normalizeEmptyRoomStatus(roomId);
}

/**
 * Get all members of a room
 * @param {string} roomId
 * @returns {string[]}
 */
async function getRoomMembers(roomId) {
  return await redis.smembers(`room:${roomId}:users`) || [];
}

/**
 * Check if user is host
 * @param {string} roomId
 * @param {string} userId
 * @returns {boolean}
 */
async function isHost(roomId, userId) {
  const hostId = await redis.hget(`room:${roomId}`, 'host_id');
  return hostId === userId;
}

// ─── Grace Period ───────────────────────────────────────────

/**
 * Start grace period for a disconnected user
 * @param {string} roomId
 * @param {string} userId
 */
async function startGracePeriod(roomId, userId) {
  await redis.hset(`room:${roomId}:grace`, userId, String(Date.now()));
}

/**
 * End grace period (user reconnected)
 * @param {string} roomId
 * @param {string} userId
 */
async function endGracePeriod(roomId, userId) {
  await redis.hdel(`room:${roomId}:grace`, userId);
}

/**
 * Check if user is in grace period
 * @param {string} roomId
 * @param {string} userId
 * @returns {boolean}
 */
async function isInGracePeriod(roomId, userId) {
  const timestamp = await redis.hget(`room:${roomId}:grace`, userId);
  return !!timestamp;
}

// ─── Stream Management ──────────────────────────────────────

/**
 * Update stream URL (host only)
 * @param {string} roomId
 * @param {string} streamUrl
 * @param {string} title
 */
async function updateStream(roomId, streamUrl, title, metadata = {}) {
  const fields = {
    stream_url: streamUrl,
    current_pos: '0',
    status: 'WAITING',
    has_played: 'false',
  };
  if (title) fields.title = title;
  if (Number.isFinite(Number(metadata.currentEpisode)) && Number(metadata.currentEpisode) > 0) {
    fields.current_episode = String(Number(metadata.currentEpisode));
  }
  if (metadata.bilingualData !== undefined) {
    const cleanBilingual = sanitizeBilingualData(metadata.bilingualData);
    fields.bilingual_data = cleanBilingual ? JSON.stringify(cleanBilingual) : '';
  }
  await updateRoom(roomId, fields);
}

/**
 * Refresh stream URL / bilingual tokens in place without resetting playback status or position.
 * @param {string} roomId
 * @param {string} streamUrl
 * @param {Object|null} bilingualData
 */
async function refreshStream(roomId, streamUrl, bilingualData) {
  const fields = {
    stream_url: streamUrl,
  };
  if (bilingualData !== undefined) {
    const cleanBilingual = sanitizeBilingualData(bilingualData);
    fields.bilingual_data = cleanBilingual ? JSON.stringify(cleanBilingual) : '';
  }
  await updateRoom(roomId, fields);
}

/**
 * Update TV episode playlist metadata for a room.
 * @param {string} roomId
 * @param {Object} metadata
 */
async function updateEpisodePlaylist(roomId, metadata = {}) {
  const fields = {};
  const sanitizedPlaylist = sanitizeEpisodePlaylist(metadata.episodePlaylist);

  if (metadata.contentType === 'tvshow') {
    fields.content_type = 'tvshow';
  }
  if (Number.isFinite(Number(metadata.season)) && Number(metadata.season) > 0) {
    fields.season = String(Number(metadata.season));
  }
  if (Number.isFinite(Number(metadata.currentEpisode)) && Number(metadata.currentEpisode) > 0) {
    fields.current_episode = String(Number(metadata.currentEpisode));
  }
  if (sanitizedPlaylist.length > 0) {
    fields.episode_playlist = JSON.stringify(sanitizedPlaylist);
  }

  if (Object.keys(fields).length === 0) {
    return [];
  }

  await updateRoom(roomId, fields);
  return sanitizedPlaylist;
}

/**
 * Update playback position (host sends every 10s)
 * @param {string} roomId
 * @param {number} positionSec
 */
async function updatePosition(roomId, positionSec) {
  await redis.hset(`room:${roomId}`, 'current_pos', String(positionSec));
}

/**
 * Update room status
 * @param {string} roomId
 * @param {string} status - WAITING | PLAYING | PAUSED | ENDED
 */
async function updateStatus(roomId, status) {
  const updates = { status };
  if (status === 'PLAYING' || status === 'ENDED') {
    updates.has_played = 'true';
  }
  await redis.hmset(`room:${roomId}`, updates);
}

/**
 * Count currently active rooms
 * @returns {number}
 */
async function countActiveRooms() {
  try {
    const allKeys = await redis.keys('room:ROOM-*');
    const roomKeys = allKeys.filter(k => !k.includes(':users') && !k.includes(':grace'));
    return roomKeys.length;
  } catch (error) {
    console.error('countActiveRooms error:', error);
    return 0;
  }
}

/**
 * List all active rooms
 * @returns {Array<Object>} List of active rooms with their info
 */
async function listActiveRooms() {
  try {
    // Get all room keys (excluding :users and :grace subkeys)
    const allKeys = await redis.keys('room:ROOM-*');
    const roomKeys = allKeys.filter(k => !k.includes(':users') && !k.includes(':grace'));

    const rooms = [];
    for (const key of roomKeys) {
      const roomId = key.replace('room:', '');
      const data = await redis.hgetall(key);
      if (!data || !data.host_id) continue;

      const ttl = await redis.ttl(key);
      if (ttl <= 0) continue; // expired or no TTL

      const members = await redis.smembers(`room:${roomId}:users`);
      const normalized = await normalizeEmptyRoomStatus(roomId, data, members ? members.length : 0);

      rooms.push({
        room_id: roomId,
        title: data.title || '',
        movie_id: data.movie_id || '',
        poster: data.poster || '',
        host_id: data.host_id,
        host_name: data.host_name || 'Host',
        host_avatar: data.host_avatar || '',
        audio: data.audio || '',
        content_type: inferContentType(data.content_type, data.title, data.season, data.current_episode, null),
        season: data.season ? parseInt(data.season) || null : null,
        current_episode: data.current_episode ? parseInt(data.current_episode) || null : null,
        status: normalized?.status || data.status || 'WAITING',
        member_count: members ? members.length : 0,
        max_users: parseInt(data.max_users) || MAX_USERS,
        created_at: parseInt(data.created_at) || 0,
        ttl_seconds: ttl,
        has_password: Boolean(data.password_hash),
      });
    }

    // Sort by newest first
    rooms.sort((a, b) => b.created_at - a.created_at);
    return rooms;
  } catch (error) {
    console.error('listActiveRooms error:', error);
    return [];
  }
}

/**
 * Check if a user already has a room with the same movie_id + audio
 * @param {string|object} hostId
 * @param {string|number} movieId
 * @param {string} audio - 'vietsub' | 'dubbed' | ''
 * @returns {Object|null} existing room or null
 */
async function checkDuplicateRoom(hostId, movieId, audio, season = '') {
  try {
    const allKeys = await redis.keys('room:ROOM-*');
    const roomKeys = allKeys.filter(k => !k.includes(':users') && !k.includes(':grace'));

    const hostIdStr = String(hostId);
    const movieIdStr = String(movieId);
    const audioStr = String(audio || '');
    const seasonStr = String(season || '');

    for (const key of roomKeys) {
      const data = await redis.hgetall(key);
      if (!data || !data.host_id) continue;

      if (
        String(data.host_id) === hostIdStr &&
        String(data.movie_id) === movieIdStr &&
        String(data.audio || '') === audioStr &&
        String(data.season || '') === seasonStr
      ) {
        const roomId = key.replace('room:', '');
        return {
          room_id: roomId,
          title: data.title || '',
          audio: data.audio || '',
          season: data.season || '',
        };
      }
    }
    return null;
  } catch (error) {
    console.error('checkDuplicateRoom error:', error);
    return null;
  }
}

async function verifyRoomPassword(roomId, password, identifier = 'anonymous') {
  try {
    const data = await redis.hgetall(`room:${roomId}`);
    if (!data || Object.keys(data).length === 0) {
      return { success: false, error: 'Room not found.' };
    }
    // If no password set on room, it's public
    if (!data.password_hash) {
      return { success: true, isProtected: false };
    }

    const cleanId = String(identifier || 'anonymous').replace(/[^a-zA-Z0-9_.-]/g, '_').slice(0, 80);
    const attemptKey = `room_attempts:${roomId}:${cleanId}`;
    const attemptData = await redis.hgetall(attemptKey);
    let attempts = parseInt(attemptData?.attempts) || 0;
    const lockUntil = parseInt(attemptData?.lock_until) || 0;
    const now = Date.now();

    // Check if currently locked
    if (lockUntil > now) {
      const remSec = Math.ceil((lockUntil - now) / 1000);
      return {
        success: false,
        locked: true,
        remaining_seconds: remSec,
        attempts_left: 0,
        error: `Nhập sai quá nhiều lần. Vui lòng thử lại sau ${remSec} giây.`,
      };
    }

    if (!password || typeof password !== 'string') {
      return {
        success: false,
        error: 'Vui lòng nhập mã PIN.',
        locked: false,
        attempts_left: Math.max(0, 5 - attempts),
      };
    }

    const cleanPin = password.trim();
    const match = await bcrypt.compare(cleanPin, data.password_hash);
    if (!match) {
      attempts += 1;
      let newLockUntil = 0;
      let remSec = 0;

      if (attempts >= 10) {
        newLockUntil = now + 240 * 1000; // 4 minutes lockout
        remSec = 240;
      } else if (attempts >= 5) {
        newLockUntil = now + 120 * 1000; // 2 minutes lockout
        remSec = 120;
      }

      await redis.hmset(attemptKey, {
        attempts: String(attempts),
        lock_until: String(newLockUntil),
      });
      await redis.expire(attemptKey, 600); // 10 minutes TTL

      if (newLockUntil > 0) {
        return {
          success: false,
          locked: true,
          remaining_seconds: remSec,
          attempts_left: 0,
          error: `Nhập sai ${attempts} lần. Vui lòng thử lại sau ${remSec} giây.`,
        };
      }

      const attemptsLeft = 5 - attempts;
      return {
        success: false,
        locked: false,
        remaining_seconds: 0,
        attempts_left: attemptsLeft,
        error: `Mã PIN không chính xác (còn ${attemptsLeft} lần thử).`,
      };
    }

    // Success: clear failed attempts
    await redis.del(attemptKey);
    return { success: true, isProtected: true };
  } catch (error) {
    console.error('verifyRoomPassword error:', error);
    return { success: false, error: 'Verification failed.' };
  }
}

async function getRoomPasswordHash(roomId) {
  return await redis.hget(`room:${roomId}`, 'password_hash');
}

module.exports = {
  createRoom,
  getRoom,
  deleteRoom,
  updateRoom,
  joinRoom,
  leaveRoom,
  normalizeEmptyRoomStatus,
  getRoomMembers,
  isHost,
  startGracePeriod,
  endGracePeriod,
  isInGracePeriod,
  updateStream,
  refreshStream,
  updateEpisodePlaylist,
  updatePosition,
  updateStatus,
  listActiveRooms,
  countActiveRooms,
  checkDuplicateRoom,
  verifyRoomPassword,
  getRoomPasswordHash,
  isValidStreamUrl,
  sanitizeBilingualData,
  parseBilingualData,
  ROOM_TTL,
  MAX_USERS,
  MAX_CONCURRENT_ROOMS,
};
