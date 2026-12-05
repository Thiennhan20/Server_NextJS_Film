const roomService = require('./roomService');
const bilingualSessionProxyService = require('./bilingualSessionProxyService');
const { extractUrlTokenExpiryMs, quickCheckBilingualSource, resolveBilingualSources } = require('./bilingualService');
const { signSavedSource } = require('../utils/publicUrlGuard');

const REFRESH_COOLDOWN_MS = 12 * 1000;
const FORCE_PROVIDER_COOLDOWN_MS = 3 * 1000;
const inflightRoomRefreshes = new Map();
const lastRoomRefreshAt = new Map();

function buildServerBilingualMetaFromSlot(slot, originalLanguage = '') {
  if (!slot || !slot.rawUrl || !/^https?:\/\//i.test(slot.rawUrl)) return null;
  const rawUrl = String(slot.rawUrl).trim();
  const referer = String(slot.referer || '');
  const needsProxy = Boolean(slot.needsProxy);
  const apid = Number(slot.apid) || 0;
  const sourceSig = slot.sourceSig || signSavedSource({ url: rawUrl, ref: referer, apid });

  const formatSub = (sub) => {
    if (!sub?.url || !/^https?:\/\//i.test(sub.url)) return null;
    const subRef = String(sub.referer || '');
    return {
      id: sub.id || '',
      label: sub.label || '',
      url: sub.url,
      referer: subRef,
      autoOffsetSec: Number(sub.autoOffsetSec) || 0,
      sourceSig: sub.sourceSig || signSavedSource({ url: sub.url, ref: subRef, apid: 0 }),
    };
  };

  const viSub = formatSub(slot.viSub);
  const enSub = formatSub(slot.enSub);
  const expiries = [
    Number(slot.expiresAt) || 0,
    extractUrlTokenExpiryMs(rawUrl),
    viSub ? extractUrlTokenExpiryMs(viSub.url) : 0,
    enSub ? extractUrlTokenExpiryMs(enSub.url) : 0,
  ].filter((x) => x > 0);

  return {
    rawUrl,
    referer,
    needsProxy,
    apid,
    sourceSig,
    quality: slot.quality || 'HD',
    provider: slot.meta?.viaAdapter || '',
    originGroup: slot.meta?.provider || '',
    originalLanguage: originalLanguage || '',
    expiresAt: expiries.length > 0 ? Math.min(...expiries) : 0,
    viSub,
    enSub,
  };
}

function buildBilingualDataFromSlot(slot, payload = null) {
  if (!slot) return null;
  const viList = Array.isArray(slot.extraViSubs) && slot.extraViSubs.length > 0
    ? slot.extraViSubs
    : (slot.viSub ? [slot.viSub] : []);
  const enList = Array.isArray(slot.extraEnSubs) && slot.extraEnSubs.length > 0
    ? slot.extraEnSubs
    : (slot.enSub ? [slot.enSub] : []);

  const originalLanguage = payload?.originalLanguage || '';
  const bilingualMeta = buildServerBilingualMetaFromSlot(slot, originalLanguage);
  const expiresAt = Number(bilingualMeta?.expiresAt || slot.expiresAt || extractUrlTokenExpiryMs(slot.rawUrl) || 0);
  const providerName = slot.meta?.provider || slot.meta?.viaAdapter || 'bilingual';
  const cutKey = `${providerName}:${slot.quality || 'hd'}`;

  return roomService.sanitizeBilingualData({
    viCandidates: viList.slice(0, 6),
    enCandidates: enList.slice(0, 6),
    bilingualMeta,
    ...(expiresAt > 0 ? { expiresAt } : {}),
    ...(originalLanguage ? { originalLanguage } : {}),
    cutKey,
  });
}

function emitRoomStreamRefreshed(io, roomId, payload) {
  if (!io || !roomId) return;
  const cleanRoomId = String(roomId).toUpperCase();
  const watchPartyNamespace = io.of ? io.of('/watch-party') : io;
  watchPartyNamespace.to(`room:${cleanRoomId}`).emit('STREAM_REFRESHED', payload);
}

function wrapRoomBilingualStream({
  roomId,
  streamUrl,
  bilingualData,
  movieId,
  contentType,
  season,
  episode,
  serverOrigin,
  io,
}) {
  const cleanData = roomService.sanitizeBilingualData(bilingualData);
  const cleanMovieId = String(movieId || '').trim();
  const meta = cleanData?.bilingualMeta;

  if (!meta?.needsProxy || !meta?.rawUrl || !/^\d+$/.test(cleanMovieId)) {
    return { streamUrl, bilingualData: cleanData };
  }

  const sessionInfo = bilingualSessionProxyService.createOrUpdateSession({
    roomId,
    serverOrigin,
    mediaType: contentType === 'tvshow' || contentType === 'tv' ? 'tv' : 'movie',
    tmdbId: cleanMovieId,
    season: Number(season) || 1,
    episode: Number(episode) || 1,
    rawUrl: meta.rawUrl,
    referer: meta.referer || '',
    apid: Number(meta.apid) || 0,
    bilingualMeta: meta,
    expiresAt: cleanData.expiresAt || meta.expiresAt || 0,
    onCrossProviderRefresh: async ({ slot, payload, reason }) => {
      const nextData = buildBilingualDataFromSlot(slot, payload);
      if (!nextData) return;
      const wrapped = wrapRoomBilingualStream({
        roomId,
        streamUrl: slot.playableUrl,
        bilingualData: nextData,
        movieId: cleanMovieId,
        contentType,
        season,
        episode,
        serverOrigin,
        io,
      });
      await roomService.refreshStream(roomId, wrapped.streamUrl, wrapped.bilingualData);
      emitRoomStreamRefreshed(io, roomId, {
        stream_url: wrapped.streamUrl,
        bilingual_data: wrapped.bilingualData,
        same_cut: false,
        refreshed_at: Date.now(),
        reason: reason || 'cross_provider_fallback',
      });
    },
  });

  return {
    streamUrl: sessionInfo.playlistUrl,
    bilingualData: roomService.sanitizeBilingualData({
      ...cleanData,
      sessionId: sessionInfo.sessionId,
    }),
  };
}

function getAllSlotsFromPayload(payload) {
  if (!payload) return [];
  const slots = Array.isArray(payload.servers) ? payload.servers.filter((s) => s?.available && s.playableUrl) : [];
  const fallbacks = Array.isArray(payload.fallbacks) ? payload.fallbacks.filter((s) => s?.playableUrl) : [];
  return [...slots, ...fallbacks];
}

function sameProvider(prevMeta, slot) {
  if (!prevMeta || !slot) return false;
  const prevGroup = String(prevMeta.originGroup || '').toLowerCase().trim();
  const prevAdapter = String(prevMeta.provider || '').toLowerCase().trim();
  const nextGroup = String(slot.meta?.provider || '').toLowerCase().trim();
  const nextAdapter = String(slot.meta?.viaAdapter || '').toLowerCase().trim();
  if (prevGroup && nextGroup && prevGroup !== nextGroup) return false;
  if (prevAdapter && nextAdapter && prevAdapter !== nextAdapter) return false;
  return Boolean(prevGroup || prevAdapter) || Boolean(nextGroup || nextAdapter);
}

async function refreshBilingualRoomStream({
  roomId,
  serverOrigin,
  io,
  reason = 'expired',
  forceDifferentProvider = false,
}) {
  const cleanRoomId = String(roomId || '').trim().toUpperCase();
  if (!cleanRoomId) {
    return { ok: false, error: 'Missing roomId' };
  }

  if (inflightRoomRefreshes.has(cleanRoomId)) {
    return inflightRoomRefreshes.get(cleanRoomId);
  }

  const now = Date.now();
  const prevAt = lastRoomRefreshAt.get(cleanRoomId) || 0;
  const minCooldown = forceDifferentProvider ? FORCE_PROVIDER_COOLDOWN_MS : REFRESH_COOLDOWN_MS;
  if (prevAt > 0 && now - prevAt < minCooldown) {
    const existingRoom = await roomService.getRoom(cleanRoomId);
    return {
      ok: Boolean(existingRoom?.stream_url),
      throttled: true,
      stream_url: existingRoom?.stream_url || '',
      bilingual_data: existingRoom?.bilingual_data || null,
      same_cut: true,
    };
  }

  const job = (async () => {
    const room = await roomService.getRoom(cleanRoomId);
    if (!room) {
      return { ok: false, error: 'Room not found or expired' };
    }
    if (room.audio !== 'bilingual' || !/^\d+$/.test(String(room.movie_id || ''))) {
      return { ok: false, error: 'Room does not use a refreshable bilingual stream' };
    }

    const mediaType = room.content_type === 'tvshow' ? 'tv' : 'movie';
    const season = Math.max(1, Number(room.season) || 1);
    const episode = Math.max(1, Number(room.current_episode) || 1);
    const prevMeta = room.bilingual_data?.bilingualMeta || null;
    const cleanOrigin = String(serverOrigin || 'http://localhost:3001').replace(/\/+$/, '');

    let payload = null;
    let chosenSlot = null;

    if (forceDifferentProvider) {
      payload = await resolveBilingualSources({
        type: mediaType,
        tmdbId: String(room.movie_id),
        season,
        episode,
        serverOrigin: cleanOrigin,
        forceRefresh: true,
      });
      const candidates = getAllSlotsFromPayload(payload);
      chosenSlot =
        candidates.find(
          (c) =>
            c.rawUrl !== prevMeta?.rawUrl &&
            String(c.meta?.provider || '').toLowerCase() !== String(prevMeta?.originGroup || '').toLowerCase()
        ) ||
        candidates.find((c) => c.rawUrl !== prevMeta?.rawUrl) ||
        candidates[0] ||
        null;
    } else {
      payload = await quickCheckBilingualSource({
        type: mediaType,
        tmdbId: String(room.movie_id),
        season,
        episode,
        savedMeta: prevMeta,
        serverOrigin: cleanOrigin,
        forceRefresh: true,
      });
      const candidates = getAllSlotsFromPayload(payload);
      chosenSlot = candidates[0] || null;
    }

    if (!chosenSlot || !chosenSlot.playableUrl) {
      return { ok: false, error: 'Unable to resolve fresh bilingual stream' };
    }

    const sameCut = !forceDifferentProvider && sameProvider(prevMeta, chosenSlot);
    const nextData = buildBilingualDataFromSlot(chosenSlot, payload);
    const wrapped = wrapRoomBilingualStream({
      roomId: cleanRoomId,
      streamUrl: chosenSlot.playableUrl,
      bilingualData: nextData,
      movieId: room.movie_id,
      contentType: room.content_type,
      season,
      episode,
      serverOrigin: cleanOrigin,
      io,
    });

    await roomService.refreshStream(cleanRoomId, wrapped.streamUrl, wrapped.bilingualData);
    lastRoomRefreshAt.set(cleanRoomId, Date.now());

    const resultPayload = {
      stream_url: wrapped.streamUrl,
      bilingual_data: wrapped.bilingualData,
      same_cut: sameCut,
      refreshed_at: Date.now(),
      reason,
    };
    emitRoomStreamRefreshed(io, cleanRoomId, resultPayload);

    return {
      ok: true,
      ...resultPayload,
    };
  })();

  inflightRoomRefreshes.set(cleanRoomId, job);
  try {
    return await job;
  } finally {
    inflightRoomRefreshes.delete(cleanRoomId);
  }
}

module.exports = {
  buildBilingualDataFromSlot,
  wrapRoomBilingualStream,
  refreshBilingualRoomStream,
};

