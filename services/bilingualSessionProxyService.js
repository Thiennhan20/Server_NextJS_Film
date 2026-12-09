const crypto = require('node:crypto');
const {
  assertPublicHttpUrl,
  requestPublicUrl,
  getBilingualHlsProxyOrigin,
  registerMediaHost,
  signProxyParams,
  signSessionId,
  verifySessionId,
} = require('../utils/publicUrlGuard');
const bilingualProviderService = require('./bilingualProviderService');

const BROWSER_UA =
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';
const MAX_SESSIONS = 64;
const SESSION_TTL_MS = 6 * 60 * 60 * 1000;
const PROACTIVE_REFRESH_BUFFER_MS = 4 * 60 * 1000;
const REFRESH_COOLDOWN_MS = 15 * 1000;

const sessions = new Map();
const roomToSessionId = new Map();

function normalizeOrigin(origin) {
  return String(origin || 'http://localhost:3001').replace(/\/+$/, '');
}

function buildPlaylistUrl(serverOrigin, sessionId, sessionSig, suffix = 'playlist.m3u8') {
  return `${normalizeOrigin(serverOrigin)}/api/bilingual/session/${encodeURIComponent(sessionId)}/${suffix}?sig=${encodeURIComponent(sessionSig)}`;
}

function buildAssetUrl(serverOrigin, sessionId, sessionSig, variantIdx, kind, assetIdx) {
  return `${normalizeOrigin(serverOrigin)}/api/bilingual/session/${encodeURIComponent(sessionId)}/v/${variantIdx}/${kind}/${assetIdx}?sig=${encodeURIComponent(sessionSig)}`;
}

function pruneExpiredSessions(now = Date.now()) {
  for (const [sid, session] of sessions.entries()) {
    if (now - session.updatedAt > SESSION_TTL_MS) {
      sessions.delete(sid);
      if (session.roomId && roomToSessionId.get(session.roomId) === sid) {
        roomToSessionId.delete(session.roomId);
      }
    }
  }
  while (sessions.size >= MAX_SESSIONS) {
    const oldestKey = sessions.keys().next().value;
    if (!oldestKey) break;
    const evicted = sessions.get(oldestKey);
    sessions.delete(oldestKey);
    if (evicted?.roomId && roomToSessionId.get(evicted.roomId) === oldestKey) {
      roomToSessionId.delete(evicted.roomId);
    }
  }
}

async function buildUpstreamHeaders(targetUrl, customRef) {
  const parsed = await assertPublicHttpUrl(targetUrl);
  const cleanRef = String(customRef || '').trim();
  const omitOrigin = cleanRef.toLowerCase() === 'none';
  if (omitOrigin) {
    return {
      'User-Agent': BROWSER_UA,
      Accept: '*/*',
    };
  }
  let refUrl = `${parsed.origin}/`;
  let originUrl = parsed.origin;
  if (cleanRef) {
    const parsedRef = await assertPublicHttpUrl(cleanRef);
    refUrl = parsedRef.href;
    originUrl = parsedRef.origin;
  }
  return {
    'User-Agent': BROWSER_UA,
    Accept: '*/*',
    Referer: refUrl,
    Origin: originUrl,
  };
}

function parseAndRewriteMasterPlaylist(textContent, baseUrl, session) {
  const lines = String(textContent || '').split(/\r?\n/);
  const variants = [];
  const registerVariantUrl = (absUrl) => {
    const existingIdx = variants.findIndex((v) => v.url === absUrl);
    if (existingIdx >= 0) return existingIdx;
    registerMediaHost(absUrl);
    variants.push({
      url: absUrl,
      segments: [],
      keys: [],
      maps: [],
    });
    return variants.length - 1;
  };

  let expectVariantUri = false;
  const rewrittenLines = lines.map((line) => {
    const trimmed = line.trim();
    if (!trimmed) {
      return line;
    }

    if (trimmed.startsWith('#')) {
      if (trimmed.startsWith('#EXT-X-STREAM-INF')) {
        expectVariantUri = true;
        return line;
      }
      if (/URI="([^"]+)"/i.test(line)) {
        return line.replace(/URI="([^"]+)"/gi, (match, uri) => {
          if (!uri || /^(data|skd):/i.test(uri)) return match;
          try {
            const absUrl = new URL(uri, baseUrl).href;
            const vIdx = registerVariantUrl(absUrl);
            const nextUri = buildPlaylistUrl(
              session.serverOrigin,
              session.sessionId,
              session.sessionSig,
              `v/${vIdx}/playlist.m3u8`
            );
            return `URI="${nextUri}"`;
          } catch {
            return match;
          }
        });
      }
      return line;
    }

    if (expectVariantUri || !trimmed.startsWith('#')) {
      expectVariantUri = false;
      try {
        const absUrl = new URL(trimmed, baseUrl).href;
        const vIdx = registerVariantUrl(absUrl);
        return buildPlaylistUrl(
          session.serverOrigin,
          session.sessionId,
          session.sessionSig,
          `v/${vIdx}/playlist.m3u8`
        );
      } catch {
        return line;
      }
    }

    return line;
  });

  return {
    isMaster: true,
    variants,
    rewritten: rewrittenLines.join('\n'),
  };
}

function parseAndRewriteMediaPlaylist(textContent, baseUrl, session, variantIdx) {
  const lines = String(textContent || '').split(/\r?\n/);
  const segments = [];
  const keys = [];
  const maps = [];
  const cfOrigin = Number(session.apid || 0) === 0 ? getBilingualHlsProxyOrigin() : '';

  const buildTargetAssetUrl = (absUrl, kind, idx) => {
    if (cfOrigin) {
      return bilingualProviderService.buildProxyUrl(session.serverOrigin, absUrl, session.referer);
    }
    return buildAssetUrl(session.serverOrigin, session.sessionId, session.sessionSig, variantIdx, kind, idx);
  };

  const rewrittenLines = lines.map((line) => {
    const trimmed = line.trim();
    if (!trimmed) return line;

    if (trimmed.startsWith('#')) {
      if (trimmed.startsWith('#EXT-X-KEY') && /URI="([^"]+)"/i.test(line)) {
        return line.replace(/URI="([^"]+)"/gi, (match, uri) => {
          if (!uri || /^(data|skd):/i.test(uri)) return match;
          try {
            const absUrl = new URL(uri, baseUrl).href;
            registerMediaHost(absUrl);
            const kIdx = keys.length;
            keys.push(absUrl);
            return `URI="${buildTargetAssetUrl(absUrl, 'key', kIdx)}"`;
          } catch {
            return match;
          }
        });
      }
      if (trimmed.startsWith('#EXT-X-MAP') && /URI="([^"]+)"/i.test(line)) {
        return line.replace(/URI="([^"]+)"/gi, (match, uri) => {
          if (!uri || /^(data|skd):/i.test(uri)) return match;
          try {
            const absUrl = new URL(uri, baseUrl).href;
            registerMediaHost(absUrl);
            const mIdx = maps.length;
            maps.push(absUrl);
            return `URI="${buildTargetAssetUrl(absUrl, 'map', mIdx)}"`;
          } catch {
            return match;
          }
        });
      }
      return line;
    }

    try {
      const absUrl = new URL(trimmed, baseUrl).href;
      registerMediaHost(absUrl);
      const sIdx = segments.length;
      segments.push(absUrl);
      return buildTargetAssetUrl(absUrl, 'seg', sIdx);
    } catch {
      return line;
    }
  });

  return {
    variant: {
      url: baseUrl,
      segments,
      keys,
      maps,
    },
    rewritten: rewrittenLines.join('\n'),
  };
}

async function fetchPlaylistText(targetUrl, referer, { signal } = {}) {
  const headers = await buildUpstreamHeaders(targetUrl, referer);
  const res = await requestPublicUrl(
    targetUrl,
    {
      method: 'GET',
      headers,
      responseType: 'text',
      timeout: 12000,
      maxContentLength: 8 * 1024 * 1024,
      ...(signal ? { signal } : {}),
      validateStatus: () => true,
    },
    false
  );
  const body = typeof res.data === 'string' ? res.data : String(res.data || '');
  return {
    status: res.status,
    finalUrl: res.config?.url || targetUrl,
    body,
  };
}

function getValidatedSession(sessionId, sig) {
  const cleanId = String(sessionId || '').trim();
  const cleanSig = String(sig || '').trim();
  if (!cleanId || !verifySessionId(cleanId, cleanSig)) {
    throw Object.assign(new Error('Invalid session signature'), { status: 403 });
  }
  const session = sessions.get(cleanId);
  if (!session || Date.now() - session.updatedAt > SESSION_TTL_MS) {
    if (session) sessions.delete(cleanId);
    throw Object.assign(new Error('Bilingual proxy session expired'), { status: 404 });
  }
  session.updatedAt = Date.now();
  return session;
}

function createOrUpdateSession({
  roomId,
  serverOrigin,
  mediaType = 'movie',
  tmdbId,
  season = 1,
  episode = 1,
  rawUrl,
  referer = '',
  apid = 0,
  bilingualMeta = null,
  expiresAt = 0,
  onCrossProviderRefresh = null,
}) {
  const cleanRoomId = String(roomId || '').trim().toUpperCase();
  const cleanRawUrl = String(rawUrl || '').trim();
  if (!cleanRawUrl || !/^https?:\/\//i.test(cleanRawUrl)) {
    throw Object.assign(new Error('Invalid upstream stream URL'), { status: 400 });
  }

  if (cleanRoomId && roomToSessionId.has(cleanRoomId)) {
    const prevSid = roomToSessionId.get(cleanRoomId);
    if (prevSid) sessions.delete(prevSid);
    roomToSessionId.delete(cleanRoomId);
  }

  pruneExpiredSessions();
  registerMediaHost(cleanRawUrl);

  const sessionId = crypto.randomBytes(12).toString('base64url');
  const sessionSig = signSessionId(sessionId);
  const now = Date.now();
  const session = {
    sessionId,
    sessionSig,
    roomId: cleanRoomId,
    serverOrigin: normalizeOrigin(serverOrigin),
    mediaType: mediaType === 'tv' || mediaType === 'tvshow' ? 'tv' : 'movie',
    tmdbId: String(tmdbId || '').trim(),
    season: Math.max(1, Number(season) || 1),
    episode: Math.max(1, Number(episode) || 1),
    rawUrl: cleanRawUrl,
    referer: String(referer || ''),
    apid: Number(apid) || 0,
    bilingualMeta: bilingualMeta || null,
    expiresAt: Number(expiresAt) || 0,
    isMaster: false,
    variants: [],
    refreshPromise: null,
    lastRefreshAt: 0,
    onCrossProviderRefresh: typeof onCrossProviderRefresh === 'function' ? onCrossProviderRefresh : null,
    createdAt: now,
    updatedAt: now,
  };

  sessions.set(sessionId, session);
  if (cleanRoomId) {
    roomToSessionId.set(cleanRoomId, sessionId);
  }

  return {
    sessionId,
    sessionSig,
    playlistUrl: buildPlaylistUrl(session.serverOrigin, sessionId, sessionSig, 'playlist.m3u8'),
  };
}

function deleteSessionByRoom(roomId) {
  const cleanRoomId = String(roomId || '').trim().toUpperCase();
  if (!cleanRoomId) return;
  const sid = roomToSessionId.get(cleanRoomId);
  if (sid) {
    sessions.delete(sid);
    roomToSessionId.delete(cleanRoomId);
  }
}

function getSessionById(sessionId) {
  return sessions.get(String(sessionId || '').trim()) || null;
}

function isTokenStatusError(status) {
  return status === 401 || status === 403 || status === 410;
}

function sameProviderFamily(prevMeta, nextSlot) {
  const prevOrigin = String(prevMeta?.originGroup || '').toLowerCase().trim();
  const prevAdapter = String(prevMeta?.provider || '').toLowerCase().trim();
  const nextOrigin = String(nextSlot?.meta?.provider || '').toLowerCase().trim();
  const nextAdapter = String(nextSlot?.meta?.viaAdapter || '').toLowerCase().trim();

  if (prevOrigin && nextOrigin && prevOrigin !== nextOrigin) return false;
  if (prevAdapter && nextAdapter && prevAdapter !== nextAdapter) return false;
  return Boolean(prevOrigin || prevAdapter) || Boolean(nextOrigin || nextAdapter);
}

async function refreshSessionUpstream(session, { force = false } = {}) {
  if (!session) return { ok: false, sameCut: false };
  if (session.refreshPromise) {
    return session.refreshPromise;
  }
  const now = Date.now();
  if (!force && session.lastRefreshAt > 0 && now - session.lastRefreshAt < REFRESH_COOLDOWN_MS) {
    return { ok: true, sameCut: true, throttled: true };
  }

  const job = (async () => {
    const bilingualService = require('./bilingualService');
    const savedMeta = session.bilingualMeta;
    const prevVariants = session.variants.map((v) => ({
      url: v.url,
      segmentCount: Array.isArray(v.segments) ? v.segments.length : 0,
    }));

    const refreshed = await bilingualService.quickCheckBilingualSource({
      type: session.mediaType,
      tmdbId: session.tmdbId,
      season: session.season,
      episode: session.episode,
      savedMeta,
      serverOrigin: session.serverOrigin,
      forceRefresh: true,
    });

    const nextSlot =
      (Array.isArray(refreshed?.servers) && refreshed.servers.find((s) => s?.available && s.playableUrl)) ||
      null;

    if (!nextSlot || !nextSlot.rawUrl) {
      return { ok: false, sameCut: false };
    }

    const sameCutCandidate = sameProviderFamily(savedMeta, nextSlot);
    if (!sameCutCandidate) {
      if (session.onCrossProviderRefresh) {
        await session.onCrossProviderRefresh({
          slot: nextSlot,
          payload: refreshed,
          sameCut: false,
          reason: 'cross_provider_fallback',
        });
      }
      return { ok: true, sameCut: false, slot: nextSlot, payload: refreshed };
    }

    const nextReferer = String(nextSlot.referer || '');
    const nextApid = Number(nextSlot.apid) || 0;
    const masterFetch = await fetchPlaylistText(nextSlot.rawUrl, nextReferer);
    if (masterFetch.status < 200 || masterFetch.status >= 300 || !masterFetch.body.includes('#EXTM3U')) {
      return { ok: false, sameCut: false };
    }

    const nextVariants = [];
    if (masterFetch.body.includes('#EXT-X-STREAM-INF')) {
      const parsedMaster = parseAndRewriteMasterPlaylist(masterFetch.body, masterFetch.finalUrl, session);
      for (let i = 0; i < parsedMaster.variants.length; i += 1) {
        const nextVar = parsedMaster.variants[i];
        const hadOldSegments = prevVariants[i] && prevVariants[i].segmentCount > 0;
        if (hadOldSegments) {
          const varFetch = await fetchPlaylistText(nextVar.url, nextReferer);
          if (varFetch.status < 200 || varFetch.status >= 300 || !varFetch.body.includes('#EXTM3U')) {
            if (session.onCrossProviderRefresh) {
              await session.onCrossProviderRefresh({
                slot: nextSlot,
                payload: refreshed,
                sameCut: false,
                reason: 'variant_refresh_mismatch',
              });
            }
            return { ok: true, sameCut: false, slot: nextSlot, payload: refreshed };
          }
          const parsedVar = parseAndRewriteMediaPlaylist(varFetch.body, varFetch.finalUrl, session, i);
          if (parsedVar.variant.segments.length !== prevVariants[i].segmentCount) {
            if (session.onCrossProviderRefresh) {
              await session.onCrossProviderRefresh({
                slot: nextSlot,
                payload: refreshed,
                sameCut: false,
                reason: 'segment_count_mismatch',
              });
            }
            return { ok: true, sameCut: false, slot: nextSlot, payload: refreshed };
          }
          nextVariants.push(parsedVar.variant);
        } else {
          nextVariants.push(nextVar);
        }
      }
      session.isMaster = true;
    } else {
      const parsedMedia = parseAndRewriteMediaPlaylist(masterFetch.body, masterFetch.finalUrl, session, 0);
      if (prevVariants[0]?.segmentCount > 0 && parsedMedia.variant.segments.length !== prevVariants[0].segmentCount) {
        if (session.onCrossProviderRefresh) {
          await session.onCrossProviderRefresh({
            slot: nextSlot,
            payload: refreshed,
            sameCut: false,
            reason: 'segment_count_mismatch',
          });
        }
        return { ok: true, sameCut: false, slot: nextSlot, payload: refreshed };
      }
      session.isMaster = false;
      nextVariants.push(parsedMedia.variant);
    }

    registerMediaHost(nextSlot.rawUrl);
    session.rawUrl = nextSlot.rawUrl;
    session.referer = nextReferer;
    session.apid = nextApid;
    session.variants = nextVariants;
    const tokenExp = typeof bilingualService.extractUrlTokenExpiryMs === 'function'
      ? bilingualService.extractUrlTokenExpiryMs(nextSlot.rawUrl)
      : 0;
    session.expiresAt = tokenExp || Number(nextSlot.expiresAt) || 0;
    if (session.bilingualMeta) {
      session.bilingualMeta = {
        ...session.bilingualMeta,
        rawUrl: nextSlot.rawUrl,
        referer: nextReferer,
        needsProxy: Boolean(nextSlot.needsProxy),
        apid: nextApid,
        ...(nextSlot.sourceSig ? { sourceSig: nextSlot.sourceSig } : {}),
        expiresAt: session.expiresAt,
      };
    }
    session.lastRefreshAt = Date.now();
    session.updatedAt = Date.now();

    return { ok: true, sameCut: true, slot: nextSlot, payload: refreshed };
  })();

  session.refreshPromise = job;
  try {
    return await job;
  } finally {
    session.refreshPromise = null;
  }
}

async function getMasterOrRootPlaylist(sessionId, sig, { signal } = {}) {
  const session = getValidatedSession(sessionId, sig);
  let fetchRes = await fetchPlaylistText(session.rawUrl, session.referer, { signal });

  if (isTokenStatusError(fetchRes.status)) {
    const refreshed = await refreshSessionUpstream(session, { force: true });
    if (refreshed.ok && refreshed.sameCut) {
      fetchRes = await fetchPlaylistText(session.rawUrl, session.referer, { signal });
    } else if (refreshed.ok && !refreshed.sameCut) {
      throw Object.assign(new Error('Stream cut changed; client refresh triggered'), { status: 410 });
    }
  }

  if (fetchRes.status < 200 || fetchRes.status >= 300 || !fetchRes.body.includes('#EXTM3U')) {
    throw Object.assign(new Error(`Upstream playlist HTTP ${fetchRes.status || 502}`), {
      status: fetchRes.status >= 400 ? fetchRes.status : 502,
    });
  }

  if (fetchRes.body.includes('#EXT-X-STREAM-INF')) {
    const parsed = parseAndRewriteMasterPlaylist(fetchRes.body, fetchRes.finalUrl, session);
    const prevByUrl = new Map(
      (session.variants || []).map((v) => [v.url, v])
    );
    session.isMaster = true;
    session.variants = parsed.variants.map((v) => {
      const prev = prevByUrl.get(v.url);
      if (prev && (prev.segments?.length || prev.keys?.length || prev.maps?.length)) {
        return prev;
      }
      return v;
    });
    session.updatedAt = Date.now();
    return {
      status: 200,
      contentType: 'application/vnd.apple.mpegurl',
      headers: {},
      body: Buffer.from(parsed.rewritten, 'utf-8'),
      isCacheableSegment: false,
    };
  }

  const parsed = parseAndRewriteMediaPlaylist(fetchRes.body, fetchRes.finalUrl, session, 0);
  session.isMaster = false;
  session.variants = [parsed.variant];
  session.updatedAt = Date.now();
  return {
    status: 200,
    contentType: 'application/vnd.apple.mpegurl',
    headers: {},
    body: Buffer.from(parsed.rewritten, 'utf-8'),
    isCacheableSegment: false,
  };
}

async function getVariantPlaylist(sessionId, sig, variantIdx, { signal } = {}) {
  const session = getValidatedSession(sessionId, sig);
  const idx = Number(variantIdx);
  if (!Number.isInteger(idx) || idx < 0 || !session.variants[idx]) {
    throw Object.assign(new Error('Unknown variant index'), { status: 404 });
  }

  let fetchRes = await fetchPlaylistText(session.variants[idx].url, session.referer, { signal });
  if (isTokenStatusError(fetchRes.status)) {
    const refreshed = await refreshSessionUpstream(session, { force: true });
    if (refreshed.ok && refreshed.sameCut && session.variants[idx]) {
      fetchRes = await fetchPlaylistText(session.variants[idx].url, session.referer, { signal });
    } else if (refreshed.ok && !refreshed.sameCut) {
      throw Object.assign(new Error('Stream cut changed; client refresh triggered'), { status: 410 });
    }
  }

  if (fetchRes.status < 200 || fetchRes.status >= 300 || !fetchRes.body.includes('#EXTM3U')) {
    throw Object.assign(new Error(`Upstream variant HTTP ${fetchRes.status || 502}`), {
      status: fetchRes.status >= 400 ? fetchRes.status : 502,
    });
  }

  const parsed = parseAndRewriteMediaPlaylist(fetchRes.body, fetchRes.finalUrl, session, idx);
  session.variants[idx] = parsed.variant;
  session.updatedAt = Date.now();
  return {
    status: 200,
    contentType: 'application/vnd.apple.mpegurl',
    headers: {},
    body: Buffer.from(parsed.rewritten, 'utf-8'),
    isCacheableSegment: false,
  };
}

async function getIndexedAsset(sessionId, sig, variantIdx, kind, assetIdx, { rangeHeader = '', signal } = {}) {
  const session = getValidatedSession(sessionId, sig);
  const vIdx = Number(variantIdx);
  const aIdx = Number(assetIdx);
  const field = kind === 'key' ? 'keys' : kind === 'map' ? 'maps' : kind === 'seg' ? 'segments' : '';
  if (!field || !Number.isInteger(vIdx) || vIdx < 0 || !Number.isInteger(aIdx) || aIdx < 0) {
    throw Object.assign(new Error('Invalid asset path'), { status: 400 });
  }

  const getTarget = () => session.variants?.[vIdx]?.[field]?.[aIdx] || '';
  const targetUrl = getTarget();
  if (!targetUrl) {
    throw Object.assign(new Error('Session asset index not found'), { status: 404 });
  }

  const now = Date.now();
  if (
    session.expiresAt > 0 &&
    now >= session.expiresAt - PROACTIVE_REFRESH_BUFFER_MS &&
    !session.refreshPromise &&
    now - session.lastRefreshAt > 30_000
  ) {
    refreshSessionUpstream(session).catch(() => {});
  }

  const fetchViaHlsProxy = async (urlToFetch) => {
    registerMediaHost(urlToFetch);
    const { exp, sig: proxySig } = signProxyParams({
      url: urlToFetch,
      ref: session.referer,
      apid: session.apid,
    });
    return bilingualProviderService.proxyHlsAsset({
      targetUrl: urlToFetch,
      customRef: session.referer,
      fixAudioPid: session.apid,
      serverOrigin: session.serverOrigin,
      exp,
      sig: proxySig,
      rangeHeader,
      signal,
    });
  };

  try {
    return await fetchViaHlsProxy(targetUrl);
  } catch (err) {
    const errStatus = Number(err?.status) || 0;
    if (!isTokenStatusError(errStatus)) {
      throw err;
    }

    const refreshed = await refreshSessionUpstream(session, { force: true });
    if (refreshed.ok && refreshed.sameCut) {
      const nextTargetUrl = getTarget();
      if (nextTargetUrl) {
        return await fetchViaHlsProxy(nextTargetUrl);
      }
    }
    if (refreshed.ok && !refreshed.sameCut) {
      throw Object.assign(new Error('Stream cut changed; client refresh triggered'), { status: 410 });
    }
    throw err;
  }
}

module.exports = {
  createOrUpdateSession,
  deleteSessionByRoom,
  getSessionById,
  refreshSessionUpstream,
  getMasterOrRootPlaylist,
  getVariantPlaylist,
  getIndexedAsset,
};

