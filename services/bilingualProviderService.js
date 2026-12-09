const pickEpisodeEntry = require('../utils/pickEpisodeEntry');
const crypto = require('crypto');
const axios = require('axios');
const redis = require('../config/redis');
const tmdbService = require('./tmdbService');
const phimapiService = require('./phimapiService');
const nguoncService = require('./nguoncService');
const {
  assertPublicHttpUrl,
  requestPublicUrl,
  getBilingualHlsProxyOrigin,
  registerMediaHost,
  isMediaHostAllowed,
  signProxyParams,
  verifyProxyParams,
} = require('../utils/publicUrlGuard');
const {
  isSubdlZipUrl,
  extractFileSeasonEpisode,
  decodeSubtitleBufferToUtf8,
  fetchSubdlZipText,
  isSubdlDlBlocked,
} = require('../utils/subZipExtractor');

const BROWSER_UA =
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';
const DEFAULT_K20_API = 'https://sc.k-20.xyz';
const DEFAULT_K20_ANIME_API = 'https://anime.k-20.xyz';
const DEFAULT_VSMOV_API = 'https://vsmov.com/api';
const DEFAULT_VSMOV_SITE = 'https://vsmov.com';
const DEFAULT_VNSTREAM_API = 'https://egluy2hhb21vaw5ndw9pbmhl.darkbytes.xyz/api/v1';
const DEFAULT_VNSTREAM_SITE = 'https://cobephim.biz';
const DEFAULT_CUSTOM_OPHIM_API = 'https://www.ophim.live';
const ENCDEC_API = 'https://enc-dec.app/api';
const CINEJOY_API = 'https://api.wing.st';
const CINEJOY_REFERER = 'https://cinejoy.pk/';
const CASTLE_API = 'https://api.hlowb.com';
const OTT_API = 'https://api3.devcorp.me';
const MEGAPLAY_BASE = 'https://megaplay.buzz';

const K20_ANIME_CACHE_TTL_MS = 10 * 60 * 1000;
let k20AnimeCatalogCache = null;
let k20AnimeCatalogInflight = null;

/**
 * Create a per-run structured trace logger for detailed API debugging in UI.
 */
function createTraceLogger(defaultProvider = 'system') {
  const startedAt = Date.now();
  const logs = [];
  let seq = 0;

  const push = (entry) => {
    seq += 1;
    logs.push({
      id: `${defaultProvider}-${seq}`,
      atMs: Date.now() - startedAt,
      provider: entry.provider || defaultProvider,
      step: entry.step || 'step',
      status: entry.status || 'info',
      method: entry.method || null,
      url: entry.url || null,
      httpStatus: entry.httpStatus ?? null,
      durationMs: entry.durationMs ?? null,
      message: entry.message || '',
      data: entry.data ?? null,
    });
  };

  return {
    info: (step, message, extra = {}) => push({ ...extra, step, status: 'info', message }),
    ok: (step, message, extra = {}) => push({ ...extra, step, status: 'ok', message }),
    warn: (step, message, extra = {}) => push({ ...extra, step, status: 'warn', message }),
    error: (step, message, extra = {}) => push({ ...extra, step, status: 'error', message }),
    getAll: () => logs,
    elapsedMs: () => Date.now() - startedAt,
  };
}

function clipSnippet(val, maxLen = 700) {
  if (val == null) return null;
  const text = typeof val === 'string' ? val : JSON.stringify(val);
  return text.length > maxLen ? `${text.slice(0, maxLen)}... [truncated ${text.length} chars]` : text;
}

function redactSensitiveUrl(url) {
  return String(url || '').replace(/([?&](?:apikey|api_key)=)[^&]+/gi, '$1***');
}

/**
 * Perform an HTTP GET/POST with timing, status, and error telemetry attached to the trace logger.
 */
async function tracedRequest({ method = 'GET', url, data = undefined, headers = {}, timeout = 8500, responseType = 'json', trace, step, label }) {
  const t0 = Date.now();
  const safeUrl = redactSensitiveUrl(url);
  const upperMethod = String(method || 'GET').toUpperCase();
  try {
    const res = await requestPublicUrl(url, {
      method: upperMethod,
      url,
      data,
      headers: { 'User-Agent': BROWSER_UA, Accept: '*/*', ...headers },
      timeout,
      responseType,
      validateStatus: () => true,
    });
    const durationMs = Date.now() - t0;
    const isOk = res.status >= 200 && res.status < 300;
    const bodyLen = Buffer.isBuffer(res.data)
      ? res.data.length
      : typeof res.data === 'string'
        ? res.data.length
        : res.data ? JSON.stringify(res.data).length : 0;

    trace[isOk ? 'ok' : 'warn'](
      step,
      `${label || upperMethod} -> HTTP ${res.status} (${durationMs}ms, ${bodyLen} bytes)`,
      {
        method: upperMethod,
        url: safeUrl,
        httpStatus: res.status,
        durationMs,
        data: isOk || Buffer.isBuffer(res.data) ? undefined : clipSnippet(res.data, 400),
      }
    );

    return { ok: isOk, status: res.status, durationMs, data: res.data, headers: res.headers, error: null };
  } catch (err) {
    const durationMs = Date.now() - t0;
    const code = err?.code || err?.cause?.code || '';
    const errMsg = `${code ? `[${code}] ` : ''}${err?.message || 'Request error'}`;
    trace.error(step, `${label || upperMethod} thất bại (${durationMs}ms): ${errMsg}`, {
      method: upperMethod,
      url: safeUrl,
      httpStatus: err?.response?.status || 0,
      durationMs,
    });
    return { ok: false, status: err?.response?.status || 0, durationMs, data: null, headers: {}, error: errMsg };
  }
}

function tracedGet(opts) {
  return tracedRequest({ ...opts, method: 'GET' });
}

function tracedPost(opts) {
  return tracedRequest({ ...opts, method: 'POST' });
}

/**
 * Resolve TMDB metadata + EN/VI titles + director + IMDb external ID for a TMDB ID.
 */
async function resolveTmdbContext(type, tmdbId) {
  const trace = createTraceLogger('tmdb');
  const mediaType = type === 'tv' ? 'tv' : 'movie';
  const cleanId = String(tmdbId).trim();

  trace.info('tmdb.start', `Bắt đầu lấy metadata TMDB cho ${mediaType}/${cleanId}`);
  const t0 = Date.now();

  const [defRes, viRes, credRes, extRes] = await Promise.allSettled([
    tmdbService.fetchFromTmdb(`/${mediaType}/${cleanId}`, {}),
    tmdbService.fetchFromTmdb(`/${mediaType}/${cleanId}`, { language: 'vi-VN' }),
    tmdbService.fetchFromTmdb(`/${mediaType}/${cleanId}/credits`, {}),
    tmdbService.fetchFromTmdb(`/${mediaType}/${cleanId}/external_ids`, {}),
  ]);

  if (defRes.status !== 'fulfilled' || !defRes.value?.data) {
    const err = defRes.status === 'rejected' ? defRes.reason : { status: 404, error: 'TMDB item not found' };
    trace.error('tmdb.detail', `Không lấy được chi tiết TMDB ${mediaType}/${cleanId}: ${err?.error || err?.message}`);
    throw err;
  }

  const detail = defRes.value.data;
  const viDetail = viRes.status === 'fulfilled' ? viRes.value?.data : null;
  const credits = credRes.status === 'fulfilled' ? credRes.value?.data : null;
  const externalIds = extRes.status === 'fulfilled' ? extRes.value?.data : null;

  const title = mediaType === 'movie' ? (detail.title || '') : (detail.name || '');
  const viTitle = mediaType === 'movie' ? (viDetail?.title || '') : (viDetail?.name || '');
  const originalTitle = mediaType === 'movie'
    ? (detail.original_title || title)
    : (detail.original_name || title);
  const releaseDate = mediaType === 'movie' ? (detail.release_date || '') : (detail.first_air_date || '');
  const year = releaseDate ? Number(releaseDate.slice(0, 4)) : 0;
  const crew = credits?.crew || [];
  const director = mediaType === 'movie'
    ? (crew.find((p) => p.job === 'Director')?.name || '')
    : (detail.created_by?.[0]?.name || crew.find((p) => p.job === 'Creator')?.name || '');
  const imdbId = externalIds?.imdb_id || detail.imdb_id || '';
  const poster = detail.poster_path ? `https://image.tmdb.org/t/p/w342${detail.poster_path}` : '';
  const originalLanguage = detail.original_language || '';
  const isAnimation = Array.isArray(detail.genres) && detail.genres.some((g) => Number(g.id) === 16);

  const context = {
    tmdbId: String(detail.id || cleanId),
    imdbId: imdbId || '',
    type: mediaType,
    title,
    viTitle,
    originalTitle,
    year,
    releaseDate,
    director,
    poster,
    originalLanguage,
    isAnimation,
    totalSeasons: Number(detail.number_of_seasons || 0),
    totalEpisodes: Number(detail.number_of_episodes || 0),
    seasons: Array.isArray(detail.seasons)
      ? detail.seasons
          .filter((s) => s.season_number > 0)
          .map((s) => ({ seasonNumber: s.season_number, name: s.name, episodeCount: s.episode_count }))
      : [],
  };

  trace.ok('tmdb.done', `TMDB resolved (${Date.now() - t0}ms): "${title}" / VI="${viTitle}" / Orig="${originalTitle}" (${year}) · imdb=${imdbId || 'N/A'}`, {
    durationMs: Date.now() - t0,
    data: {
      cacheHitDetail: Boolean(defRes.value.fromCache),
      tmdbId: context.tmdbId,
      imdbId: context.imdbId,
      title,
      viTitle,
      originalTitle,
      year,
      director,
    },
  });

  return { context, logs: trace.getAll() };
}

function buildKeywordList(ctx, { season, isTv }) {
  const raw = [
    ctx.title,
    ctx.originalTitle,
    ctx.viTitle,
    ctx.title?.replace(/[:\-–—(),]/g, ' ').replace(/\s+/g, ' ').trim(),
    ctx.viTitle?.replace(/[:\-–—(),]/g, ' ').replace(/\s+/g, ' ').trim(),
  ].filter(Boolean);

  if (isTv && season > 1) {
    const base = ctx.title || ctx.viTitle || ctx.originalTitle;
    if (base) {
      raw.push(`${base} Season ${season}`, `${base} Phần ${season}`, `${base} ${season}`);
    }
    if (ctx.viTitle && ctx.viTitle !== base) {
      raw.push(`${ctx.viTitle} Phần ${season}`);
    }
  }

  const seen = new Set();
  const unique = [];
  for (const kw of raw) {
    const trimmed = String(kw).trim();
    const key = trimmed.toLowerCase();
    if (trimmed && !seen.has(key)) {
      seen.add(key);
      unique.push(trimmed);
    }
  }
  return unique.slice(0, 6);
}

function stripSeasonSuffix(text) {
  return String(text || '')
    .replace(/\b(?:phần|phan|season|mùa|mua|part)\s*\d+\b/gi, '')
    .replace(/\bs\d{1,2}\b/gi, '')
    .trim();
}

/**
 * Score candidate using unified Server 1 (tmdb/imdb ID priority) + Server 3 (title/year/season/director) criteria.
 */
function scoreCandidate(item, ctx, { season, isTv }) {
  let score = 0;
  const reasons = [];

  const candTmdbId = item?.tmdb?.id != null ? String(item.tmdb.id) : '';
  const candImdbId = item?.imdb?.id ? String(item.imdb.id).toLowerCase() : '';
  const candTmdbSeason = item?.tmdb?.season != null ? Number(item.tmdb.season) : null;

  if (candTmdbId && ctx.tmdbId && candTmdbId === String(ctx.tmdbId)) {
    score += 100;
    reasons.push(`tmdb.id=${candTmdbId} (+100)`);
  }
  if (candImdbId && ctx.imdbId && candImdbId === ctx.imdbId.toLowerCase()) {
    score += 90;
    reasons.push(`imdb.id=${candImdbId} (+90)`);
  }

  const name = item?.name || item?.title || '';
  const origName = item?.origin_name || item?.original_name || item?.originalName || '';
  const slug = item?.slug || '';

  const candNames = [name, origName].filter(Boolean);
  const normTargets = [ctx.title, ctx.originalTitle, ctx.viTitle]
    .filter(Boolean)
    .map((t) => nguoncService.normalizeForCompare(t));

  let exactTitleHit = false;
  let partialTitleHit = false;
  for (const cn of candNames) {
    const normFull = nguoncService.normalizeForCompare(cn);
    const normBase = nguoncService.normalizeForCompare(stripSeasonSuffix(cn));
    if (normTargets.includes(normFull) || (normBase && normTargets.includes(normBase))) {
      exactTitleHit = true;
      break;
    }
    const candTokens = (normBase || normFull).split(' ').filter(Boolean);
    for (const target of normTargets) {
      if (!target) continue;
      const targetTokens = target.split(' ').filter(Boolean);
      const minLen = Math.min(normFull.length, target.length);
      const maxLen = Math.max(normFull.length, target.length);
      if (minLen >= 6 && maxLen > 0 && minLen / maxLen >= 0.65 && (normFull.includes(target) || target.includes(normFull))) {
        partialTitleHit = true;
        break;
      }
      if (candTokens.length >= 2 && targetTokens.length >= 2) {
        const candSet = new Set(candTokens);
        const overlap = targetTokens.filter((tok) => candSet.has(tok)).length;
        if (overlap / Math.max(candTokens.length, targetTokens.length) >= 0.65) {
          partialTitleHit = true;
          break;
        }
      }
    }
  }

  const matchedTmdb = Boolean(candTmdbId && ctx.tmdbId && candTmdbId === String(ctx.tmdbId));
  const matchedImdb = Boolean(candImdbId && ctx.imdbId && candImdbId === ctx.imdbId.toLowerCase());
  const hasTitleMatch = exactTitleHit || partialTitleHit;

  if (exactTitleHit) {
    score += 45;
    reasons.push('exact-title (+45)');
  } else if (partialTitleHit) {
    score += 15;
    reasons.push('partial-title (+15)');
  } else if (!matchedTmdb && !matchedImdb) {
    score -= 100;
    reasons.push('no-title-or-id-match (-100)');
  }

  if (isTv) {
    const detectedSeason = candTmdbSeason || nguoncService.extractSeasonFromTitle(`${name} ${origName}`, slug);
    if (season === 1) {
      if (detectedSeason === null || detectedSeason === 1) {
        score += 30;
        reasons.push('season=1 match (+30)');
      } else {
        score -= 200;
        reasons.push(`wrong season=${detectedSeason} vs 1 (-200)`);
      }
    } else if (detectedSeason === season) {
      score += 50;
      reasons.push(`season=${season} match (+50)`);
    } else if (detectedSeason !== null && detectedSeason !== season) {
      score -= 200;
      reasons.push(`wrong season=${detectedSeason} vs ${season} (-200)`);
    } else {
      score -= 10;
      reasons.push(`no explicit season tag for S${season} (-10)`);
    }
  }

  let yearOk = true;
  const candYear = Number(item?.year || item?.publish_year || 0);
  if (candYear && ctx.year) {
    const diff = Math.abs(candYear - Number(ctx.year));
    if (diff === 0) {
      score += 25;
      reasons.push(`year=${candYear} (+25)`);
    } else if (diff <= 1) {
      score += 15;
      reasons.push(`year~=${candYear} (+15)`);
    } else if (diff > 2) {
      yearOk = false;
      score -= 50;
      reasons.push(`year=${candYear} vs ${ctx.year} (-50)`);
    }
  }

  if (ctx.director && item?.director && nguoncService.directorsMatch(ctx.director, String(item.director))) {
    score += 25;
    reasons.push('director (+25)');
  }

  const isStrongMatch = Boolean(matchedTmdb || matchedImdb || (exactTitleHit && yearOk) || (partialTitleHit && yearOk && score >= 45));

  return { score, reasons, matchedTmdb, matchedImdb, exactTitleHit, hasTitleMatch, isStrongMatch };
}

function detectAudioLabel(text, fallback = 'Vietsub') {
  const s = nguoncService.normalizeForCompare(text || '');
  if (s.includes('thuyet minh') && s.includes('vietsub')) return 'Vietsub + Thuyết minh';
  if (s.includes('thuyet minh') || s.includes('dubbed') || s.includes('tm')) return 'Thuyết minh';
  if (s.includes('long tieng') || s.includes('lt')) return 'Lồng tiếng';
  if (s.includes('vietsub') || s.includes('phu de')) return 'Vietsub';
  return fallback;
}

function detectQualityLabel(text, fallback = 'HD') {
  const s = String(text || '');
  const m = s.match(/\b(4K|2160p|1440p|1080p|FHD|720p|HD|CAM)\b/i);
  return m ? m[1].toUpperCase() : fallback;
}

function buildProxyUrl(serverOrigin, targetUrl, referer = '', opts = {}) {
  const cleanUrl = String(targetUrl || '');
  const cleanRef = String(referer || '');
  const apid = Number(opts?.apid) || 0;
  if (opts?.registerHost !== false) {
    registerMediaHost(cleanUrl);
  }
  const { exp, sig } = signProxyParams({ url: cleanUrl, ref: cleanRef, apid });
  const params = new URLSearchParams({
    url: cleanUrl,
    ref: cleanRef,
  });
  if (apid > 0) {
    params.set('apid', String(apid));
  }
  params.set('exp', String(exp));
  params.set('sig', sig);
  const cfOrigin = opts?.useServerOrigin ? '' : getBilingualHlsProxyOrigin();
  if (cfOrigin && apid <= 0 && !isSubdlZipUrl(cleanUrl)) {
    return `${cfOrigin}/hls-proxy?${params.toString()}`;
  }
  return `${serverOrigin}/api/bilingual/hls-proxy?${params.toString()}`;
}

function parseHlsAttr(line, key) {
  const rx = new RegExp(`(?:^|[:,\\s])${key}=(?:"([^"]*)"|([^,\\s]+))`, 'i');
  const m = String(line || '').match(rx);
  return (m && (m[1] ?? m[2]) ? String(m[1] ?? m[2]).trim() : '');
}

function parseHlsStreamHeight(line) {
  const res = parseHlsAttr(line, 'RESOLUTION');
  if (res) {
    const m = res.match(/(\d+)\s*[xX]\s*(\d+)/);
    if (m) return Number(m[2]) || 0;
  }
  const name = parseHlsAttr(line, 'NAME');
  const nameMatch = name.match(/\b(\d{3,4})p\b/i);
  return nameMatch ? (Number(nameMatch[1]) || 0) : 0;
}

function inspectPlaylistLines(text, baseUrl) {
  const lines = String(text || '').split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
  const variants = [];
  const variantEntries = [];
  const audioTracks = [];
  const mediaSegments = [];
  const mediaSegmentDurations = [];
  const keyUris = [];
  let discontinuityCount = 0;
  let adjumpCount = 0;
  const hostSet = new Set();

  let pendingVariantHeight = null;
  let pendingSegmentDuration = 0;
  for (const line of lines) {
    if (line.startsWith('#EXT-X-DISCONTINUITY')) discontinuityCount += 1;
    if (line.startsWith('#EXTINF:')) {
      const dur = parseFloat(line.slice(8));
      pendingSegmentDuration = Number.isFinite(dur) && dur > 0 ? dur : 0;
      continue;
    }
    if (line.startsWith('#EXT-X-KEY:')) {
      const method = parseHlsAttr(line, 'METHOD').toUpperCase();
      const rawKeyUri = parseHlsAttr(line, 'URI');
      if (method && method !== 'NONE' && rawKeyUri) {
        try {
          keyUris.push(new URL(rawKeyUri, baseUrl).href);
        } catch { /* ignore invalid key URI */ }
      }
      continue;
    }
    if (line.startsWith('#EXT-X-MEDIA:')) {
      const mediaType = parseHlsAttr(line, 'TYPE').toUpperCase();
      if (mediaType === 'AUDIO') {
        audioTracks.push({
          lang: parseHlsAttr(line, 'LANGUAGE').toLowerCase(),
          name: parseHlsAttr(line, 'NAME'),
          uri: parseHlsAttr(line, 'URI'),
          isDefault: parseHlsAttr(line, 'DEFAULT').toUpperCase() === 'YES',
        });
      }
      continue;
    }
    if (line.startsWith('#EXT-X-STREAM-INF')) {
      pendingVariantHeight = parseHlsStreamHeight(line);
      continue;
    }
    if (line.startsWith('#')) continue;
    let abs = line;
    try {
      abs = new URL(line, baseUrl).href;
      hostSet.add(new URL(abs).hostname);
    } catch { /* ignore */ }
    if (abs.includes('/adjump/')) adjumpCount += 1;
    if (pendingVariantHeight !== null || /\.m3u8(\?|$)/i.test(abs)) {
      let h = pendingVariantHeight || 0;
      if (!h) {
        const urlHeightMatch = abs.match(/\b(2160|1440|1080|720|540|480|360)p\b/i);
        if (urlHeightMatch) h = Number(urlHeightMatch[1]) || 0;
      }
      variants.push(abs);
      variantEntries.push({ url: abs, height: h });
      pendingVariantHeight = null;
      pendingSegmentDuration = 0;
    } else {
      mediaSegments.push(abs);
      mediaSegmentDurations.push(pendingSegmentDuration);
      pendingSegmentDuration = 0;
    }
  }

  const variantHeights = Array.from(
    new Set(variantEntries.map((v) => v.height).filter((h) => h > 0))
  ).sort((a, b) => b - a);

  return {
    isMaster: lines.some((l) => l.startsWith('#EXT-X-STREAM-INF')),
    variants,
    variantEntries,
    variantHeights,
    maxVariantHeight: variantHeights.length ? variantHeights[0] : 0,
    audioTracks,
    mediaSegments,
    mediaSegmentDurations,
    keyUris,
    discontinuityCount,
    adjumpCount,
    segmentHosts: Array.from(hostSet),
  };
}

function pickSegmentIndicesForResume(mediaSegments, mediaSegmentDurations, targetSec) {
  const sec = Number(targetSec) || 0;
  if (!Array.isArray(mediaSegments) || mediaSegments.length <= 2 || sec <= 15) {
    return [];
  }
  const hasDurations =
    Array.isArray(mediaSegmentDurations) &&
    mediaSegmentDurations.length === mediaSegments.length &&
    mediaSegmentDurations.some((d) => Number(d) > 0);
  const findIdxAt = (timeSec) => {
    if (!hasDurations) {
      return Math.min(mediaSegments.length - 1, Math.max(1, Math.floor(timeSec / 6)));
    }
    let acc = 0;
    for (let i = 0; i < mediaSegments.length; i += 1) {
      const dur = Number(mediaSegmentDurations[i]) || 6;
      if (acc + dur > timeSec) return i;
      acc += dur;
    }
    return mediaSegments.length - 1;
  };
  const candidates = [findIdxAt(sec), findIdxAt(sec + 20)];
  const chosen = [];
  for (const idx of candidates) {
    if (idx > 0 && idx < mediaSegments.length && !chosen.includes(idx)) {
      chosen.push(idx);
    }
  }
  return chosen;
}

const TS_ISO639_AUDIO_BY_ORIG = {
  en: ['eng', 'en'],
  ko: ['kor', 'ko'],
  ja: ['jpn', 'ja', 'jp'],
  zh: ['chi', 'zho', 'zh', 'cmn', 'yue', 'cn'],
  cn: ['chi', 'zho', 'zh', 'cmn', 'yue', 'cn'],
  fr: ['fra', 'fre', 'fr'],
  es: ['spa', 'es'],
  de: ['ger', 'deu', 'de'],
  it: ['ita', 'it'],
  pt: ['por', 'pt'],
  ru: ['rus', 'ru'],
  th: ['tha', 'th'],
  hi: ['hin', 'hi'],
  vi: ['vie', 'vi'],
  id: ['ind', 'id'],
  tr: ['tur', 'tr'],
  ar: ['ara', 'ar'],
  uk: ['ukr', 'uk'],
  pl: ['pol', 'pl'],
  nl: ['dut', 'nld', 'nl'],
};

const TS_AUDIO_STREAM_TYPES = new Set([0x03, 0x04, 0x0f, 0x11, 0x81, 0xc1, 0xcf]);

function computeMpegCrc32(buf) {
  let crc = 0xffffffff;
  for (let i = 0; i < buf.length; i += 1) {
    crc ^= buf[i] << 24;
    for (let b = 0; b < 8; b += 1) {
      crc = (crc & 0x80000000) ? (((crc << 1) ^ 0x04c11db7) >>> 0) : ((crc << 1) >>> 0);
    }
  }
  return crc >>> 0;
}

function isTsPacketStream(buf) {
  return Buffer.isBuffer(buf) && buf.length >= 188 && buf[0] === 0x47 && (buf.length < 376 || buf[188] === 0x47);
}

const FMP4_BOX_TYPES = new Set(['ftyp', 'styp', 'moof', 'moov', 'sidx', 'mdat', 'free', 'emsg', 'prft']);

function parseHttpTotalLength(headers = {}) {
  const cr = String(headers?.['content-range'] || '').trim();
  if (cr.includes('/')) {
    const total = Number(cr.split('/').pop());
    if (Number.isFinite(total) && total > 0) return total;
  }
  if (!headers?.['content-encoding']) {
    const cl = Number(headers?.['content-length']);
    if (Number.isFinite(cl) && cl > 0) return cl;
  }
  return 0;
}

function findTsSyncOffset(buf, maxScan = 2048) {
  if (!Buffer.isBuffer(buf) || buf.length < 188) return -1;
  const limit = Math.min(buf.length - 188, maxScan);
  for (let k = 0; k <= limit; k += 1) {
    if (buf[k] !== 0x47) continue;
    if (k === 0 && (buf.length < 376 || buf[188] === 0x47)) return 0;
    if (k + 188 < buf.length && buf[k + 188] === 0x47) {
      if (k + 376 >= buf.length || buf[k + 376] === 0x47) {
        return k;
      }
    }
  }
  return -1;
}

function isFmp4BoxHeader(buf) {
  if (!Buffer.isBuffer(buf) || buf.length < 8) return false;
  const boxSize = buf.readUInt32BE(0);
  if (boxSize !== 0 && boxSize < 8) return false;
  const boxType = buf.subarray(4, 8).toString('ascii');
  return FMP4_BOX_TYPES.has(boxType);
}

function isTinyImageMagic(buf) {
  if (!Buffer.isBuffer(buf) || buf.length < 4) return false;
  if (buf[0] === 0x89 && buf[1] === 0x50 && buf[2] === 0x4e && buf[3] === 0x47) return true; // PNG
  if (buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff) return true; // JPEG
  if (buf[0] === 0x47 && buf[1] === 0x49 && buf[2] === 0x46 && buf[3] === 0x38) return true; // GIF8
  if (buf[0] === 0x42 && buf[1] === 0x4d) return true; // BM
  return false;
}

function isCorruptImageOrNonMediaSegment(buf, contentType = '', { ended = false, totalContentLength = 0 } = {}) {
  if (ended && (!Buffer.isBuffer(buf) || buf.length === 0)) return true;
  if (!Buffer.isBuffer(buf) || buf.length === 0) return false;
  if (isFmp4BoxHeader(buf) || findTsSyncOffset(buf) >= 0) return false;

  // WebP image magic (e.g. TikTok CDN replacing dead PNG-TS segments with 72B RIFF...WEBP)
  if (
    buf.length >= 12 &&
    buf[0] === 0x52 && buf[1] === 0x49 && buf[2] === 0x46 && buf[3] === 0x46 &&
    buf[8] === 0x57 && buf[9] === 0x45 && buf[10] === 0x42 && buf[11] === 0x50
  ) {
    return true;
  }

  const headText = buf.subarray(0, Math.min(buf.length, 160)).toString('utf8').trimStart();
  if (/^<(?:!doctype|html|svg|\?xml)\b/i.test(headText) || /^\{\s*"(?:error|code|message)"/i.test(headText)) {
    return true;
  }

  const knownTiny = ended || (totalContentLength > 0 && totalContentLength < 4096);
  if (knownTiny && buf.length < 4096 && (/^image\//i.test(contentType) || isTinyImageMagic(buf))) {
    return true;
  }

  return false;
}

function normalizeProxiedMediaSegment({
  buf,
  contentType = '',
  pathname = '',
  ended = false,
  totalContentLength = 0,
  hasRangeHeader = false,
} = {}) {
  if (isCorruptImageOrNonMediaSegment(buf, contentType, { ended, totalContentLength })) {
    return { corrupt: true, reason: 'Corrupt or non-media image segment' };
  }
  if (isFmp4BoxHeader(buf)) {
    return { corrupt: false, contentType: 'video/mp4', stripOffset: 0, body: buf };
  }
  const tsOffset = findTsSyncOffset(buf);
  if (tsOffset >= 0) {
    if (tsOffset > 0 && !hasRangeHeader) {
      return { corrupt: false, contentType: 'video/mp2t', stripOffset: tsOffset, body: buf.subarray(tsOffset) };
    }
    return { corrupt: false, contentType: 'video/mp2t', stripOffset: 0, body: buf };
  }
  if (/^image\//i.test(contentType) || /\.(?:png|jpe?g)(\?|$)/i.test(pathname)) {
    return { corrupt: false, contentType: 'video/mp2t', stripOffset: 0, body: buf };
  }
  return { corrupt: false, contentType, stripOffset: 0, body: buf };
}

function parseTsPsiSection(buf, off) {
  if (buf[off] !== 0x47) return null;
  const pusi = (buf[off + 1] & 0x40) !== 0;
  const pid = ((buf[off + 1] & 0x1f) << 8) | buf[off + 2];
  const afc = (buf[off + 3] >> 4) & 0x3;
  if (afc === 0 || afc === 2) return { pid, psi: null };

  let po = off + 4;
  if (afc === 3) {
    po += 1 + buf[off + 4];
  }
  if (!pusi || po >= off + 188) return { pid, psi: null };

  const ptr = buf[po];
  const sec = po + 1 + ptr;
  if (sec + 12 > off + 188) return { pid, psi: null };
  const secLen = ((buf[sec + 1] & 0x0f) << 8) | buf[sec + 2];
  const secEnd = sec + 3 + secLen;
  if (secEnd > off + 188 || secLen < 9) return { pid, psi: null };

  return { pid, psi: { tableId: buf[sec], sec, secEnd } };
}

function extractPmtPidFromPat(buf, psi) {
  if (!psi || psi.tableId !== 0x00) return -1;
  const patEnd = psi.secEnd - 4;
  for (let p = psi.sec + 8; p + 4 <= patEnd; p += 4) {
    const progNum = (buf[p] << 8) | buf[p + 1];
    if (progNum !== 0) {
      return ((buf[p + 2] & 0x1f) << 8) | buf[p + 3];
    }
  }
  return -1;
}

function readIso639Lang(buf, descStart, esInfoLen) {
  let pos = descStart;
  const limit = descStart + esInfoLen;
  while (pos + 2 <= limit) {
    const tag = buf[pos];
    const len = buf[pos + 1];
    if (pos + 2 + len > limit) break;
    if (tag === 0x0a && len >= 3) {
      return buf.subarray(pos + 2, pos + 5).toString('ascii').toLowerCase();
    }
    pos += 2 + len;
  }
  return '';
}

/**
 * Audit a sample TS segment when a stream multiplexes multiple audio PIDs in PMT.
 * Some CDNs (e.g. CastleTV multi-audio TS) put a silent/delayed dub track first in PMT
 * with 0 packets in early segments, causing hls.js to create no audio SourceBuffer and crash later.
 */
function inspectTsAudioPids(buf, originalLanguage = '') {
  if (!isTsPacketStream(buf)) return null;

  let pmtPid = -1;
  let pmtAudioEntries = null;
  const packetCounts = new Map();

  for (let off = 0; off + 188 <= buf.length; off += 188) {
    const parsed = parseTsPsiSection(buf, off);
    if (!parsed) continue;
    packetCounts.set(parsed.pid, (packetCounts.get(parsed.pid) || 0) + 1);

    if (parsed.pid === 0 && parsed.psi && pmtPid < 0) {
      pmtPid = extractPmtPidFromPat(buf, parsed.psi);
      continue;
    }

    if (pmtPid > 0 && parsed.pid === pmtPid && parsed.psi && parsed.psi.tableId === 0x02 && !pmtAudioEntries) {
      const { sec, secEnd } = parsed.psi;
      const progInfoLen = ((buf[sec + 10] & 0x0f) << 8) | buf[sec + 11];
      const esStart = sec + 12 + progInfoLen;
      const esLimit = secEnd - 4;
      if (esStart > esLimit) continue;

      const entries = [];
      for (let pos = esStart; pos + 5 <= esLimit; ) {
        const st = buf[pos];
        const epid = ((buf[pos + 1] & 0x1f) << 8) | buf[pos + 2];
        const esInfoLen = ((buf[pos + 3] & 0x0f) << 8) | buf[pos + 4];
        const entryEnd = pos + 5 + esInfoLen;
        if (entryEnd > esLimit) break;
        if (TS_AUDIO_STREAM_TYPES.has(st)) {
          entries.push({ pid: epid, lang: readIso639Lang(buf, pos + 5, esInfoLen) });
        }
        pos = entryEnd;
      }
      pmtAudioEntries = entries;
    }
  }

  if (!pmtAudioEntries || pmtAudioEntries.length <= 1) return null;

  const firstAudioPid = pmtAudioEntries[0].pid;
  if ((packetCounts.get(firstAudioPid) || 0) > 0) return null;

  const activeEntries = pmtAudioEntries
    .map((e) => ({ ...e, packets: packetCounts.get(e.pid) || 0 }))
    .filter((e) => e.packets > 0);
  if (activeEntries.length === 0) return null;

  const origCode = String(originalLanguage || '').toLowerCase().trim();
  const preferredIso = TS_ISO639_AUDIO_BY_ORIG[origCode] || [];
  const preferred =
    (preferredIso.length > 0 && activeEntries.find((e) => preferredIso.includes(e.lang))) ||
    ((!origCode || origCode === 'en') && activeEntries.find((e) => e.lang === 'eng')) ||
    [...activeEntries].sort((a, b) => b.packets - a.packets)[0];

  return {
    multiAudioMismatch: true,
    firstPmtAudioPid: firstAudioPid,
    chosenAudioPid: preferred.pid,
    pmtAudioPids: pmtAudioEntries.map((e) => e.pid),
  };
}

/**
 * Strip non-selected audio PIDs from MPEG-TS PMT packets so hls.js binds to the active track.
 */
function rewriteTsPmtAudioPid(buf, keepAudioPid) {
  if (!keepAudioPid || !isTsPacketStream(buf)) return buf;

  let pmtPid = -1;
  let out = null;

  for (let off = 0; off + 188 <= buf.length; off += 188) {
    const src = out || buf;
    const parsed = parseTsPsiSection(src, off);
    if (!parsed) continue;

    if (parsed.pid === 0 && parsed.psi && pmtPid < 0) {
      pmtPid = extractPmtPidFromPat(src, parsed.psi);
      continue;
    }

    if (pmtPid > 0 && parsed.pid === pmtPid && parsed.psi && parsed.psi.tableId === 0x02) {
      const { sec, secEnd } = parsed.psi;
      const progInfoLen = ((src[sec + 10] & 0x0f) << 8) | src[sec + 11];
      const esStart = sec + 12 + progInfoLen;
      const esLimit = secEnd - 4;
      if (esStart > esLimit) continue;

      const keptEsChunks = [];
      let keptTarget = false;
      let droppedAudio = 0;

      for (let pos = esStart; pos + 5 <= esLimit; ) {
        const st = src[pos];
        const epid = ((src[pos + 1] & 0x1f) << 8) | src[pos + 2];
        const esInfoLen = ((src[pos + 3] & 0x0f) << 8) | src[pos + 4];
        const entryEnd = pos + 5 + esInfoLen;
        if (entryEnd > esLimit) break;

        if (TS_AUDIO_STREAM_TYPES.has(st)) {
          if (epid === keepAudioPid) {
            keptTarget = true;
            keptEsChunks.push(src.subarray(pos, entryEnd));
          } else {
            droppedAudio += 1;
          }
        } else {
          keptEsChunks.push(src.subarray(pos, entryEnd));
        }
        pos = entryEnd;
      }

      if (!keptTarget || droppedAudio === 0) continue;

      const headerAndProgInfo = Buffer.from(src.subarray(sec, esStart));
      const newSecWithoutCrc = Buffer.concat([headerAndProgInfo, ...keptEsChunks]);
      const newSecLen = newSecWithoutCrc.length - 3 + 4;
      newSecWithoutCrc[1] = (newSecWithoutCrc[1] & 0xf0) | ((newSecLen >> 8) & 0x0f);
      newSecWithoutCrc[2] = newSecLen & 0xff;

      const crcBuf = Buffer.allocUnsafe(4);
      crcBuf.writeUInt32BE(computeMpegCrc32(newSecWithoutCrc), 0);
      const newPmt = Buffer.concat([newSecWithoutCrc, crcBuf]);
      if (sec + newPmt.length > off + 188) continue;

      if (!out) out = Buffer.from(buf);
      newPmt.copy(out, sec);
      out.fill(0xff, sec + newPmt.length, off + 188);
    }
  }

  return out || buf;
}

/**
 * Resolve the public client Origin used to test strict browser CORS and CDN ACL rules.
 */
function getPublicProbeOrigin() {
  const raw = String(process.env.CLIENT_URL || '');
  for (const part of raw.split(',')) {
    const trimmed = part.trim();
    if (!trimmed) continue;
    try {
      const parsed = new URL(trimmed);
      if (parsed.protocol === 'https:' && !/^(?:localhost|127\.0\.0\.1)$/i.test(parsed.hostname)) {
        return parsed.origin;
      }
    } catch { /* ignore invalid CLIENT_URL token */ }
  }
  return 'https://entn.win';
}

/**
 * Verify that an Access-Control-Allow-Origin header grants access to the target browser Origin.
 */
function isCorsAllowedForOrigin(acao, origin) {
  const norm = String(acao || '').trim().toLowerCase();
  if (norm === '*') return true;
  if (!origin || !norm || norm === '(none)') return false;
  return norm === String(origin).trim().toLowerCase();
}

/**
 * Probe M3U8 manifest & sample segment headers (detects ads, ACL header blocks, TS PMT mismatches, and missing CORS headers).
 */
async function probeStreamHealth({ url, referer = '', serverOrigin, forceProxy = false, trace, stepPrefix = 'probe', originalLanguage = '' }) {
  const probeOrigin = getPublicProbeOrigin();
  const result = {
    manifestStatus: 0,
    validExtM3u: false,
    manifestAcao: '(none)',
    segmentStatus: 0,
    segmentAcao: '(none)',
    segmentContentType: '',
    segmentDead: false,
    segmentCount: 0,
    variantCount: 0,
    variantHeights: [],
    maxHeight: 0,
    audioTracks: [],
    discontinuityCount: 0,
    adjumpCount: 0,
    needsProxy: forceProxy,
    fixAudioPid: 0,
    multiAudioPmtMismatch: false,
    playableUrl: url,
    adWarning: false,
  };

  if (!url || !/^https?:/i.test(url)) return result;

  let activeRefForProxy = referer;
  let validRefOrigin = '';
  if (referer && /^https?:/i.test(referer)) {
    try {
      validRefOrigin = new URL(referer).origin;
    } catch { /* ignore invalid referer */ }
  }

  // When !forceProxy, probe direct browser compatibility first (no provider Referer) so Referer-gated CDNs trigger needsProxy=true.
  const reqHeaders = forceProxy
    ? {
        'User-Agent': BROWSER_UA,
        Accept: '*/*',
        ...(validRefOrigin ? { Origin: validRefOrigin } : {}),
        ...(referer ? { Referer: referer } : {}),
      }
    : {
        'User-Agent': BROWSER_UA,
        Accept: '*/*',
        Origin: probeOrigin,
      };

  const manifestRes = await tracedGet({
    url,
    headers: reqHeaders,
    timeout: 7000,
    responseType: 'text',
    trace,
    step: `${stepPrefix}.manifest`,
    label: 'Probe M3U8 manifest',
  });

  result.manifestStatus = manifestRes.status;
  result.manifestAcao = manifestRes.headers?.['access-control-allow-origin'] || '(none)';

  let activeHeaders = { ...reqHeaders };
  let manifestText = typeof manifestRes.data === 'string' ? manifestRes.data : '';
  let validManifest = manifestRes.ok && manifestText.includes('#EXTM3U');

  // Retry failed 401/403/404 manifests across provider Referer/Origin profiles for proxy routing.
  const fallbackProfiles = [];
  if (!forceProxy && referer) {
    if (validRefOrigin) {
      fallbackProfiles.push({
        step: `${stepPrefix}.manifest_proxy_origin`,
        label: `Probe M3U8 qua Origin ${validRefOrigin}`,
        headers: { 'User-Agent': BROWSER_UA, Accept: '*/*', Origin: validRefOrigin, Referer: referer },
        refForProxy: referer,
        acaoNote: (st) => `(proxy-required: direct browser blocked, HTTP ${st} w/ ${validRefOrigin})`,
      });
    }
    fallbackProfiles.push({
      step: `${stepPrefix}.manifest_proxy_ref`,
      label: 'Probe M3U8 với Referer provider',
      headers: { 'User-Agent': BROWSER_UA, Accept: '*/*', Referer: referer },
      refForProxy: referer,
      acaoNote: (st) => `(proxy-required: CDN requires provider Referer, HTTP ${st})`,
    });
  }
  fallbackProfiles.push({
    step: `${stepPrefix}.manifest_no_ref`,
    label: 'Probe M3U8 không Referer/Origin',
    headers: { 'User-Agent': BROWSER_UA, Accept: '*/*' },
    refForProxy: 'none',
    acaoNote: (st) => `(proxy-required: CDN blocks Origin/Referer, HTTP ${st} bare)`,
  });

  let lastStatus = manifestRes.status;
  for (const prof of fallbackProfiles) {
    if (validManifest || ![401, 403, 404].includes(lastStatus)) break;
    const altRes = await tracedGet({
      url,
      headers: prof.headers,
      timeout: 7000,
      responseType: 'text',
      trace,
      step: prof.step,
      label: prof.label,
    });
    lastStatus = altRes.status || lastStatus;
    if (altRes.ok && typeof altRes.data === 'string' && altRes.data.includes('#EXTM3U')) {
      result.needsProxy = true;
      result.manifestStatus = altRes.status;
      result.manifestAcao = prof.acaoNote(altRes.status);
      manifestText = altRes.data;
      validManifest = true;
      activeHeaders = prof.headers;
      activeRefForProxy = prof.refForProxy;
      break;
    }
  }

  if (!validManifest) {
    if (manifestRes.ok && !isCorsAllowedForOrigin(result.manifestAcao, probeOrigin)) {
      result.needsProxy = true;
      result.playableUrl = buildProxyUrl(serverOrigin, url, activeRefForProxy);
    }
    return result;
  }

  result.validExtM3u = true;
  registerMediaHost(url);
  let inspection = inspectPlaylistLines(manifestText, url);
  result.variantCount = inspection.variants.length;
  result.variantHeights = inspection.variantHeights;
  result.maxHeight = inspection.maxVariantHeight;
  result.audioTracks = inspection.audioTracks;

  // Inspect highest-resolution sub-playlist (prefer >= 720p) if master playlist was returned
  if (inspection.isMaster && inspection.variants.length > 0) {
    const sortedVariants = [...inspection.variantEntries].sort((a, b) => (b.height || 0) - (a.height || 0));
    const probeVariantUrl = sortedVariants[0]?.url || inspection.variants[0];
    const subRes = await tracedGet({
      url: probeVariantUrl,
      headers: activeHeaders,
      timeout: 7000,
      responseType: 'text',
      trace,
      step: `${stepPrefix}.variant`,
      label: 'Probe M3U8 sub-playlist',
    });
    if (subRes.ok && typeof subRes.data === 'string' && subRes.data.includes('#EXTM3U')) {
      const subAcao = subRes.headers?.['access-control-allow-origin'] || '(none)';
      if (!result.needsProxy && !isCorsAllowedForOrigin(subAcao, probeOrigin)) {
        result.needsProxy = true;
      }
      inspection = inspectPlaylistLines(subRes.data, probeVariantUrl);
    } else if (!result.needsProxy && [401, 403, 404].includes(subRes.status)) {
      const bareHeaders = { 'User-Agent': BROWSER_UA, Accept: '*/*' };
      const altSubRes = await tracedGet({
        url: probeVariantUrl,
        headers: bareHeaders,
        timeout: 7000,
        responseType: 'text',
        trace,
        step: `${stepPrefix}.variant_bare`,
        label: 'Probe M3U8 sub-playlist không Origin/Referer',
      });
      if (altSubRes.ok && typeof altSubRes.data === 'string' && altSubRes.data.includes('#EXTM3U')) {
        result.needsProxy = true;
        activeHeaders = bareHeaders;
        activeRefForProxy = 'none';
        inspection = inspectPlaylistLines(altSubRes.data, probeVariantUrl);
      } else if (subRes.status === 404 || subRes.status === 410) {
        result.segmentDead = true;
      }
    } else if (subRes.status === 404 || subRes.status === 410) {
      result.segmentDead = true;
    }
  }

  result.segmentCount = inspection.mediaSegments.length;
  result.discontinuityCount = inspection.discontinuityCount;
  result.adjumpCount = inspection.adjumpCount;
  result.adWarning = inspection.adjumpCount > 0 || inspection.discontinuityCount > 1;

  // Probe first segment headers + TS PMT audio PID alignment
  const sampleSeg = inspection.mediaSegments[0];
  if (sampleSeg) {
    const segT0 = Date.now();
    try {
      const segRes = await requestPublicUrl(sampleSeg, {
        headers: { ...activeHeaders, Range: 'bytes=0-65535' },
        timeout: 6500,
        responseType: 'stream',
        validateStatus: () => true,
      });
      const sampleBuf = await new Promise((resolve, reject) => {
        const chunks = [];
        let totalBytes = 0;
        let settled = false;
        const finish = (val, isErr) => {
          if (settled) return;
          settled = true;
          segRes.data.removeAllListeners();
          segRes.data.on('error', () => {});
          setImmediate(() => {
            try {
              if (typeof segRes.data.destroy === 'function') segRes.data.destroy();
            } catch { /* ignore */ }
          });
          if (isErr) reject(val);
          else resolve(val);
        };
        segRes.data.on('data', (chunk) => {
          chunks.push(chunk);
          totalBytes += chunk.length;
          if (totalBytes >= 65536) {
            finish(Buffer.concat(chunks).subarray(0, 65536), false);
          }
        });
        segRes.data.on('end', () => finish(Buffer.concat(chunks), false));
        segRes.data.on('error', (streamErr) => {
          if (totalBytes > 0) {
            finish(Buffer.concat(chunks), false);
          } else {
            finish(streamErr, true);
          }
        });
      });
      result.segmentStatus = segRes.status;
      result.segmentAcao = segRes.headers?.['access-control-allow-origin'] || '(none)';
      result.segmentContentType = segRes.headers?.['content-type'] || '';
      const segMs = Date.now() - segT0;
      const missingCors = !isCorsAllowedForOrigin(result.segmentAcao, probeOrigin);
      const manifestMissingCors = !result.needsProxy && !isCorsAllowedForOrigin(result.manifestAcao, probeOrigin);
      trace[segRes.status >= 200 && segRes.status < 300 ? 'ok' : 'warn'](
        `${stepPrefix}.segment`,
        `Segment probe (${segMs}ms): HTTP ${segRes.status} | ACAO=${result.segmentAcao} | CT=${result.segmentContentType}${missingCors ? ' -> BẮT BUỘC PROXY' : ''}`,
        { method: 'GET', url: sampleSeg, httpStatus: segRes.status, durationMs: segMs }
      );
      const totalSegLen = parseHttpTotalLength(segRes.headers);
      if (
        segRes.status === 404 ||
        segRes.status === 410 ||
        isCorruptImageOrNonMediaSegment(sampleBuf, result.segmentContentType, {
          ended: sampleBuf.length < 65536,
          totalContentLength: totalSegLen,
        })
      ) {
        result.segmentDead = true;
      }
      const tsSyncOff = findTsSyncOffset(sampleBuf);
      if (
        missingCors ||
        manifestMissingCors ||
        /^image\//i.test(result.segmentContentType) ||
        (/text\/html/i.test(result.segmentContentType) && tsSyncOff >= 0)
      ) {
        result.needsProxy = true;
      }

      const tsAuditBuf = tsSyncOff > 0 ? sampleBuf.subarray(tsSyncOff) : sampleBuf;
      const tsAudit = inspectTsAudioPids(tsAuditBuf, originalLanguage);
      if (tsAudit?.multiAudioMismatch && tsAudit.chosenAudioPid) {
        result.needsProxy = true;
        result.fixAudioPid = tsAudit.chosenAudioPid;
        result.multiAudioPmtMismatch = true;
        trace.warn(
          `${stepPrefix}.ts_pmt`,
          `PMT đa audio [${tsAudit.pmtAudioPids.join(',')}] nhưng PID đầu #${tsAudit.firstPmtAudioPid} rỗng ở seg[0] -> proxy lọc giữ PID #${tsAudit.chosenAudioPid}`
        );
      }
    } catch (err) {
      const errInfo = `${err?.code || ''} ${err?.message || ''}`;
      if (/ENOTFOUND|EAI_AGAIN|ECONNREFUSED|ERR_TLS|CERT_/i.test(errInfo)) {
        result.segmentDead = true;
      } else {
        result.needsProxy = true;
      }
      trace.warn(`${stepPrefix}.segment`, `Segment probe lỗi: ${err?.message}`);
    }
  } else if (!result.needsProxy && !isCorsAllowedForOrigin(result.manifestAcao, probeOrigin)) {
    result.needsProxy = true;
  }

  if (result.needsProxy) {
    result.playableUrl = buildProxyUrl(serverOrigin, url, activeRefForProxy, { apid: result.fixAudioPid });
  }
  return result;
}

// =========================================================================
// PROVIDER ADAPTERS
// =========================================================================

async function resolveK20({ ctx, type, season, episode, serverOrigin, trace }) {
  const stremioType = type === 'tv' ? 'series' : 'movie';
  const collected = [];

  // Mode 1: Direct IMDb lookup (mirrors Server 1 direct lookup)
  if (ctx.imdbId) {
    const imdbIdPath = stremioType === 'series' ? `${ctx.imdbId}:${season}:${episode}` : ctx.imdbId;
    const directUrl = `${DEFAULT_K20_API}/stream/${stremioType}/${encodeURIComponent(imdbIdPath)}.json`;
    trace.info('k20.imdb', `Chiến lược 1 (Direct IMDb): gọi K20 bằng ${imdbIdPath}`);
    const res = await tracedGet({
      url: directUrl,
      headers: { Referer: `${DEFAULT_K20_API}/` },
      trace,
      step: 'k20.imdb.fetch',
      label: `K20 Direct IMDb (${imdbIdPath})`,
    });

    const streams = res.ok && Array.isArray(res.data?.streams) ? res.data.streams : [];
    trace.info('k20.imdb.parsed', `K20 IMDb trả về ${streams.length} stream`, {
      data: streams.slice(0, 6).map((s) => ({ name: s.name, title: s.title, url: s.url })),
    });

    for (const s of streams) {
      if (!s?.url) continue;
      const binge = String(s.behaviorHints?.bingeGroup || '');
      const seasonInBinge = nguoncService.extractSeasonFromTitle(binge, binge);
      const isSeasonMatch = stremioType !== 'series' || seasonInBinge === null || seasonInBinge === season;
      collected.push({
        strategy: 'imdb_direct',
        rawStream: s,
        seasonTag: seasonInBinge,
        seasonMatch: isSeasonMatch,
      });
    }
  } else {
    trace.warn('k20.imdb', 'TMDB không có IMDb ID -> chuyển sang chiến lược 2 (Search keyword giống Server 3)');
  }

  // Mode 2: Catalog keyword search fallback (especially helpful if TV part mismatch or missing IMDb)
  const hasSeasonMatchedStream = collected.some((c) => c.seasonMatch);
  if (!hasSeasonMatchedStream || collected.length === 0) {
    const keywords = buildKeywordList(ctx, { season, isTv: type === 'tv' });
    const subCatalogs = [`vsmov-${stremioType}`, `kkphim-${stremioType}`, `nguonc-${stremioType}`];
    trace.info('k20.search', `Chiến lược 2 (Keyword fallback): thử từ khóa [${keywords.slice(0, 2).join(', ')}] trên ${subCatalogs.join(', ')}`);

    const hits = [];
    for (const kw of keywords.slice(0, 2)) {
      const searchRes = await Promise.all(
        subCatalogs.map((catId) =>
          tracedGet({
            url: `${DEFAULT_K20_API}/catalog/${stremioType}/${catId}/search=${encodeURIComponent(kw)}.json`,
            headers: { Referer: `${DEFAULT_K20_API}/` },
            trace,
            step: `k20.search.${catId}`,
            label: `K20 Search [${catId}] "${kw}"`,
          })
        )
      );
      for (const r of searchRes) {
        if (r.ok && Array.isArray(r.data?.metas)) {
          hits.push(...r.data.metas);
        }
      }
      if (hits.length > 0) break;
    }

    if (hits.length > 0) {
      const dedup = Array.from(new Map(hits.map((m) => [m.id, m])).values());
      const ranked = dedup
        .map((m) => ({
          item: m,
          ...scoreCandidate({ name: m.name, slug: m.id, year: m.releaseInfo }, ctx, { season, isTv: type === 'tv' }),
        }))
        .sort((a, b) => b.score - a.score);

      const best = ranked[0];
      trace.info('k20.score', `Top ứng viên K20: "${best.item.name}" (${best.item.id}) score=${best.score} [${best.reasons.join(', ')}]`, {
        data: ranked.slice(0, 4).map((r) => ({ id: r.item.id, name: r.item.name, year: r.item.releaseInfo, score: r.score })),
      });

      if (best && (best.matchedTmdb || best.matchedImdb || best.hasTitleMatch) && best.score >= 25) {
        const metaRes = await tracedGet({
          url: `${DEFAULT_K20_API}/meta/${stremioType}/${encodeURIComponent(best.item.id)}.json`,
          headers: { Referer: `${DEFAULT_K20_API}/` },
          trace,
          step: 'k20.meta',
          label: `K20 Meta (${best.item.id})`,
        });

        const targetStreamId = stremioType === 'series'
          ? pickEpisodeEntry(metaRes.data?.meta?.videos, episode, true, season)?.id
          : best.item.id;
        const streamRes = targetStreamId ? await tracedGet({
          url: `${DEFAULT_K20_API}/stream/${stremioType}/${encodeURIComponent(targetStreamId)}.json`,
          headers: { Referer: `${DEFAULT_K20_API}/` },
          trace,
          step: 'k20.stream',
          label: `K20 Stream (${targetStreamId})`,
        }) : {};
        for (const s of streamRes.data?.streams || []) {
          if (!s?.url) continue;
          collected.push({ strategy: 'keyword_search', rawStream: s, seasonTag: season, seasonMatch: true });
        }
      } else {
        trace.warn('k20.low_score', `Ứng viên K20 không đủ độ tin cậy (score=${best?.score ?? 0}), bỏ qua.`);
      }
    }
  }

  // Deduplicate & probe top streams (up to 4 probes to stay snappy)
  const seenUrls = new Set();
  const uniqueStreams = collected.filter((c) => {
    if (seenUrls.has(c.rawStream.url)) return false;
    seenUrls.add(c.rawStream.url);
    return true;
  });

  // Put seasonMatched streams first
  uniqueStreams.sort((a, b) => Number(b.seasonMatch) - Number(a.seasonMatch));

  const outStreams = [];
  for (let i = 0; i < uniqueStreams.length; i += 1) {
    const { rawStream, strategy, seasonTag, seasonMatch } = uniqueStreams[i];
    const titleStr = `${rawStream.name || ''} ${rawStream.title || ''}`;
    const audio = detectAudioLabel(titleStr, 'Vietsub');
    const quality = detectQualityLabel(titleStr, 'HD');
    const reqRef = rawStream.behaviorHints?.proxyHeaders?.request?.Referer || `${DEFAULT_K20_API}/`;

    const health = i < 3
      ? await probeStreamHealth({ url: rawStream.url, referer: reqRef, serverOrigin, trace, stepPrefix: `k20.probe_${i}` })
      : {
          manifestStatus: 0,
          validExtM3u: false,
          manifestAcao: 'not-probed',
          segmentStatus: 0,
          segmentAcao: 'not-probed',
          segmentContentType: '',
          segmentCount: 0,
          discontinuityCount: 0,
          adjumpCount: 0,
          needsProxy: false,
          playableUrl: rawStream.url,
          adWarning: false,
        };

    outStreams.push({
      id: `k20-${i}`,
      label: `${rawStream.name || 'K20'} — ${String(rawStream.title || '').replace(/\n/g, ' · ')}${!seasonMatch ? ` [Lệch S${seasonTag}]` : ''}`,
      audio,
      quality,
      strategy,
      seasonMatch,
      rawUrl: rawStream.url,
      playableUrl: health.playableUrl,
      subtitles: Array.isArray(rawStream.subtitles)
        ? rawStream.subtitles.map((sub, sIdx) => {
            const langCode = String(sub.lang || 'vie').toLowerCase();
            return {
              ...sub,
              id: sub.id || `k20-sub-${i}-${sIdx}`,
              lang: langCode,
              label: langCode.startsWith('vi') ? 'Tiếng Việt' : langCode.startsWith('en') ? 'English' : langCode.toUpperCase(),
              proxiedUrl: sub.url ? buildProxyUrl(serverOrigin, sub.url, `${DEFAULT_K20_API}/`) : undefined,
            };
          })
        : [],
      health,
    });
  }

  return {
    ok: outStreams.length > 0,
    matched: outStreams.length > 0
      ? {
          method: collected[0]?.strategy === 'imdb_direct' ? 'IMDb Direct (Server 1 style)' : 'Catalog Search (Server 3 style)',
          title: ctx.title,
          imdbId: ctx.imdbId,
          streamCount: outStreams.length,
        }
      : null,
    streams: outStreams,
  };
}

function extractVsmovSubtitles(html, embedUrl, embedOriginRef, serverOrigin, trace, idx) {
  if (!html) return [];
  const subMatch = html.match(/subtitles:\s*(\[[\s\S]*?\])\s*,/);
  if (!subMatch) return [];

  let parsed = [];
  try {
    parsed = JSON.parse(subMatch[1]);
  } catch {
    return [];
  }
  if (!Array.isArray(parsed) || !parsed.length) return [];

  const subtitles = [];
  parsed.forEach((sub, sIdx) => {
    if (!sub?.url) return;
    let absUrl = '';
    try {
      absUrl = new URL(sub.url, embedUrl).href;
    } catch {
      return;
    }
    const langCode = String(sub.code || sub.lang || 'vie').toLowerCase();
    const label = langCode.startsWith('vi')
      ? 'Tiếng Việt'
      : langCode.startsWith('en')
        ? 'English'
        : (sub.name || langCode.toUpperCase());

    subtitles.push({
      id: `vsmov-sub-${idx}-${sIdx}`,
      lang: langCode,
      label,
      url: absUrl,
      proxiedUrl: buildProxyUrl(serverOrigin, absUrl, embedOriginRef),
    });
  });

  if (subtitles.length > 0) {
    trace.ok(
      `vsmov.subtitles_${idx}`,
      `Tách được ${subtitles.length} phụ đề rời (.vtt): [${subtitles.map((s) => `${s.label} (${s.lang})`).join(', ')}]`,
      { data: subtitles }
    );
  }
  return subtitles;
}

async function resolveVsmov({ ctx, type, season, episode, serverOrigin, trace, subtitlesOnly = false }) {
  const isTv = type === 'tv';
  const keywords = buildKeywordList(ctx, { season, isTv });
  // Also try spaceless title variant for multi-short-word anime/shows (e.g. "Dan Da Dan" -> "Dandadan")
  for (const baseTitle of [ctx.title, ctx.originalTitle]) {
    if (!baseTitle) continue;
    const words = String(baseTitle).trim().split(/\s+/).filter(Boolean);
    const joined = words.join('');
    if (
      words.length >= 2 &&
      words.length <= 4 &&
      joined.length >= 5 &&
      joined.length <= 16 &&
      words.every((w) => w.length <= 5) &&
      !keywords.some((k) => k.toLowerCase() === joined.toLowerCase())
    ) {
      keywords.push(joined);
    }
  }
  trace.info('vsmov.keywords', `Danh sách từ khóa tìm trên VSMOV: [${keywords.join(' | ')}]`);

  const allCandidates = new Map();
  let exactTmdbCandidate = null;

  const findExactTmdbHit = (items) =>
    items.find((it) => {
      const sameTmdb = it?.tmdb?.id != null && String(it.tmdb.id) === String(ctx.tmdbId);
      if (!sameTmdb) return false;
      if (!isTv) return true;
      const itemSeason = it.tmdb?.season != null ? Number(it.tmdb.season) : nguoncService.extractSeasonFromTitle(`${it.name} ${it.origin_name}`, it.slug);
      return season === 1 ? (itemSeason === null || itemSeason === 1) : itemSeason === season;
    }) || null;

  const searchKeywordBatch = async (kwBatch) => {
    const batchRes = await Promise.all(
      kwBatch.map(async (kw) => {
        const res = await tracedGet({
          url: `${DEFAULT_VSMOV_API}/tim-kiem?keyword=${encodeURIComponent(kw)}&page=1`,
          headers: { Referer: `${DEFAULT_VSMOV_SITE}/` },
          trace,
          step: 'vsmov.search',
          label: `VSMOV Search "${kw}"`,
        });
        return { kw, items: res.data?.items || res.data?.data?.items || [] };
      })
    );
    for (const { kw, items } of batchRes) {
      for (const it of items) {
        if (it?.slug && !allCandidates.has(it.slug)) {
          allCandidates.set(it.slug, it);
        }
      }
      if (!exactTmdbCandidate) {
        const hit = findExactTmdbHit(items);
        if (hit) {
          exactTmdbCandidate = hit;
          trace.ok('vsmov.tmdb_fast_hit', `Khớp nhanh tmdb.id=${ctx.tmdbId} (${hit.slug}) ở từ khóa "${kw}"`);
        }
      }
    }
  };

  await searchKeywordBatch(keywords.slice(0, 3));
  if (!exactTmdbCandidate && keywords.length > 3) {
    await searchKeywordBatch(keywords.slice(3, 6));
  }

  const candidateList = Array.from(allCandidates.values());
  if (!candidateList.length) {
    trace.warn('vsmov.empty', 'Không có kết quả nào từ VSMOV Search API');
    return { ok: false, matched: null, streams: [] };
  }

  const scored = candidateList
    .map((item) => ({ item, ...scoreCandidate(item, ctx, { season, isTv }) }))
    .sort((a, b) => b.score - a.score);

  const chosen = exactTmdbCandidate
    ? scored.find((s) => s.item.slug === exactTmdbCandidate.slug) || scored[0]
    : scored[0];

  trace.info('vsmov.score', `Chọn ứng viên "${chosen.item.name}" (${chosen.item.slug}) score=${chosen.score} [${chosen.reasons.join(', ')}]`, {
    data: scored.slice(0, 5).map((s) => ({
      slug: s.item.slug,
      name: s.item.name,
      origin_name: s.item.origin_name,
      year: s.item.year,
      tmdb: s.item.tmdb,
      score: s.score,
    })),
  });

  if ((!chosen.matchedTmdb && !chosen.matchedImdb && !chosen.hasTitleMatch) || chosen.score < 35) {
    trace.warn('vsmov.low_score', `Điểm khớp cao nhất (${chosen.score}) quá thấp, bỏ qua để tránh nhận nhầm phim.`);
    return { ok: false, matched: null, streams: [] };
  }

  const detailRes = await tracedGet({
    url: `${DEFAULT_VSMOV_API}/phim/${encodeURIComponent(chosen.item.slug)}`,
    headers: { Referer: `${DEFAULT_VSMOV_SITE}/` },
    trace,
    step: 'vsmov.detail',
    label: `VSMOV Detail (${chosen.item.slug})`,
  });

  const movieObj = detailRes.data?.movie || detailRes.data?.data?.movie;
  const servers = detailRes.data?.episodes || detailRes.data?.data?.episodes || [];
  if (!movieObj || !servers.length) {
    trace.warn('vsmov.no_episodes', 'Detail VSMOV không chứa danh sách episodes');
    return { ok: false, matched: null, streams: [] };
  }

  if (subtitlesOnly) {
    const isDubbedServerName = (name) => /l[oồ]ng\s*ti[eế]ng|thuy[eêế]t\s*minh|\bdub(?:bed)?\b/i.test(name);
    const serverEntries = servers
      .map((server, sIdx) => {
        const epList = server.server_data || server.items || [];
        const ep = pickEpisodeEntry(epList, episode, isTv, season);
        const embedUrl = ep?.link_embed || ep?.embed || '';
        if (!ep || !embedUrl) return null;
        const cleanServerName = String(server.server_name || 'Vietsub').replace(/\s+/g, ' ').trim();
        return { sIdx, ep, embedUrl, cleanServerName, isDub: isDubbedServerName(cleanServerName) };
      })
      .filter(Boolean)
      .sort((a, b) => Number(a.isDub) - Number(b.isDub) || a.sIdx - b.sIdx)
      .slice(0, 3);

    const donorStreams = (
      await Promise.all(
        serverEntries.map(async ({ sIdx, ep, embedUrl, cleanServerName }) => {
          const embedRes = await tracedGet({
            url: embedUrl,
            headers: { Referer: `${DEFAULT_VSMOV_SITE}/` },
            responseType: 'text',
            timeout: 6500,
            trace,
            step: `vsmov.sub_embed_${sIdx}`,
            label: `Fetch VSMOV Sub Embed (${cleanServerName})`,
          });
          const embedHtml = typeof embedRes.data === 'string' ? embedRes.data : '';
          if (!embedHtml) return null;

          let embedOriginRef = `${DEFAULT_VSMOV_SITE}/`;
          try {
            embedOriginRef = `${new URL(embedUrl).origin}/`;
          } catch { /* ignore */ }

          const extractedSubtitles = extractVsmovSubtitles(
            embedHtml,
            embedUrl,
            embedOriginRef,
            serverOrigin,
            trace,
            sIdx
          );
          if (!extractedSubtitles.length) return null;

          return {
            id: `vsmov-sub-${sIdx}`,
            label: `VSMOV · ${cleanServerName} (${ep.name || (isTv ? `Tập ${episode}` : 'Full')})`,
            audio: detectAudioLabel(cleanServerName, detectAudioLabel(movieObj.lang, 'Vietsub')),
            quality: detectQualityLabel(`${movieObj.quality || ''} ${cleanServerName}`, 'HD'),
            strategy: chosen.matchedTmdb ? 'tmdb_id_match' : 'keyword_score',
            rawUrl: '',
            embedUrl,
            playableUrl: '',
            subtitles: extractedSubtitles,
            health: null,
            subtitleDonorOnly: true,
          };
        })
      )
    ).filter(Boolean);

    return {
      ok: donorStreams.length > 0,
      matched: {
        method: chosen.matchedTmdb ? 'TMDB ID + Season Match' : 'Keyword + Year Scoring',
        slug: movieObj.slug,
        title: movieObj.name,
        originalTitle: movieObj.origin_name,
        year: movieObj.year,
        tmdbId: movieObj.tmdb?.id || chosen.item.tmdb?.id || null,
        imdbId: movieObj.imdb?.id || null,
        score: chosen.score,
        reliableMatch: Boolean(chosen.isStrongMatch),
      },
      streams: donorStreams,
    };
  }

  const outStreams = [];
  let idx = 0;

  for (const server of servers) {
    const epList = server.server_data || server.items || [];
    const ep = pickEpisodeEntry(epList, episode, isTv, season);
    if (!ep) continue;

    const cleanServerName = String(server.server_name || 'Vietsub').replace(/\s+/g, ' ').trim();
    const embedUrl = ep.link_embed || ep.embed || '';
    const directM3u8 = ep.link_m3u8 || ep.m3u8 || '';
    let resolvedM3u8 = directM3u8;
    let unsignedLegacyUrl = '';
    let embedHtml = '';

    if (!resolvedM3u8 && embedUrl) {
      const embedRes = await tracedGet({
        url: embedUrl,
        headers: { Referer: `${DEFAULT_VSMOV_SITE}/` },
        responseType: 'text',
        trace,
        step: `vsmov.embed_${idx}`,
        label: `Fetch VSMOV Embed (${cleanServerName})`,
      });

      embedHtml = typeof embedRes.data === 'string' ? embedRes.data : '';
      const signedMatch = embedHtml.match(/signedMasterUrl:\s*"([^"]+)"/);
      const baseMatch = embedHtml.match(/baseUrl\s*=\s*"([^"]+)"/);
      const hashMatch = embedHtml.match(/videoHash\s*=\s*"([^"]+)"/);

      if (baseMatch && hashMatch) {
        unsignedLegacyUrl = `${baseMatch[1]}/stream/${hashMatch[1]}/master.m3u8`;
      }
      if (signedMatch) {
        resolvedM3u8 = signedMatch[1];
        trace.ok(
          `vsmov.signed_extract_${idx}`,
          `Tách thành công signedMasterUrl (có expires+signature)${unsignedLegacyUrl ? `; lưu ý bản unsigned của repo (${unsignedLegacyUrl}) sẽ bị HTTP 403` : ''}`,
          { url: resolvedM3u8 }
        );
      } else if (unsignedLegacyUrl) {
        resolvedM3u8 = unsignedLegacyUrl;
        trace.warn(`vsmov.unsigned_fallback_${idx}`, `Không thấy signedMasterUrl, rơi về URL không chữ ký: ${unsignedLegacyUrl}`);
      } else {
        const rawM3u8Match = embedHtml.match(/https?:\/\/[^"'\s]+\.m3u8[^"'\s]*/i);
        if (rawM3u8Match) resolvedM3u8 = rawM3u8Match[0];
      }
    }

    if (!resolvedM3u8) continue;

    let embedOriginRef = `${DEFAULT_VSMOV_SITE}/`;
    try {
      if (embedUrl) embedOriginRef = `${new URL(embedUrl).origin}/`;
    } catch { /* ignore */ }

    const extractedSubtitles = extractVsmovSubtitles(
      embedHtml,
      embedUrl,
      embedOriginRef,
      serverOrigin,
      trace,
      idx
    );

    const health = await probeStreamHealth({
      url: resolvedM3u8,
      referer: embedOriginRef,
      serverOrigin,
      trace,
      stepPrefix: `vsmov.probe_${idx}`,
    });

    outStreams.push({
      id: `vsmov-${idx}`,
      label: `VSMOV · ${cleanServerName} (${ep.name || (isTv ? `Tập ${episode}` : 'Full')})`,
      audio: detectAudioLabel(cleanServerName, detectAudioLabel(movieObj.lang, 'Vietsub')),
      quality: detectQualityLabel(`${movieObj.quality || ''} ${cleanServerName}`, '4K/HD'),
      strategy: chosen.matchedTmdb ? 'tmdb_id_match' : 'keyword_score',
      rawUrl: resolvedM3u8,
      embedUrl,
      unsignedLegacyUrl: unsignedLegacyUrl || null,
      playableUrl: health.playableUrl,
      subtitles: extractedSubtitles,
      health,
    });
    idx += 1;
  }

  return {
    ok: outStreams.length > 0,
    matched: {
      method: chosen.matchedTmdb ? 'TMDB ID + Season Match' : 'Keyword + Year Scoring',
      slug: movieObj.slug,
      title: movieObj.name,
      originalTitle: movieObj.origin_name,
      year: movieObj.year,
      tmdbId: movieObj.tmdb?.id || chosen.item.tmdb?.id || null,
      imdbId: movieObj.imdb?.id || null,
      score: chosen.score,
      reliableMatch: Boolean(chosen.isStrongMatch),
    },
    streams: outStreams,
  };
}

async function resolveKkphim({ ctx, type, season, episode, serverOrigin, trace }) {
  const isTv = type === 'tv';
  let slug = null;
  let matchMethod = '';
  let matchedMeta = null;

  // Step 1: Direct /tmdb/{movie|tv}/{id}
  trace.info('kkphim.tmdb', `Bước 1 (Server 1): Gọi GET https://phimapi.com/tmdb/${isTv ? 'tv' : 'movie'}/${ctx.tmdbId}`);
  const t0 = Date.now();
  try {
    const directData = isTv
      ? await phimapiService.proxyTmdbTV(ctx.tmdbId)
      : await phimapiService.proxyTmdbMovie(ctx.tmdbId);
    const ms = Date.now() - t0;

    if (directData?.status === true && directData?.movie?.slug) {
      const m = directData.movie;
      const detectedSeason = isTv ? nguoncService.extractSeasonFromTitle(`${m.name} ${m.origin_name}`, m.slug) : null;
      const seasonOk = !isTv || (season === 1 ? (detectedSeason === null || detectedSeason === 1) : detectedSeason === season);
      trace.ok('kkphim.tmdb.hit', `KKPhim TMDB API trả về "${m.name}" (${m.slug}, ${m.year}) trong ${ms}ms | seasonOk=${seasonOk}`, {
        durationMs: ms,
      });
      if (seasonOk) {
        slug = m.slug;
        matchMethod = 'KKPhim TMDB Direct';
        matchedMeta = m;
      }
    } else {
      trace.warn('kkphim.tmdb.miss', `KKPhim TMDB API không trả kết quả hợp lệ (${ms}ms)`);
    }
  } catch (err) {
    trace.warn('kkphim.tmdb.err', `KKPhim TMDB API lỗi (${Date.now() - t0}ms): ${err?.message}`);
  }

  // Step 2: Keyword search fallback
  if (!slug) {
    const keywords = buildKeywordList(ctx, { season, isTv });
    const collected = [];
    for (const kw of keywords.slice(0, 3)) {
      const sT0 = Date.now();
      try {
        const res = await phimapiService.searchPhimapi(kw, !isTv && ctx.year ? ctx.year : undefined);
        const items = res?.data?.items || [];
        trace.info('kkphim.search', `Search "${kw}" -> ${items.length} items (${Date.now() - sT0}ms)`, { durationMs: Date.now() - sT0 });
        collected.push(...items);
      } catch (err) {
        trace.warn('kkphim.search.err', `Search "${kw}" lỗi: ${err?.message}`);
      }
    }
    if (collected.length) {
      const ranked = collected
        .map((item) => ({ item, ...scoreCandidate(item, ctx, { season, isTv }) }))
        .sort((a, b) => b.score - a.score);
      if (ranked[0] && ranked[0].score >= 15) {
        slug = ranked[0].item.slug;
        matchedMeta = ranked[0].item;
        matchMethod = `Keyword Score (${ranked[0].score})`;
        trace.ok('kkphim.score', `Chọn "${ranked[0].item.name}" (${slug}) [${ranked[0].reasons.join(', ')}]`);
      }
    }
  }

  if (!slug) return { ok: false, matched: null, streams: [] };

  const dT0 = Date.now();
  const detailData = await phimapiService.getDetail(slug);
  trace.ok('kkphim.detail', `Lấy detail "${slug}" (${Date.now() - dT0}ms)`, { durationMs: Date.now() - dT0 });

  const servers = detailData?.episodes || [];
  const outStreams = [];
  let idx = 0;
  for (const s of servers) {
    const ep = pickEpisodeEntry(s.server_data || [], episode, isTv, season);
    if (!ep) continue;
    const rawM3u8 = ep.link_m3u8 || (ep.link_embed?.includes('?url=') ? ep.link_embed.split('?url=')[1] : '');
    if (!rawM3u8) continue;

    const health = await probeStreamHealth({
      url: rawM3u8,
      referer: 'https://phimapi.com/',
      serverOrigin,
      trace,
      stepPrefix: `kkphim.probe_${idx}`,
    });
    outStreams.push({
      id: `kkphim-${idx}`,
      label: `KKPhim · ${s.server_name || 'Vietsub'} (${ep.name || 'Full'})`,
      audio: detectAudioLabel(s.server_name, 'Vietsub'),
      quality: detectQualityLabel(detailData?.movie?.quality, 'HD'),
      strategy: matchMethod,
      rawUrl: rawM3u8,
      playableUrl: health.playableUrl,
      subtitles: [],
      health,
    });
    idx += 1;
  }

  return {
    ok: outStreams.length > 0,
    matched: {
      method: matchMethod,
      slug,
      title: detailData?.movie?.name || matchedMeta?.name,
      originalTitle: detailData?.movie?.origin_name || matchedMeta?.origin_name,
      year: detailData?.movie?.year || matchedMeta?.year,
      tmdbId: detailData?.movie?.tmdb?.id || ctx.tmdbId,
    },
    streams: outStreams,
  };
}

async function resolveNguonc({ ctx, type, season, episode, trace }) {
  const isTv = type === 'tv';
  const keyword = ctx.title || ctx.originalTitle || ctx.viTitle;
  const normalizedTitle = (ctx.viTitle || ctx.title || '').toLowerCase().trim();
  const cleanTitle = nguoncService.normalizeForCompare(keyword);

  trace.info('nguonc.start', `Bắt đầu tìm theo logic Server 3: keyword="${keyword}", cleanTitle="${cleanTitle}", year=${ctx.year}, S${season}E${episode}`);
  const t0 = Date.now();
  const detail = isTv
    ? await nguoncService.getBestMatchTVShow(keyword, normalizedTitle, cleanTitle, season, ctx.year)
    : await nguoncService.getBestMatchMovie(keyword, normalizedTitle, cleanTitle, ctx.year, ctx.director);
  const ms = Date.now() - t0;

  if (!detail) {
    trace.warn('nguonc.miss', `Server 3 (NguonC) không tìm thấy phim khớp (${ms}ms)`, { durationMs: ms });
    return { ok: false, matched: null, streams: [] };
  }

  trace.ok('nguonc.hit', `Khớp phim NguonC "${detail.name}" (${detail.slug}) trong ${ms}ms`, { durationMs: ms });
  const outStreams = [];
  let idx = 0;

  for (const s of detail.episodes || []) {
    const ep = pickEpisodeEntry(s.items || s.server_data || [], episode, isTv, season);
    if (!ep) continue;
    const link = ep.m3u8 || ep.embed || ep.link_embed || '';
    if (!link) continue;

    let streamFormat = ep.m3u8 ? 'direct_m3u8' : 'embed';
    let extractNote = '';
    if (!ep.m3u8 && ep.embed) {
      const emRes = await tracedGet({
        url: ep.embed,
        headers: { Referer: 'https://phim.nguonc.com/', Origin: 'https://phim.nguonc.com' },
        responseType: 'text',
        trace,
        step: `nguonc.embed_${idx}`,
        label: `Kiểm tra StreamC embed (${s.server_name})`,
      });
      const html = typeof emRes.data === 'string' ? emRes.data : '';
      if (html.includes('data-obf')) {
        streamFormat = 'streamc_data_obf';
        extractNote = 'Embed dùng format data-obf cũ';
      } else if (html.includes('stream-bootstrap')) {
        streamFormat = 'streamc_bootstrap_new';
        extractNote = 'Embed StreamC đã đổi sang stream-bootstrap (không có data-obf; K20 giải mã được)';
        trace.warn(`nguonc.streamc_new_${idx}`, extractNote);
      }
    }

    outStreams.push({
      id: `nguonc-${idx}`,
      label: `NguonC · ${s.server_name || 'Vietsub'} (${ep.name || 'Full'}) [${streamFormat}]`,
      audio: detectAudioLabel(s.server_name, detectAudioLabel(detail.language, 'Vietsub')),
      quality: detectQualityLabel(detail.quality, 'HD'),
      strategy: 'server3_keyword_match',
      rawUrl: link,
      playableUrl: ep.m3u8 || '',
      embedOnly: !ep.m3u8,
      note: extractNote,
      subtitles: [],
      health: {
        manifestStatus: ep.m3u8 ? 200 : 0,
        validExtM3u: Boolean(ep.m3u8),
        manifestAcao: ep.m3u8 ? 'direct' : 'embed-only',
        segmentStatus: 0,
        segmentAcao: ep.m3u8 ? 'direct' : 'embed-only',
        segmentContentType: '',
        segmentCount: 0,
        discontinuityCount: 0,
        adjumpCount: 0,
        needsProxy: false,
        playableUrl: ep.m3u8 || '',
        adWarning: false,
      },
    });
    idx += 1;
  }

  return {
    ok: outStreams.length > 0,
    matched: {
      method: 'Server 3 Keyword + Year + Director Scoring',
      slug: detail.slug,
      title: detail.name,
      originalTitle: detail.original_name,
    },
    streams: outStreams,
  };
}

async function resolveVnstream({ ctx, type, season, episode, customSiteUrl, serverOrigin, trace }) {
  const isTv = type === 'tv';
  const siteUrl = (customSiteUrl || DEFAULT_VNSTREAM_SITE).replace(/\/+$/, '');
  const keywords = buildKeywordList(ctx, { season, isTv });

  const searchRes = await tracedGet({
    url: `${DEFAULT_VNSTREAM_API}/movies/search?q=${encodeURIComponent(keywords[0] || '')}`,
    headers: { Referer: `${siteUrl}/` },
    trace,
    step: 'vnstream.search',
    label: `VnStream Search "${keywords[0]}"`,
  });

  const result = Array.isArray(searchRes.data?.result) ? searchRes.data.result : [];
  if (!result.length) return { ok: false, matched: null, streams: [] };

  const scored = result
    .map((it) => ({
      item: it,
      ...scoreCandidate(
        {
          name: it.name,
          origin_name: it.origin_name,
          slug: it.slug,
          year: it.publish_year,
          imdb: { id: it.imdb_id },
        },
        ctx,
        { season, isTv }
      ),
    }))
    .sort((a, b) => b.score - a.score);

  trace.info('vnstream.score', `Top VnStream: "${scored[0].item.name}" score=${scored[0].score} [${scored[0].reasons.join(', ')}]`, {
    data: scored.slice(0, 4).map((s) => ({ id: s.item.id, slug: s.item.slug, name: s.item.name, score: s.score })),
  });

  if (scored[0].score < 15) {
    trace.warn('vnstream.mismatch', `Kết quả VnStream trả về lệch tên phim (${scored[0].item.name}) -> bỏ qua.`);
    return { ok: false, matched: null, streams: [] };
  }

  const picked = scored[0].item;
  const epsRes = await tracedGet({
    url: `${DEFAULT_VNSTREAM_API}/episodes/by-idMovie/${picked.id}`,
    headers: { Referer: `${siteUrl}/` },
    trace,
    step: 'vnstream.episodes',
    label: `VnStream Episodes (id=${picked.id})`,
  });

  const eps = Array.isArray(epsRes.data) ? epsRes.data : [];
  const ep = pickEpisodeEntry(eps, episode, isTv, season);
  if (!ep) return { ok: false, matched: null, streams: [] };

  const watchRes = await tracedGet({
    url: `${siteUrl}/xem-phim/${encodeURIComponent(picked.slug)}.${ep.id}`,
    headers: { Referer: `${siteUrl}/`, Accept: 'text/html' },
    responseType: 'text',
    trace,
    step: 'vnstream.watch_html',
    label: `Scrape VnStream HTML (${siteUrl})`,
  });

  const html = typeof watchRes.data === 'string' ? watchRes.data : '';
  const match = html.match(/"link"\s*:\s*\\?"(https?:\/\/[^"\\]+?\.m3u8[^"\\]*)\\?"/);
  if (!match) {
    return {
      ok: false,
      matched: { method: 'VnStream API (chết khâu scrape site)', slug: picked.slug, title: picked.name, score: scored[0].score },
      streams: [],
    };
  }

  const health = await probeStreamHealth({
    url: match[1],
    referer: `${siteUrl}/`,
    serverOrigin,
    trace,
    stepPrefix: 'vnstream.probe_0',
  });

  return {
    ok: true,
    matched: { method: 'VnStream Search + Scrape', slug: picked.slug, title: picked.name, score: scored[0].score },
    streams: [
      {
        id: 'vnstream-0',
        label: `VnStream · ${ep.server || 'Vietsub'}`,
        audio: detectAudioLabel(ep.server, 'Vietsub'),
        quality: 'HD',
        strategy: 'vnstream_scrape',
        rawUrl: match[1],
        playableUrl: health.playableUrl,
        subtitles: [],
        health,
      },
    ],
  };
}

async function resolveCustomOphim({ ctx, type, season, episode, customApiUrl, serverOrigin, trace }) {
  const base = (customApiUrl || DEFAULT_CUSTOM_OPHIM_API).replace(/\/+$/, '');
  const isTv = type === 'tv';
  const keywords = buildKeywordList(ctx, { season, isTv });

  let items = [];
  let apiPrefix = '/v1/api';

  // Try standard OPhim /v1/api/tim-kiem first, fallback to VSMOV-style /api/tim-kiem
  for (const prefix of ['/v1/api', '/api']) {
    const res = await tracedGet({
      url: `${base}${prefix}/tim-kiem?keyword=${encodeURIComponent(keywords[0] || '')}&page=1`,
      headers: { Referer: `${base}/` },
      trace,
      step: `custom.search.${prefix}`,
      label: `Custom OPhim Search (${base}${prefix})`,
    });
    const list = res.data?.data?.items || res.data?.items || [];
    if (res.ok && list.length > 0) {
      items = list;
      apiPrefix = prefix;
      break;
    }
  }

  if (!items.length) return { ok: false, matched: null, streams: [] };

  const scored = items
    .map((it) => ({ item: it, ...scoreCandidate(it, ctx, { season, isTv }) }))
    .sort((a, b) => b.score - a.score);
  const chosen = scored[0];
  trace.info('custom.score', `Chọn "${chosen.item.name}" (${chosen.item.slug}) score=${chosen.score}`);

  const detailRes = await tracedGet({
    url: `${base}${apiPrefix}/phim/${encodeURIComponent(chosen.item.slug)}`,
    headers: { Referer: `${base}/` },
    trace,
    step: 'custom.detail',
    label: `Custom Detail (${chosen.item.slug})`,
  });

  const d = detailRes.data?.data || detailRes.data || {};
  const m = d.item || d.movie || {};
  const servers = d.episodes || m.episodes || detailRes.data?.episodes || [];
  const outStreams = [];
  let idx = 0;

  for (const s of servers) {
    const ep = pickEpisodeEntry(s.server_data || s.items || [], episode, isTv, season);
    if (!ep) continue;
    const rawUrl = ep.link_m3u8 || ep.m3u8 || '';
    if (!rawUrl) continue;

    const health = await probeStreamHealth({
      url: rawUrl,
      referer: `${base}/`,
      serverOrigin,
      trace,
      stepPrefix: `custom.probe_${idx}`,
    });
    outStreams.push({
      id: `custom-${idx}`,
      label: `Custom · ${s.server_name || 'Server'} (${ep.name || 'Full'})`,
      audio: detectAudioLabel(s.server_name, 'Vietsub'),
      quality: detectQualityLabel(m.quality, 'HD'),
      strategy: 'custom_ophim',
      rawUrl,
      playableUrl: health.playableUrl,
      subtitles: [],
      health,
    });
    idx += 1;
  }

  return {
    ok: outStreams.length > 0,
    matched: {
      method: `Custom (${base}${apiPrefix})`,
      slug: chosen.item.slug,
      title: m.name || chosen.item.name,
      year: m.year || chosen.item.year,
      score: chosen.score,
    },
    streams: outStreams,
  };
}

function normalizeSubtitleItem({ url, lang = 'und', label = '', id = '', referer = '', serverOrigin }) {
  const cleanUrl = String(url || '').trim().replace(/ /g, '%20');
  if (!cleanUrl) return null;
  const rawLang = String(lang || 'und').toLowerCase().trim();
  const shortLang = rawLang.startsWith('vie') || rawLang === 'vietnamese'
    ? 'vi'
    : rawLang.startsWith('eng') || rawLang === 'english'
      ? 'en'
      : rawLang;
  const displayLabel = label || (shortLang === 'vi' ? 'Tiếng Việt' : shortLang === 'en' ? 'English' : shortLang.toUpperCase());
  return {
    id: id || `sub-${shortLang}`,
    lang: shortLang,
    label: displayLabel,
    url: cleanUrl,
    proxiedUrl: buildProxyUrl(serverOrigin, cleanUrl, referer),
  };
}

function rankSubtitlesPriority(subs) {
  const rank = (s) => {
    const l = String(s.lang || '').toLowerCase();
    const lb = String(s.label || '').toLowerCase();
    if (l === 'vi' || lb.includes('viet')) return 0;
    if (l === 'en' || lb.includes('english')) return 1;
    return 2;
  };
  return [...subs].sort((a, b) => rank(a) - rank(b));
}

function getOriginalLanguageMatcher(langCode) {
  const code = String(langCode || 'en').toLowerCase().trim();
  switch (code) {
    case 'ja':
      return {
        name: 'Japanese',
        rx: /\b(?:japanese|nihongo|japan)\b|^jpn?$|^ja$/i,
      };
    case 'ko':
      return {
        name: 'Korean',
        rx: /\b(?:korean|hangul|korea)\b|^kor?$|^ko$/i,
      };
    case 'zh':
    case 'cn':
      return {
        name: 'Chinese',
        rx: /\b(?:chinese|mandarin|cantonese|putonghua)\b|^chi?$|^zho?$|^zh$/i,
      };
    case 'es':
      return {
        name: 'Spanish',
        rx: /\b(?:spanish|espa[nñ]ol|castellano|latino)\b|^spa?$|^es$/i,
      };
    case 'fr':
      return {
        name: 'French',
        rx: /\b(?:french|fran[cç]ais)\b|^fra?$|^fre?$|^fr$/i,
      };
    case 'th':
      return {
        name: 'Thai',
        rx: /\bthai\b|^tha?$|^th$/i,
      };
    case 'ru':
      return {
        name: 'Russian',
        rx: /\b(?:russian|russk)\b|^rus?$|^ru$/i,
      };
    case 'de':
      return {
        name: 'German',
        rx: /\b(?:german|deutsch)\b|^ger?$|^deu?$|^de$/i,
      };
    case 'it':
      return {
        name: 'Italian',
        rx: /\b(?:italian|italiano)\b|^ita?$|^it$/i,
      };
    case 'hi':
      return {
        name: 'Hindi',
        rx: /\bhindi\b|^hin?$|^hi$/i,
      };
    case 'en':
    default:
      return {
        name: 'English',
        rx: /\benglish\b|^eng?$|^en$/i,
      };
  }
}

/**
 * 1) CineJoy (api.wing.st) — Multi-server HLS + multi-language VTT (incl. Vietnamese on Polaris)
 */
async function resolveCinejoy({ ctx, type, season, episode, serverOrigin, trace, fastMode = false }) {
  const targetTitle = ctx.title || ctx.originalTitle || ctx.viTitle || '';
  if (!targetTitle) {
    trace.warn('cinejoy.init', 'Thiếu title TMDB để gọi CineJoy');
    return { ok: false, matched: null, streams: [] };
  }

  const isTv = type === 'tv';
  const origLangForServers = String(ctx.originalLanguage || 'en').toLowerCase().trim();
  const serversOrder = origLangForServers === 'ru'
    ? ['Polaris', 'Light', 'Nebula', 'Sirius']
    : ['Polaris', 'Light', 'Nebula'];
  const cjHeaders = {
    Accept: '*/*',
    Origin: 'https://cinejoy.pk',
    Referer: CINEJOY_REFERER,
  };
  const stepTimeout = fastMode ? 5500 : 7000;
  const fetchTimeout = fastMode ? 7500 : 8000;

  trace.info('cinejoy.servers', `Truy vấn song song ${serversOrder.length} server CineJoy [${serversOrder.join(', ')}] cho TMDB=${ctx.tmdbId}`);

  const collected = [];
  let streamSeq = 0;

  const clusterJobs = Promise.all(
    serversOrder.map(async (serverName) => {
      try {
        let targetQueryUrl = `${CINEJOY_API}/?title=${encodeURIComponent(targetTitle)}&type=${isTv ? 'series' : 'movie'}&year=${ctx.year || ''}&imdb=${encodeURIComponent(ctx.imdbId || '')}&tmdb=${encodeURIComponent(ctx.tmdbId)}&server=${encodeURIComponent(serverName)}`;
        if (isTv) {
          targetQueryUrl += `&season=${encodeURIComponent(season)}&episode=${encodeURIComponent(episode)}`;
        }

        const encRes = await tracedGet({
          url: `${ENCDEC_API}/enc-cinejoy?url=${encodeURIComponent(targetQueryUrl)}`,
          trace,
          step: `cinejoy.enc_${serverName}`,
          label: `CineJoy Encrypt (${serverName})`,
          timeout: stepTimeout,
        });
        const enc = encRes.data?.result;
        if (!encRes.ok || !enc?.data || !enc?.state) return;

        const binRes = await tracedPost({
          url: `${CINEJOY_API}/g`,
          data: Buffer.from(enc.data, 'base64url'),
          headers: cjHeaders,
          responseType: 'arraybuffer',
          trace,
          step: `cinejoy.fetch_${serverName}`,
          label: `CineJoy Fetch (${serverName})`,
          timeout: fetchTimeout,
        });
        if (!binRes.ok || !binRes.data) return;

        const b64url = Buffer.from(binRes.data).toString('base64url');
        const decRes = await tracedPost({
          url: `${ENCDEC_API}/dec-cinejoy`,
          data: { text: b64url, state: enc.state },
          headers: { 'Content-Type': 'application/json' },
          trace,
          step: `cinejoy.dec_${serverName}`,
          label: `CineJoy Decrypt (${serverName})`,
          timeout: stepTimeout,
        });

        const streamList = decRes.data?.result?.data?.stream;
        if (!Array.isArray(streamList) || !streamList.length) return;

        const validItems = streamList.filter((s) => s?.playlist && /^https?:/i.test(s.playlist));
        await Promise.all(
          validItems.map(async (item) => {
            const i = streamSeq;
            streamSeq += 1;
            const rawSubs = Array.isArray(item.captions)
              ? item.captions
                  .map((cap, sIdx) =>
                    normalizeSubtitleItem({
                      url: cap.url,
                      lang: cap.language || cap.id || 'und',
                      id: `cj-${serverName.toLowerCase()}-${i}-${sIdx}`,
                      referer: CINEJOY_REFERER,
                      serverOrigin,
                    })
                  )
                  .filter(Boolean)
              : [];
            const sortedSubs = rankSubtitlesPriority(rawSubs).slice(0, 12);
            const hasVi = sortedSubs.some((s) => s.lang === 'vi');

            const health = await probeStreamHealth({
              url: item.playlist,
              referer: CINEJOY_REFERER,
              serverOrigin,
              trace,
              stepPrefix: `cinejoy.probe_${serverName}_${i}`,
              originalLanguage: ctx.originalLanguage,
            });

            const origLang = (ctx.originalLanguage || 'en').toLowerCase().trim();
            const origMatcher = getOriginalLanguageMatcher(origLang);
            const isOrigEnglish = origLang === 'en';
            const sName = serverName.toLowerCase();
            const pUrl = (item.playlist || '').toLowerCase();

            let audioLabel = '';
            if (pUrl.includes('ru.ferb.st') || sName === 'sirius' || pUrl.includes('.ru/')) {
              audioLabel = hasVi ? 'Russian Audio · Có Vietsub (.vtt)' : 'Russian Audio';
            } else if (pUrl.includes('bright67.online') || sName === 'nebula') {
              audioLabel = hasVi ? 'English Audio · Có Vietsub (.vtt)' : 'English Audio';
            } else if (pUrl.includes('lightspeed.st') || sName === 'light') {
              if (origLang === 'ja') {
                audioLabel = hasVi ? 'Dual Audio (Nhật/Anh) · Có Vietsub (.vtt)' : 'Dual Audio (Nhật/Anh)';
              } else if (isOrigEnglish) {
                audioLabel = hasVi ? 'English Audio · Có Vietsub (.vtt)' : 'English Audio';
              } else {
                audioLabel = hasVi ? `${origMatcher.name} / English Audio · Có Vietsub (.vtt)` : `${origMatcher.name} / English Audio`;
              }
            } else {
              audioLabel = isOrigEnglish
                ? (hasVi ? 'English Audio · Có Vietsub (.vtt)' : 'English Audio')
                : (hasVi ? `${origMatcher.name} Audio (Gốc) · Có Vietsub (.vtt)` : `${origMatcher.name} Audio (Gốc)`);
            }

            const explicitQuality = detectQualityLabel(item.playlist, '');
            const resolvedQuality = health.maxHeight > 0
              ? (health.maxHeight >= 2160 ? '4K' : `${health.maxHeight}p`)
              : (explicitQuality || '1080p');

            collected.push({
              id: `cinejoy-${serverName.toLowerCase()}-${i}`,
              label: `CineJoy · ${serverName}${isTv ? ` (S${season}E${episode})` : ''}`,
              audio: audioLabel,
              quality: resolvedQuality,
              strategy: 'tmdb_direct',
              seasonMatch: true,
              rawUrl: item.playlist,
              playableUrl: health.playableUrl,
              subtitles: sortedSubs,
              health,
            });
          })
        );
      } catch (err) {
        trace.warn(`cinejoy.err_${serverName}`, `Lỗi server ${serverName}: ${err?.message}`);
      }
    })
  );

  if (fastMode) {
    let softTimer = null;
    await Promise.race([
      clusterJobs,
      new Promise((resolve) => {
        softTimer = setTimeout(resolve, 8500);
      }),
    ]);
    if (softTimer) clearTimeout(softTimer);
  } else {
    await clusterJobs;
  }

  const outStreams = [...collected];
  if (!outStreams.length) {
    return { ok: false, matched: null, streams: [] };
  }

  outStreams.sort((a, b) => Number(Boolean(b.health?.validExtM3u)) - Number(Boolean(a.health?.validExtM3u)));

  return {
    ok: outStreams.length > 0,
    matched: {
      method: 'TMDB Direct Encrypted API (api.wing.st)',
      slug: String(ctx.tmdbId),
      title: targetTitle,
      year: ctx.year,
      tmdbId: ctx.tmdbId,
      imdbId: ctx.imdbId || null,
      streamCount: outStreams.length,
    },
    streams: outStreams,
  };
}

/**
 * 2) K20 Anime (anime.k-20.xyz) — Stremio Addon cho Anime Vietsub & Hoạt Hình 3D
 */
async function getK20AnimeCatalogIndex(trace) {
  if (k20AnimeCatalogCache && Date.now() - k20AnimeCatalogCache.ts < K20_ANIME_CACHE_TTL_MS) {
    trace.info('k20_anime.index_cache', `Dùng cache index K20 Anime (${k20AnimeCatalogCache.items.length} anime)`);
    return k20AnimeCatalogCache.items;
  }

  if (!k20AnimeCatalogInflight) {
    k20AnimeCatalogInflight = (async () => {
      const k20Headers = { 'User-Agent': 'Sudachi', Referer: `${DEFAULT_K20_ANIME_API}/` };
      const manRes = await tracedGet({
        url: `${DEFAULT_K20_ANIME_API}/manifest.json`,
        headers: k20Headers,
        trace,
        step: 'k20_anime.manifest',
        label: 'K20 Anime Manifest',
        timeout: 8000,
      });

      const catalogs = Array.isArray(manRes.data?.catalogs) ? manRes.data.catalogs : [];
      if (!catalogs.length) return [];

      const pageUrls = [];
      for (const cat of catalogs) {
        pageUrls.push(`${DEFAULT_K20_ANIME_API}/catalog/${cat.type}/${cat.id}.json`);
        const genreOpt = (cat.extra || []).find((e) => e.name === 'genre')?.options || [];
        for (const opt of genreOpt) {
          pageUrls.push(`${DEFAULT_K20_ANIME_API}/catalog/${cat.type}/${cat.id}/genre=${encodeURIComponent(opt)}.json`);
        }
      }

      const dedup = new Map();
      const batchSize = 15;
      for (let i = 0; i < pageUrls.length; i += batchSize) {
        const chunk = pageUrls.slice(i, i + batchSize);
        const batchRes = await Promise.all(
          chunk.map((u) =>
            axios.get(u, { headers: k20Headers, timeout: 7000, validateStatus: () => true }).catch(() => null)
          )
        );
        for (const res of batchRes) {
          const metas = res?.data?.metas;
          if (!Array.isArray(metas)) continue;
          for (const m of metas) {
            if (m?.id && m?.name && !dedup.has(m.id)) {
              dedup.set(m.id, {
                id: m.id,
                type: m.type || 'series',
                name: m.name,
                releaseInfo: m.releaseInfo || '',
              });
            }
          }
        }
      }

      const items = Array.from(dedup.values());
      if (items.length > 0) {
        k20AnimeCatalogCache = { items, ts: Date.now() };
      }
      trace.ok('k20_anime.index_built', `Nạp xong index K20 Anime: ${items.length} tựa phim từ ${pageUrls.length} catalog URL`);
      return items;
    })().finally(() => {
      k20AnimeCatalogInflight = null;
    });
  }

  return k20AnimeCatalogInflight;
}

async function resolveK20Anime({ ctx, type, season, episode, serverOrigin, trace }) {
  const isTv = type === 'tv';
  const catalogItems = await getK20AnimeCatalogIndex(trace);
  if (!catalogItems.length) {
    trace.warn('k20_anime.empty', 'Không tải được catalog K20 Anime');
    return { ok: false, matched: null, streams: [] };
  }

  const ranked = catalogItems
    .map((m) => ({
      item: m,
      ...scoreCandidate(
        {
          name: m.name,
          slug: m.id,
          year: parseInt(String(m.releaseInfo || '').slice(0, 4), 10) || 0,
        },
        ctx,
        { season, isTv }
      ),
    }))
    .sort((a, b) => b.score - a.score);

  const best = ranked[0];
  trace.info('k20_anime.score', `Top khớp K20 Anime: "${best?.item?.name}" (${best?.item?.id}) score=${best?.score} [${best?.reasons?.join(', ') || ''}]`, {
    data: ranked.slice(0, 4).map((r) => ({ id: r.item.id, name: r.item.name, score: r.score })),
  });

  if (!best || (!best.matchedTmdb && !best.matchedImdb && !best.hasTitleMatch) || best.score < 25) {
    trace.warn('k20_anime.no_match', `Điểm khớp cao nhất (${best?.score ?? 0}) quá thấp -> phim không có trong index K20 Anime`);
    return { ok: false, matched: null, streams: [] };
  }

  const k20Headers = { 'User-Agent': 'Sudachi', Referer: `${DEFAULT_K20_ANIME_API}/` };
  const metaRes = await tracedGet({
    url: `${DEFAULT_K20_ANIME_API}/meta/${best.item.type}/${encodeURIComponent(best.item.id)}.json`,
    headers: k20Headers,
    trace,
    step: 'k20_anime.meta',
    label: `K20 Anime Meta (${best.item.id})`,
  });

  const videos = metaRes.data?.meta?.videos || [];
  const targetStreamId = isTv
    ? pickEpisodeEntry(videos, episode, true, season)?.id
    : pickEpisodeEntry(videos, episode, false, season)?.id || best.item.id;
  if (!targetStreamId) return { ok: false, matched: null, streams: [] };

  const strmType = metaRes.data?.meta?.type || best.item.type;
  const stRes = await tracedGet({
    url: `${DEFAULT_K20_ANIME_API}/stream/${strmType}/${encodeURIComponent(targetStreamId)}.json`,
    headers: k20Headers,
    trace,
    step: 'k20_anime.stream',
    label: `K20 Anime Stream (${targetStreamId})`,
  });

  const rawStreams = (stRes.data?.streams || []).filter((s) => s?.url);
  if (!rawStreams.length) {
    return { ok: false, matched: null, streams: [] };
  }

  const outStreams = [];
  for (let i = 0; i < rawStreams.length; i += 1) {
    const rs = rawStreams[i];
    const titleStr = `${rs.name || ''} ${rs.title || ''}`;
    const health = await probeStreamHealth({
      url: rs.url,
      referer: `${DEFAULT_K20_ANIME_API}/`,
      serverOrigin,
      trace,
      stepPrefix: `k20_anime.probe_${i}`,
    });

    outStreams.push({
      id: `k20-anime-${i}`,
      label: `${rs.name || 'K20 Anime'} — ${String(rs.title || '').replace(/\n/g, ' · ')}`,
      audio: detectAudioLabel(titleStr, 'Vietsub Anime'),
      quality: detectQualityLabel(titleStr, '1080p'),
      strategy: 'catalog_index_search',
      seasonMatch: true,
      rawUrl: rs.url,
      playableUrl: health.playableUrl,
      subtitles: [],
      health,
    });
  }

  return {
    ok: outStreams.length > 0,
    matched: {
      method: 'K20 Anime Catalog Index + Score',
      slug: best.item.id,
      title: best.item.name,
      year: best.item.releaseInfo || undefined,
      score: best.score,
      streamCount: outStreams.length,
    },
    streams: outStreams,
  };
}

/**
 * 3) CastleTV (api.hlowb.com) — AES-128-CBC standalone API (Movies + TV + VTT subtitles)
 */
function decryptCastleCipher(cipherText, secKey) {
  const comb = Buffer.concat([Buffer.from(secKey, 'base64'), Buffer.from('T!BgJB', 'utf8')]);
  const key = comb.length < 16 ? Buffer.concat([comb, Buffer.alloc(16 - comb.length, 0)]) : comb.subarray(0, 16);
  const decipher = crypto.createDecipheriv('aes-128-cbc', key, key);
  const plain = Buffer.concat([decipher.update(Buffer.from(String(cipherText).trim(), 'base64')), decipher.final()]).toString('utf8');
  return JSON.parse(plain.replace(/([:{[,]\s*)(\d{16,})/g, '$1"$2"'));
}

async function resolveCastleTV({ ctx, type, season, episode, serverOrigin, trace }) {
  const isTv = type === 'tv';
  const targetTitle = ctx.title || ctx.originalTitle || ctx.viTitle || '';
  if (!targetTitle) return { ok: false, matched: null, streams: [] };

  const PKG = 'com.external.castle';
  const CHANNEL = 'IndiaA';
  const CLIENT = '1';
  const LANG = 'en-US';
  const castleHeaders = { 'User-Agent': 'okhttp/4.9.3', Accept: 'application/json', Referer: CASTLE_API };

  const extractCipher = (raw) => {
    if (typeof raw === 'string') {
      const t = raw.trim();
      try {
        const j = JSON.parse(t);
        if (typeof j.data === 'string') return j.data.trim();
      } catch { /* raw cipher */ }
      return t;
    }
    return typeof raw?.data === 'string' ? raw.data.trim() : '';
  };

  const skRes = await tracedGet({
    url: `${CASTLE_API}/v0.1/system/getSecurityKey/1?channel=${CHANNEL}&clientType=${CLIENT}&lang=${LANG}`,
    headers: castleHeaders,
    trace,
    step: 'castletv.key',
    label: 'CastleTV Security Key',
  });
  const secKey = skRes.data?.data;
  if (!skRes.ok || !secKey) return { ok: false, matched: null, streams: [] };

  const searchKeywords = !isTv && ctx.year ? [`${targetTitle} ${ctx.year}`, targetTitle] : [targetTitle];
  let rows = [];
  for (const keyword of searchKeywords) {
    const searchRes = await tracedGet({
      url: `${CASTLE_API}/film-api/v1.1.0/movie/searchByKeyword?channel=${CHANNEL}&clientType=${CLIENT}&keyword=${encodeURIComponent(keyword)}&lang=${LANG}&mode=1&packageName=${PKG}&page=1&size=15`,
      headers: castleHeaders,
      responseType: 'text',
      trace,
      step: 'castletv.search',
      label: `CastleTV Search "${keyword}"`,
    });
    if (!searchRes.ok || !searchRes.data) continue;
    try {
      const decryptedSearch = decryptCastleCipher(extractCipher(searchRes.data), secKey);
      const candRows = decryptedSearch?.data?.rows || decryptedSearch?.rows || [];
      if (candRows.length > 0) {
        rows = candRows;
        break;
      }
    } catch (err) {
      trace.error('castletv.search_dec', `Lỗi giải mã search CastleTV: ${err?.message}`);
    }
  }
  if (!rows.length) return { ok: false, matched: null, streams: [] };

  const parseCastleReleaseYear = (row) => {
    const pt = Number(row?.publishTime);
    if (Number.isFinite(pt) && pt > 1e10) {
      const ptYear = new Date(pt).getUTCFullYear();
      if (ptYear >= 1900 && ptYear <= 2100) return ptYear;
    }
    const y = Number(row?.year || 0);
    return Number.isInteger(y) && y >= 1900 && y <= 2100 ? y : 0;
  };

  const isCastleMovieRow = (r) =>
    Number(r?.movieType) === 2 || /^movies?$/i.test(String(r?.movieTypeName || '').trim());
  const isCastleTvRow = (r) =>
    Number(r?.movieType) === 1 ||
    Number(r?.movieType) === 5 ||
    /(?:tv|series|drama|anime)/i.test(String(r?.movieTypeName || '')) ||
    Boolean(r?.seasonDescription);

  const typeFilteredRows = isTv
    ? rows.filter((r) => !isCastleMovieRow(r))
    : rows.filter((r) => !isCastleTvRow(r));
  if (!typeFilteredRows.length) return { ok: false, matched: null, streams: [] };

  const ranked = typeFilteredRows
    .map((r) => ({
      item: r,
      ...scoreCandidate(
        {
          name: r.title || r.name,
          year: parseCastleReleaseYear(r),
        },
        ctx,
        { season, isTv }
      ),
    }))
    .sort((a, b) => b.score - a.score);

  const chosen = ranked[0];
  trace.info('castletv.score', `Top CastleTV: "${chosen.item.title || chosen.item.name}" (id=${chosen.item.id}) score=${chosen.score}`);
  if (!chosen.hasTitleMatch || chosen.score < 30) return { ok: false, matched: null, streams: [] };

  let activeId = String(chosen.item.id || chosen.item.redirectId || chosen.item.redirectIdStr || '');
  if (!activeId) return { ok: false, matched: null, streams: [] };

  const fetchCastleDetail = async (movieId, stepName) => {
    const dRes = await tracedGet({
      url: `${CASTLE_API}/film-api/v1.9.9/movie?channel=${CHANNEL}&clientType=${CLIENT}&lang=${LANG}&movieId=${movieId}&packageName=${PKG}`,
      headers: castleHeaders,
      responseType: 'text',
      trace,
      step: stepName,
      label: `CastleTV Detail (${movieId})`,
    });
    if (!dRes.ok || !dRes.data) return null;
    try {
      const dec = decryptCastleCipher(extractCipher(dRes.data), secKey);
      return dec?.data || dec;
    } catch {
      return null;
    }
  };

  let detail = await fetchCastleDetail(activeId, 'castletv.detail');
  if (!detail) return { ok: false, matched: null, streams: [] };

  if (isTv && Array.isArray(detail.seasons)) {
    const sEntry = detail.seasons.find((s) => Number(s.number) === season);
    if (detail.seasons.length && !sEntry) return { ok: false, matched: null, streams: [] };
    if (sEntry?.movieId && String(sEntry.movieId) !== activeId) {
      activeId = String(sEntry.movieId);
      detail = await fetchCastleDetail(activeId, 'castletv.season_detail');
      if (!detail) return { ok: false, matched: null, streams: [] };
    }
  }

  const episodes = detail.episodes || [];
  const ep = isTv
    ? pickEpisodeEntry(episodes, episode, true, season)
    : episodes[0];
  if (!ep?.id) {
    trace.warn('castletv.no_ep', `Không tìm thấy tập S${season}E${episode} trên CastleTV`);
    return { ok: false, matched: null, streams: [] };
  }

  const allTracks = ep.tracks || [];
  const origLang = (ctx.originalLanguage || 'en').toLowerCase().trim();
  const matcher = getOriginalLanguageMatcher(origLang);

  const isNativeTrack = (t) => {
    const text = String(t.languageName || t.abbreviate || '').trim();
    return matcher.rx.test(text);
  };
  const isOriginalLabelTrack = (t) => /\boriginal\b|^orig$/i.test(String(t.languageName || t.abbreviate || '').trim());
  const isEnglishTrack = (t) => /\benglish\b|^eng?$|^en$/i.test(String(t.languageName || t.abbreviate || '').trim());

  const withVideo = allTracks.filter((t) => t.existIndividualVideo === true);
  const trackPool = withVideo.length > 0 ? withVideo : allTracks;

  // Track selection priority:
  // 1. Native original language track matching TMDB originalLanguage (e.g. Japanese, Korean, Chinese, English)
  // 2. Track marked "Original" / "Original Audio"
  // 3. If movie is NOT English, but native was missing -> check if English track exists
  // 4. If movie is English, look for English
  let pickedTrack = trackPool.find(isNativeTrack) || trackPool.find(isOriginalLabelTrack);

  if (!pickedTrack) {
    if (origLang === 'en') {
      pickedTrack = trackPool.find(isEnglishTrack) || trackPool.find((t) => /eng/i.test(t.languageName || ''));
    } else {
      pickedTrack = trackPool.find(isEnglishTrack);
    }
  }

  // Final fallback: do NOT blindly pick a mismatched foreign dub (like Russian/Spanish/Hindi on Hollywood/Asian movies) if an un-dubbed or clean track exists
  if (!pickedTrack && trackPool.length > 0) {
    const isMismatchedForeign = (t) => {
      const text = String(t.languageName || t.abbreviate || '').toLowerCase();
      return /\b(?:russian|russk|rus|spanish|espa[nñ]ol|latino|spa|hindi|hin|tamil|telugu|urdu)\b/i.test(text);
    };
    const cleanFallback = trackPool.find((t) => !isMismatchedForeign(t));
    pickedTrack = cleanFallback || trackPool[0];
  }

  // Fetch resolution 2 (HD 720p) & 1 (SD 480p) — resolution 3 requires premiumProPermission
  const vidResults = await Promise.all([2, 1].map(async (resCode) => {
    const body = {
      mode: '1',
      appMarket: 'GuanWang',
      clientType: CLIENT,
      woolUser: 'false',
      apkSignKey: 'ED0955EB04E67A1D9F3305B95454FED485261475',
      androidVersion: '13',
      movieId: activeId,
      episodeId: String(ep.id),
      ...(pickedTrack?.languageId ? { languageId: String(pickedTrack.languageId) } : {}),
      isNewUser: 'true',
      resolution: String(resCode),
      packageName: PKG,
    };
    const vRes = await tracedPost({
      url: `${CASTLE_API}/film-api/v2.0.1/movie/getVideo2?clientType=${CLIENT}&packageName=${PKG}&channel=${CHANNEL}&lang=${LANG}`,
      data: body,
      headers: { ...castleHeaders, 'Content-Type': 'application/json' },
      responseType: 'text',
      trace,
      step: `castletv.video_${resCode}`,
      label: `CastleTV Stream (${resCode === 2 ? '720p' : '480p'})`,
    });
    if (!vRes.ok || !vRes.data) return null;
    try {
      const dec = decryptCastleCipher(extractCipher(vRes.data), secKey);
      return { resCode, data: dec?.data || dec };
    } catch {
      return null;
    }
  }));

  const outStreams = [];
  const seenUrls = new Set();
  for (const item of vidResults.filter(Boolean)) {
    const videoUrl = item.data?.videoUrl;
    if (!videoUrl || seenUrls.has(videoUrl)) continue;
    seenUrls.add(videoUrl);

    const subs = rankSubtitlesPriority(
      (item.data?.subtitles || [])
        .map((s, sIdx) =>
          normalizeSubtitleItem({
            url: s.url,
            lang: s.abbreviate || s.title || 'en',
            label: s.title || '',
            id: `castle-${s.languageId || sIdx}`,
            referer: `${CASTLE_API}/`,
            serverOrigin,
          })
        )
        .filter(Boolean)
    ).slice(0, 10);

    const qualLabel = item.resCode === 2 ? '720p' : '480p';
    const health = await probeStreamHealth({
      url: videoUrl,
      referer: `${CASTLE_API}/`,
      serverOrigin,
      trace,
      stepPrefix: `castletv.probe_${qualLabel}`,
      originalLanguage: ctx.originalLanguage,
    });

    outStreams.push({
      id: `castletv-${qualLabel}`,
      label: `CastleTV · ${pickedTrack?.languageName || 'Original'} (${qualLabel})`,
      audio: pickedTrack?.languageName ? `${pickedTrack.languageName} Audio` : 'Original Audio',
      quality: qualLabel,
      strategy: 'aes128_api',
      seasonMatch: true,
      rawUrl: videoUrl,
      playableUrl: health.playableUrl,
      subtitles: subs,
      health,
    });
  }

  return {
    ok: outStreams.length > 0,
    matched: {
      method: 'CastleTV Search + AES-128-CBC Decrypt',
      slug: activeId,
      title: detail.title || chosen.item.title,
      streamCount: outStreams.length,
      reliableMatch: Boolean(chosen.isStrongMatch),
    },
    streams: outStreams,
  };
}

/**
 * 4) OneTouchTV (api3.devcorp.me) — AES-256-CBC Asian Drama / Anime / Movie API
 */
function decryptOneTouchCipher(encoded) {
  let s = String(encoded || '')
    .replace(/-_\./g, '/')
    .replace(/@/g, '+')
    .replace(/\s+/g, '');
  const pad = s.length % 4;
  if (pad !== 0) s += '='.repeat(4 - pad);
  const decipher = crypto.createDecipheriv(
    'aes-256-cbc',
    Buffer.from('im72charPasswordofdInitVectorStm', 'utf8'),
    Buffer.from('im72charPassword', 'utf8')
  );
  const dec = Buffer.concat([decipher.update(Buffer.from(s, 'base64')), decipher.final()]);
  return JSON.parse(dec.toString('utf8'));
}

async function resolveOneTouchTV({ ctx, type, season, episode, serverOrigin, trace }) {
  const targetTitle = ctx.title || ctx.originalTitle || '';
  if (!targetTitle) return { ok: false, matched: null, streams: [] };

  const isTv = type === 'tv';
  const ottHeaders = { Referer: 'https://onetouchtv.xyz/' };
  const keywords = isTv && season > 1 ? [`${targetTitle} Season ${season}`, targetTitle] : [targetTitle];

  let allHits = [];
  for (const kw of keywords) {
    const sRes = await tracedGet({
      url: `${OTT_API}/vod/search?keyword=${encodeURIComponent(kw)}`,
      headers: ottHeaders,
      responseType: 'text',
      trace,
      step: 'onetouchtv.search',
      label: `OneTouchTV Search "${kw}"`,
    });
    if (!sRes.ok || !sRes.data) continue;
    try {
      const dec = decryptOneTouchCipher(sRes.data);
      const list = Array.isArray(dec?.result) ? dec.result : [];
      if (list.length > 0) {
        allHits = list;
        break;
      }
    } catch (err) {
      trace.warn('onetouchtv.dec_err', `Lỗi giải mã search OneTouchTV: ${err?.message}`);
    }
  }

  const allowedTypes = isTv ? new Set(['drama', 'variety', 'anime']) : new Set(['movie']);
  const cleanOttTitle = (t) => String(t || '').replace(/\s*\(\d{4}\)\s*$/g, '').trim();
  const scoreOttList = (list, typeBonus = 0) =>
    list.map((r) => {
      const scored = scoreCandidate(
        {
          name: cleanOttTitle(r.title),
          year: isTv && season > 1 ? 0 : (parseInt(r.year, 10) || 0),
          slug: r.id,
        },
        ctx,
        { season, isTv }
      );
      return {
        item: r,
        ...scored,
        score: scored.score + (scored.hasTitleMatch ? typeBonus : 0),
      };
    });

  const compatibleHits = allHits.filter((r) => allowedTypes.has(String(r.type || '').toLowerCase()));
  const fallbackHits = allHits.filter((r) => !allowedTypes.has(String(r.type || '').toLowerCase()));
  // Merge scored lists so strong fallback hits (e.g. films tagged as "drama") beat weak type-compatible misses
  const ranked = [...scoreOttList(compatibleHits, 15), ...scoreOttList(fallbackHits, 0)]
    .sort((a, b) => b.score - a.score);
  if (!ranked.length) return { ok: false, matched: null, streams: [] };

  const chosen = ranked[0];
  trace.info('onetouchtv.score', `Top OneTouchTV: "${chosen.item.title}" (${chosen.item.id}) score=${chosen.score} [${chosen.reasons.join(', ')}]`);
  if (!chosen.hasTitleMatch || ranked.every((x) => x.score < 35)) {
    trace.warn('onetouchtv.low_score', `Điểm khớp (${chosen.score}) quá thấp — phim thường là Asian drama/anime mới có trên OneTouchTV.`);
    return { ok: false, matched: null, streams: [] };
  }

  const candidateResults = await Promise.all(
    ranked
      .filter((x) => x.score >= 25)
      .slice(0, 2)
      .map(async (cand) => {
        try {
          const detRes = await tracedGet({
            url: `${OTT_API}/vod/${encodeURIComponent(cand.item.id)}/detail`,
            headers: ottHeaders,
            responseType: 'text',
            timeout: 4000,
            trace,
            step: 'onetouchtv.detail',
            label: `OneTouchTV Detail (${cand.item.id})`,
          });
          if (!detRes.ok || !detRes.data) return null;

          const detail = decryptOneTouchCipher(detRes.data)?.result;
          const eps = detail?.episodes || [];
          if (!eps.length) return null;

          const targetEp = isTv
            ? pickEpisodeEntry(eps, episode, true, season)
            : eps[0];
          if (!targetEp?.playId) return null;

          const epRes = await tracedGet({
            url: `${OTT_API}/vod/${encodeURIComponent(cand.item.id)}/episode/${encodeURIComponent(targetEp.playId)}`,
            headers: ottHeaders,
            responseType: 'text',
            timeout: 8500,
            trace,
            step: 'onetouchtv.episode',
            label: `OneTouchTV Episode (${targetEp.playId})`,
          });
          if (!epRes.ok || !epRes.data) return null;

          const decoded = decryptOneTouchCipher(epRes.data)?.result;
          if (!Array.isArray(decoded?.sources) || decoded.sources.length === 0) return null;
          return { cand, epData: decoded };
        } catch {
          return null;
        }
      })
  );

  const resolvedOtt = candidateResults.find(Boolean);
  const matchedItem = resolvedOtt?.cand || chosen;
  const epData = resolvedOtt?.epData || null;

  if (!epData) return { ok: false, matched: null, streams: [] };

  const subs = rankSubtitlesPriority(
    (epData?.track || [])
      .filter((t) => t?.file && t?.kind !== 'thumbnails')
      .map((t, sIdx) =>
        normalizeSubtitleItem({
          url: t.file,
          lang: t.code || t.name || 'en',
          label: t.name || '',
          id: `ott-sub-${sIdx}`,
          referer: `${OTT_API}/`,
          serverOrigin,
        })
      )
      .filter(Boolean)
  ).slice(0, 10);

  const rawSources = (epData?.sources || []).filter((s) => s?.url);
  // Skip DASH (.mpd / h265) and direct .mp4 files — EnhancedMoviePlayer expects HLS (.m3u8) streams
  const hlsSources = rawSources.filter(
    (s) => s.type !== 'dash' && !/\.mpd(?:\?|$)/i.test(s.url) && !/\.mp4(?:\?|$)/i.test(s.url)
  );
  const sources = hlsSources.length > 0 ? hlsSources : [];
  if (!sources.length) {
    if (rawSources.length > 0) {
      trace.warn('onetouchtv.unsupported_format', `Chỉ thấy luồng không phải HLS (${rawSources.map((s) => s.type || s.name).join(', ')}) -> bỏ qua video`);
    }
    const hasDonorSubs = subs.some((s) => s.lang === 'vi' || s.lang === 'en');
    if (hasDonorSubs) {
      return {
        ok: true,
        matched: {
          method: 'OneTouchTV AES-256-CBC Search (Subtitle Donor)',
          slug: matchedItem.item.id,
          title: matchedItem.item.title,
          year: matchedItem.item.year,
          score: matchedItem.score,
          streamCount: 1,
          reliableMatch: Boolean(matchedItem.isStrongMatch),
        },
        streams: [
          {
            id: 'onetouchtv-sub-0',
            label: 'OneTouchTV · Subtitle Donor',
            audio: 'Original',
            quality: 'HD',
            strategy: 'aes256_asian_api',
            seasonMatch: true,
            rawUrl: '',
            playableUrl: '',
            subtitles: subs,
            health: null,
            subtitleDonorOnly: true,
          },
        ],
      };
    }
    return { ok: false, matched: null, streams: [] };
  }

  const outStreams = [];
  for (let i = 0; i < sources.length; i += 1) {
    const src = sources[i];
    const reqRef = src.headers?.referer || `${OTT_API}/`;
    const health = await probeStreamHealth({
      url: src.url,
      referer: reqRef,
      serverOrigin,
      trace,
      stepPrefix: `onetouchtv.probe_${i}`,
      originalLanguage: ctx.originalLanguage,
    });

    const explicitQuality = detectQualityLabel(src.quality, '');
    const resolvedQuality = health.maxHeight > 0
      ? (health.maxHeight >= 2160 ? '4K' : `${health.maxHeight}p`)
      : (explicitQuality || 'HD');

    outStreams.push({
      id: `onetouchtv-${i}`,
      label: `OneTouchTV · ${src.name || src.source || 'HLS'}`,
      audio: matchedItem.item.isSub ? 'Subbed (Eng/Multi VTT)' : 'Original',
      quality: resolvedQuality,
      strategy: 'aes256_asian_api',
      seasonMatch: true,
      rawUrl: src.url,
      playableUrl: health.playableUrl,
      subtitles: subs,
      health,
    });
  }

  return {
    ok: outStreams.length > 0,
    matched: {
      method: 'OneTouchTV AES-256-CBC Search',
      slug: matchedItem.item.id,
      title: matchedItem.item.title,
      year: matchedItem.item.year,
      score: matchedItem.score,
      streamCount: outStreams.length,
      reliableMatch: Boolean(matchedItem.isStrongMatch),
    },
    streams: outStreams,
  };
}

/**
 * 5) MegaPlay (megaplay.buzz) — Anime Sub & Dub via TMDB->MAL ID mapping (arm.haglund.dev)
 */
async function resolveMegaPlay({ ctx, type, season, episode, serverOrigin, trace }) {
  const isTv = type === 'tv';
  const armRes = await tracedGet({
    url: `https://arm.haglund.dev/api/v2/themoviedb?id=${encodeURIComponent(ctx.tmdbId)}`,
    trace,
    step: 'megaplay.arm',
    label: `ARM TMDB->MAL (${ctx.tmdbId})`,
    timeout: 7000,
  });

  let malId = null;
  let mappedName = ctx.title;
  const armList = Array.isArray(armRes.data) ? armRes.data : [];
  if (armList.length > 0) {
    const seasonMatch = isTv
      ? armList.find((x) => x?.['themoviedb-season'] != null && Number(x['themoviedb-season']) === Number(season) && x.myanimelist)
      : armList.find((x) => x?.myanimelist);
    // TV shows must never fall back to another season's MAL entry (which would play the wrong season).
    const chosenArm = isTv ? seasonMatch : (seasonMatch || armList.find((x) => x?.myanimelist));
    if (chosenArm?.myanimelist) {
      malId = String(chosenArm.myanimelist);
    }
  }

  if (!malId) {
    trace.warn(
      'megaplay.no_mal',
      isTv
        ? `TMDB=${ctx.tmdbId} S${season} không có MAL ID khớp mùa trên ARM`
        : `TMDB=${ctx.tmdbId} không có MAL ID trên ARM (chỉ áp dụng cho Anime Nhật/Movie Anime)`
    );
    return { ok: false, matched: null, streams: [] };
  }

  const mpHeaders = { Origin: MEGAPLAY_BASE, Referer: `${MEGAPLAY_BASE}/`, 'X-Requested-With': 'XMLHttpRequest' };
  const epNum = isTv ? episode : 1;
  const origLang = String(ctx.originalLanguage || '').toLowerCase().trim();
  const voices = origLang === 'en' ? ['sub', 'dub'] : ['sub'];

  const voiceJobs = await Promise.all(
    voices.map(async (voice) => {
      try {
        const pageRes = await tracedGet({
          url: `${MEGAPLAY_BASE}/stream/mal/${malId}/${epNum}/${voice}`,
          headers: mpHeaders,
          responseType: 'text',
          trace,
          step: `megaplay.page_${voice}`,
          label: `MegaPlay MAL=${malId} (${voice})`,
          timeout: 7500,
        });
        const fileMatch = typeof pageRes.data === 'string'
          ? pageRes.data.match(/<title>(?:File (\d+)|Error)/i)
          : null;
        const contentId = fileMatch?.[1];
        if (!contentId) return null;

        const srcRes = await tracedGet({
          url: `${MEGAPLAY_BASE}/stream/getSources?id=${contentId}&platform=OTHER`,
          headers: mpHeaders,
          trace,
          step: `megaplay.sources_${voice}`,
          label: `MegaPlay Sources (${voice})`,
          timeout: 7500,
        });
        if (!srcRes.ok || !srcRes.data?.enc) return null;

        const decRes = await tracedPost({
          url: `${ENCDEC_API}/dec-megaplay`,
          data: { text: srcRes.data.enc },
          headers: { 'Content-Type': 'application/json' },
          trace,
          step: `megaplay.dec_${voice}`,
          label: `MegaPlay Decrypt (${voice})`,
          timeout: 7500,
        });
        const m3u8Url = decRes.data?.result?.file;
        if (!m3u8Url) return null;

        const subs = rankSubtitlesPriority(
          (srcRes.data?.tracks || [])
            .filter((t) => t?.file && t?.kind !== 'thumbnails')
            .map((t, sIdx) =>
              normalizeSubtitleItem({
                url: t.file,
                lang: t.label || 'en',
                label: t.label || '',
                id: `mp-${voice}-${sIdx}`,
                referer: `${MEGAPLAY_BASE}/`,
                serverOrigin,
              })
            )
            .filter(Boolean)
        ).slice(0, 10);

        return { voice, m3u8Url, subs };
      } catch {
        return null;
      }
    })
  );

  const valid = voiceJobs.filter(Boolean);
  if (!valid.length) return { ok: false, matched: null, streams: [] };

  const outStreams = [];
  for (let i = 0; i < valid.length; i += 1) {
    const { voice, m3u8Url, subs } = valid[i];
    const health = await probeStreamHealth({
      url: m3u8Url,
      referer: `${MEGAPLAY_BASE}/`,
      serverOrigin,
      forceProxy: true,
      trace,
      stepPrefix: `megaplay.probe_${voice}`,
      originalLanguage: ctx.originalLanguage,
    });

    const resolvedQuality = health.maxHeight > 0
      ? (health.maxHeight >= 2160 ? '4K' : `${health.maxHeight}p`)
      : '1080p';

    outStreams.push({
      id: `megaplay-${voice}`,
      label: `MegaPlay · Anime ${voice.toUpperCase()} (MAL #${malId})`,
      audio: voice === 'dub' ? 'English Dubbed Anime' : 'Japanese Audio · Anime Sub',
      quality: resolvedQuality,
      strategy: 'tmdb_mal_direct',
      seasonMatch: true,
      rawUrl: m3u8Url,
      playableUrl: health.playableUrl,
      subtitles: subs,
      health,
    });
  }

  return {
    ok: outStreams.length > 0,
    matched: {
      method: `ARM TMDB->MAL (#${malId})`,
      slug: `mal-${malId}`,
      title: mappedName,
      tmdbId: ctx.tmdbId,
      streamCount: outStreams.length,
    },
    streams: outStreams,
  };
}

async function resolveOpenSubtitles({ ctx, type, season = 1, episode = 1, serverOrigin, trace }) {
  const imdbId = String(ctx?.imdbId || '').trim();
  if (!/^tt\d+$/i.test(imdbId)) {
    return { ok: false, matched: null, streams: [] };
  }

  const isTv = type === 'tv';
  const lookupId = isTv ? `${imdbId}:${Math.max(1, Number(season) || 1)}:${Math.max(1, Number(episode) || 1)}` : imdbId;
  const url = `https://opensubtitles-v3.strem.io/subtitles/${isTv ? 'series' : 'movie'}/${encodeURIComponent(lookupId)}.json`;

  const res = await tracedGet({
    url,
    headers: { 'User-Agent': BROWSER_UA, Accept: 'application/json' },
    timeout: 3500,
    trace,
    step: 'opensubtitles.search',
    label: `OpenSubtitles v3 (${lookupId})`,
  });

  const rawSubs = Array.isArray(res.data?.subtitles) ? res.data.subtitles : [];
  if (!res.ok || rawSubs.length === 0) {
    return { ok: false, matched: null, streams: [] };
  }

  const seenUrls = new Set();
  const viSubs = [];
  const enSubs = [];

  for (const sub of rawSubs) {
    const subUrl = String(sub?.url || '').trim();
    if (!/^https?:\/\//i.test(subUrl) || seenUrls.has(subUrl)) continue;
    const rawLang = String(sub?.lang || '').toLowerCase().trim();
    if (/^(?:vi|vie|vietnamese)$/i.test(rawLang)) {
      if (viSubs.length >= 4) continue;
      seenUrls.add(subUrl);
      viSubs.push({
        id: `opensub-vi-${viSubs.length}`,
        lang: 'vi',
        label: 'Tiếng Việt (OpenSubtitles)',
        url: subUrl,
        proxiedUrl: buildProxyUrl(serverOrigin, subUrl, 'none'),
      });
    } else if (/^(?:en|eng|english)$/i.test(rawLang)) {
      if (enSubs.length >= 3) continue;
      seenUrls.add(subUrl);
      enSubs.push({
        id: `opensub-en-${enSubs.length}`,
        lang: 'en',
        label: 'English (OpenSubtitles)',
        url: subUrl,
        proxiedUrl: buildProxyUrl(serverOrigin, subUrl, 'none'),
      });
    }
    if (viSubs.length >= 4 && enSubs.length >= 3) break;
  }

  const subtitles = [...viSubs, ...enSubs];
  if (!subtitles.length) {
    return { ok: false, matched: null, streams: [] };
  }

  return {
    ok: true,
    matched: {
      method: 'OpenSubtitles v3 IMDb Direct',
      imdbId,
      reliableMatch: true,
      streamCount: 1,
    },
    streams: [
      {
        id: 'opensubtitles-sub-0',
        label: 'OpenSubtitles v3',
        audio: 'Original',
        quality: 'HD',
        strategy: 'imdb_direct',
        rawUrl: '',
        playableUrl: '',
        subtitles,
        health: null,
        subtitleDonorOnly: true,
      },
    ],
  };
}

const SUBDL_SEARCH_MEM_TTL_MS = 30 * 60 * 1000;
const SUBDL_SEARCH_REDIS_TTL_SEC = 12 * 60 * 60;
const MAX_SUBDL_SEARCH_MEM = 150;
const SUBDL_API_DAILY_COOLDOWN_MS = 30 * 60 * 1000;
const SUBDL_API_DAILY_COOLDOWN_SEC = 15 * 60;
const SUBDL_API_BURST_COOLDOWN_MS = 60 * 1000;
const SUBDL_API_BLOCKED_REDIS_KEY = 'subdl:api_blocked:v1';

const subdlSearchMemCache = new Map();
let subdlApiBlockedUntil = 0;

function hasRedisConfigured() {
  return Boolean(process.env.REDIS_URL || (process.env.UPSTASH_REDIS_REST_URL && process.env.UPSTASH_REDIS_REST_TOKEN));
}

function isSubdlApiBlocked() {
  return subdlApiBlockedUntil > Date.now();
}

function setCachedSubdlSearch(key, entries) {
  if (subdlSearchMemCache.size >= MAX_SUBDL_SEARCH_MEM) {
    const oldestKey = subdlSearchMemCache.keys().next().value;
    if (oldestKey) subdlSearchMemCache.delete(oldestKey);
  }
  subdlSearchMemCache.set(key, { expiresAt: Date.now() + SUBDL_SEARCH_MEM_TTL_MS, entries });
}

function buildSubdlStreamResult({ entries, serverOrigin, tmdbId, imdbId, isTv, normSeason, normEpisode }) {
  const sortCands = (list) =>
    [...list].sort((a, b) =>
      (Number(b.isSingleExact) - Number(a.isSingleExact)) ||
      (Number(!b.isAi) - Number(!a.isAi)) ||
      (Number(!b.isHi) - Number(!a.isHi))
    );

  const toSubUrl = (cleanPath) =>
    isTv
      ? `https://dl.subdl.com${cleanPath}#t=tv&s=${normSeason}&e=${normEpisode}`
      : `https://dl.subdl.com${cleanPath}`;

  const viList = sortCands(entries.filter((c) => c.isVi)).slice(0, 4).map((c, idx) => {
    const subUrl = toSubUrl(c.cleanPath);
    return {
      id: `subdl-vi-${idx}`,
      lang: 'vi',
      label: c.isAi ? 'Tiếng Việt (SubDL AI)' : 'Tiếng Việt (SubDL)',
      url: subUrl,
      proxiedUrl: buildProxyUrl(serverOrigin, subUrl, 'none'),
    };
  });

  const enList = sortCands(entries.filter((c) => !c.isVi)).slice(0, 2).map((c, idx) => {
    const subUrl = toSubUrl(c.cleanPath);
    return {
      id: `subdl-en-${idx}`,
      lang: 'en',
      label: c.isAi ? 'English (SubDL AI)' : 'English (SubDL)',
      url: subUrl,
      proxiedUrl: buildProxyUrl(serverOrigin, subUrl, 'none'),
    };
  });

  const subtitles = [...viList, ...enList];
  if (!subtitles.length) {
    return { ok: false, matched: null, streams: [] };
  }

  return {
    ok: true,
    matched: {
      method: 'SubDL API v1 Direct',
      tmdbId: tmdbId || null,
      imdbId: imdbId || null,
      reliableMatch: true,
      streamCount: 1,
    },
    streams: [
      {
        id: 'subdl-sub-0',
        label: 'SubDL v1',
        audio: 'Original',
        quality: 'HD',
        strategy: 'tmdb_direct',
        rawUrl: '',
        playableUrl: '',
        subtitles,
        health: null,
        subtitleDonorOnly: true,
      },
    ],
  };
}

/**
 * Fetch VI/EN softsub packages from SubDL API v1 (`api.subdl.com`), stripping `?api_key=` from
 * downstream download URLs so keys are never leaked to clients or cached payloads.
 */
async function resolveSubdl({ ctx, type, season = 1, episode = 1, serverOrigin, trace }) {
  const apiKey = String(process.env.SUBTITLE_API_KEY_SubDL || process.env.SUBDL_API_KEY || '').trim();
  if (!apiKey) {
    return { ok: false, matched: null, streams: [] };
  }

  const tmdbId = String(ctx?.tmdbId || '').trim();
  const imdbId = String(ctx?.imdbId || '').trim();
  if (!/^\d+$/.test(tmdbId) && !/^tt\d+$/i.test(imdbId)) {
    return { ok: false, matched: null, streams: [] };
  }

  const isTv = type === 'tv';
  const normSeason = isTv ? Math.max(1, Number(season) || 1) : 0;
  const normEpisode = isTv ? Math.max(1, Number(episode) || 1) : 0;
  const searchCacheKey = `subdl:search:v1:${isTv ? 'tv' : 'mv'}:${/^\d+$/.test(tmdbId) ? tmdbId : imdbId}:s${normSeason}:e${normEpisode}`;

  const memHit = subdlSearchMemCache.get(searchCacheKey);
  if (memHit && memHit.expiresAt > Date.now()) {
    return buildSubdlStreamResult({ entries: memHit.entries, serverOrigin, tmdbId, imdbId, isTv, normSeason, normEpisode });
  }
  if (memHit) subdlSearchMemCache.delete(searchCacheKey);

  const redisEnabled = hasRedisConfigured();
  if (redisEnabled) {
    try {
      const [remoteSearch, remoteBlockedUntil] = await Promise.all([
        redis.get(searchCacheKey),
        isSubdlApiBlocked() ? Promise.resolve(subdlApiBlockedUntil) : redis.get(SUBDL_API_BLOCKED_REDIS_KEY),
      ]);
      if (Array.isArray(remoteSearch)) {
        setCachedSubdlSearch(searchCacheKey, remoteSearch);
        return buildSubdlStreamResult({ entries: remoteSearch, serverOrigin, tmdbId, imdbId, isTv, normSeason, normEpisode });
      }
      if (Number(remoteBlockedUntil) > Date.now()) {
        subdlApiBlockedUntil = Math.max(subdlApiBlockedUntil, Number(remoteBlockedUntil));
      }
    } catch {
      // Redis optional — ignore errors
    }
  }

  if (isSubdlApiBlocked()) {
    trace.warn('subdl.circuit_open', 'SubDL API đang tạm ngắt do giới hạn quota 429');
    return { ok: false, matched: null, streams: [], rateLimited: true };
  }

  const params = new URLSearchParams({
    api_key: apiKey,
    type: isTv ? 'tv' : 'movie',
    languages: 'VI,EN',
    subs_per_page: '20',
  });
  if (/^\d+$/.test(tmdbId)) {
    params.set('tmdb_id', tmdbId);
  } else {
    params.set('imdb_id', imdbId);
  }
  if (isTv) {
    params.set('season_number', String(normSeason));
    params.set('episode_number', String(normEpisode));
  }

  const url = `https://api.subdl.com/api/v1/subtitles?${params.toString()}`;
  const res = await tracedGet({
    url,
    headers: { 'User-Agent': BROWSER_UA, Accept: 'application/json' },
    timeout: 4200,
    trace,
    step: 'subdl.search',
    label: `SubDL v1 (${isTv ? `${tmdbId || imdbId} S${normSeason}E${normEpisode}` : (tmdbId || imdbId)})`,
  });

  if (res.status === 429) {
    const errText = JSON.stringify(res.data || '');
    const isDailyLimit = /daily[_ ]?limit/i.test(errText);
    const retrySec = Number(res.headers?.['retry-after']);
    const cooldownMs = isDailyLimit
      ? SUBDL_API_DAILY_COOLDOWN_MS
      : (Number.isFinite(retrySec) && retrySec > 0
          ? Math.min(300_000, Math.max(30_000, Math.round(retrySec * 1000)))
          : SUBDL_API_BURST_COOLDOWN_MS);
    subdlApiBlockedUntil = Date.now() + cooldownMs;
    if (isDailyLimit && redisEnabled) {
      redis.set(SUBDL_API_BLOCKED_REDIS_KEY, subdlApiBlockedUntil, SUBDL_API_DAILY_COOLDOWN_SEC).catch(() => {});
    }
    return { ok: false, matched: null, streams: [], rateLimited: true };
  }

  const rawSubs = Array.isArray(res.data?.subtitles) ? res.data.subtitles : [];
  if (!res.ok || !res.data?.status) {
    return { ok: false, matched: null, streams: [] };
  }

  const seenPaths = new Set();
  const entries = [];

  for (const item of rawSubs) {
    const cleanPath = String(item?.url || '').split('?')[0].trim();
    if (!/^\/subtitle\/[\w.-]+\.zip$/i.test(cleanPath) || seenPaths.has(cleanPath)) continue;

    const langRaw = String(item?.language || item?.lang || '').toLowerCase().trim();
    const isVi = langRaw === 'vi' || langRaw === 'vie' || langRaw === 'vietnamese';
    const isEn = langRaw === 'en' || langRaw === 'eng' || langRaw === 'english';
    if (!isVi && !isEn) continue;

    const releaseText = `${item?.release_name || ''} ${item?.name || ''}`;
    let isMultiPack = Boolean(item?.full_season);
    if (isTv) {
      const itemSeason = item?.season != null ? Number(item.season) : 0;
      if (itemSeason > 0 && itemSeason !== normSeason) continue;

      const epNum = item?.episode != null ? Number(item.episode) : 0;
      const epFrom = item?.episode_from != null ? Number(item.episode_from) : 0;
      const epEnd = item?.episode_end != null ? Number(item.episode_end) : 0;
      if (epFrom > 0 && epEnd >= epFrom) {
        if (epEnd > epFrom) isMultiPack = true;
        if (normEpisode < epFrom || normEpisode > epEnd) continue;
      } else if (!isMultiPack && epNum > 0 && epNum !== normEpisode) {
        continue;
      }

      const parsedMeta = extractFileSeasonEpisode(releaseText);
      if (parsedMeta.season > 0 && parsedMeta.season !== normSeason) continue;
      if (!isMultiPack && !(epEnd > epFrom) && parsedMeta.episode > 0 && parsedMeta.episode !== normEpisode) {
        continue;
      }
    }

    seenPaths.add(cleanPath);
    const metaMeta = `${item?.author || ''} ${releaseText}`;
    const isAi = /\b(?:subdl\s*ai|chatgpt|gpt-?\d*|machine|auto\s*translat|google\s*translat)\b/i.test(metaMeta);
    const isHi = Boolean(item?.hi);
    const isSingleExact = !isTv || (!isMultiPack && !/\ball\s*seasons?|complete/i.test(releaseText));

    entries.push({
      cleanPath,
      isAi,
      isHi,
      isSingleExact,
      isVi,
    });
  }

  setCachedSubdlSearch(searchCacheKey, entries);
  if (redisEnabled) {
    const ttlSec = entries.length > 0 ? SUBDL_SEARCH_REDIS_TTL_SEC : 2 * 60 * 60;
    redis.set(searchCacheKey, entries, ttlSec).catch(() => {});
  }

  return buildSubdlStreamResult({ entries, serverOrigin, tmdbId, imdbId, isTv, normSeason, normEpisode });
}

const PROVIDER_HANDLERS = {
  cinejoy: resolveCinejoy,
  k20: resolveK20,
  k20_anime: resolveK20Anime,
  vsmov: resolveVsmov,
  castletv: resolveCastleTV,
  onetouchtv: resolveOneTouchTV,
  megaplay: resolveMegaPlay,
  opensubtitles: resolveOpenSubtitles,
  subdl: resolveSubdl,
  kkphim: resolveKkphim,
  nguonc: resolveNguonc,
  vnstream: resolveVnstream,
  custom_ophim: resolveCustomOphim,
};

/**
 * Resolve a single provider with full trace logs for admin diagnostics.
 */
async function resolveSingleProvider(params) {
  const { provider, type, tmdbId, imdbId, title, originalTitle, viTitle, year, director, season, episode, customApiUrl, customSiteUrl, serverOrigin } = params;
  const handler = PROVIDER_HANDLERS[provider];
  const trace = createTraceLogger(provider);

  if (!handler) {
    trace.error('init', `Provider không hỗ trợ: ${provider}`);
    return { ok: false, provider, totalMs: trace.elapsedMs(), matched: null, streams: [], logs: trace.getAll() };
  }

  // Build context either from client-passed TMDB data or fetch from TMDB directly if titles are omitted
  let ctx = { tmdbId, imdbId, type, title, originalTitle, viTitle, year, director };
  if ((!title && !originalTitle) && /^\d+$/.test(tmdbId)) {
    const resolved = await resolveTmdbContext(type, tmdbId);
    ctx = { ...resolved.context, imdbId: imdbId || resolved.context.imdbId };
    for (const entry of resolved.logs) {
      trace.info(`tmdb.${entry.step}`, `[TMDB] ${entry.message}`, { durationMs: entry.durationMs });
    }
  } else {
    trace.info('init', `Bắt đầu resolve provider=${provider} | TMDB=${ctx.tmdbId} | IMDb=${ctx.imdbId || 'N/A'} | "${ctx.title}" (${ctx.year || '?'})`);
  }

  try {
    const out = await handler({ ctx, type, season, episode, customApiUrl, customSiteUrl, serverOrigin, trace });
    const totalMs = trace.elapsedMs();
    trace[out.ok ? 'ok' : 'warn']('done', `Hoàn tất ${provider} sau ${totalMs}ms -> tìm được ${out.streams.length} luồng`, { durationMs: totalMs });
    return {
      ok: out.ok,
      provider,
      totalMs,
      matched: out.matched,
      streams: out.streams,
      logs: trace.getAll(),
    };
  } catch (err) {
    const totalMs = trace.elapsedMs();
    trace.error('fatal', `Lỗi không mong muốn ở ${provider}: ${err?.message}`, { durationMs: totalMs });
    return {
      ok: false,
      provider,
      totalMs,
      matched: null,
      streams: [],
      error: err?.message,
      logs: trace.getAll(),
    };
  }
}

/**
 * SSRF-guarded HLS manifest & segment proxy for testing playback on domains without segment CORS,
 * Origin/Referer ACL restrictions, or multi-audio PMT PID mismatches.
 */
function sanitizeHttpRangeHeader(rangeHeader) {
  const clean = String(rangeHeader || '').trim();
  if (!clean) return '';
  return /^bytes=(?:\d+-\d*|-\d+)(?:\s*,\s*(?:\d+-\d*|-\d+))*$/i.test(clean) ? clean : '';
}

function peekStreamHead(readable, targetBytes = 376, maxExtendBytes = 2048) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    let settled = false;

    const capturePendingError = (err) => {
      readable.__pendingProxyError = err;
    };

    const cleanup = () => {
      readable.removeListener('data', onData);
      readable.removeListener('end', onEnd);
      readable.removeListener('error', onError);
    };

    const onData = (chunk) => {
      if (settled) return;
      const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      chunks.push(buf);
      total += buf.length;
      if (total >= targetBytes) {
        const joined = Buffer.concat(chunks);
        const shouldExtendForImageTsWrapper =
          maxExtendBytes > targetBytes &&
          total < maxExtendBytes &&
          isTinyImageMagic(joined) &&
          findTsSyncOffset(joined, joined.length) < 0 &&
          !isFmp4BoxHeader(joined);
        if (shouldExtendForImageTsWrapper) {
          return;
        }
        settled = true;
        cleanup();
        readable.pause();
        readable.once('error', capturePendingError);
        readable.__pendingErrorHandler = capturePendingError;
        resolve({ headBuf: joined, ended: false });
      }
    };

    const onEnd = () => {
      if (settled) return;
      settled = true;
      cleanup();
      resolve({ headBuf: Buffer.concat(chunks), ended: true });
    };

    const onError = (err) => {
      if (settled) return;
      settled = true;
      cleanup();
      reject(err);
    };

    readable.on('data', onData);
    readable.once('end', onEnd);
    readable.once('error', onError);
    readable.resume?.();
  });
}

function drainStreamWithHead(readable, headBuf, maxBytes = 8 * 1024 * 1024) {
  return new Promise((resolve, reject) => {
    if (readable.__pendingErrorHandler) {
      readable.removeListener('error', readable.__pendingErrorHandler);
      readable.__pendingErrorHandler = null;
    }
    if (readable.__pendingProxyError) {
      const pending = readable.__pendingProxyError;
      readable.__pendingProxyError = null;
      return reject(pending);
    }

    const chunks = headBuf && headBuf.length ? [headBuf] : [];
    let total = headBuf ? headBuf.length : 0;
    let settled = false;

    const cleanup = () => {
      readable.removeListener('data', onData);
      readable.removeListener('end', onEnd);
      readable.removeListener('error', onError);
    };

    const onData = (chunk) => {
      if (settled) return;
      const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      total += buf.length;
      if (total > maxBytes) {
        settled = true;
        cleanup();
        readable.on('error', () => {});
        readable.destroy?.();
        reject(new Error('Upstream playlist exceeded max size'));
        return;
      }
      chunks.push(buf);
    };

    const onEnd = () => {
      if (settled) return;
      settled = true;
      cleanup();
      resolve(Buffer.concat(chunks));
    };

    const onError = (err) => {
      if (settled) return;
      settled = true;
      cleanup();
      reject(err);
    };

    readable.on('data', onData);
    readable.once('end', onEnd);
    readable.once('error', onError);
    readable.resume?.();
  });
}

function isSubtitleProxyUrl(parsedUrl) {
  const pathStr = String(parsedUrl?.pathname || '');
  const hostStr = String(parsedUrl?.hostname || '').toLowerCase();
  return (
    /\.(?:vtt|srt)(?:\?|$)/i.test(pathStr) ||
    hostStr.endsWith('.strem.io') ||
    /\/(?:subencoding-|src-api\/file\/)/i.test(pathStr)
  );
}

function formatNormalizedSubtitleResponse({ rawBuf, status, pathname = '', contentType = '' }) {
  const cleanText = decodeSubtitleBufferToUtf8(rawBuf);
  const isVtt = /\.vtt(\?|$)/i.test(pathname) || /text\/vtt/i.test(contentType) || /^\uFEFF?\s*WEBVTT\b/i.test(cleanText);
  return {
    status,
    contentType: isVtt ? 'text/vtt; charset=utf-8' : 'text/plain; charset=utf-8',
    headers: {},
    body: Buffer.from(cleanText, 'utf-8'),
    isCacheableSegment: false,
  };
}

async function proxyHlsAsset({ targetUrl, customRef, fixAudioPid = 0, serverOrigin, exp = 0, sig = '', rangeHeader = '', signal = undefined }) {
  const parsed = await assertPublicHttpUrl(targetUrl);
  const cleanRef = String(customRef || '');
  const cleanApid = Number(fixAudioPid) || 0;
  const hasValidSignature = verifyProxyParams({
    url: targetUrl,
    ref: cleanRef,
    apid: cleanApid,
    exp,
    sig,
  });
  if (!hasValidSignature && !isMediaHostAllowed(parsed.hostname)) {
    throw Object.assign(new Error('Upstream media host is not authorized'), { status: 403 });
  }

  if (isSubdlZipUrl(targetUrl)) {
    const extracted = await fetchSubdlZipText(targetUrl, {
      requestPublicUrl,
      timeout: 10000,
      signal,
    });
    if (!extracted.ok) {
      throw Object.assign(new Error('Failed to extract SubDL subtitle archive'), { status: extracted.status || 404 });
    }
    return {
      status: 200,
      contentType: 'text/plain; charset=utf-8',
      headers: {},
      body: Buffer.from(extracted.text, 'utf-8'),
      isCacheableSegment: false,
    };
  }

  const omitOriginHeaders = cleanRef.trim().toLowerCase() === 'none';
  let refUrl = omitOriginHeaders ? 'none' : `${parsed.origin}/`;
  let originUrl = omitOriginHeaders ? '' : parsed.origin;

  if (!omitOriginHeaders && customRef) {
    const parsedRef = await assertPublicHttpUrl(customRef);
    refUrl = parsedRef.href;
    originUrl = parsedRef.origin;
  }

  // Forward Range only for raw media/byte-range segments; manifests, subtitles (including extensionless strem.io), and PMT rewrites need full payloads.
  const isKnownSubUrl = isSubtitleProxyUrl(parsed);
  const isPlaylistOrSubPath = /\.(?:m3u8?|vtt|srt)(?:\?|$)/i.test(parsed.pathname) || isKnownSubUrl;
  const needsFullBuffer = cleanApid > 0 || isPlaylistOrSubPath;
  const forwardRange = !needsFullBuffer ? sanitizeHttpRangeHeader(rangeHeader) : '';

  const requestConfig = {
    headers: {
      'User-Agent': BROWSER_UA,
      Accept: '*/*',
      ...(!needsFullBuffer ? { 'Accept-Encoding': 'identity' } : {}),
      ...(forwardRange ? { Range: forwardRange } : {}),
      ...(omitOriginHeaders ? {} : { Referer: refUrl, Origin: originUrl }),
    },
    responseType: needsFullBuffer ? 'arraybuffer' : 'stream',
    timeout: 15000,
    maxContentLength: needsFullBuffer ? 25 * 1024 * 1024 : 50 * 1024 * 1024,
    ...(signal ? { signal } : {}),
    validateStatus: (status) => (status >= 200 && status < 300) || status === 429 || (Boolean(forwardRange) && status === 416),
  };

  let proxyRes = null;
  for (let attempt = 0; attempt < 2; attempt += 1) {
    proxyRes = await requestPublicUrl(targetUrl, requestConfig, true);
    if (proxyRes.status !== 429) break;
    if (proxyRes.data && typeof proxyRes.data.destroy === 'function') {
      if (typeof proxyRes.data.on === 'function') proxyRes.data.on('error', () => {});
      proxyRes.data.destroy();
    }
    if (attempt === 0) {
      const retrySec = Number(proxyRes.headers?.['retry-after']);
      const waitMs = Number.isFinite(retrySec) && retrySec > 0
        ? Math.min(1200, Math.max(400, Math.round(retrySec * 1000)))
        : 650;
      await new Promise((resolve, reject) => {
        if (signal?.aborted) {
          reject(Object.assign(new Error('Upstream request aborted'), { code: 'ERR_CANCELED' }));
          return;
        }
        const onAbort = () => {
          clearTimeout(timer);
          reject(Object.assign(new Error('Upstream request aborted'), { code: 'ERR_CANCELED' }));
        };
        const timer = setTimeout(() => {
          signal?.removeEventListener?.('abort', onAbort);
          resolve();
        }, waitMs);
        signal?.addEventListener?.('abort', onAbort, { once: true });
      });
    }
  }
  if (proxyRes?.status === 429) {
    throw Object.assign(new Error('Upstream HTTP 429'), { status: 429 });
  }
  const playlistUrl = proxyRes.config.url;
  registerMediaHost(playlistUrl);

  const rewriteExtM3u = (textContent) => {
    return textContent
      .split(/\r?\n/)
      .map((line) => {
        const trimmed = line.trim();
        if (!trimmed) return line;
        if (trimmed.startsWith('#')) {
          return line.replace(/URI="([^"]+)"/g, (m, uri) => {
            try {
              const abs = new URL(uri, playlistUrl).href;
              return `URI="${buildProxyUrl(serverOrigin, abs, refUrl, { apid: cleanApid })}"`;
            } catch {
              return m;
            }
          });
        }
        try {
          const abs = new URL(trimmed, playlistUrl).href;
          return buildProxyUrl(serverOrigin, abs, refUrl, { apid: cleanApid });
        } catch {
          return line;
        }
      })
      .join('\n');
  };

  let contentType = proxyRes.headers?.['content-type'] || 'application/octet-stream';
  const headers = {};
  const isReadableStream = Boolean(
    proxyRes.data && typeof proxyRes.data.on === 'function' && typeof proxyRes.data.pipe === 'function'
  );

  const totalContentLength = parseHttpTotalLength(proxyRes.headers);

  if (isReadableStream && !needsFullBuffer) {
    const { headBuf, ended } = await peekStreamHead(proxyRes.data, 376, 2048);
    const headAscii = headBuf.subarray(0, Math.min(headBuf.length, 512)).toString('utf-8');

    if (proxyRes.status === 200 && (/mpegurl/i.test(contentType) || headAscii.includes('#EXTM3U'))) {
      const fullBuf = ended ? headBuf : await drainStreamWithHead(proxyRes.data, headBuf);
      const fullText = fullBuf.toString('utf-8');
      if (fullText.includes('#EXTM3U') && !fullText.includes('#ENC-AESGCM')) {
        return {
          status: proxyRes.status,
          contentType: 'application/vnd.apple.mpegurl',
          headers,
          body: Buffer.from(rewriteExtM3u(fullText), 'utf-8'),
          isCacheableSegment: false,
        };
      }
      return {
        status: proxyRes.status,
        contentType,
        headers,
        body: fullBuf,
        isCacheableSegment: false,
      };
    }

    let isCacheableSegment = proxyRes.status === 200 || proxyRes.status === 206;
    let effectiveHeadBuf = headBuf;
    let stripOffset = 0;
    if (/text\/vtt|application\/x-subrip|text\/srt/i.test(contentType) || /^\uFEFF?\s*WEBVTT\b/i.test(headAscii)) {
      const fullBuf = ended ? headBuf : await drainStreamWithHead(proxyRes.data, headBuf);
      const expectedLen = !proxyRes.headers?.['content-encoding'] ? Number(proxyRes.headers?.['content-length']) : 0;
      if (Number.isFinite(expectedLen) && expectedLen > 0 && fullBuf.length < expectedLen) {
        throw Object.assign(new Error('Upstream subtitle truncated'), { status: 502 });
      }
      return formatNormalizedSubtitleResponse({
        rawBuf: fullBuf,
        status: proxyRes.status,
        pathname: parsed.pathname,
        contentType,
      });
    } else {
      const normalized = normalizeProxiedMediaSegment({
        buf: headBuf,
        contentType,
        pathname: parsed.pathname,
        ended,
        totalContentLength,
        hasRangeHeader: Boolean(forwardRange),
      });
      if (normalized.corrupt) {
        if (proxyRes.data.__pendingErrorHandler) {
          proxyRes.data.removeListener('error', proxyRes.data.__pendingErrorHandler);
          proxyRes.data.__pendingErrorHandler = null;
        }
        if (typeof proxyRes.data.on === 'function') proxyRes.data.on('error', () => {});
        if (typeof proxyRes.data.destroy === 'function') proxyRes.data.destroy();
        throw Object.assign(new Error(normalized.reason), { status: 502 });
      }
      contentType = normalized.contentType;
      effectiveHeadBuf = normalized.body;
      stripOffset = normalized.stripOffset;
    }

    if (proxyRes.headers?.['content-range']) {
      headers['Content-Range'] = String(proxyRes.headers['content-range']);
    }
    if (proxyRes.headers?.['accept-ranges']) {
      headers['Accept-Ranges'] = String(proxyRes.headers['accept-ranges']);
    }
    if (!proxyRes.headers?.['content-encoding'] && /^\d+$/.test(String(proxyRes.headers?.['content-length'] || ''))) {
      const upstreamLen = Number(proxyRes.headers['content-length']);
      if (stripOffset > 0 && upstreamLen > stripOffset) {
        headers['Content-Length'] = String(upstreamLen - stripOffset);
      } else {
        headers['Content-Length'] = String(proxyRes.headers['content-length']);
      }
    }

    if (ended) {
      return {
        status: proxyRes.status,
        contentType,
        headers,
        body: effectiveHeadBuf,
        isCacheableSegment,
      };
    }

    return {
      status: proxyRes.status,
      contentType,
      headers,
      body: null,
      stream: proxyRes.data,
      headChunk: effectiveHeadBuf,
      isCacheableSegment,
    };
  }

  let body = Buffer.from(proxyRes.data || []);
  const textContent = proxyRes.status === 200 ? body.toString('utf-8') : '';
  let bodyModified = false;

  if (proxyRes.status === 200 && textContent.includes('#EXTM3U') && !textContent.includes('#ENC-AESGCM')) {
    bodyModified = true;
    contentType = 'application/vnd.apple.mpegurl';
    body = Buffer.from(rewriteExtM3u(textContent), 'utf-8');
  } else if (
    isKnownSubUrl ||
    /text\/vtt|application\/x-subrip|text\/srt/i.test(contentType) ||
    /^\uFEFF?\s*WEBVTT\b/i.test(textContent)
  ) {
    const expectedLen = !proxyRes.headers?.['content-encoding'] ? Number(proxyRes.headers?.['content-length']) : 0;
    if (proxyRes.status === 200 && Number.isFinite(expectedLen) && expectedLen > 0 && body.length < expectedLen) {
      throw Object.assign(new Error('Upstream subtitle truncated'), { status: 502 });
    }
    return formatNormalizedSubtitleResponse({
      rawBuf: body,
      status: proxyRes.status,
      pathname: parsed.pathname,
      contentType,
    });
  } else {
    const normalized = normalizeProxiedMediaSegment({
      buf: body,
      contentType,
      pathname: parsed.pathname,
      ended: true,
      totalContentLength: totalContentLength || body.length,
      hasRangeHeader: Boolean(forwardRange),
    });
    if (normalized.corrupt) {
      throw Object.assign(new Error(normalized.reason), { status: 502 });
    }
    contentType = normalized.contentType;
    body = normalized.body;
    if (normalized.stripOffset > 0) {
      bodyModified = true;
    }
    if (cleanApid > 0) {
      body = rewriteTsPmtAudioPid(body, cleanApid);
      bodyModified = true;
    }
  }

  if (!bodyModified) {
    if (proxyRes.headers?.['content-range']) {
      headers['Content-Range'] = String(proxyRes.headers['content-range']);
    }
    if (proxyRes.headers?.['accept-ranges']) {
      headers['Accept-Ranges'] = String(proxyRes.headers['accept-ranges']);
    }
  }

  const isCacheableSegment =
    !bodyModified &&
    (proxyRes.status === 200 || proxyRes.status === 206) &&
    !isPlaylistOrSubPath &&
    !/mpegurl|text\/vtt/i.test(contentType);

  return { status: proxyRes.status, contentType, headers, body, isCacheableSegment };
}

module.exports = {
  resolveTmdbContext,
  resolveSingleProvider,
  proxyHlsAsset,
  buildProxyUrl,
  probeStreamHealth,
  inspectPlaylistLines,
  pickSegmentIndicesForResume,
  parseHttpTotalLength,
  findTsSyncOffset,
  isFmp4BoxHeader,
  isCorruptImageOrNonMediaSegment,
  normalizeProxiedMediaSegment,
  getPublicProbeOrigin,
  isCorsAllowedForOrigin,
  PROVIDER_HANDLERS,
  createTraceLogger,
  isSubdlApiBlocked,
  isSubdlDlBlocked,
};

