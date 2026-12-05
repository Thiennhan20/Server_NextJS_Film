const zlib = require('node:zlib');
const redis = require('../config/redis');

const MAX_ZIP_BYTES = 4 * 1024 * 1024;
const MAX_ZIP_ENTRIES = 200;
const MAX_UNCOMP_BYTES = 3 * 1024 * 1024;
const MAX_REDIS_TEXT_BYTES = 512 * 1024;
const ZIP_CACHE_TTL_MS = 10 * 60 * 1000;
const REDIS_TEXT_TTL_SEC = 7 * 24 * 60 * 60;
const MAX_ZIP_CACHE_ENTRIES = 120;
const SUBDL_DL_COOLDOWN_DEFAULT_MS = 60 * 1000;
const SUBDL_DL_COOLDOWN_MAX_MS = 15 * 60 * 1000;

const subdlTextCache = new Map();
const inflightZipBuffers = new Map();
let subdlDlBlockedUntil = 0;

function hasRedisConfigured() {
  return Boolean(process.env.REDIS_URL || (process.env.UPSTASH_REDIS_REST_URL && process.env.UPSTASH_REDIS_REST_TOKEN));
}

function isSubdlDlBlocked() {
  return subdlDlBlockedUntil > Date.now();
}

function parseRetryAfterMs(headers, fallbackMs = SUBDL_DL_COOLDOWN_DEFAULT_MS, maxMs = SUBDL_DL_COOLDOWN_MAX_MS) {
  const retrySec = Number(headers?.['retry-after']);
  if (Number.isFinite(retrySec) && retrySec > 0) {
    return Math.min(maxMs, Math.max(15_000, Math.round(retrySec * 1000)));
  }
  return fallbackMs;
}

/**
 * Strip stray NUL bytes from already-decoded UTF-8 subtitle text.
 */
function sanitizeSubtitleText(text) {
  return String(text || '').replace(/\u0000+/g, '');
}

/**
 * Clear the in-memory SubDL extracted subtitle cache and cooldown state (used by tests).
 */
function clearSubdlZipCache() {
  subdlTextCache.clear();
  inflightZipBuffers.clear();
  subdlDlBlockedUntil = 0;
}

/**
 * Return true when URL points to a SubDL ZIP archive (`dl.subdl.com/.../*.zip`).
 */
function isSubdlZipUrl(rawUrl) {
  const clean = String(rawUrl || '').trim();
  if (!clean) return false;
  try {
    const parsed = new URL(clean);
    return parsed.hostname.toLowerCase() === 'dl.subdl.com' && /\.zip$/i.test(parsed.pathname);
  } catch {
    return false;
  }
}

/**
 * Parse `#t=tv&s=<season>&e=<episode>` or `#s=<season>&e=<episode>` metadata from a SubDL URL.
 */
function parseSubdlZipTarget(rawUrl) {
  try {
    const parsed = new URL(String(rawUrl || '').trim());
    const hash = parsed.hash ? parsed.hash.slice(1) : '';
    const params = new URLSearchParams(hash);
    const season = Number(params.get('s')) || 0;
    const episode = Number(params.get('e')) || 0;
    const isTv = params.get('t') === 'tv' || (season > 0 && episode > 0);
    return {
      isTv,
      season,
      episode,
    };
  } catch {
    return { isTv: false, season: 0, episode: 0 };
  }
}

/**
 * Normalize UTF-16LE/BE, UTF-8 BOM, or plain UTF-8 subtitle bytes into clean UTF-8 text.
 */
function decodeSubtitleBufferToUtf8(buf) {
  if (!Buffer.isBuffer(buf) || buf.length === 0) return '';
  if (buf.length >= 2 && buf[0] === 0xff && buf[1] === 0xfe) {
    return sanitizeSubtitleText(buf.subarray(2).toString('utf16le'));
  }
  if (buf.length >= 2 && buf[0] === 0xfe && buf[1] === 0xff) {
    const swapped = Buffer.from(buf.subarray(2));
    swapped.swap16();
    return sanitizeSubtitleText(swapped.toString('utf16le'));
  }
  if (buf.length >= 3 && buf[0] === 0xef && buf[1] === 0xbb && buf[2] === 0xbf) {
    return sanitizeSubtitleText(buf.subarray(3).toString('utf8'));
  }

  // Fallback heuristic for BOM-less UTF-16LE subtitle payloads
  const sampleLen = Math.min(buf.length - (buf.length % 2), 128);
  if (sampleLen >= 16) {
    let oddZeroCount = 0;
    const pairs = sampleLen / 2;
    for (let i = 1; i < sampleLen; i += 2) {
      if (buf[i] === 0x00) oddZeroCount += 1;
    }
    if (oddZeroCount / pairs > 0.25) {
      return sanitizeSubtitleText(buf.toString('utf16le'));
    }
  }

  return sanitizeSubtitleText(buf.toString('utf8'));
}

/**
 * Read Central Directory headers from a PKZIP buffer without external dependencies.
 */
function readZipEntries(buf) {
  if (!Buffer.isBuffer(buf) || buf.length < 22) return [];
  let eocdOffset = -1;
  const minOffset = Math.max(0, buf.length - 65557);
  for (let i = buf.length - 22; i >= minOffset; i -= 1) {
    if (buf.readUInt32LE(i) === 0x06054b50) {
      eocdOffset = i;
      break;
    }
  }
  if (eocdOffset < 0) return [];

  const totalEntries = Math.min(MAX_ZIP_ENTRIES, buf.readUInt16LE(eocdOffset + 10));
  const cdOffset = buf.readUInt32LE(eocdOffset + 16);
  if (cdOffset >= buf.length) return [];

  const entries = [];
  let ptr = cdOffset;
  for (let i = 0; i < totalEntries && ptr + 46 <= buf.length; i += 1) {
    if (buf.readUInt32LE(ptr) !== 0x02014b50) break;
    const method = buf.readUInt16LE(ptr + 10);
    const compSize = buf.readUInt32LE(ptr + 20);
    const uncompSize = buf.readUInt32LE(ptr + 24);
    const nameLen = buf.readUInt16LE(ptr + 28);
    const extraLen = buf.readUInt16LE(ptr + 30);
    const commentLen = buf.readUInt16LE(ptr + 32);
    const lfhOffset = buf.readUInt32LE(ptr + 42);
    const nameEnd = ptr + 46 + nameLen;
    if (nameEnd > buf.length) break;
    const name = buf.subarray(ptr + 46, nameEnd).toString('utf8');
    ptr = nameEnd + extraLen + commentLen;
    entries.push({ name, method, compSize, uncompSize, lfhOffset });
  }
  return entries;
}

/**
 * Inflate a single PKZIP entry (method 0 Store or method 8 Deflate) with zip-bomb caps.
 */
function extractZipEntryBuffer(buf, entry) {
  if (!Buffer.isBuffer(buf) || !entry) return null;
  if (entry.uncompSize <= 0 || entry.uncompSize > MAX_UNCOMP_BYTES || entry.compSize > MAX_ZIP_BYTES) {
    return null;
  }
  const off = entry.lfhOffset;
  if (off < 0 || off + 30 > buf.length || buf.readUInt32LE(off) !== 0x04034b50) {
    return null;
  }
  const lfhNameLen = buf.readUInt16LE(off + 26);
  const lfhExtraLen = buf.readUInt16LE(off + 28);
  const dataStart = off + 30 + lfhNameLen + lfhExtraLen;
  const dataEnd = dataStart + entry.compSize;
  if (dataEnd > buf.length) return null;

  const slice = buf.subarray(dataStart, dataEnd);
  if (entry.method === 0) {
    return slice.subarray(0, MAX_UNCOMP_BYTES);
  }
  if (entry.method === 8) {
    try {
      return zlib.inflateRawSync(slice, { maxOutputLength: MAX_UNCOMP_BYTES });
    } catch {
      return null;
    }
  }
  return null;
}

/**
 * Extract numeric season/episode metadata from a subtitle filename or release title.
 * Always returns `{ season: number, episode: number }` (0 when undetected).
 */
function extractFileSeasonEpisode(fileName) {
  const baseName = String(fileName || '').split(/[\\/]/).pop() || '';
  const seMatch = baseName.match(/(?:^|[^a-z0-9])s(\d{1,2})\s*[._-]*e(\d{1,3})(?!\d)/i);
  if (seMatch) {
    return { season: Number(seMatch[1]) || 0, episode: Number(seMatch[2]) || 0 };
  }
  const xMatch = baseName.match(/(?:^|[^a-z0-9])(\d{1,2})x(\d{1,3})(?!\d)/i);
  if (xMatch) {
    return { season: Number(xMatch[1]) || 0, episode: Number(xMatch[2]) || 0 };
  }
  const epOnlyMatch = baseName.match(/(?:^|[\s._\-\[\(])(?:episode|ep|e)[\s._-]*0*(\d{1,3})(?!\d)/i);
  const seasonOnly = baseName.match(/(?:^|[\s._\-\[\(])(?:season|s)[\s._-]*0*(\d{1,2})(?!\d)/i);
  if (epOnlyMatch) {
    return { season: seasonOnly ? (Number(seasonOnly[1]) || 0) : 0, episode: Number(epOnlyMatch[1]) || 0 };
  }
  if (seasonOnly) {
    return { season: Number(seasonOnly[1]) || 0, episode: 0 };
  }
  return { season: 0, episode: 0 };
}

function scoreMovieEntry(entry) {
  const lower = String(entry.name || '').toLowerCase();
  let score = /\.vtt$/i.test(lower) ? 30 : 20;
  if (/commentary|forced|trailer|sample|\bcd\s*2\b/i.test(lower)) score -= 50;
  if (/\bcd\s*1\b/i.test(lower)) score -= 25;
  if (/sdh|\bhi\b/i.test(lower)) score -= 5;
  return score;
}

/**
 * Pick the exact subtitle file inside a ZIP archive; never falls back to a wrong TV episode.
 */
function selectZipSubtitleEntry(entries, { isTv = false, season = 0, episode = 0 } = {}) {
  const validSubs = (Array.isArray(entries) ? entries : []).filter((e) => {
    const name = String(e?.name || '');
    if (!name || name.endsWith('/') || /(?:^|\/)__MACOSX\//i.test(name)) return false;
    const base = name.split(/[\\/]/).pop() || '';
    if (base.startsWith('.')) return false;
    if (!/\.(?:srt|vtt)$/i.test(name)) return false;
    return e.uncompSize > 0 && e.uncompSize <= MAX_UNCOMP_BYTES;
  });
  if (!validSubs.length) return null;

  if (isTv && season > 0 && episode > 0) {
    const scoredMatches = [];
    for (const entry of validSubs) {
      const tag = extractFileSeasonEpisode(entry.name);
      if (tag.episode <= 0) continue;
      if (tag.season > 0 && tag.season !== season) continue;
      if (tag.episode !== episode) continue;
      const tier = tag.season === season ? 2 : 1;
      scoredMatches.push({ entry, tier, bonus: scoreMovieEntry(entry) });
    }
    if (scoredMatches.length > 0) {
      scoredMatches.sort((a, b) => (b.tier - a.tier) || (b.bonus - a.bonus) || (b.entry.uncompSize - a.entry.uncompSize));
      return scoredMatches[0].entry;
    }

    if (validSubs.length > 1) {
      return null;
    }
    const soleTag = extractFileSeasonEpisode(validSubs[0].name);
    if ((soleTag.season > 0 && soleTag.season !== season) || (soleTag.episode > 0 && soleTag.episode !== episode)) {
      return null;
    }
    return validSubs[0];
  }

  return [...validSubs].sort((a, b) => (scoreMovieEntry(b) - scoreMovieEntry(a)) || (b.uncompSize - a.uncompSize))[0];
}

/**
 * Extract normalized UTF-8 subtitle text from a PKZIP archive buffer.
 */
function extractSubtitleFromZip(buf, target = {}) {
  const entries = readZipEntries(buf);
  const chosen = selectZipSubtitleEntry(entries, target);
  if (!chosen) return null;
  const rawBuf = extractZipEntryBuffer(buf, chosen);
  if (!rawBuf) return null;
  const text = decodeSubtitleBufferToUtf8(rawBuf).trim();
  return text || null;
}

function setCachedZipText(key, text) {
  if (subdlTextCache.size >= MAX_ZIP_CACHE_ENTRIES) {
    const oldestKey = subdlTextCache.keys().next().value;
    if (oldestKey) subdlTextCache.delete(oldestKey);
  }
  subdlTextCache.set(key, { expiresAt: Date.now() + ZIP_CACHE_TTL_MS, text });
}

function buildSubdlRedisTextKey(cleanUrl) {
  const target = parseSubdlZipTarget(cleanUrl);
  const pathPart = cleanUrl.split('#')[0].replace(/^https?:\/\/dl\.subdl\.com/i, '');
  return target.isTv
    ? `subdl:txt:v1:tv:${pathPart}:s${target.season}:e${target.episode}`
    : `subdl:txt:v1:mv:${pathPart}`;
}

/**
 * Download and unpack a SubDL ZIP archive with bounded RAM + Redis caching and 429 cooldown protection.
 */
async function fetchSubdlZipText(rawUrl, { requestPublicUrl, headers = {}, timeout = 8000, signal, restrictMediaHosts = true } = {}) {
  const cleanUrl = String(rawUrl || '').trim();
  if (!cleanUrl || typeof requestPublicUrl !== 'function') {
    return { ok: false, status: 400, transient: false, text: '' };
  }

  const cached = subdlTextCache.get(cleanUrl);
  if (cached && cached.expiresAt > Date.now()) {
    subdlTextCache.delete(cleanUrl);
    subdlTextCache.set(cleanUrl, cached);
    return { ok: true, status: 200, transient: false, text: cached.text, cached: true };
  }
  if (cached) subdlTextCache.delete(cleanUrl);

  const redisEnabled = hasRedisConfigured();
  const redisTextKey = redisEnabled ? buildSubdlRedisTextKey(cleanUrl) : '';
  if (redisEnabled && redisTextKey) {
    try {
      const remoteText = await redis.get(redisTextKey);
      if (typeof remoteText === 'string' && remoteText.includes('-->')) {
        const cleanRemote = sanitizeSubtitleText(remoteText);
        setCachedZipText(cleanUrl, cleanRemote);
        return { ok: true, status: 200, transient: false, text: cleanRemote, cached: true };
      }
    } catch {
      // Redis optional — ignore errors
    }
  }

  if (isSubdlDlBlocked()) {
    return { ok: false, status: 429, transient: true, rateLimited: true, circuitOpen: true, text: '' };
  }

  const fetchTargetUrl = cleanUrl.split('#')[0];
  const loadZipBuffer = async () => {
    const res = await requestPublicUrl(
      fetchTargetUrl,
      {
        headers: { Accept: '*/*' },
        timeout,
        maxContentLength: MAX_ZIP_BYTES,
        responseType: 'arraybuffer',
        ...(signal ? { signal } : {}),
        validateStatus: () => true,
      },
      restrictMediaHosts
    );

    if (res.status < 200 || res.status >= 300) {
      if (res.status === 429) {
        subdlDlBlockedUntil = Date.now() + parseRetryAfterMs(res.headers);
      }
      return {
        ok: false,
        status: res.status || 502,
        transient: res.status === 429 || res.status >= 500,
        rateLimited: res.status === 429,
        buf: null,
      };
    }

    const buf = Buffer.isBuffer(res.data) ? res.data : Buffer.from(res.data || []);
    if (buf.length > MAX_ZIP_BYTES) {
      return { ok: false, status: 413, transient: false, buf: null };
    }
    return { ok: true, status: 200, transient: false, buf };
  };

  try {
    let dlPromise = inflightZipBuffers.get(fetchTargetUrl);
    if (!dlPromise) {
      dlPromise = loadZipBuffer().finally(() => {
        if (inflightZipBuffers.get(fetchTargetUrl) === dlPromise) {
          inflightZipBuffers.delete(fetchTargetUrl);
        }
      });
      inflightZipBuffers.set(fetchTargetUrl, dlPromise);
    }

    const downloaded = await dlPromise;
    if (!downloaded.ok || !downloaded.buf) {
      return {
        ok: false,
        status: downloaded.status,
        transient: downloaded.transient,
        rateLimited: Boolean(downloaded.rateLimited),
        text: '',
      };
    }

    const text = extractSubtitleFromZip(downloaded.buf, parseSubdlZipTarget(cleanUrl));
    if (!text) {
      return { ok: false, status: 404, transient: false, text: '' };
    }

    setCachedZipText(cleanUrl, text);
    if (redisEnabled && redisTextKey && Buffer.byteLength(text, 'utf8') <= MAX_REDIS_TEXT_BYTES && text.includes('-->')) {
      redis.set(redisTextKey, text, REDIS_TEXT_TTL_SEC).catch(() => {});
    }
    return { ok: true, status: 200, transient: false, text, cached: false };
  } catch (err) {
    return {
      ok: false,
      status: Number(err?.status || err?.response?.status) || 502,
      transient: true,
      text: '',
    };
  }
}

module.exports = {
  clearSubdlZipCache,
  isSubdlDlBlocked,
  sanitizeSubtitleText,
  isSubdlZipUrl,
  parseSubdlZipTarget,
  decodeSubtitleBufferToUtf8,
  readZipEntries,
  extractZipEntryBuffer,
  extractFileSeasonEpisode,
  selectZipSubtitleEntry,
  extractSubtitleFromZip,
  fetchSubdlZipText,
  fetchSubdlZipSubtitleText: fetchSubdlZipText,
};
