/**
 * ENTN Cloudflare Worker — Signed Bilingual HLS & Subtitle Proxy
 *
 * Offloads heavy video segment (.ts / .m4s / .mp4) and playlist bandwidth from Render
 * while preserving HMAC-SHA256 signature verification, SSRF protections, Referer/Origin
 * spoofing, M3U8 rewriting, PNG-wrapped TS header stripping, and SRT->VTT normalization.
 *
 * Required Worker secret:
 *   wrangler secret put HLS_PROXY_SECRET   (must match Render's HLS_PROXY_SECRET / JWT_SECRET)
 */

const BROWSER_UA =
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';
const DEFAULT_PROXY_TTL_MS = 12 * 60 * 60 * 1000;
const MAX_REDIRECT_HOPS = 4;
const MAX_PLAYLIST_BYTES = 8 * 1024 * 1024;
const MAX_SUBTITLE_BYTES = 8 * 1024 * 1024;

const FMP4_BOX_TYPES = new Set(['ftyp', 'styp', 'moof', 'moov', 'sidx', 'mdat', 'free', 'emsg', 'prft']);

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

let cachedSecretRaw = '';
let cachedCryptoKey = null;

async function getHmacKey(secret) {
  if (!secret) return null;
  if (cachedCryptoKey && cachedSecretRaw === secret) {
    return cachedCryptoKey;
  }
  cachedSecretRaw = secret;
  cachedCryptoKey = await crypto.subtle.importKey(
    'raw',
    textEncoder.encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign', 'verify']
  );
  return cachedCryptoKey;
}

function bytesToBase64Url(bytes) {
  let binary = '';
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

function constantTimeEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) {
    return false;
  }
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

async function computeProxySignature(secret, { url, ref = '', apid = 0, exp }) {
  const key = await getHmacKey(secret);
  if (!key) return '';
  const payload = `${String(url || '')}|${String(ref || '')}|${Number(apid) || 0}|${Number(exp) || 0}`;
  const sigBuf = await crypto.subtle.sign('HMAC', key, textEncoder.encode(payload));
  return bytesToBase64Url(new Uint8Array(sigBuf));
}

async function verifyProxyParams(secret, { url, ref = '', apid = 0, exp, sig }) {
  const cleanExp = Number(exp) || 0;
  const cleanSig = String(sig || '').trim();
  if (!secret || !cleanSig || cleanExp <= Date.now()) return false;
  const expected = await computeProxySignature(secret, { url, ref, apid, exp: cleanExp });
  return constantTimeEqual(cleanSig, expected);
}

function isBlockedIpv4(host) {
  const parts = host.split('.').map((p) => Number(p));
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
    return false;
  }
  const [a, b] = parts;
  if (a === 0 || a === 10 || a === 127) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  if (a >= 224) return true;
  return false;
}

function isBlockedHost(rawHost) {
  const host = String(rawHost || '').replace(/^\[|\]$/g, '').replace(/\.$/, '').toLowerCase().trim();
  if (!host) return true;
  if (host === 'localhost' || /(^|\.)(localhost|internal|local|home\.arpa)$/i.test(host)) {
    return true;
  }
  if (isBlockedIpv4(host)) return true;
  if (host.includes(':')) {
    if (host === '::' || host === '::1' || /^(?:fe[89ab]|fc|fd|ff)/i.test(host) || host.startsWith('::ffff:')) {
      return true;
    }
  }
  return false;
}

function assertPublicHttpUrl(rawUrl) {
  const parsed = new URL(rawUrl);
  if ((parsed.protocol !== 'http:' && parsed.protocol !== 'https:') || parsed.username || parsed.password) {
    throw new Error('Unsupported upstream URL');
  }
  if (isBlockedHost(parsed.hostname)) {
    throw new Error('Blocked private or internal host');
  }
  return parsed;
}

function sanitizeHttpRangeHeader(rawRange = '') {
  const clean = String(rawRange || '').trim();
  if (!clean) return '';
  return /^bytes=\d*-\d*(?:,\s*\d*-\d*)*$/i.test(clean) ? clean : '';
}

function corsHeaders(extra = {}) {
  return {
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Methods': 'GET, HEAD, OPTIONS',
    'Access-Control-Allow-Headers': 'Range',
    'Access-Control-Expose-Headers': 'Content-Range, Accept-Ranges, Content-Length',
    ...extra,
  };
}

function errorResponse(status, message) {
  return new Response(message, {
    status,
    headers: corsHeaders({
      'Content-Type': 'text/plain; charset=utf-8',
      'Cache-Control': 'no-store',
    }),
  });
}

async function fetchWithValidatedRedirects(targetUrl, baseHeaders, rangeHeader) {
  let currentUrl = targetUrl;
  let headers = { ...baseHeaders };
  if (rangeHeader) {
    headers.Range = rangeHeader;
  }

  for (let hop = 0; hop <= MAX_REDIRECT_HOPS; hop += 1) {
    const parsed = assertPublicHttpUrl(currentUrl);
    const res = await fetch(parsed.href, {
      method: 'GET',
      headers,
      redirect: 'manual',
    });

    if (![301, 302, 303, 307, 308].includes(res.status)) {
      return { res, finalUrl: parsed.href };
    }

    const location = res.headers.get('location');
    if (!location) {
      return { res, finalUrl: parsed.href };
    }
    try {
      await res.body?.cancel?.();
    } catch {
      // ignore cancel errors
    }

    const next = new URL(location, parsed.href);
    assertPublicHttpUrl(next.href);
    if (next.origin !== parsed.origin) {
      const preserved = {};
      for (const k of ['User-Agent', 'Accept', 'Accept-Encoding', 'Range', 'Referer', 'Origin']) {
        if (headers[k]) preserved[k] = headers[k];
      }
      headers = preserved;
    }
    currentUrl = next.href;
  }

  throw new Error('Too many upstream redirects');
}

function isSubtitleProxyUrl(parsedUrl) {
  const host = String(parsedUrl.hostname || '').toLowerCase();
  const path = String(parsedUrl.pathname || '').toLowerCase();
  if (/\.(?:vtt|srt)(?:\?|$)/i.test(path)) return true;
  if (host.includes('strem.io') && path.includes('/subtitles')) return true;
  if (host.includes('subdl.com')) return true;
  return false;
}

function normalizeSrtOrVtt(rawText) {
  const clean = String(rawText || '')
    .replace(/^\uFEFF/, '')
    .replace(/\r\n/g, '\n')
    .replace(/\r/g, '\n')
    .trim();
  if (!clean) return 'WEBVTT\n\n';
  if (/^WEBVTT\b/i.test(clean)) return `${clean}\n`;
  const converted = clean.replace(/(\d{2}:\d{2}:\d{2}),(\d{3})\s*-->\s*(\d{2}:\d{2}:\d{2}),(\d{3})/g, '$1.$2 --> $3.$4');
  return `WEBVTT\n\n${converted}\n`;
}

function findTsSyncOffset(buf, maxScan = 2048) {
  if (!buf || buf.length < 188) return -1;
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
  if (!buf || buf.length < 8) return false;
  const boxSize = ((buf[0] << 24) | (buf[1] << 16) | (buf[2] << 8) | buf[3]) >>> 0;
  if (boxSize !== 0 && boxSize < 8) return false;
  const boxType = String.fromCharCode(buf[4], buf[5], buf[6], buf[7]);
  return FMP4_BOX_TYPES.has(boxType);
}

function isTinyImageMagic(buf) {
  if (!buf || buf.length < 4) return false;
  if (buf[0] === 0x89 && buf[1] === 0x50 && buf[2] === 0x4e && buf[3] === 0x47) return true;
  if (buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff) return true;
  if (buf[0] === 0x47 && buf[1] === 0x49 && buf[2] === 0x46 && buf[3] === 0x38) return true;
  if (buf[0] === 0x42 && buf[1] === 0x4d) return true;
  return false;
}

function isCorruptSegmentHead(buf, contentType = '', { ended = false, totalContentLength = 0 } = {}) {
  if (ended && (!buf || buf.length === 0)) return true;
  if (!buf || buf.length === 0) return false;
  if (isFmp4BoxHeader(buf) || findTsSyncOffset(buf) >= 0) return false;

  if (
    buf.length >= 12 &&
    buf[0] === 0x52 && buf[1] === 0x49 && buf[2] === 0x46 && buf[3] === 0x46 &&
    buf[8] === 0x57 && buf[9] === 0x45 && buf[10] === 0x42 && buf[11] === 0x50
  ) {
    return true;
  }

  const headText = textDecoder.decode(buf.subarray(0, Math.min(buf.length, 160))).trimStart();
  if (/^<(?:!doctype|html|svg|\?xml)\b/i.test(headText) || /^\{\s*"(?:error|code|message)"/i.test(headText)) {
    return true;
  }

  const knownTiny = ended || (totalContentLength > 0 && totalContentLength < 4096);
  if (knownTiny && buf.length < 4096 && (/^image\//i.test(contentType) || isTinyImageMagic(buf))) {
    return true;
  }

  return false;
}

function parseHttpTotalLength(headers) {
  const cr = String(headers.get('content-range') || '').trim();
  if (cr.includes('/')) {
    const total = Number(cr.split('/').pop());
    if (Number.isFinite(total) && total > 0) return total;
  }
  if (!headers.get('content-encoding')) {
    const cl = Number(headers.get('content-length'));
    if (Number.isFinite(cl) && cl > 0) return cl;
  }
  return 0;
}

async function readHeadChunks(body, minBytes = 376, maxBytes = 2048) {
  if (!body) return { headBuf: new Uint8Array(0), ended: true, reader: null };
  const reader = body.getReader();
  const chunks = [];
  let total = 0;
  let ended = false;

  while (total < minBytes) {
    const { done, value } = await reader.read();
    if (done) {
      ended = true;
      break;
    }
    if (value && value.length > 0) {
      chunks.push(value);
      total += value.length;
      if (total >= maxBytes) break;
    }
  }

  const headBuf = new Uint8Array(total);
  let offset = 0;
  for (const c of chunks) {
    headBuf.set(c, offset);
    offset += c.length;
  }
  return { headBuf, ended, reader };
}

async function readFullLimited(body, initialHead, reader, maxBytes) {
  const chunks = initialHead && initialHead.length > 0 ? [initialHead] : [];
  let total = initialHead ? initialHead.length : 0;
  const activeReader = reader || body?.getReader?.();
  if (!activeReader) return initialHead || new Uint8Array(0);

  while (true) {
    const { done, value } = await activeReader.read();
    if (done) break;
    if (value && value.length > 0) {
      total += value.length;
      if (total > maxBytes) {
        await activeReader.cancel().catch(() => {});
        throw new Error('Upstream text response exceeds limit');
      }
      chunks.push(value);
    }
  }

  const out = new Uint8Array(total);
  let offset = 0;
  for (const c of chunks) {
    out.set(c, offset);
    offset += c.length;
  }
  return out;
}

async function buildSignedProxyUrl(secret, workerOrigin, targetUrl, refUrl, apid = 0) {
  const exp = Date.now() + DEFAULT_PROXY_TTL_MS;
  const sig = await computeProxySignature(secret, { url: targetUrl, ref: refUrl, apid, exp });
  const params = new URLSearchParams({
    url: targetUrl,
    ref: refUrl,
  });
  if (apid > 0) {
    params.set('apid', String(apid));
  }
  params.set('exp', String(exp));
  params.set('sig', sig);
  return `${workerOrigin}/hls-proxy?${params.toString()}`;
}

async function rewriteExtM3u(textContent, playlistUrl, workerOrigin, refUrl, secret, apid = 0) {
  const lines = String(textContent || '').split(/\r?\n/);
  const out = await Promise.all(
    lines.map(async (line) => {
      const trimmed = line.trim();
      if (!trimmed) return line;

      if (trimmed.startsWith('#')) {
        if (!/URI="([^"]+)"/i.test(line)) return line;
        const matches = Array.from(line.matchAll(/URI="([^"]+)"/gi));
        let rewritten = line;
        for (const m of matches) {
          const uri = m[1];
          if (!uri || /^(data|skd|blob):/i.test(uri)) continue;
          try {
            const abs = new URL(uri, playlistUrl).href;
            const proxied = await buildSignedProxyUrl(secret, workerOrigin, abs, refUrl, apid);
            rewritten = rewritten.replace(m[0], `URI="${proxied}"`);
          } catch {
            // keep original
          }
        }
        return rewritten;
      }

      try {
        const abs = new URL(trimmed, playlistUrl).href;
        return await buildSignedProxyUrl(secret, workerOrigin, abs, refUrl, apid);
      } catch {
        return line;
      }
    })
  );
  return out.join('\n');
}

export async function handleProxyRequest(request, env) {
  if (request.method === 'OPTIONS') {
    return new Response(null, { status: 204, headers: corsHeaders() });
  }
  if (request.method !== 'GET' && request.method !== 'HEAD') {
    return errorResponse(405, 'Method not allowed');
  }

  const reqUrl = new URL(request.url);
  if (reqUrl.pathname === '/health') {
    return new Response(JSON.stringify({ ok: true, service: 'entn-cf-hls-proxy' }), {
      status: 200,
      headers: corsHeaders({ 'Content-Type': 'application/json', 'Cache-Control': 'no-store' }),
    });
  }

  const targetUrl = String(reqUrl.searchParams.get('url') || '').trim();
  if (!targetUrl) {
    return errorResponse(400, 'Missing url parameter');
  }

  const cleanRef = String(reqUrl.searchParams.get('ref') || '').trim();
  const cleanApid = Number(reqUrl.searchParams.get('apid') || 0) || 0;
  const exp = Number(reqUrl.searchParams.get('exp') || 0) || 0;
  const sig = String(reqUrl.searchParams.get('sig') || '').trim();
  const secret = String(env?.HLS_PROXY_SECRET || '').trim();

  if (!secret) {
    return errorResponse(500, 'HLS_PROXY_SECRET is not configured');
  }

  const validSig = await verifyProxyParams(secret, {
    url: targetUrl,
    ref: cleanRef,
    apid: cleanApid,
    exp,
    sig,
  });
  if (!validSig) {
    return errorResponse(403, 'Invalid or expired proxy signature');
  }

  let parsedTarget;
  try {
    parsedTarget = assertPublicHttpUrl(targetUrl);
  } catch (err) {
    return errorResponse(403, err.message || 'Forbidden upstream URL');
  }

  const omitOrigin = cleanRef.toLowerCase() === 'none';
  let refUrl = omitOrigin ? 'none' : `${parsedTarget.origin}/`;
  let originUrl = omitOrigin ? '' : parsedTarget.origin;
  if (!omitOrigin && cleanRef) {
    try {
      const parsedRef = assertPublicHttpUrl(cleanRef);
      refUrl = parsedRef.href;
      originUrl = parsedRef.origin;
    } catch {
      return errorResponse(400, 'Invalid referer parameter');
    }
  }

  const isKnownSub = isSubtitleProxyUrl(parsedTarget);
  const isPlaylistOrSubPath = /\.(?:m3u8?|vtt|srt)(?:\?|$)/i.test(parsedTarget.pathname) || isKnownSub;
  const forwardRange = !isPlaylistOrSubPath ? sanitizeHttpRangeHeader(request.headers.get('range') || '') : '';

  const upstreamHeaders = {
    'User-Agent': BROWSER_UA,
    Accept: '*/*',
    ...(!omitOrigin ? { Referer: refUrl, Origin: originUrl } : {}),
  };

  let upstream;
  try {
    upstream = await fetchWithValidatedRedirects(parsedTarget.href, upstreamHeaders, forwardRange);
  } catch (err) {
    return errorResponse(502, `Upstream fetch error: ${err?.message || 'failed'}`);
  }

  const { res: proxyRes, finalUrl } = upstream;
  if (!(proxyRes.status >= 200 && proxyRes.status < 300) && !(forwardRange && proxyRes.status === 416)) {
    try {
      await proxyRes.body?.cancel?.();
    } catch {
      // ignore
    }
    return errorResponse(proxyRes.status || 502, `Upstream HTTP ${proxyRes.status || 502}`);
  }

  let contentType = proxyRes.headers.get('content-type') || 'application/octet-stream';
  const totalContentLength = parseHttpTotalLength(proxyRes.headers);

  if (request.method === 'HEAD') {
    try {
      await proxyRes.body?.cancel?.();
    } catch {
      // ignore
    }
    const respHeaders = corsHeaders({
      'Content-Type': contentType,
      'Cache-Control': isPlaylistOrSubPath ? 'no-store' : 'public, max-age=3600',
    });
    const cl = proxyRes.headers.get('content-length');
    const ar = proxyRes.headers.get('accept-ranges');
    if (cl) respHeaders['Content-Length'] = cl;
    if (ar) respHeaders['Accept-Ranges'] = ar;
    return new Response(null, { status: proxyRes.status, headers: respHeaders });
  }

  const { headBuf, ended, reader } = await readHeadChunks(proxyRes.body, 376, 2048);
  const headAscii = textDecoder.decode(headBuf.subarray(0, Math.min(headBuf.length, 512)));

  // 1. M3U8 Playlist -> rewrite child URLs back to this Worker
  if (
    proxyRes.status === 200 &&
    (/mpegurl/i.test(contentType) || /\.m3u8?(?:\?|$)/i.test(parsedTarget.pathname) || headAscii.includes('#EXTM3U'))
  ) {
    let fullBytes;
    try {
      fullBytes = ended ? headBuf : await readFullLimited(proxyRes.body, headBuf, reader, MAX_PLAYLIST_BYTES);
    } catch (err) {
      return errorResponse(502, err.message);
    }
    const text = textDecoder.decode(fullBytes);
    if (text.includes('#EXTM3U') && !text.includes('#ENC-AESGCM')) {
      const workerOrigin = reqUrl.origin;
      const rewritten = await rewriteExtM3u(text, finalUrl, workerOrigin, refUrl, secret, cleanApid);
      return new Response(rewritten, {
        status: 200,
        headers: corsHeaders({
          'Content-Type': 'application/vnd.apple.mpegurl',
          'Cache-Control': 'no-store',
        }),
      });
    }
    return new Response(fullBytes, {
      status: proxyRes.status,
      headers: corsHeaders({
        'Content-Type': contentType,
        'Cache-Control': 'no-store',
      }),
    });
  }

  // 2. Subtitle (.vtt / .srt)
  if (isKnownSub || /text\/vtt|application\/x-subrip|text\/srt/i.test(contentType) || /^\uFEFF?\s*WEBVTT\b/i.test(headAscii)) {
    let fullBytes;
    try {
      fullBytes = ended ? headBuf : await readFullLimited(proxyRes.body, headBuf, reader, MAX_SUBTITLE_BYTES);
    } catch (err) {
      return errorResponse(502, err.message);
    }
    const vtt = normalizeSrtOrVtt(textDecoder.decode(fullBytes));
    return new Response(vtt, {
      status: 200,
      headers: corsHeaders({
        'Content-Type': 'text/vtt; charset=utf-8',
        'Cache-Control': 'no-store',
      }),
    });
  }

  // 3. Binary media segment (.ts / .m4s / disguised .png/.jpg)
  if (isCorruptSegmentHead(headBuf, contentType, { ended, totalContentLength })) {
    try {
      await reader?.cancel?.();
    } catch {
      // ignore
    }
    return errorResponse(502, 'Corrupt or non-media segment');
  }

  let effectiveHead = headBuf;
  let stripOffset = 0;
  if (isFmp4BoxHeader(headBuf)) {
    contentType = 'video/mp4';
  } else {
    const tsOffset = findTsSyncOffset(headBuf);
    if (tsOffset >= 0) {
      contentType = 'video/mp2t';
      if (tsOffset > 0 && !forwardRange) {
        effectiveHead = headBuf.subarray(tsOffset);
        stripOffset = tsOffset;
      }
    } else if (/^image\//i.test(contentType) || /\.(?:png|jpe?g)(?:\?|$)/i.test(parsedTarget.pathname)) {
      contentType = 'video/mp2t';
    }
  }

  const outHeaders = corsHeaders({
    'Content-Type': contentType,
    'Cache-Control': proxyRes.status === 200 || proxyRes.status === 206 ? 'public, max-age=3600' : 'no-store',
  });

  const cr = proxyRes.headers.get('content-range');
  const ar = proxyRes.headers.get('accept-ranges');
  const cl = proxyRes.headers.get('content-length');
  if (cr) outHeaders['Content-Range'] = cr;
  if (ar) outHeaders['Accept-Ranges'] = ar;
  if (!proxyRes.headers.get('content-encoding') && cl && /^\d+$/.test(cl)) {
    const n = Number(cl);
    outHeaders['Content-Length'] = stripOffset > 0 && n > stripOffset ? String(n - stripOffset) : cl;
  }

  if (ended || !reader) {
    return new Response(effectiveHead, { status: proxyRes.status, headers: outHeaders });
  }

  const outStream = new ReadableStream({
    start(controller) {
      if (effectiveHead.length > 0) {
        controller.enqueue(effectiveHead);
      }
    },
    async pull(controller) {
      try {
        const { done, value } = await reader.read();
        if (done) {
          controller.close();
          return;
        }
        if (value && value.length > 0) {
          controller.enqueue(value);
        }
      } catch (err) {
        controller.error(err);
      }
    },
    cancel() {
      reader.cancel().catch(() => {});
    },
  });

  return new Response(outStream, { status: proxyRes.status, headers: outHeaders });
}

const worker = {
  fetch: handleProxyRequest,
};

export default worker;

