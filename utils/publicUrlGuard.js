const crypto = require('node:crypto');
const dns = require('node:dns').promises;
const http = require('node:http');
const https = require('node:https');
const net = require('node:net');
const ipaddr = require('ipaddr.js');
const axios = require('axios');

/**
 * Wrap Node http/https Agents so aborted/destroyed queued requests never bind orphaned
 * `socketErrorListener` callbacks onto pooled Keep-Alive sockets.
 */
function createSafeKeepAliveAgent(AgentBase, options) {
  class SafeKeepAliveAgent extends AgentBase {
    addRequest(req, reqOptions, ...rest) {
      if (req?.destroyed) return;
      if (req && !req.__safeQueueHooked) {
        req.__safeQueueHooked = true;
        const removeFromQueue = () => {
          for (const queueKey of Object.keys(this.requests || {})) {
            const queue = this.requests[queueKey];
            if (!Array.isArray(queue)) continue;
            const idx = queue.indexOf(req);
            if (idx !== -1) {
              queue.splice(idx, 1);
              if (queue.length === 0) delete this.requests[queueKey];
            }
          }
        };
        if (typeof req.destroy === 'function') {
          const origDestroy = req.destroy;
          req.destroy = function (...args) {
            removeFromQueue();
            return origDestroy.apply(this, args);
          };
        }
        req.once?.('close', removeFromQueue);
      }
      return super.addRequest(req, reqOptions, ...rest);
    }

    keepSocketAlive(socket) {
      if (socket && typeof socket.listeners === 'function') {
        for (const fn of socket.listeners('error')) {
          if (fn?.name === 'socketErrorListener') {
            socket.removeListener('error', fn);
          }
        }
      }
      return super.keepSocketAlive(socket);
    }
  }
  return new SafeKeepAliveAgent(options);
}

const agentOptions = {
  keepAlive: true,
  keepAliveMsecs: 15000,
  maxSockets: 128,
  maxFreeSockets: 32,
  timeout: 30000,
};
const sharedHttpAgent = createSafeKeepAliveAgent(http.Agent, agentOptions);
const sharedHttpsAgent = createSafeKeepAliveAgent(https.Agent, agentOptions);

const DNS_CACHE_TTL_MS = 60 * 1000;
const MAX_DNS_CACHE_ENTRIES = 500;
const publicDnsCache = new Map();

function clearDnsCache() {
  publicDnsCache.clear();
}

const LEARNED_MEDIA_HOST_TTL_MS = 12 * 60 * 60 * 1000;
const MAX_LEARNED_MEDIA_HOSTS = 500;
const learnedMediaHosts = new Map();
const EPHEMERAL_PROXY_SECRET = crypto.randomBytes(32).toString('hex');

function getProxySigningSecret() {
  return process.env.HLS_PROXY_SECRET || process.env.JWT_SECRET || EPHEMERAL_PROXY_SECRET;
}

function normalizeHost(rawHost) {
  return String(rawHost || '').replace(/^\[|\]$/g, '').replace(/\.$/, '').toLowerCase().trim();
}

function getBilingualHlsProxyOrigin() {
  const raw = String(process.env.BILINGUAL_HLS_PROXY_ORIGIN || '').trim();
  if (!raw) return '';
  try {
    const parsed = new URL(raw);
    if (parsed.protocol === 'http:' || parsed.protocol === 'https:') {
      return parsed.origin;
    }
  } catch {
    // ignore invalid BILINGUAL_HLS_PROXY_ORIGIN
  }
  return '';
}

function getConfiguredMediaHosts() {
  return (process.env.BILINGUAL_MEDIA_HOSTS || '')
    .toLowerCase()
    .split(',')
    .map((h) => normalizeHost(h))
    .filter(Boolean);
}

function registerMediaHost(rawUrlOrHost) {
  const input = String(rawUrlOrHost || '').trim();
  if (!input) return;
  let host = '';
  try {
    host = /^https?:\/\//i.test(input) ? normalizeHost(new URL(input).hostname) : normalizeHost(input);
  } catch {
    return;
  }
  if (!host || /(^|\.)(localhost|internal|local)$/.test(host) || net.isIP(host)) return;
  if (learnedMediaHosts.size >= MAX_LEARNED_MEDIA_HOSTS) {
    const oldest = learnedMediaHosts.keys().next().value;
    if (oldest) learnedMediaHosts.delete(oldest);
  }
  learnedMediaHosts.set(host, Date.now() + LEARNED_MEDIA_HOST_TTL_MS);
}

function isMediaHostAllowed(hostname) {
  const host = normalizeHost(hostname);
  if (!host) return false;
  const envHosts = getConfiguredMediaHosts();
  if (envHosts.length > 0) {
    return envHosts.some((allowed) => host === allowed || host.endsWith('.' + allowed));
  }
  const exp = learnedMediaHosts.get(host);
  if (exp && exp > Date.now()) return true;
  if (exp) learnedMediaHosts.delete(host);
  return false;
}

function computeProxySignature({ url, ref = '', apid = 0, exp }) {
  const payload = `${String(url || '')}|${String(ref || '')}|${Number(apid) || 0}|${Number(exp) || 0}`;
  return crypto.createHmac('sha256', getProxySigningSecret()).update(payload).digest('base64url');
}

function signProxyParams({ url, ref = '', apid = 0, ttlMs = LEARNED_MEDIA_HOST_TTL_MS }) {
  const exp = Date.now() + ttlMs;
  const sig = computeProxySignature({ url, ref, apid, exp });
  return { exp, sig };
}

function verifyProxyParams({ url, ref = '', apid = 0, exp, sig }) {
  const cleanExp = Number(exp) || 0;
  const cleanSig = String(sig || '').trim();
  if (!cleanSig || cleanExp <= Date.now()) return false;
  const expected = computeProxySignature({ url, ref, apid, exp: cleanExp });
  const a = Buffer.from(cleanSig);
  const b = Buffer.from(expected);
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

function computeSavedSourceSignature({ url, ref = '', apid = 0 }) {
  const payload = `saved-source-v1|${String(url || '').trim()}|${String(ref || '').trim()}|${Number(apid) || 0}`;
  return crypto.createHmac('sha256', getProxySigningSecret()).update(payload).digest('base64url');
}

function signSavedSource({ url, ref = '', apid = 0 }) {
  const cleanUrl = String(url || '').trim();
  if (!cleanUrl) return '';
  return computeSavedSourceSignature({ url: cleanUrl, ref, apid });
}

function verifySavedSource({ url, ref = '', apid = 0, sig }) {
  const cleanUrl = String(url || '').trim();
  const cleanSig = String(sig || '').trim();
  if (!cleanUrl || !cleanSig) return false;
  const expected = computeSavedSourceSignature({ url: cleanUrl, ref, apid });
  const a = Buffer.from(cleanSig);
  const b = Buffer.from(expected);
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

function computeSessionSignature(sessionId) {
  const payload = `session-proxy-v1|${String(sessionId || '').trim()}`;
  return crypto.createHmac('sha256', getProxySigningSecret()).update(payload).digest('base64url');
}

function signSessionId(sessionId) {
  const cleanId = String(sessionId || '').trim();
  if (!cleanId) return '';
  return computeSessionSignature(cleanId);
}

function verifySessionId(sessionId, sig) {
  const cleanId = String(sessionId || '').trim();
  const cleanSig = String(sig || '').trim();
  if (!cleanId || !cleanSig) return false;
  const expected = computeSessionSignature(cleanId);
  const a = Buffer.from(cleanSig);
  const b = Buffer.from(expected);
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

function isPrivateOrReservedIp(address) {
  if (!net.isIP(address)) return true;
  const ip = ipaddr.process(address);
  return ip.range() !== 'unicast' ||
    (ip.kind() === 'ipv6' && !ip.match(ipaddr.parse('2000::'), 3));
}

async function resolvePublicTarget(rawUrl, allowedHosts) {
  const url = new URL(rawUrl);
  const host = normalizeHost(url.hostname);
  if (!['http:', 'https:'].includes(url.protocol) || url.username || url.password ||
      /(^|\.)(localhost|internal|local)$/.test(host) ||
      (allowedHosts?.length && !allowedHosts.some(h => host === h || host.endsWith('.' + h)))) {
    throw new Error('Unsupported upstream URL');
  }

  const family = net.isIP(host);
  if (family) {
    const records = [{ address: host, family }];
    if (records.some(r => isPrivateOrReservedIp(r.address))) {
      throw new Error('Upstream must resolve to public addresses');
    }
    return { url, records };
  }

  const cached = publicDnsCache.get(host);
  if (cached && cached.expiresAt > Date.now()) {
    return { url, records: cached.records };
  }
  if (cached) {
    publicDnsCache.delete(host);
  }

  const records = await dns.lookup(host, { all: true });
  if (!records.length || records.some(r => isPrivateOrReservedIp(r.address))) {
    throw new Error('Upstream must resolve to public addresses');
  }
  if (publicDnsCache.size >= MAX_DNS_CACHE_ENTRIES) {
    const oldest = publicDnsCache.keys().next().value;
    if (oldest) publicDnsCache.delete(oldest);
  }
  publicDnsCache.set(host, { records, expiresAt: Date.now() + DNS_CACHE_TTL_MS });
  return { url, records };
}

async function assertPublicHttpUrl(rawUrl) {
  return (await resolvePublicTarget(rawUrl)).url;
}

// Pin the connection to the addresses checked for this hop, including after a CDN redirect.
async function requestPublicUrl(rawUrl, config = {}, restrictMediaHosts = false) {
  const allowedHosts = restrictMediaHosts ? getConfiguredMediaHosts() : [];
  let target = rawUrl;
  let method = (config.method || 'GET').toUpperCase();
  let data = config.data;
  let headers = { ...config.headers };
  const deadline = Date.now() + (config.timeout || 8500);
  for (let hop = 0; hop <= 4; hop++) {
    if (config.signal?.aborted) {
      throw Object.assign(new Error('Upstream request aborted'), { code: 'ERR_CANCELED' });
    }
    const { url, records } = await resolvePublicTarget(target, allowedHosts);
    const timeout = deadline - Date.now();
    if (timeout <= 0) throw new Error('Upstream timed out');
    const response = await axios.request({
      maxContentLength: 8 * 1024 * 1024,
      httpAgent: config.httpAgent ?? sharedHttpAgent,
      httpsAgent: config.httpsAgent ?? sharedHttpsAgent,
      ...config, method, data, headers, url: url.href, timeout,
      maxRedirects: 0, proxy: false,
      lookup: (_host, options, callback) => {
        const matching = records.filter(r => !options.family || r.family === options.family);
        if (!matching.length) return callback(new Error('No public address for requested family'));
        if (options.all) return callback(null, matching);
        callback(null, matching[0].address, matching[0].family);
      },
      validateStatus: () => true,
    });
    if (![301, 302, 303, 307, 308].includes(response.status) || !response.headers.location) {
      if (!(config.validateStatus || (status => status >= 200 && status < 300))(response.status)) {
        if (response.data && typeof response.data.on === 'function') response.data.on('error', () => {});
        response.data?.destroy?.();
        throw Object.assign(new Error('Upstream HTTP ' + response.status), { status: response.status });
      }
      return response;
    }
    if (response.data && typeof response.data.on === 'function') response.data.on('error', () => {});
    response.data?.destroy?.();
    const next = new URL(response.headers.location, url);
    if (response.status === 303 || ([301, 302].includes(response.status) && method === 'POST')) {
      method = 'GET';
      data = undefined;
    }
    if (next.origin !== url.origin) {
      if (data != null) throw new Error('Cross-origin body redirect rejected');
      headers = Object.fromEntries(Object.entries(headers).filter(([key]) =>
        ['user-agent', 'accept', 'range', 'referer', 'origin'].includes(key.toLowerCase())));
    }
    target = next.href;
  }
  throw new Error('Too many upstream redirects');
}

module.exports = {
  createSafeKeepAliveAgent,
  assertPublicHttpUrl,
  isPrivateOrReservedIp,
  requestPublicUrl,
  getBilingualHlsProxyOrigin,
  registerMediaHost,
  isMediaHostAllowed,
  signProxyParams,
  verifyProxyParams,
  signSavedSource,
  verifySavedSource,
  signSessionId,
  verifySessionId,
  clearDnsCache,
};
