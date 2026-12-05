// Simple in-memory cache with TTL (30s) scoped per userId and limit
const cacheStore = new Map(); // key: userId, value: Map<limit, { data, exp }>
const TTL_MS = 30 * 1000;

function setCache(userId, limit, data) {
    const uid = String(userId);
    let byLimit = cacheStore.get(uid);
    if (!byLimit) {
        byLimit = new Map();
        cacheStore.set(uid, byLimit);
    }
    byLimit.set(Number(limit) || 20, { data, exp: Date.now() + TTL_MS });
}

function getCache(userId, limit) {
    const uid = String(userId);
    const byLimit = cacheStore.get(uid);
    if (!byLimit) return null;
    const limitKey = Number(limit) || 20;
    const entry = byLimit.get(limitKey);
    if (!entry) return null;
    if (Date.now() > entry.exp) {
        byLimit.delete(limitKey);
        if (byLimit.size === 0) cacheStore.delete(uid);
        return null;
    }
    return entry.data;
}

function invalidateCache(userId) {
    cacheStore.delete(String(userId));
}

// Very light rate limiter per user (60 req/min)
const rateBuckets = new Map(); // key: userId|ip, value: { count, resetAt }
const LIMIT_PER_MIN = 60;

function rateLimit(key) {
    const now = Date.now();
    const bucket = rateBuckets.get(key) || { count: 0, resetAt: now + 60 * 1000 };
    if (now > bucket.resetAt) {
        bucket.count = 0;
        bucket.resetAt = now + 60 * 1000;
    }
    bucket.count += 1;
    rateBuckets.set(key, bucket);
    return bucket.count <= LIMIT_PER_MIN;
}

function projectClean(query) {
    return query.select('-__v -createdAt -updatedAt');
}

function validateUpsert(body) {
    const errors = [];
    if (!body || typeof body !== 'object') errors.push('INVALID_BODY');
    if (!body.contentId) errors.push('CONTENT_ID_REQUIRED');
    if (!body.server) errors.push('SERVER_REQUIRED');
    if (!body.audio) errors.push('AUDIO_REQUIRED');
    if (typeof body.currentTime !== 'number') errors.push('CURRENT_TIME_NUMBER');
    if (body.isTVShow && (typeof body.season !== 'number' || typeof body.episode !== 'number')) {
        errors.push('SEASON_EPISODE_REQUIRED');
    }
    return errors;
}

function sanitizeSubSnapshot(sub) {
    if (!sub || typeof sub !== 'object') return null;
    const url = typeof sub.url === 'string' ? sub.url.trim().slice(0, 2000) : '';
    if (!url || !/^https?:\/\//i.test(url)) return null;
    const sourceSig = typeof sub.sourceSig === 'string' ? sub.sourceSig.trim().slice(0, 128) : '';
    return {
        id: typeof sub.id === 'string' ? sub.id.trim().slice(0, 64) : '',
        label: typeof sub.label === 'string' ? sub.label.trim().slice(0, 64) : '',
        url,
        referer: typeof sub.referer === 'string' ? sub.referer.trim().slice(0, 500) : '',
        autoOffsetSec: typeof sub.autoOffsetSec === 'number' && Number.isFinite(sub.autoOffsetSec)
            ? Math.round(sub.autoOffsetSec * 10) / 10
            : 0,
        ...(sourceSig ? { sourceSig } : {}),
    };
}

function sanitizeBilingualMeta(meta) {
    if (!meta || typeof meta !== 'object') return null;
    const rawUrl = typeof meta.rawUrl === 'string' ? meta.rawUrl.trim().slice(0, 2000) : '';
    if (!rawUrl || !/^https?:\/\//i.test(rawUrl)) return null;
    const sourceSig = typeof meta.sourceSig === 'string' ? meta.sourceSig.trim().slice(0, 128) : '';
    return {
        rawUrl,
        referer: typeof meta.referer === 'string' ? meta.referer.trim().slice(0, 500) : '',
        needsProxy: Boolean(meta.needsProxy),
        apid: typeof meta.apid === 'number' && Number.isFinite(meta.apid) && meta.apid > 0 ? Math.floor(meta.apid) : 0,
        ...(sourceSig ? { sourceSig } : {}),
        quality: typeof meta.quality === 'string' ? meta.quality.trim().slice(0, 32) : 'HD',
        provider: typeof meta.provider === 'string' ? meta.provider.trim().slice(0, 64) : '',
        originGroup: typeof meta.originGroup === 'string' ? meta.originGroup.trim().slice(0, 64) : '',
        originalLanguage: typeof meta.originalLanguage === 'string' ? meta.originalLanguage.trim().slice(0, 16) : '',
        expiresAt: typeof meta.expiresAt === 'number' && Number.isFinite(meta.expiresAt) && meta.expiresAt > 0
            ? Math.floor(meta.expiresAt)
            : 0,
        viSub: sanitizeSubSnapshot(meta.viSub),
        enSub: sanitizeSubSnapshot(meta.enSub),
    };
}

module.exports = {
    setCache,
    getCache,
    invalidateCache,
    rateLimit,
    projectClean,
    validateUpsert,
    sanitizeBilingualMeta
};
