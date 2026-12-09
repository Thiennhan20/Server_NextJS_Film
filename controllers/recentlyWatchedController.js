const WatchProgress = require('../models/WatchProgress');
const { setCache, getCache, invalidateCache, rateLimit, projectClean, validateUpsert, sanitizeBilingualMeta } = require('../services/recentlyWatchedService');

// Normalize server/audio to prevent duplicates from case/whitespace differences
function normalizeField(val) {
    if (!val || typeof val !== 'string') return val;
    return val.toLowerCase().replace(/\s/g, '');
}

// Get list for current user (most recent first, limited)
const getList = async (req, res) => {
    try {
        // rate limiting per user
        if (!rateLimit(`GET:${req.user}`)) {
            return res.status(429).json({ code: 'RATE_LIMITED', message: 'Too many requests' });
        }

        const { contentId, isTVShow, season, episode, audio } = req.query;
        if (contentId) {
            // Return single item for specific audio if provided, or most recent audio
            const filter = {
                userId: req.user,
                contentId,
                isTVShow: isTVShow === 'true',
                season: season ? Number(season) : null,
                episode: episode ? Number(episode) : null,
            };
            if (audio) {
                filter.audio = normalizeField(audio);
            }
            const item = await projectClean(WatchProgress.findOne(filter).sort({ lastWatched: -1 })).lean();
            return res.json({ item });
        }

        const page = Math.max(parseInt(req.query.page || '1', 10) || 1, 1);
        const limit = Math.max(parseInt(req.query.limit || '20', 10) || 20, 1);
        const skip = (page - 1) * limit;

        // Only use cache for page 1 (hot path from home page)
        if (page === 1) {
            const cached = getCache(req.user, limit);
            if (cached) {
                return res.json(cached);
            }
        }

        // Fetch limit + 1 to determine hasMore without extra count query (omit bilingualMeta snapshot on list views)
        const items = await projectClean(WatchProgress.find({ userId: req.user }))
            .select('-bilingualMeta')
            .sort({ lastWatched: -1 })
            .skip(skip)
            .limit(limit + 1)
            .lean();

        const hasMore = items.length > limit;
        const result = hasMore ? items.slice(0, limit) : items;

        // Only cache page 1 with the exact computed hasMore for this limit
        if (page === 1) {
            setCache(req.user, limit, { items: result, hasMore });
        }

        res.json({ items: result, hasMore });
    } catch (e) {
        console.error('recently-watched GET error:', e);
        res.status(500).json({ code: 'GET_FAILED', message: 'Failed to fetch recently watched' });
    }
};

// Upsert progress
const upsertProgress = async (req, res) => {
    try {
        // rate limiting per user
        if (!rateLimit(`POST:${req.user}`)) {
            return res.status(429).json({ code: 'RATE_LIMITED', message: 'Too many requests' });
        }

        const {
            contentId,
            isTVShow = false,
            season = null,
            episode = null,
            server,
            audio,
            currentTime,
            duration,
            title = '',
            poster = '',
            watchUrl = '',
            subMode = null,
            subStackOrder = null,
            subViOffset, subEnOffset,
            subOffset = 0,
            subViTrack = 0,
            subEnTrack = 0,
            bilingualMeta = null
        } = req.body || {};

        const errors = validateUpsert(req.body);
        if (errors.length) return res.status(400).json({ code: 'VALIDATION_ERROR', errors });

        // Normalize server/audio at backend (single source of truth)
        const normServer = normalizeField(server);
        const normAudio = normalizeField(audio);

        // Filter by content identity AND audio track
        const filter = { userId: req.user, contentId, isTVShow, season, episode, audio: normAudio };

        const update = {
            $set: {
                currentTime,
                duration: duration || 0,
                server: normServer,
                audio: normAudio,
                title,
                poster,
                watchUrl,
                lastWatched: new Date(),
            },
        };

        const VALID_SUB_MODES = new Set(['both', 'vi', 'en', 'off']);
        const VALID_STACK_ORDERS = new Set(['en-top', 'vi-top']);
        const clampRange = (val, min, max) => Math.max(min, Math.min(max, val));

        if (typeof subMode === 'string' && VALID_SUB_MODES.has(subMode)) {
            update.$set.subMode = subMode;
        }
        if (typeof subStackOrder === 'string' && VALID_STACK_ORDERS.has(subStackOrder)) {
            update.$set.subStackOrder = subStackOrder;
        }
        if (Number.isFinite(subViOffset)) update.$set.subViOffset = clampRange(subViOffset, -300, 300);
        if (Number.isFinite(subEnOffset)) update.$set.subEnOffset = clampRange(subEnOffset, -300, 300);
        if (typeof subOffset === 'number' && Number.isFinite(subOffset)) update.$set.subOffset = clampRange(subOffset, -300, 300);
        if (typeof subViTrack === 'number' && Number.isFinite(subViTrack)) update.$set.subViTrack = clampRange(Math.trunc(subViTrack), 0, 50);
        if (typeof subEnTrack === 'number' && Number.isFinite(subEnTrack)) update.$set.subEnTrack = clampRange(Math.trunc(subEnTrack), 0, 50);
        if (normAudio === 'bilingual' && bilingualMeta) {
            const cleanBilingualMeta = sanitizeBilingualMeta(bilingualMeta);
            if (cleanBilingualMeta) {
                update.$set.bilingualMeta = cleanBilingualMeta;
            }
        }

        const opts = { upsert: true, returnDocument: 'after', setDefaultsOnInsert: true };
        const doc = await projectClean(WatchProgress.findOneAndUpdate(filter, update, opts)).lean();
        invalidateCache(req.user);
        res.json({ item: doc });
    } catch (e) {
        console.error('recently-watched POST error:', e);
        res.status(500).json({ code: 'UPSERT_FAILED', message: 'Failed to save progress' });
    }
};

// Delete an item
const deleteItem = async (req, res) => {
    try {
        const { contentId, isTVShow = false, season = null, episode = null, audio = null } = req.body || {};
        if (!contentId) {
            return res.status(400).json({ code: 'VALIDATION_ERROR', errors: ['CONTENT_ID_REQUIRED'] });
        }
        const filter = { userId: req.user, contentId, isTVShow, season, episode };
        if (audio) filter.audio = normalizeField(audio);
        await WatchProgress.deleteOne(filter);
        invalidateCache(req.user);
        res.json({ ok: true });
    } catch (e) {
        console.error('recently-watched DELETE error:', e);
        res.status(500).json({ code: 'DELETE_FAILED', message: 'Failed to remove item' });
    }
};

// Batch delete (bulkWrite) for better performance
const batchDelete = async (req, res) => {
    try {
        if (!rateLimit(`BDEL:${req.user}`)) {
            return res.status(429).json({ code: 'RATE_LIMITED', message: 'Too many requests' });
        }
        const { items } = req.body || {};
        if (!Array.isArray(items) || items.length === 0) {
            return res.status(400).json({ code: 'VALIDATION_ERROR', errors: ['ITEMS_REQUIRED'] });
        }
        const ops = items.map((it) => {
            const filter = {
                userId: req.user,
                contentId: it.contentId,
                isTVShow: !!it.isTVShow,
                season: it.isTVShow ? (it.season ?? null) : null,
                episode: it.isTVShow ? (it.episode ?? null) : null,
            };
            if (it.audio) filter.audio = normalizeField(it.audio);
            return { deleteOne: { filter } };
        });
        const result = await WatchProgress.bulkWrite(ops, { ordered: false });
        invalidateCache(req.user);
        res.json({ ok: true, deleted: result?.deletedCount || 0 });
    } catch (e) {
        console.error('recently-watched BATCH_DELETE error:', e);
        res.status(500).json({ code: 'BATCH_DELETE_FAILED', message: 'Failed to remove items' });
    }
};

module.exports = {
    getList,
    upsertProgress,
    deleteItem,
    batchDelete
};
