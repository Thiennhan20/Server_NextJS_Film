const express = require('express');
const { limitMedia, limitResolve } = require('../middleware/bilingualConcurrency');
const router = express.Router();
const providerResolverController = require('../controllers/providerResolverController');

// Fetch normalized TMDB context (EN/VI titles, year, director, imdb_id)
router.get('/tmdb-info', limitResolve(providerResolverController.getTmdbInfo));

// Resolve a single movie/TV provider using TMDB context and capture step-by-step trace logs
router.post('/resolve', limitResolve(providerResolverController.resolveProvider));

// Safe HLS manifest/segment proxy for provider playback resolution (handles non-CORS segments like streamvsmov .png)
router.get('/hls-proxy', limitMedia(providerResolverController.proxyHls));

module.exports = router;

