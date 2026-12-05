const express = require('express');
const { limitMedia, limitResolve } = require('../middleware/bilingualConcurrency');
const router = express.Router();
const bilingualController = require('../controllers/bilingualController');
const { applyPublicHlsCorsHeaders } = require('../utils/hlsProxyHttp');

const handleCorsPreflight = (_req, res) => {
  applyPublicHlsCorsHeaders(res);
  return res.status(204).end();
};

router.get('/resolve', limitResolve(bilingualController.resolveBilingual));
router.post('/quick-check', limitResolve(bilingualController.quickCheckBilingual));
router.options('/hls-proxy', handleCorsPreflight);
router.get('/hls-proxy', limitMedia(bilingualController.proxyHls));
router.options('/session/*', handleCorsPreflight);
router.get('/session/:sessionId/playlist.m3u8', limitMedia(bilingualController.proxySessionPlaylist));
router.get('/session/:sessionId/v/:variantIdx/playlist.m3u8', limitMedia(bilingualController.proxySessionVariantPlaylist));
router.get('/session/:sessionId/v/:variantIdx/:kind/:assetIdx', limitMedia(bilingualController.proxySessionAsset));

module.exports = router;

