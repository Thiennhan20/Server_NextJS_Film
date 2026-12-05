const express = require('express');
const { limitMedia, limitResolve } = require('../middleware/bilingualConcurrency');
const router = express.Router();
const bilingualController = require('../controllers/bilingualController');

router.get('/resolve', limitResolve(bilingualController.resolveBilingual));
router.post('/quick-check', limitResolve(bilingualController.quickCheckBilingual));
router.options('/hls-proxy', (_req, res) => {
  if (typeof res.removeHeader === 'function') {
    res.removeHeader('Access-Control-Allow-Credentials');
  }
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'GET, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Range');
  res.setHeader('Access-Control-Expose-Headers', 'Content-Range, Accept-Ranges, Content-Length');
  return res.status(204).end();
});
router.get('/hls-proxy', limitMedia(bilingualController.proxyHls));

module.exports = router;

