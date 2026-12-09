const bilingualService = require('../services/bilingualService');
const bilingualSessionProxyService = require('../services/bilingualSessionProxyService');
const { handleHlsProxyRequest, handleProxiedAsset } = require('../utils/hlsProxyHttp');

/**
 * GET /api/bilingual/resolve?type=movie|tv&tmdbId=27205&season=1&episode=1
 */
const resolveBilingual = async (req, res) => {
  const type = req.query.type === 'tv' ? 'tv' : 'movie';
  const tmdbId = String(req.query.tmdbId || '').trim();
  const season = Math.max(1, Number(req.query.season) || 1);
  const episode = Math.max(1, Number(req.query.episode) || 1);
  const forceRefresh = req.query.refresh === '1' || req.query.refresh === 'true';

  if (!/^\d+$/.test(tmdbId)) {
    return res.status(400).json({ ok: false, error: 'INVALID_TMDB_ID' });
  }

  const serverOrigin = `${req.protocol || 'http'}://${req.get('host') || 'localhost:3001'}`;

  try {
    if (req.query.availability === '1') {
      return res.json(await bilingualService.getBilingualAvailability({
        type, tmdbId, season: type === 'tv' ? season : 1, episode: type === 'tv' ? episode : 1, serverOrigin,
      }));
    }
    const result = await bilingualService.resolveBilingualSources({
      type,
      tmdbId,
      season,
      episode,
      serverOrigin,
      forceRefresh,
    });
    return res.json(result);
  } catch (error) {
    const status = Number(error?.status) || 500;
    return res.status(status).json({
      ok: false,
      error: error?.error || error?.message || 'BILINGUAL_RESOLVE_FAILED',
    });
  }
};

/**
 * GET /api/bilingual/hls-proxy?url=...&ref=...
 */
const proxyHls = (req, res) =>
  handleHlsProxyRequest(req, res, { errorLabel: 'HLS proxy error' });

/**
 * POST /api/bilingual/quick-check
 * Fast-path verification of a previously saved bilingual link/subtitles, with targeted single-provider refresh.
 */
const quickCheckBilingual = async (req, res) => {
  const body = req.body && typeof req.body === 'object' ? req.body : {};
  const type = body.type === 'tv' ? 'tv' : 'movie';
  const tmdbId = String(body.tmdbId || '').trim();
  const season = Math.max(1, Number(body.season) || 1);
  const episode = Math.max(1, Number(body.episode) || 1);
  const savedMeta = body.savedMeta && typeof body.savedMeta === 'object' ? body.savedMeta : null;
  const forceRefresh = body.forceRefresh === true || body.forceRefresh === '1' || body.forceRefresh === 'true';
  const savedTime = Math.max(0, Number(body.savedTime) || 0);

  if (!/^\d+$/.test(tmdbId)) {
    return res.status(400).json({ ok: false, error: 'INVALID_TMDB_ID' });
  }

  const serverOrigin = `${req.protocol || 'http'}://${req.get('host') || 'localhost:3001'}`;

  try {
    const result = await bilingualService.quickCheckBilingualSource({
      type,
      tmdbId,
      season,
      episode,
      savedMeta,
      serverOrigin,
      forceRefresh,
      savedTime,
    });
    return res.json(result);
  } catch (error) {
    const status = Number(error?.status) || 500;
    return res.status(status).json({
      ok: false,
      error: error?.error || error?.message || 'BILINGUAL_QUICK_CHECK_FAILED',
    });
  }
};

const proxySessionPlaylist = (req, res) =>
  handleProxiedAsset(
    req,
    res,
    ({ signal }) =>
      bilingualSessionProxyService.getMasterOrRootPlaylist(
        req.params.sessionId,
        req.query.sig,
        { signal }
      ),
    { errorLabel: 'Session playlist proxy error' }
  );

const proxySessionVariantPlaylist = (req, res) =>
  handleProxiedAsset(
    req,
    res,
    ({ signal }) =>
      bilingualSessionProxyService.getVariantPlaylist(
        req.params.sessionId,
        req.query.sig,
        req.params.variantIdx,
        { signal }
      ),
    { errorLabel: 'Session variant proxy error' }
  );

const proxySessionAsset = (req, res) =>
  handleProxiedAsset(
    req,
    res,
    ({ rangeHeader, signal }) =>
      bilingualSessionProxyService.getIndexedAsset(
        req.params.sessionId,
        req.query.sig,
        req.params.variantIdx,
        req.params.kind,
        req.params.assetIdx,
        { rangeHeader, signal }
      ),
    { errorLabel: 'Session asset proxy error' }
  );

module.exports = {
  resolveBilingual,
  quickCheckBilingual,
  proxyHls,
  proxySessionPlaylist,
  proxySessionVariantPlaylist,
  proxySessionAsset,
};

