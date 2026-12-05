const bilingualProviderService = require('../services/bilingualProviderService');
const { handleHlsProxyRequest } = require('../utils/hlsProxyHttp');

/**
 * GET /api/provider-resolver/tmdb-info?type=movie|tv&id=27205
 */
const getTmdbInfo = async (req, res) => {
  const type = req.query.type === 'tv' ? 'tv' : 'movie';
  const id = String(req.query.id || '').trim();

  if (!/^\d+$/.test(id)) {
    return res.status(400).json({ ok: false, error: 'TMDB ID phải là chữ số nguyên dương.' });
  }

  try {
    const result = await bilingualProviderService.resolveTmdbContext(type, id);
    return res.json({ ok: true, ...result });
  } catch (error) {
    const status = Number(error?.status) || 500;
    return res.status(status).json({
      ok: false,
      error: error?.error || error?.message || 'Không lấy được dữ liệu TMDB.',
      details: error?.details || null,
    });
  }
};

/**
 * POST /api/provider-resolver/resolve
 */
const resolveProvider = async (req, res) => {
  const {
    provider,
    type = 'movie',
    tmdbId,
    imdbId = '',
    title = '',
    originalTitle = '',
    viTitle = '',
    year = '',
    director = '',
    season = 1,
    episode = 1,
    customApiUrl = '',
    customSiteUrl = '',
  } = req.body || {};

  if (!provider) {
    return res.status(400).json({ ok: false, error: 'Thiếu tham số provider.' });
  }

  const mediaType = type === 'tv' ? 'tv' : 'movie';
  const serverOrigin = `${req.protocol || 'http'}://${req.get('host') || 'localhost:3001'}`;

  try {
    const result = await bilingualProviderService.resolveSingleProvider({
      provider: String(provider),
      type: mediaType,
      tmdbId: String(tmdbId || '').trim(),
      imdbId: String(imdbId || '').trim(),
      title: String(title || '').trim(),
      originalTitle: String(originalTitle || '').trim(),
      viTitle: String(viTitle || '').trim(),
      year: year ? Number(year) : 0,
      director: String(director || '').trim(),
      season: Math.max(1, Number(season) || 1),
      episode: Math.max(1, Number(episode) || 1),
      customApiUrl: String(customApiUrl || '').trim(),
      customSiteUrl: String(customSiteUrl || '').trim(),
      serverOrigin,
    });
    return res.json(result);
  } catch (error) {
    return res.status(500).json({
      ok: false,
      provider: String(provider),
      error: error?.message || 'Lỗi nội bộ khi resolve provider.',
      logs: error?.logs || [],
    });
  }
};

/**
 * GET /api/provider-resolver/hls-proxy?url=...&ref=...
 */
const proxyHls = (req, res) =>
  handleHlsProxyRequest(req, res, { errorLabel: 'HLS resolver proxy error' });

module.exports = {
  getTmdbInfo,
  resolveProvider,
  proxyHls,
};

