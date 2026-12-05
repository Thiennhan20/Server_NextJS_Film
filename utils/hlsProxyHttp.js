const bilingualProviderService = require('../services/bilingualProviderService');

function destroyUpstreamStream(stream, targetRes = null) {
  if (!stream) return;
  if (stream.__pendingErrorHandler) {
    stream.removeListener('error', stream.__pendingErrorHandler);
    stream.__pendingErrorHandler = null;
  }
  stream.__pendingProxyError = null;
  if (targetRes && typeof stream.unpipe === 'function') {
    stream.unpipe(targetRes);
  }
  if (typeof stream.on === 'function') stream.on('error', () => {});
  if (typeof stream.destroy === 'function') stream.destroy();
}

function applyPublicHlsCorsHeaders(res) {
  if (typeof res.removeHeader === 'function') {
    res.removeHeader('Access-Control-Allow-Credentials');
  }
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'GET, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Range');
  res.setHeader('Access-Control-Expose-Headers', 'Content-Range, Accept-Ranges, Content-Length');
}

/**
 * Execute a proxy fetcher and stream/send its normalized asset payload with shared CORS and abort cleanup.
 */
async function handleProxiedAsset(req, res, fetcher, { errorLabel = 'HLS proxy error' } = {}) {
  const serverOrigin = `${req.protocol || 'http'}://${req.get('host') || 'localhost:3001'}`;
  const rangeHeader = String(req.headers?.range || '').trim();
  const abortController = new AbortController();
  let clientClosed = false;
  const onResClose = () => {
    if (!res.writableEnded) {
      clientClosed = true;
      abortController.abort();
    }
  };
  if (typeof res.on === 'function') {
    res.on('close', onResClose);
  }

  try {
    const proxied = await fetcher({
      serverOrigin,
      rangeHeader,
      signal: abortController.signal,
    });

    if (clientClosed || res.writableEnded) {
      destroyUpstreamStream(proxied.stream);
      return;
    }

    res.setHeader('Content-Type', proxied.contentType);
    applyPublicHlsCorsHeaders(res);
    res.setHeader('Cache-Control', proxied.isCacheableSegment ? 'private, max-age=3600' : 'no-store');
    for (const [headerName, headerValue] of Object.entries(proxied.headers || {})) {
      res.setHeader(headerName, headerValue);
    }

    if (proxied.stream && typeof res.write === 'function') {
      const stream = proxied.stream;
      if (stream.__pendingErrorHandler) {
        stream.removeListener('error', stream.__pendingErrorHandler);
        stream.__pendingErrorHandler = null;
      }
      if (stream.__pendingProxyError) {
        const pendingErr = stream.__pendingProxyError;
        destroyUpstreamStream(stream);
        if (!res.headersSent && !res.writableEnded) {
          applyPublicHlsCorsHeaders(res);
          res.setHeader('Cache-Control', 'no-store');
          const pendingStatus = Number(pendingErr.status) || 502;
          return res.status(pendingStatus).send(`${errorLabel}: ${pendingErr.message || 'Upstream stream error'}`);
        }
        res.end?.();
        return;
      }

      if (typeof res.status === 'function') {
        res.status(proxied.status);
      } else {
        res.statusCode = proxied.status;
      }

      await new Promise((resolve) => {
        let settled = false;
        const finish = () => {
          if (settled) return;
          settled = true;
          stream.removeListener('error', onStreamError);
          if (typeof res.removeListener === 'function') {
            res.removeListener('finish', onResFinish);
            res.removeListener('close', onResAbort);
          }
          resolve();
        };

        const onStreamError = () => {
          destroyUpstreamStream(stream, res);
          if (!res.writableEnded) res.end?.();
          finish();
        };

        const onResFinish = () => {
          finish();
        };

        const onResAbort = () => {
          if (!res.writableEnded) {
            destroyUpstreamStream(stream, res);
          }
          finish();
        };

        stream.once('error', onStreamError);
        if (typeof res.once === 'function') {
          res.once('finish', onResFinish);
          res.once('close', onResAbort);
        }

        if (proxied.headChunk && proxied.headChunk.length > 0 && !res.writableEnded) {
          res.write(proxied.headChunk);
        }
        stream.pipe(res);
      });
      return;
    }

    return res.status(proxied.status).send(proxied.body);
  } catch (error) {
    if (clientClosed || abortController.signal.aborted || res.headersSent || res.writableEnded) {
      return;
    }
    applyPublicHlsCorsHeaders(res);
    res.setHeader('Cache-Control', 'no-store');
    const status = Number(error?.status) || 502;
    return res.status(status).send(`${errorLabel}: ${error?.message || 'Unknown error'}`);
  } finally {
    if (typeof res.off === 'function') {
      res.off('close', onResClose);
    } else if (typeof res.removeListener === 'function') {
      res.removeListener('close', onResClose);
    }
  }
}

/**
 * Shared HTTP handler for proxying HLS playlists, byte-range segments, and subtitles.
 */
async function handleHlsProxyRequest(req, res, { errorLabel = 'HLS proxy error' } = {}) {
  const targetUrl = String(req.query.url || '').trim();
  const customRef = String(req.query.ref || '').trim();
  const fixAudioPid = Number(req.query.apid) || 0;
  const exp = Number(req.query.exp) || 0;
  const sig = String(req.query.sig || '').trim();
  if (!targetUrl) {
    return res.status(400).send('Missing url parameter');
  }

  return handleProxiedAsset(
    req,
    res,
    ({ serverOrigin, rangeHeader, signal }) =>
      bilingualProviderService.proxyHlsAsset({
        targetUrl,
        customRef,
        fixAudioPid,
        serverOrigin,
        exp,
        sig,
        rangeHeader,
        signal,
      }),
    { errorLabel }
  );
}

module.exports = {
  handleHlsProxyRequest,
  handleProxiedAsset,
  applyPublicHlsCorsHeaders,
};

