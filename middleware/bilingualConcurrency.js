// Both public route aliases share the same budgets. Keep the reservation until
// upstream work settles even if the browser disconnects during a resolve.
function limitConcurrent(max) {
  let active = 0;
  return handler => async (req, res, next) => {
    if (active >= max) {
      return res.set('Retry-After', '2').status(429).json({ error: 'UPSTREAM_BUSY' });
    }
    active++;
    try {
      await handler(req, res, next);
    } catch (error) {
      next(error);
    } finally {
      active--;
    }
  };
}

exports.limitResolve = limitConcurrent(16);
exports.limitMedia = limitConcurrent(64);
