function pickEpisodeEntry(items, targetEpisode, isTv, targetSeason) {
  if (!Array.isArray(items) || !items.length) return null;
  if (!isTv) {
    return items.find((e) => /full|fullhd|hd/i.test(`${e.name || ''} ${e.slug || ''}`)) || items[0];
  }
  const requested = Number(targetEpisode);
  return items.find(entry => {
    if (!entry || !Number.isInteger(requested) || requested < 1) return false;
    const idParts = String(entry.id || '').match(/:(\d+):(\d+)$/);
    const labels = [entry.name, entry.slug, entry.title];
    const tagMatch = labels
      .map(label => String(label || '').trim().match(/\bS(\d+)[ ._-]*E(\d+)\b/i))
      .find(Boolean);
    const season = entry.season ?? idParts?.[1] ?? tagMatch?.[1];
    if (season != null && Number(season) !== Number(targetSeason)) return false;
    const episode = entry.episode ?? entry.number ?? idParts?.[2] ?? tagMatch?.[2];
    if (episode != null) return Number(episode) === requested;
    return labels.some(label => {
      const value = String(label || '').trim();
      const match = value.match(/^(?:(?:tập|tap|episode|ep)[ ._-]*)?(\d+)(?:$|[ -]+[^\d].*)$/i);
      return match && Number(match[1]) === requested;
    });
  }) || null;
}

module.exports = pickEpisodeEntry;
