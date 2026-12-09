const redis = require('../config/redis');
const { requestPublicUrl, getBilingualHlsProxyOrigin, registerMediaHost, signSavedSource, verifySavedSource } = require('../utils/publicUrlGuard');
const { isSubdlZipUrl, fetchSubdlZipText, sanitizeSubtitleText, decodeSubtitleBufferToUtf8, isSubdlDlBlocked } = require('../utils/subZipExtractor');
const {
  resolveTmdbContext,
  buildProxyUrl,
  inspectPlaylistLines,
  pickSegmentIndicesForResume,
  parseHttpTotalLength,
  isCorruptImageOrNonMediaSegment,
  getPublicProbeOrigin,
  isCorsAllowedForOrigin,
  PROVIDER_HANDLERS,
  createTraceLogger,
  isSubdlApiBlocked,
} = require('./bilingualProviderService');

const SUB_SIGNATURE_CACHE_TTL_MS = 15 * 60 * 1000;
const subSignatureCache = new Map();
const BROWSER_UA =
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';

const POSITIVE_CACHE_TTL_MS = 20 * 60 * 1000; // 20 minutes for working streams
const NEGATIVE_CACHE_TTL_MS = 2 * 60 * 1000;  // 2 minutes when no bilingual streams exist
const PROVIDER_HINT_TTL_SEC = 14 * 24 * 60 * 60; // 14-day provider hint even after stream tokens expire
const TOKEN_EXPIRY_SAFETY_BUFFER_MS = 45 * 1000;
const MAX_CACHE_ENTRIES = 250;
const PROVIDER_TIMEOUT_MS = 11000;
const EARLY_SETTLE_STRICT_MS = 3200; // Settle early once CineJoy + backup + both subs are ready
const EARLY_SETTLE_FALLBACK_MS = 5200; // Settle at 5.2s if CineJoy already finished and >= 2 groups + subs ready
const SUBDL_STAGE2_TIMEOUT_MS = 6000; // Bounded timeout for on-demand Stage-2 SubDL fallback

const responseCache = new Map();
const inflightRequests = new Map();
const quickInflightRequests = new Map();

function hasRedisConfigured() {
  return Boolean(process.env.REDIS_URL || (process.env.UPSTASH_REDIS_REST_URL && process.env.UPSTASH_REDIS_REST_TOKEN));
}

const VOLATILE_QUERY_PARAMS = new Set([
  'expires',
  'expiry',
  'exp',
  'signature',
  'sig',
  'token',
  'nonce',
  'hdnts',
  'md5',
  't',
  'ts',
  'hash',
  'headers',
  'ref',
  'referer',
  'origin',
  'autoplay',
]);

const MIN_BILINGUAL_HEIGHT = 720;
const LOW_RES_URL_OR_LABEL_RX = /(?:^|[-_/=])(?:360p?|480p?|540p?|sd|microframe-sd)(?:[-_/.?&]|$)/i;
const DUBBED_OR_HARDSUB_AUDIO_RX = /thuy[eêế]t\s*minh|l[oồ]ng\s*ti[eế]ng|\bdubbed\b/i;
const HARDSUB_ORIGIN_RX = /(?:^|\.)(?:kkphim|phimapi|phim1280|nguonc|streamc|ophim|streamvsmov|vsmov)\./i;
const HARDSUB_LABEL_RX = /\b(?:kkphim|nguonc|streamc|vsmov)\b/i;

const LANGUAGE_PROFILES = {
  en: { codes: ['en', 'eng'], rx: /\b(?:english|eng|ti[eế]ng\s+anh)\b/i },
  ko: { codes: ['ko', 'kor'], rx: /\b(?:korean|hangul|korea|kor|ti[eế]ng\s+h[aà]n|hàn)\b/i },
  ja: { codes: ['ja', 'jp', 'jpn'], rx: /\b(?:japanese|nihongo|japan|jpn|jap|ti[eế]ng\s+nh[aậ]t|nhật)\b/i },
  zh: {
    codes: ['zh', 'cn', 'chi', 'zho', 'cmn', 'yue'],
    rx: /\b(?:chinese|mandarin|cantonese|putonghua|chi|zho|ti[eế]ng\s+trung)\b|(?:(?:\(|\/|\bti[eế]ng\s+)trung\b|\btrung(?=\s*(?:\/|\)|audio\b)))/i,
  },
  es: { codes: ['es', 'spa'], rx: /\b(?:spanish|espa[nñ]ol|castellano|latino|spa|t[aâ]y ban nha)\b/i },
  fr: { codes: ['fr', 'fra', 'fre'], rx: /\b(?:french|fran[cç]ais|fra|fre|ti[eế]ng ph[aá]p)\b/i },
  de: { codes: ['de', 'ger', 'deu'], rx: /\b(?:german|deutsch|ger|deu|ti[eế]ng [dđ][uứ]c)\b/i },
  it: { codes: ['it', 'ita'], rx: /\b(?:italian|italiano|ita|ti[eế]ng [yý])\b/i },
  pt: { codes: ['pt', 'por'], rx: /\b(?:portuguese|portugu[eê]s|por|b[oồ] [dđ][aà]o nha)\b/i },
  ru: { codes: ['ru', 'rus'], rx: /\b(?:russian|russk|rus|ti[eế]ng nga)\b/i },
  th: { codes: ['th', 'tha'], rx: /\b(?:thai|tha|ti[eế]ng th[aá]i)\b/i },
  hi: { codes: ['hi', 'hin'], rx: /\b(?:hindi|tamil|telugu|urdu|hin|[aấ]n [dđ][oộ])\b/i },
  vi: { codes: ['vi', 'vie'], rx: /\b(?:vietnamese|vie|ti[eế]ng vi[eệ]t)\b/i },
  id: { codes: ['id', 'ind'], rx: /\b(?:indonesian|bahasa|ind)\b/i },
  tr: { codes: ['tr', 'tur'], rx: /\b(?:turkish|tur|th[oổ] nh[iĩ] k[yỳ])\b/i },
  uk: { codes: ['uk', 'ukr'], rx: /\b(?:ukrainian|ukr)\b/i },
  ar: { codes: ['ar', 'ara'], rx: /\b(?:arabic|ara)\b/i },
  pl: { codes: ['pl', 'pol'], rx: /\b(?:polish|pol)\b/i },
  nl: { codes: ['nl', 'dut', 'nld'], rx: /\b(?:dutch|nederlands|nld)\b/i },
};

function normalizeOriginLangCode(langCode) {
  const c = String(langCode || 'en').toLowerCase().trim();
  return c === 'cn' ? 'zh' : c;
}

function stripSubtitleAudioDescriptors(text) {
  return String(text || '')
    .replace(/\bsubbed\s*\([^)]*\)/gi, ' ')
    .replace(/c[oó]\s+vietsub(?:\s*\([^)]*\))?/gi, ' ')
    .replace(/\b(?:vietsub|engsub)\b/gi, ' ');
}

function isCommentaryAudioTrack(track) {
  return /commentary|b[iì]nh lu[aậ]n|director|audio description/i.test(track?.name || '');
}

function doesAudioTrackMatchOrigin(track, originalLanguage) {
  const orig = normalizeOriginLangCode(originalLanguage);
  const origProfile = LANGUAGE_PROFILES[orig];
  const lang = String(track?.lang || '').toLowerCase().trim();
  const name = String(track?.name || '');
  if (origProfile) {
    return origProfile.codes.includes(lang) || origProfile.rx.test(name);
  }
  return lang === orig || lang.startsWith(`${orig}-`) || new RegExp(`\\b${orig}\\b`, 'i').test(name);
}

function doesAudioLabelMatchOrigin(text, originalLanguage) {
  const orig = normalizeOriginLangCode(originalLanguage);
  const spokenText = stripSubtitleAudioDescriptors(text);
  const origProfile = LANGUAGE_PROFILES[orig];
  return origProfile
    ? origProfile.rx.test(spokenText)
    : new RegExp(`\\b${orig}\\b`, 'i').test(spokenText);
}

function areAudioTracksCompatibleWithOrigin(audioTracks, originalLanguage) {
  if (!Array.isArray(audioTracks) || audioTracks.length === 0) return true;
  const nonCommentary = audioTracks.filter((tr) => !isCommentaryAudioTrack(tr));
  if (nonCommentary.length === 0) return true;

  const identifiable = nonCommentary.filter((tr) => {
    const lang = String(tr?.lang || '').toLowerCase().trim();
    const hasLang = Boolean(lang && lang !== 'und');
    const hasKnownName = Object.values(LANGUAGE_PROFILES).some((p) => p.rx.test(tr?.name || ''));
    return hasLang || hasKnownName;
  });
  if (identifiable.length === 0) return true;

  return identifiable.some((tr) => doesAudioTrackMatchOrigin(tr, originalLanguage));
}

function resolveStreamQualityHeight(entry) {
  const healthMax = Number(entry?.stream?.health?.maxHeight) || 0;
  if (healthMax > 0) return healthMax;
  const qH = parseQualityHeight(entry?.stream?.quality);
  if (qH > 0) return qH;
  return parseQualityHeight(entry?.stream?.label);
}

/**
 * Verify stream spoken audio matches the title's original language and reject dubbed/mismatched tracks.
 */
function isStreamAudioCompatible(entry) {
  const { stream, canonicalUrl, originalLanguage } = entry;
  const orig = normalizeOriginLangCode(originalLanguage);
  const host = (entry.originHost || getHostname(canonicalUrl)).toLowerCase();
  if ((host.includes('ru.ferb.st') || host.endsWith('.ru')) && orig !== 'ru') {
    return false;
  }

  // Strip subtitle descriptors like "Subbed (Eng/Multi VTT)" or "Có Vietsub (.vtt)" before inspecting audio language.
  const spokenText = stripSubtitleAudioDescriptors(`${stream.audio || ''} ${stream.label || ''}`);

  if (DUBBED_OR_HARDSUB_AUDIO_RX.test(spokenText)) {
    return false;
  }

  if (!areAudioTracksCompatibleWithOrigin(stream?.health?.audioTracks, orig)) {
    return false;
  }

  const matchesOriginal =
    /\b(?:original|ost)\b/i.test(spokenText) || doesAudioLabelMatchOrigin(spokenText, orig);

  if (matchesOriginal) return true;

  const hasMismatchedForeignLang = Object.entries(LANGUAGE_PROFILES).some(
    ([langKey, prof]) => langKey !== orig && prof.rx.test(spokenText)
  );
  return !hasMismatchedForeignLang;
}

/**
 * Unwrap proxy wrappers (`?url=`, `?source=`) and strip volatile auth params
 * so hidden mirror links collapse cleanly.
 */
function extractCanonicalMediaUrl(rawUrl) {
  let current = String(rawUrl || '').trim().replace(/&amp;/g, '&');
  if (!current) return '';

  for (let i = 0; i < 3; i += 1) {
    try {
      const parsed = new URL(current);
      const wrapped = parsed.searchParams.get('url') || parsed.searchParams.get('source');
      if (wrapped) {
        let decoded = wrapped;
        try {
          decoded = decodeURIComponent(wrapped);
        } catch {
          // keep as-is if already decoded
        }
        if (/^https?:\/\//i.test(decoded)) {
          current = decoded.trim();
          continue;
        }
      }

      parsed.hash = '';
      const keptParams = [];
      for (const [k, v] of parsed.searchParams.entries()) {
        if (!VOLATILE_QUERY_PARAMS.has(k.toLowerCase())) {
          keptParams.push([k, v]);
        }
      }
      keptParams.sort(([a], [b]) => a.localeCompare(b));
      parsed.search = '';
      for (const [k, v] of keptParams) {
        parsed.searchParams.append(k, v);
      }
      return `${parsed.origin.toLowerCase()}${parsed.pathname}${parsed.search}`;
    } catch {
      return current;
    }
  }

  return current;
}

function getHostname(urlStr) {
  try {
    return new URL(urlStr).hostname.toLowerCase();
  } catch {
    return '';
  }
}

/**
 * Identify true upstream provider family (so K20 proxying VSMOV resolves to 'vsmov').
 */
function inferOriginProviderGroup(providerKey, canonicalUrl) {
  const host = getHostname(canonicalUrl);
  if (host.includes('streamvsmov') || host.includes('vsmov')) return 'vsmov';
  if (host.includes('cursed.st') || host.includes('lightspeed') || host.includes('cinejoy')) return 'cinejoy';
  if (host.includes('hscow') || host.includes('hlowb') || host.includes('fcxmb') || host.includes('castle')) return 'castletv';
  return providerKey;
}

function classifySubtitleLang(langRaw, labelRaw = '') {
  const l = String(langRaw || '').toLowerCase().trim();
  const lb = String(labelRaw || '').toLowerCase();
  if (l === 'vi' || l.startsWith('vie') || lb.includes('tiếng việt') || lb.includes('viet')) {
    return 'vi';
  }
  if (l === 'en' || l.startsWith('eng') || lb.includes('english')) {
    return 'en';
  }
  return 'other';
}

function isBilingualCompatibleStream(entry) {
  const { stream, providerKey, canonicalUrl, originGroup } = entry;
  if (!stream || stream.seasonMatch === false || stream.embedOnly || !stream.playableUrl) return false;

  // Block VSMOV / OpenSubtitles / SubDL donor-only entries and streams whose sampled segment DNS/404 failed
  if (providerKey === 'vsmov' || originGroup === 'vsmov' || providerKey === 'opensubtitles' || providerKey === 'subdl' || stream.subtitleDonorOnly) {
    return false;
  }

  const h = stream.health;
  if (h?.segmentDead) {
    return false;
  }
  if (h && !h.validExtM3u && (!h.needsProxy || h.manifestStatus >= 400) && !(h.manifestStatus >= 200 && h.manifestStatus < 400)) {
    return false;
  }

  // Require >= 720p quality (drop explicit 360p/480p/540p/SD streams and sub-HD master playlists)
  const effectiveHeight = resolveStreamQualityHeight(entry);
  if (effectiveHeight > 0 && effectiveHeight < MIN_BILINGUAL_HEIGHT) {
    return false;
  }
  if (
    effectiveHeight === 0 &&
    (LOW_RES_URL_OR_LABEL_RX.test(stream.rawUrl || '') ||
      LOW_RES_URL_OR_LABEL_RX.test(stream.label || '') ||
      LOW_RES_URL_OR_LABEL_RX.test(stream.quality || ''))
  ) {
    return false;
  }

  // Require audio matching the title's original language (reject English/foreign dubs)
  if (!isStreamAudioCompatible(entry)) {
    return false;
  }

  const ownSubs = Array.isArray(stream.subtitles) ? stream.subtitles : [];
  if ((providerKey === 'k20' || providerKey === 'k20_anime') && ownSubs.length === 0) {
    return false;
  }

  if (
    HARDSUB_LABEL_RX.test(stream.label || '') ||
    HARDSUB_ORIGIN_RX.test(canonicalUrl) ||
    originGroup === 'kkphim' ||
    originGroup === 'nguonc'
  ) {
    return false;
  }

  return true;
}

/**
 * Only trust cross-provider .vtt subtitle donation from sources that strongly matched the target TMDB item.
 */
function isReliableSubtitleDonor(run) {
  if (
    run.providerKey === 'cinejoy' ||
    run.providerKey === 'megaplay' ||
    run.providerKey === 'opensubtitles' ||
    run.providerKey === 'subdl' ||
    run.providerKey === '_saved_subs'
  ) {
    return true;
  }
  if (run.matched && typeof run.matched.reliableMatch === 'boolean') {
    return run.matched.reliableMatch;
  }
  return false;
}

function scoreSubtitleTrack(sub, preferredProviderKey = '', preferredStreamId = '', syncBoost = 0) {
  let score = syncBoost;
  if (sub.providerKey === preferredProviderKey && sub.streamId === preferredStreamId) {
    score += 200;
  } else if (sub.providerKey === preferredProviderKey) {
    score += 45;
  }
  if (/\.vtt(\?|$)/i.test(sub.url)) score += 15;
  if (!/(?:sdh|hearing|cc|forced)/i.test(sub.label || '')) score += 8;
  if (sub.langBucket === 'vi') {
    // Cinejoy has official, clean digital softsubs without intro ads or timestamp shifts. Highest priority!
    if (sub.providerKey === 'cinejoy') score += 35;
    else if (sub.providerKey === 'onetouchtv') score += 20;
    else if (sub.providerKey === 'subdl') score += /\bAI\b/i.test(sub.label || '') ? 4 : 14;
    else if (sub.providerKey === 'opensubtitles') score += 12;
    else if (sub.providerKey === 'vsmov') score += 8;
  } else if (sub.langBucket === 'en') {
    if (sub.providerKey === 'cinejoy') score += 30;
    else if (sub.providerKey === 'castletv') score += 25;
    else if (sub.providerKey === 'onetouchtv') score += 18;
    else if (sub.providerKey === 'subdl') score += /\bAI\b/i.test(sub.label || '') ? 4 : 11;
    else if (sub.providerKey === 'opensubtitles') score += 10;
    else if (sub.providerKey === 'vsmov') score += 8;
  }
  return score;
}

function parseVttTimestampToSec(ts) {
  const parts = String(ts || '').trim().replace(',', '.').split(':');
  if (parts.length === 3) {
    return (Number(parts[0]) || 0) * 3600 + (Number(parts[1]) || 0) * 60 + (Number(parts[2]) || 0);
  }
  if (parts.length === 2) {
    return (Number(parts[0]) || 0) * 60 + (Number(parts[1]) || 0);
  }
  return NaN;
}

function isNonDialogueCue(rawText) {
  const cleaned = String(rawText || '').replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ').trim();
  if (!cleaned) return true;
  if (/^[\[({\u266a].*[\])}\u266a]$/.test(cleaned)) return true;
  if (/(?:d[iị]ch b[oở]i|subteam|subtitles?\s*by|sync(?:ed)?\s*by|translat(?:ed)?\s*by|encoded\s*by|https?:\/\/|www\.|vsbet|phimmoi|rophim|motchill|li[eê]n h[eệ] qu[aả]ng c[aá]o|telegram|zalo|nh[aà] c[aá]i|c[aá] c[uư][oợ]c|8xbet|bet88|kubet|fb88|fun88|\(\+84\)\s*\d{6,})/i.test(cleaned)) {
    return true;
  }
  return false;
}

const VI_DIACRITIC_RX = /[àáảãạăằắẳẵặâầấẩẫậđèéẻẽẹêềếểễệìíỉĩịòóỏõọôồốổỗộơờớởỡợùúủũụưừứửữựỳýỷỹỵ]/i;
const NON_LATIN_SCRIPT_RX = /[\u0370-\u03ff\u0400-\u04ff\u0590-\u05ff\u0600-\u06ff\u0900-\u097f\u0e00-\u0e7f\u3040-\u30ff\u4e00-\u9fff\uac00-\ud7af\ufb1d-\ufb4f]/;
const UTF8_MOJIBAKE_RX = /Ã[\x80-\xbf]|Â[\x80-\xbf]|Ä[\x80-\xbf]|\uFFFD|áº|á»/;
// Case-sensitive to match legacy Windows-1258 / VISCII corruption (e.g. "vaÌ caìc ngýõÌi") without hitting valid uppercase words.
const WIN1258_MOJIBAKE_RX = /[a-z][ÌÍÒÓÙÚ]|ýõ|\u00f0[aăâeêioôơuưy]/;

function extractVttTimingSignature(text) {
  const raw = sanitizeSubtitleText(text);
  if (!raw || /<!doctype html|<html/i.test(raw) || !raw.includes('-->')) {
    return {
      valid: false, cueCount: 0, dialogueCount: 0, effectiveCueCount: 0,
      maxEndSec: 0, p98EndSec: 0, firstStartSec: 0,
      sampleDialogueCount: 0, avgCueLen: 0, viDiacriticPct: 0, nonLatinPct: 0, mojibakePct: 0,
      times: [], earlyTimes: [], midTimes: [], lateTimes: [], allTimes: [],
    };
  }
  const lines = raw.split(/\r?\n/);
  const allTimes = [];
  const dialogueTimes = [];
  const dialogueEndTimes = [];
  let dialogueEndMax = 0;
  let allEndMax = 0;
  let firstStartSec = Infinity;
  let sampleDialogueCount = 0;
  let totalSampleLen = 0;
  let viDiacriticHits = 0;
  let nonLatinHits = 0;
  let mojibakeHits = 0;

  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    const m = line.match(/^\s*((?:\d{1,2}:)?\d{1,2}:\d{2}[.,]\d{1,3})\s*-->\s*((?:\d{1,2}:)?\d{1,2}:\d{2}[.,]\d{1,3})/);
    if (!m) continue;
    const sec = parseVttTimestampToSec(m[1]);
    const endSec = parseVttTimestampToSec(m[2]);
    if (!Number.isFinite(sec) || sec < 0 || !Number.isFinite(endSec) || (endSec - sec) < 0.04) continue;

    const textLines = [];
    for (let j = i + 1; j < lines.length && lines[j].trim() !== ''; j += 1) {
      textLines.push(lines[j]);
    }
    const cueText = textLines.join(' ');
    const strippedCue = cueText.replace(/<[^>]+>/g, ' ').replace(/\{\\[^}]*\}/g, ' ').replace(/\s+/g, ' ').trim();
    if (!strippedCue) continue;

    allTimes.push(sec);
    if (endSec > allEndMax) allEndMax = endSec;
    if (!isNonDialogueCue(cueText)) {
      dialogueTimes.push(sec);
      dialogueEndTimes.push(endSec);
      if (sec < firstStartSec) firstStartSec = sec;
      if (endSec > dialogueEndMax) dialogueEndMax = endSec;
      if (strippedCue.length >= 6) {
        sampleDialogueCount += 1;
        totalSampleLen += strippedCue.length;
        if (VI_DIACRITIC_RX.test(strippedCue)) viDiacriticHits += 1;
        if (NON_LATIN_SCRIPT_RX.test(strippedCue)) nonLatinHits += 1;
        if (UTF8_MOJIBAKE_RX.test(strippedCue) || WIN1258_MOJIBAKE_RX.test(strippedCue)) mojibakeHits += 1;
      }
    }
  }

  const maxEndSec = dialogueEndMax > 0 ? dialogueEndMax : allEndMax;
  let p98EndSec = maxEndSec;
  if (dialogueEndTimes.length >= 20) {
    dialogueEndTimes.sort((a, b) => a - b);
    p98EndSec = dialogueEndTimes[Math.min(dialogueEndTimes.length - 1, Math.floor(dialogueEndTimes.length * 0.98))] || maxEndSec;
  }
  const avgCueLen = sampleDialogueCount ? Math.round((totalSampleLen / sampleDialogueCount) * 10) / 10 : 0;
  const viDiacriticPct = sampleDialogueCount ? Math.round((viDiacriticHits / sampleDialogueCount) * 100) : 0;
  const nonLatinPct = sampleDialogueCount ? Math.round((nonLatinHits / sampleDialogueCount) * 100) : 0;
  const mojibakePct = sampleDialogueCount ? Math.round((mojibakeHits / sampleDialogueCount) * 100) : 0;

  const bucketSet = new Set(dialogueTimes.map((t) => Math.floor(t * 4)));
  const effectiveCueCount = bucketSet.size || dialogueTimes.length;
  const src = [...(dialogueTimes.length >= 3 ? dialogueTimes : allTimes)].sort((a, b) => a - b);
  const dedupSrc = [];
  for (const t of src) {
    if (dedupSrc.length === 0 || Math.abs(t - dedupSrc[dedupSrc.length - 1]) >= 0.2) {
      dedupSrc.push(t);
    }
  }
  const timelineTimes = dedupSrc.length <= 3000
    ? dedupSrc.slice()
    : Array.from({ length: 3000 }, (_, idx) => dedupSrc[Math.min(dedupSrc.length - 1, Math.floor((idx * (dedupSrc.length - 1)) / 2999))]);
  const times = dedupSrc.slice(0, 32);
  const earlyTimes = dedupSrc.slice(0, 28);
  let midTimes = [];
  let lateTimes = [];
  if (dedupSrc.length >= 36) {
    const timeSpan = p98EndSec || maxEndSec || (dedupSrc[dedupSrc.length - 1] || 0);
    if (timeSpan >= 300) {
      const midInWindow = dedupSrc.filter((t) => t >= timeSpan * 0.36 && t <= timeSpan * 0.64);
      const midSliceSource = midInWindow.length >= 16 ? midInWindow : dedupSrc.slice(Math.floor(dedupSrc.length * 0.36), Math.floor(dedupSrc.length * 0.64));
      const midCoreStart = Math.max(0, Math.floor((midSliceSource.length - 48) / 2));
      midTimes = midSliceSource.slice(midCoreStart, midCoreStart + 48);

      const lateInWindow = dedupSrc.filter((t) => t >= timeSpan * 0.72 && t <= timeSpan * 0.90);
      const lateSliceSource = lateInWindow.length >= 16 ? lateInWindow : dedupSrc.slice(Math.floor(dedupSrc.length * 0.72), Math.floor(dedupSrc.length * 0.92));
      const lateCoreStart = Math.max(0, Math.floor((lateSliceSource.length - 48) / 2));
      lateTimes = lateSliceSource.slice(lateCoreStart, lateCoreStart + 48);
    } else {
      const midStart = Math.max(0, Math.floor(dedupSrc.length * 0.45) - 14);
      midTimes = dedupSrc.slice(midStart, midStart + 28);
      const lateEnd = Math.max(24, Math.floor(dedupSrc.length * 0.92));
      const lateStart = Math.max(0, lateEnd - 28);
      lateTimes = dedupSrc.slice(lateStart, lateEnd);
    }
  }

  // Require at least one genuine dialogue line so credit-only tracks are rejected while short films still pass.
  return {
    valid: allTimes.length > 0 && dialogueTimes.length > 0,
    cueCount: allTimes.length,
    dialogueCount: dialogueTimes.length,
    effectiveCueCount,
    maxEndSec,
    p98EndSec,
    firstStartSec: Number.isFinite(firstStartSec) ? firstStartSec : 0,
    sampleDialogueCount,
    avgCueLen,
    viDiacriticPct,
    nonLatinPct,
    mojibakePct,
    times,
    earlyTimes,
    midTimes,
    lateTimes,
    allTimes: timelineTimes,
  };
}

function extractRefererFromProxiedUrl(proxiedUrl) {
  if (!proxiedUrl) return '';
  try {
    const parsed = new URL(proxiedUrl);
    return parsed.searchParams.get('ref') || '';
  } catch {
    return '';
  }
}

function subtitleSignatureKey(sub) {
  return JSON.stringify([sub.url, sub.referer || extractRefererFromProxiedUrl(sub.proxiedUrl)]);
}

function setCachedSubtitleSignature(sub, sig) {
  if (!sub?.url || !sig || sig.transient) return;
  if (subSignatureCache.size >= 500) {
    const firstKey = subSignatureCache.keys().next().value;
    if (firstKey) subSignatureCache.delete(firstKey);
  }
  subSignatureCache.set(subtitleSignatureKey(sub), { expiresAt: Date.now() + SUB_SIGNATURE_CACHE_TTL_MS, sig });
}

async function fetchSubtitleSignature(sub) {
  if (!sub?.url) return { valid: false, cueCount: 0, effectiveCueCount: 0, maxEndSec: 0, firstStartSec: 0, times: [], earlyTimes: [], midTimes: [], lateTimes: [], allTimes: [] };
  const cached = subSignatureCache.get(subtitleSignatureKey(sub));
  if (cached && cached.expiresAt > Date.now()) {
    return cached.sig;
  }

  const refParam = sub.referer || extractRefererFromProxiedUrl(sub.proxiedUrl);
  const headers = { 'User-Agent': BROWSER_UA, Accept: '*/*' };
  if (refParam && refParam.toLowerCase() !== 'none') {
    try {
      const refOrigin = new URL(refParam).origin;
      headers.Referer = refParam;
      headers.Origin = refOrigin;
    } catch { /* ignore */ }
  }

  let sig = { valid: false, cueCount: 0, effectiveCueCount: 0, maxEndSec: 0, firstStartSec: 0, times: [], earlyTimes: [], midTimes: [], lateTimes: [], allTimes: [] };
  if (isSubdlZipUrl(sub.url)) {
    const zipRes = await fetchSubdlZipText(sub.url, {
      requestPublicUrl,
      timeout: 5500,
    });
    if (zipRes.ok) {
      sig = extractVttTimingSignature(zipRes.text);
    } else {
      if (zipRes.transient) sig.transient = true;
      if (zipRes.rateLimited) sig.rateLimited = true;
    }
    if (sig.transient) return sig;
    setCachedSubtitleSignature(sub, sig);
    return sig;
  }
  try {
    const res = await requestPublicUrl(sub.url, {
      headers,
      timeout: 3500,
      responseType: 'stream',
      validateStatus: () => true,
    }, true);
    if (res?.data && typeof res.data.on === 'function') {
      res.data.on('error', () => {});
    }
    if (res.status >= 200 && res.status < 300 && res?.data) {
      const chunks = [];
      let remaining = 512 * 1024;
      for await (const chunk of res.data) {
        const bytes = Buffer.from(chunk).subarray(0, remaining);
        chunks.push(bytes);
        remaining -= bytes.length;
        if (remaining === 0) break;
      }
      if (typeof res.data.destroy === 'function') {
        res.data.destroy();
      }
      const rawBuf = Buffer.concat(chunks);
      const expectedLen = !res.headers?.['content-encoding'] ? Number(res.headers?.['content-length']) : 0;
      if (remaining > 0 && Number.isFinite(expectedLen) && expectedLen > 0 && rawBuf.length < expectedLen) {
        sig.transient = true;
      } else {
        sig = extractVttTimingSignature(decodeSubtitleBufferToUtf8(rawBuf));
      }
    } else if (res?.data && typeof res.data.destroy === 'function') {
      res.data.destroy();
      sig.transient = res.status === 429 || res.status >= 500;
    }
  } catch {
    sig = { valid: false, transient: true, cueCount: 0, effectiveCueCount: 0, maxEndSec: 0, firstStartSec: 0, times: [], earlyTimes: [], midTimes: [], lateTimes: [], allTimes: [] };
  }

  if (sig.transient) return sig;
  setCachedSubtitleSignature(sub, sig);
  return sig;
}

const CORE_SYNC_TOLERANCE_SEC = 0.45;
const NEAR_SYNC_TOLERANCE_SEC = 1.05;
const LOOSE_SYNC_TOLERANCE_SEC = 2.2;
const MIN_AUTO_OFFSET_SEC = 0.5;

function sampleUniform(arr, maxN = 24) {
  if (!Array.isArray(arr) || arr.length <= maxN) return Array.isArray(arr) ? arr : [];
  if (maxN <= 1) return [arr[0]];
  return Array.from({ length: maxN }, (_, idx) => arr[Math.min(arr.length - 1, Math.floor((idx * (arr.length - 1)) / (maxN - 1)))]);
}

function findMinDiffInSorted(sortedArr, target) {
  let lo = 0;
  let hi = sortedArr.length - 1;
  while (lo < hi) {
    const mid = (lo + hi) >>> 1;
    if (sortedArr[mid] < target) lo = mid + 1;
    else hi = mid;
  }
  let bestVal = sortedArr[lo];
  let minDiff = Math.abs(target - bestVal);
  if (lo > 0) {
    const prevDiff = Math.abs(target - sortedArr[lo - 1]);
    if (prevDiff < minDiff) {
      minDiff = prevDiff;
      bestVal = sortedArr[lo - 1];
    }
  }
  return { minDiff, bestVal };
}

function evaluateDeltaAlignment(sampleA, sampleB, delta) {
  let core = 0;
  let near = 0;
  let loose = 0;
  const matchedDiffs = [];
  const useBinarySearch = sampleB.length > 40;
  for (const tA of sampleA) {
    const shifted = tA - delta;
    let minDiff = Infinity;
    let bestRawDiff = 0;
    if (useBinarySearch) {
      const hit = findMinDiffInSorted(sampleB, shifted);
      minDiff = hit.minDiff;
      bestRawDiff = tA - hit.bestVal;
    } else {
      for (const tB of sampleB) {
        const diff = Math.abs(shifted - tB);
        if (diff < minDiff) {
          minDiff = diff;
          bestRawDiff = tA - tB;
        }
      }
    }
    if (minDiff <= CORE_SYNC_TOLERANCE_SEC) core += 1;
    if (minDiff <= NEAR_SYNC_TOLERANCE_SEC) {
      near += 1;
      matchedDiffs.push(bestRawDiff);
    }
    if (minDiff <= LOOSE_SYNC_TOLERANCE_SEC) loose += 1;
  }
  return {
    core,
    near,
    loose,
    matchedDiffs,
    score: core * 12 + near * 4 + loose,
  };
}

function computeMedianValue(values) {
  if (!values.length) return 0;
  const sorted = [...values].sort((a, b) => a - b);
  const mid = Math.floor(sorted.length / 2);
  return sorted.length % 2 === 1 ? sorted[mid] : (sorted[mid - 1] + sorted[mid]) / 2;
}

function findBestWindowDelta(winA, winBOrAllB, centerDelta = 0) {
  if (!winA.length || !winBOrAllB.length) return null;
  const roundedCenter = Math.round(centerDelta * 10) / 10;
  const centerStats = evaluateDeltaAlignment(winA, winBOrAllB, roundedCenter);
  let best = { delta: roundedCenter, stats: centerStats };

  // If the overall delta already aligns strongly in this window, keep it without scanning noisy wide deltas.
  if (centerStats.core >= 8 && centerStats.near / winA.length >= 0.55) {
    return best;
  }

  const cands = [0];
  const candBSource = winBOrAllB.length > 40
    ? sampleUniform(
        winBOrAllB.filter((t) => t >= winA[0] - 480 && t <= winA[winA.length - 1] + 480),
        32
      )
    : winBOrAllB;
  for (let i = 0; i < Math.min(6, winA.length); i += 1) {
    for (let j = 0; j < Math.min(32, candBSource.length); j += 1) {
      const d = Math.round((winA[i] - candBSource[j]) * 10) / 10;
      if (Math.abs(d) <= 480 && Math.abs(d - roundedCenter) <= 450 && !cands.includes(d)) {
        cands.push(d);
      }
    }
  }
  for (const d of cands) {
    if (d === roundedCenter) continue;
    const stats = evaluateDeltaAlignment(winA, winBOrAllB, d);
    // Require a clear margin over centerDelta so isolated coincidental overlaps cannot hallucinate FPS drift.
    if (stats.core >= 6 && stats.core >= centerStats.core + 3 && stats.score > best.stats.score + 36) {
      best = { delta: d, stats };
    }
  }
  if (best.delta !== roundedCenter && best.stats.matchedDiffs.length >= 4) {
    const refined = Math.round(computeMedianValue(best.stats.matchedDiffs) * 10) / 10;
    if (Math.abs(refined) <= 480) {
      const refinedStats = evaluateDeltaAlignment(winA, winBOrAllB, refined);
      if (refinedStats.score >= best.stats.score) {
        best = { delta: Math.abs(refined) < MIN_AUTO_OFFSET_SEC ? 0 : refined, stats: refinedStats };
      }
    }
  }
  return best;
}

function computeTimingAlignment(sigOrTimesA, sigOrTimesB) {
  const toSig = (val) =>
    Array.isArray(val)
      ? { times: val, earlyTimes: val.slice(0, 24), midTimes: [], lateTimes: [], allTimes: val, maxEndSec: 0 }
      : (val || { times: [], earlyTimes: [], midTimes: [], lateTimes: [], allTimes: [], maxEndSec: 0 });
  const sigA = toSig(sigOrTimesA);
  const sigB = toSig(sigOrTimesB);
  const timesA = Array.isArray(sigA.times) ? sigA.times : [];
  const timesB = Array.isArray(sigB.times) ? sigB.times : [];
  const allA = Array.isArray(sigA.allTimes) && sigA.allTimes.length ? sigA.allTimes : timesA;
  const allB = Array.isArray(sigB.allTimes) && sigB.allTimes.length ? sigB.allTimes : timesB;
  if (!timesA.length || !timesB.length) {
    return { tight: 0, loose: 0, score: 0, autoOffsetSec: 0, incompatibleCut: false, driftSec: 0 };
  }

  const endA = Number(sigA.p98EndSec || sigA.maxEndSec || allA[allA.length - 1]) || 0;
  const endB = Number(sigB.p98EndSec || sigB.maxEndSec || allB[allB.length - 1]) || 0;
  const sharedSpan = endA > 0 && endB > 0 ? Math.min(endA, endB) : Math.max(endA, endB);
  const useFullTimeline =
    Array.isArray(sigA.allTimes) && sigA.allTimes.length >= 36 &&
    Array.isArray(sigB.allTimes) && sigB.allTimes.length >= 36 &&
    sharedSpan >= 300;

  const hasMultiWindow =
    useFullTimeline ||
    (sigA.midTimes?.length >= 10 &&
      sigB.midTimes?.length >= 10 &&
      sigA.lateTimes?.length >= 8 &&
      sigB.lateTimes?.length >= 8);

  let earlyWinA = [];
  let midWinA = [];
  let lateWinA = [];
  if (useFullTimeline) {
    earlyWinA = allA.slice(0, 24);
    const sharedMid = allA.filter((t) => t >= sharedSpan * 0.42 && t <= sharedSpan * 0.56);
    midWinA = sharedMid.length >= 10 ? sampleUniform(sharedMid, 24) : sampleUniform(sigA.midTimes || [], 24);
    const sharedLate = allA.filter((t) => t >= sharedSpan * 0.75 && t <= sharedSpan * 0.88);
    lateWinA = sharedLate.length >= 10 ? sampleUniform(sharedLate, 24) : sampleUniform(sigA.lateTimes || [], 24);
  }

  const sampleA = useFullTimeline
    ? [...allA.slice(0, 14), ...sampleUniform(midWinA, 16)]
    : (hasMultiWindow ? [...sigA.earlyTimes.slice(0, 14), ...sigA.midTimes.slice(0, 16)] : timesA.slice(0, 20));
  const sampleB = useFullTimeline
    ? allB
    : (hasMultiWindow ? [...sigB.earlyTimes.slice(0, 18), ...sigB.midTimes.slice(0, 20)] : timesB.slice(0, 25));

  // Generate candidate deltas starting with 0 (exact sync) and cross-differences from early + mid dialogue cues
  const candidateDeltas = [0];
  const earlyPairA = useFullTimeline ? allA.slice(0, 8) : (hasMultiWindow ? sigA.earlyTimes.slice(0, 8) : sampleA.slice(0, 8));
  const earlyPairB = useFullTimeline ? allB.slice(0, 12) : (hasMultiWindow ? sigB.earlyTimes.slice(0, 8) : sampleB.slice(0, 8));
  for (let i = 0; i < earlyPairA.length; i += 1) {
    for (let j = 0; j < earlyPairB.length; j += 1) {
      const d = Math.round((earlyPairA[i] - earlyPairB[j]) * 10) / 10;
      if (Math.abs(d) <= 180 && !candidateDeltas.includes(d)) {
        candidateDeltas.push(d);
      }
    }
  }
  if (useFullTimeline && midWinA.length > 0) {
    const midCandA = sampleUniform(midWinA, 8);
    const midMin = midCandA[0] - 190;
    const midMax = midCandA[midCandA.length - 1] + 190;
    const midCandB = sampleUniform(allB.filter((t) => t >= midMin && t <= midMax), 24);
    for (let i = 0; i < midCandA.length; i += 1) {
      for (let j = 0; j < midCandB.length; j += 1) {
        const d = Math.round((midCandA[i] - midCandB[j]) * 10) / 10;
        if (Math.abs(d) <= 180 && !candidateDeltas.includes(d)) {
          candidateDeltas.push(d);
        }
      }
    }
  } else if (hasMultiWindow) {
    for (let i = 0; i < Math.min(8, sigA.midTimes.length); i += 1) {
      for (let j = 0; j < Math.min(10, sigB.midTimes.length); j += 1) {
        const d = Math.round((sigA.midTimes[i] - sigB.midTimes[j]) * 10) / 10;
        if (Math.abs(d) <= 180 && !candidateDeltas.includes(d)) {
          candidateDeltas.push(d);
        }
      }
    }
  }

  const zeroStats = evaluateDeltaAlignment(sampleA, sampleB, 0);
  let best = { delta: 0, stats: zeroStats, weightedScore: zeroStats.score + 18 };

  for (const delta of candidateDeltas) {
    if (delta === 0) continue;
    const stats = evaluateDeltaAlignment(sampleA, sampleB, delta);
    const isTinyDelta = Math.abs(delta) < MIN_AUTO_OFFSET_SEC;
    const weightedScore = stats.score + (isTinyDelta ? 18 : 0);
    if (weightedScore > best.weightedScore) {
      best = { delta: isTinyDelta ? 0 : delta, stats, weightedScore };
    }
  }

  // Refine constant non-zero delta using median of matched pairs so intro outliers don't skew the shift
  let finalDelta = best.delta;
  let finalStats = best.stats;
  if (Math.abs(finalDelta) >= MIN_AUTO_OFFSET_SEC && best.stats.matchedDiffs.length >= 4) {
    const refinedDelta = Math.round(computeMedianValue(best.stats.matchedDiffs) * 10) / 10;
    if (Math.abs(refinedDelta) >= MIN_AUTO_OFFSET_SEC && Math.abs(refinedDelta) <= 180) {
      const refinedStats = evaluateDeltaAlignment(sampleA, sampleB, refinedDelta);
      if (refinedStats.score >= finalStats.score) {
        finalDelta = refinedDelta;
        finalStats = refinedStats;
      }
    }
  }

  let driftSec = 0;
  if (hasMultiWindow) {
    const checkDelta =
      finalStats.score > zeroStats.score + 18 && Math.abs(finalDelta) >= MIN_AUTO_OFFSET_SEC ? finalDelta : 0;
    const sliceCenter = (arr, maxN = 24) => {
      if (arr.length <= maxN) return arr;
      const start = Math.floor((arr.length - maxN) / 2);
      return arr.slice(start, start + maxN);
    };
    const earlyA = useFullTimeline ? earlyWinA : sigA.earlyTimes.slice(0, 24);
    const midA = useFullTimeline ? midWinA : sliceCenter(sigA.midTimes, 24);
    const lateA = useFullTimeline ? lateWinA : sliceCenter(sigA.lateTimes, 24);
    const earlyTargetB = useFullTimeline ? allB : sigB.earlyTimes;
    const midTargetB = useFullTimeline ? allB : sigB.midTimes;
    const lateTargetB = useFullTimeline ? allB : sigB.lateTimes;

    const evalEarly = evaluateDeltaAlignment(earlyA, earlyTargetB, checkDelta);
    const evalMid = evaluateDeltaAlignment(midA, midTargetB, checkDelta);
    const evalLate = evaluateDeltaAlignment(lateA, lateTargetB, checkDelta);
    const earlyRatio = evalEarly.near / Math.max(1, earlyA.length);
    const midRatio = evalMid.near / Math.max(1, midA.length);
    const lateRatio = evalLate.near / Math.max(1, lateA.length);

    if (midRatio >= 0.60 && lateRatio >= 0.60) {
      // Mid and late windows already lock cleanly onto the same constant offset; skip early opening-crawl drift checks.
      driftSec = 0;
    } else {
      const bestEarly = findBestWindowDelta(earlyA, earlyTargetB, checkDelta);
      const bestLate = findBestWindowDelta(lateA, lateTargetB, checkDelta);
      if (bestEarly && bestLate && bestEarly.stats.core >= 4 && bestLate.stats.core >= 4) {
        driftSec = Math.round(Math.abs(bestLate.delta - bestEarly.delta) * 10) / 10;
      } else if (bestLate && bestLate.stats.core >= 4) {
        const bestMid = findBestWindowDelta(midA, midTargetB, checkDelta);
        if (bestMid && bestMid.stats.core >= 4) {
          driftSec = Math.round(Math.abs(bestLate.delta - bestMid.delta) * 10) / 10;
        }
      }
    }

    let endRatio = 1;
    let endGapSec = 0;
    if (endA >= 600 && endB >= 600 && endA <= 21600 && endB <= 21600) {
      endRatio = Math.min(endA, endB) / Math.max(endA, endB);
      endGapSec = Math.abs(endA - endB);
    }

    if (useFullTimeline && driftSec < 4.0 && lateRatio < 0.55) {
      const veryLateSlice = allA.filter((t) => t >= sharedSpan * 0.84 && t <= sharedSpan * 0.95);
      const veryLateA = veryLateSlice.length >= 10 ? sampleUniform(veryLateSlice, 24) : [];
      if (veryLateA.length >= 10) {
        const bestEarlyOrMid = findBestWindowDelta(earlyA, earlyTargetB, checkDelta);
        const bestVeryLate = findBestWindowDelta(veryLateA, lateTargetB, checkDelta);
        if (bestEarlyOrMid && bestVeryLate && bestEarlyOrMid.stats.core >= 4 && bestVeryLate.stats.core >= 5) {
          const tailDrift = Math.round(Math.abs(bestVeryLate.delta - bestEarlyOrMid.delta) * 10) / 10;
          if (tailDrift > driftSec) driftSec = tailDrift;
        }
      }
    }

    const zeroEarlyRatio =
      Math.abs(checkDelta) >= 2.0
        ? evaluateDeltaAlignment(earlyA, earlyTargetB, 0).near / Math.max(1, earlyA.length)
        : 0;
    const avgRatio = (earlyRatio + midRatio + lateRatio) / 3;
    const hasSevereDrift =
      driftSec >= 4.0 ||
      (earlyRatio >= 0.35 && midRatio < 0.20 && lateRatio < 0.12) ||
      (earlyRatio >= 0.55 && midRatio < 0.50 && lateRatio < 0.25) ||
      (zeroEarlyRatio >= 0.50 && (midRatio < 0.55 || lateRatio < 0.45));
    const hasUnverifiedLargeOffset =
      (Math.abs(checkDelta) >= 20 && (lateRatio < 0.35 || midRatio < 0.35)) ||
      (Math.abs(checkDelta) >= 1.5 && midRatio < 0.30 && lateRatio < 0.30);
    const hasCutMismatch =
      (endRatio < 0.72 && endGapSec >= 420) ||
      (endGapSec >= 600 && endRatio < 0.86 && lateRatio < 0.25) ||
      (endGapSec >= 900 && endRatio < 0.90 && (lateRatio < 0.45 || midRatio < 0.45)) ||
      (midRatio < 0.15 && lateRatio < 0.15 && avgRatio < 0.25);

    if (hasSevereDrift || hasUnverifiedLargeOffset || hasCutMismatch) {
      return { tight: 0, loose: 0, score: -550, autoOffsetSec: 0, incompatibleCut: true, driftSec };
    }
  }

  const denom = Math.max(1, sampleA.length);
  const zeroIsStrong = zeroStats.core >= 4 || zeroStats.near / denom >= 0.45;
  const shiftedBeatsZero =
    finalStats.core >= zeroStats.core + 2 ||
    (finalStats.core > zeroStats.core && zeroStats.core / denom < 0.35);

  if (
    Math.abs(finalDelta) >= MIN_AUTO_OFFSET_SEC &&
    (finalStats.core >= 4 || finalStats.core / denom >= 0.45) &&
    shiftedBeatsZero
  ) {
    // Constant release/intro shift detected (e.g. ~1.3s release offset or ~28.6s intro ad bumper)
    const autoOffsetSec = -Math.round(finalDelta * 10) / 10;
    return {
      tight: finalStats.core,
      loose: finalStats.loose,
      score: 180 + finalStats.core * 12,
      autoOffsetSec,
      incompatibleCut: false,
      driftSec,
    };
  }

  if (zeroIsStrong) {
    const matched = Math.max(zeroStats.core, zeroStats.near);
    return { tight: matched, loose: zeroStats.loose, score: 400 + matched * 30, autoOffsetSec: 0, incompatibleCut: false, driftSec };
  }

  const bestLoose = Math.max(zeroStats.loose, finalStats.loose);
  if (bestLoose >= 3) {
    return { tight: zeroStats.core, loose: bestLoose, score: 120 + bestLoose * 10, autoOffsetSec: 0, incompatibleCut: false, driftSec };
  }
  if (sampleA.length >= 4 && sampleB.length >= 4 && zeroStats.core === 0 && finalStats.core === 0) {
    return { tight: 0, loose: 0, score: -450, autoOffsetSec: 0, incompatibleCut: false, driftSec };
  }
  return { tight: 0, loose: 0, score: 0, autoOffsetSec: 0, incompatibleCut: false, driftSec };
}

async function computeSubtitleSyncScores({ pickedCandidates = [], primaryCandidate, allViSubs, allEnSubs }) {
  const syncBoostByUrl = new Map();
  const sigByUrl = new Map();
  const pickedList = pickedCandidates.length > 0 ? pickedCandidates : (primaryCandidate ? [primaryCandidate] : []);
  if (!pickedList.length || (!allViSubs.length && !allEnSubs.length)) {
    return { syncBoostByUrl, sigByUrl };
  }

  const pKey = pickedList[0].providerKey;
  const sId = pickedList[0].stream?.id || '';
  const isSlotNativeTrack = (sub) =>
    pickedList.some((cand) => cand.providerKey === sub.providerKey && cand.stream?.id === sub.streamId);

  async function probeTracks(subs) {
    const ranked = [...subs].sort((a, b) => {
      const nativeDiff = Number(isSlotNativeTrack(b)) - Number(isSlotNativeTrack(a));
      if (nativeDiff !== 0) return nativeDiff;
      return scoreSubtitleTrack(b, pKey, sId) - scoreSubtitleTrack(a, pKey, sId);
    });
    const nonSubdl = ranked.filter((s) => s.providerKey !== 'subdl');
    const subdlOnly = ranked.filter((s) => s.providerKey === 'subdl');
    const nativeCount = nonSubdl.filter(isSlotNativeTrack).length;
    const maxProbe = Math.max(nativeCount, 12);
    const results = [];
    for (let i = 0; i < nonSubdl.length && results.length < maxProbe; i += 6) {
      const batch = await Promise.all(nonSubdl.slice(i, i + 6).map(async sub => ({
        sub, sig: await fetchSubtitleSignature(sub),
      })));
      results.push(...batch);
      if (i + 6 >= nativeCount && results.length >= 12) break;
    }
    // Probe SubDL ZIP candidates sequentially (max 2 valid tracks from <= 3 attempts) to conserve daily quota.
    let validSubdlFound = 0;
    for (let i = 0; i < subdlOnly.length && i < 3 && validSubdlFound < 2; i += 1) {
      const sub = subdlOnly[i];
      const sig = await fetchSubtitleSignature(sub);
      results.push({ sub, sig });
      if (sig.rateLimited) break;
      if (sig.valid && (sig.mojibakePct || 0) < 15) {
        validSubdlFound += 1;
      }
    }
    return results;
  }
  const [enSigs, viSigs] = await Promise.all([probeTracks(allEnSubs), probeTracks(allViSubs)]);

  const effOf = (sig) => Number(sig?.effectiveCueCount ?? sig?.cueCount ?? 0);
  const endOf = (sig) => Number(sig?.p98EndSec || sig?.maxEndSec || 0);
  const isWrongLanguageSig = (sig, langBucket) => {
    if (!sig?.valid || (sig.sampleDialogueCount || 0) < 10) return false;
    if ((sig.nonLatinPct || 0) > 25) return true;
    if (
      langBucket === 'vi' &&
      (sig.sampleDialogueCount || 0) >= 25 &&
      (sig.avgCueLen || 0) >= 14 &&
      (sig.viDiacriticPct || 0) < 30
    ) {
      return true;
    }
    if (langBucket === 'en' && (sig.sampleDialogueCount || 0) >= 25 && (sig.viDiacriticPct || 0) > 25) {
      return true;
    }
    return false;
  };
  const isMojibakeSig = (sig) =>
    Boolean(sig?.valid && (sig.sampleDialogueCount || 0) >= 10 && (sig.mojibakePct || 0) >= 8);
  const isSevereMojibakeSig = (sig) =>
    Boolean(sig?.valid && (sig.sampleDialogueCount || 0) >= 10 && (sig.mojibakePct || 0) >= 15);

  const maxEnEff = Math.max(0, ...enSigs.map((x) => (isWrongLanguageSig(x.sig, 'en') ? 0 : effOf(x.sig))));
  const maxViEff = Math.max(0, ...viSigs.map((x) => (isWrongLanguageSig(x.sig, 'vi') ? 0 : effOf(x.sig))));
  const maxAnyEff = Math.max(maxEnEff, maxViEff);
  const cappedCrossMax = Math.min(maxAnyEff, 2000);
  const enValidEnds = enSigs
    .map((x) => x.sig)
    .filter((s) => s?.valid && !isWrongLanguageSig(s, 'en') && effOf(s) >= 20 && endOf(s) <= 21600)
    .map((s) => endOf(s));
  const viValidEnds = viSigs
    .map((x) => x.sig)
    .filter((s) => s?.valid && !isWrongLanguageSig(s, 'vi') && effOf(s) >= 20 && endOf(s) <= 21600)
    .map((s) => endOf(s));
  const peerMaxEndSec = Math.max(0, ...enValidEnds, ...viValidEnds);

  const isSparseForcedSig = (sig, langBucket) => {
    if (!sig?.valid) return false;
    const rawCues = sig.cueCount || 0;
    const eff = effOf(sig);
    if (rawCues < 8 && maxAnyEff >= 15) return true;
    const peerLangMax = langBucket === 'vi' ? maxViEff : maxEnEff;
    if (peerLangMax >= 100 && eff < Math.max(30, Math.min(peerLangMax, 2000) * 0.20)) return true;
    if (cappedCrossMax >= 120 && eff < Math.max(30, cappedCrossMax * 0.18)) return true;

    const endSec = endOf(sig);
    if (peerMaxEndSec >= 900 && endSec > 0 && endSec < peerMaxEndSec * 0.50 && (peerMaxEndSec - endSec) >= 300) {
      const oppositeEnds = langBucket === 'vi' ? enValidEnds : viValidEnds;
      const hasMatchingCutOpposite = oppositeEnds.some((e) => Math.abs(e - endSec) <= Math.max(240, endSec * 0.20));
      if (!hasMatchingCutOpposite) return true;
    }
    return false;
  };

  const effectiveSigMap = new Map();
  for (const { sub, sig } of [...enSigs, ...viSigs]) {
    let effectiveSig = sig;
    if (isWrongLanguageSig(sig, sub.langBucket)) {
      effectiveSig = { ...sig, valid: false, isWrongLanguage: true };
    } else if (isSevereMojibakeSig(sig)) {
      effectiveSig = { ...sig, valid: false, isMojibake: true };
    } else if (isSparseForcedSig(sig, sub.langBucket)) {
      effectiveSig = { ...sig, isSparseForced: true };
    } else if (isMojibakeSig(sig)) {
      effectiveSig = { ...sig, isMojibake: true };
    }
    effectiveSigMap.set(sub.url, effectiveSig);
    sigByUrl.set(sub.url, effectiveSig);
    if (!effectiveSig.valid) {
      syncBoostByUrl.set(sub.url, -500);
    } else if (effectiveSig.isSparseForced) {
      syncBoostByUrl.set(sub.url, -800);
    } else if (effectiveSig.isMojibake) {
      syncBoostByUrl.set(sub.url, -2500);
    } else {
      syncBoostByUrl.set(sub.url, 100);
    }
  }

  // Prefer clean full-dialogue tracks over forced stubs or mojibake tracks when picking timing anchors.
  const fullEnSigs = enSigs.filter((x) => {
    const s = effectiveSigMap.get(x.sub.url);
    return s?.valid && !s.isSparseForced && !s.isMojibake;
  });
  const usableEnSigs = enSigs.filter((x) => {
    const s = effectiveSigMap.get(x.sub.url);
    return s?.valid && !s.isSparseForced;
  });
  const enAnchorPool = fullEnSigs.length > 0 ? fullEnSigs : (usableEnSigs.length > 0 ? usableEnSigs : enSigs);
  const anchorEn =
    enAnchorPool.find((x) => effectiveSigMap.get(x.sub.url)?.valid && x.sub.providerKey === pKey && x.sub.streamId === sId) ||
    enAnchorPool.find((x) => effectiveSigMap.get(x.sub.url)?.valid && x.sub.providerKey === pKey) ||
    enAnchorPool.find((x) => effectiveSigMap.get(x.sub.url)?.valid);

  const fullViSigs = viSigs.filter((x) => {
    const s = effectiveSigMap.get(x.sub.url);
    return s?.valid && !s.isSparseForced && !s.isMojibake;
  });
  const usableViSigs = viSigs.filter((x) => {
    const s = effectiveSigMap.get(x.sub.url);
    return s?.valid && !s.isSparseForced;
  });
  const viAnchorPool = fullViSigs.length > 0 ? fullViSigs : (usableViSigs.length > 0 ? usableViSigs : viSigs);
  const anchorVi =
    viAnchorPool.find((x) => effectiveSigMap.get(x.sub.url)?.valid && x.sub.providerKey === pKey && x.sub.streamId === sId) ||
    viAnchorPool.find((x) => effectiveSigMap.get(x.sub.url)?.valid && x.sub.providerKey === pKey) ||
    viAnchorPool.find((x) => effectiveSigMap.get(x.sub.url)?.valid);

  if (anchorEn && anchorEn.sig.times.length > 0) {
    const anchorEnEff = effectiveSigMap.get(anchorEn.sub.url) || anchorEn.sig;
    for (const { sub } of viSigs) {
      const s = effectiveSigMap.get(sub.url);
      if (!s?.valid || s.isSparseForced || !s.times.length) continue;
      const align = computeTimingAlignment(s, anchorEnEff);
      const largeOffsetPenalty = Math.abs(align.autoOffsetSec || 0) >= 15 ? -90 : 0;
      const baseBoost = (align.score >= 0 ? 100 + align.score : align.score) + largeOffsetPenalty;
      syncBoostByUrl.set(sub.url, s.isMojibake ? baseBoost - 2500 : baseBoost);
    }
  }

  if (anchorVi && anchorVi.sig.times.length > 0) {
    const anchorViEff = effectiveSigMap.get(anchorVi.sub.url) || anchorVi.sig;
    for (const { sub } of enSigs) {
      const s = effectiveSigMap.get(sub.url);
      if (!s?.valid || s.isSparseForced || !s.times.length) continue;
      const align = computeTimingAlignment(s, anchorViEff);
      const largeOffsetPenalty = Math.abs(align.autoOffsetSec || 0) >= 15 ? -90 : 0;
      const baseBoost = (align.score >= 0 ? 100 + align.score : align.score) + largeOffsetPenalty;
      syncBoostByUrl.set(sub.url, s.isMojibake ? baseBoost - 2500 : baseBoost);
    }
  }

  return { syncBoostByUrl, sigByUrl };
}

function scoreStreamCandidate(entry) {
  const { stream, providerKey, originGroup } = entry;
  let score = 0;
  const h = stream.health || {};

  if (h.validExtM3u) score += 200;
  else if (/\.(mp4|m3u8)(\?|$)/i.test(stream.rawUrl || '') && (h.manifestStatus === 200 || h.manifestStatus === 206 || h.needsProxy)) {
    score += 120;
  } else if (h.needsProxy) {
    score += 80;
  }

  // Prefer sources that natively ship synced subtitles slightly, without letting SD proxy-only streams overtake 720p/1080p streams.
  const subs = Array.isArray(stream.subtitles) ? stream.subtitles : [];
  const hasVi = subs.some((s) => classifySubtitleLang(s.lang, s.label) === 'vi');
  const hasEn = subs.some((s) => classifySubtitleLang(s.lang, s.label) === 'en');
  if (hasVi && hasEn) score += 18;
  else if (hasEn) score += 10;
  else if (hasVi) score += 6;

  const q = String(stream.quality || '').toUpperCase();
  const rawLower = String(stream.rawUrl || '').toLowerCase();
  const qHeight = parseQualityHeight(q);
  if (qHeight >= 2160) score += 32;
  else if (qHeight >= 1440) score += 29;
  else if (qHeight >= 1080) score += 26;
  else if (qHeight >= 720) score += 12;
  else if (qHeight > 0 && qHeight < 720) score -= 60;

  const variantCount = Number(h.variantCount || 0);
  if (variantCount >= 2) score += 28;
  if (/(?:^|[-_/])sd(?:[-_/.]|$)|microframe-sd/i.test(rawLower)) score -= 60;

  if (h.adWarning) score -= 20;
  if (h.multiAudioPmtMismatch) score -= 5;
  if (stream.seasonMatch === false) score -= 120;

  const host = (entry.originHost || getHostname(entry.canonicalUrl || stream.rawUrl || '')).toLowerCase();
  // Clean multi-quality WEB-DL masters (e.g. CineJoy Light on lightspeed.st) avoid single-playlist burn-ins and rate-limited CDNs.
  if (host.includes('lightspeed') && variantCount >= 2) score += 25;

  // Clear quality & reliability hierarchy: CineJoy (1080p/multi-res) > CastleTV (stable 720p) > MegaPlay (rate-limited fallback) > OneTouchTV
  if (originGroup === 'cinejoy') score += 120;
  else if (originGroup === 'castletv') score += 95;
  else if (originGroup === 'megaplay') score += 50;
  else if (originGroup === 'onetouchtv') score += 45;

  if (providerKey === originGroup) score += 15;
  if (/english dubbed/i.test(stream.audio || '')) score -= 10;

  // Boost native audio match for Asian / foreign films, and penalize English dub or single-playlist anime re-encodes
  const orig = normalizeOriginLangCode(entry.originalLanguage);
  const audioText = stripSubtitleAudioDescriptors(stream.audio || '');
  const hasNativeHlsAudioTrack =
    Array.isArray(h.audioTracks) &&
    h.audioTracks.some((tr) => !isCommentaryAudioTrack(tr) && doesAudioTrackMatchOrigin(tr, orig));
  const matchesOrigAudio = doesAudioLabelMatchOrigin(audioText, orig) || hasNativeHlsAudioTrack;

  if (orig === 'ja' || orig === 'ko' || orig === 'zh') {
    if (matchesOrigAudio) score += 35;
    if (/english dubbed/i.test(audioText)) score -= 45;
  } else if (orig === 'en') {
    if (matchesOrigAudio) score += 15;
  }

  const segHosts = Array.isArray(h.segmentHosts) ? h.segmentHosts : [];
  const usesTtcdnSegments = segHosts.some((sh) => /ttcdn-us\.com|oec-general/i.test(sh));
  if (variantCount < 2 && (host.includes('cursed.st') || usesTtcdnSegments)) {
    score -= 15;
  }

  return score;
}

function parseQualityHeight(qualityLabel) {
  const s = String(qualityLabel || '').trim().toUpperCase();
  if (!s) return 0;
  if (s.includes('4K') || s.includes('2160')) return 2160;
  if (s.includes('1440') || s.includes('2K')) return 1440;
  if (s.includes('1080') || s.includes('FHD')) return 1080;
  if (s.includes('720')) return 720;
  if (s.includes('540')) return 540;
  if (s.includes('480')) return 480;
  if (s.includes('360')) return 360;
  const match = s.match(/\b(\d{3,4})P\b/);
  return match ? Number(match[1]) || 0 : 0;
}

/**
 * Group resolution-specific URLs belonging to the same upstream stream (e.g. CastleTV 720p + 480p)
 * into a single logical Server entry carrying `qualityVariants` for in-player selection.
 */
function buildServerQualityGroupKey(entry) {
  const audioKey = String(entry.stream?.audio || '').toLowerCase().trim();
  const seasonKey = entry.stream?.seasonMatch === false ? '0' : '1';
  if (entry.originGroup === 'castletv') {
    return `castletv|${audioKey}|${seasonKey}`;
  }
  return `${entry.originGroup}|${entry.originHost || entry.canonicalUrl}|${audioKey}|${seasonKey}`;
}

function mergeServerQualityGroups(candidates) {
  const groups = new Map();
  for (const entry of candidates) {
    const key = buildServerQualityGroupKey(entry);
    if (!groups.has(key)) groups.set(key, []);
    groups.get(key).push(entry);
  }

  const merged = [];
  for (const list of groups.values()) {
    const byScore = [...list].sort((a, b) => scoreStreamCandidate(b) - scoreStreamCandidate(a));

    // Strictly drop < 720p streams and pick highest-scored >= 1080p (or >= 720p) as primary
    const hdOrBetter = byScore.filter((item) => {
      const h = resolveStreamQualityHeight(item);
      return h === 0 || h >= MIN_BILINGUAL_HEIGHT;
    });
    if (hdOrBetter.length === 0) continue;

    const fhdOrBetter = hdOrBetter.filter((item) => resolveStreamQualityHeight(item) >= 1080);
    const primary = fhdOrBetter[0] || hdOrBetter[0];

    const byHeight = new Map();
    for (const item of hdOrBetter) {
      const url = String(item.stream?.playableUrl || '').trim();
      const height = resolveStreamQualityHeight(item);
      if (!url || height < MIN_BILINGUAL_HEIGHT) continue;
      if (!byHeight.has(height)) {
        byHeight.set(height, {
          quality: `${height}p`,
          height,
          playableUrl: url,
          rawUrl: String(item.stream?.rawUrl || url).trim(),
        });
      }
    }

    const sortedHeights = Array.from(byHeight.values()).sort((a, b) => b.height - a.height);
    const meaningful = [];
    for (const variant of sortedHeights) {
      if (meaningful.every((kept) => Math.abs(kept.height - variant.height) >= 120)) {
        meaningful.push(variant);
      }
    }

    const hasVisualDifference =
      meaningful.length >= 2 &&
      (meaningful[0].height - meaningful[meaningful.length - 1].height) >= 240;

    merged.push({
      ...primary,
      qualityVariants: hasVisualDifference ? meaningful : [],
    });
  }

  return merged;
}

/**
 * Diversity-aware selection of up to 3 clean softsub streams mapped to Server 1, Server 2, Server 3:
 * Pass 1: best stream per independent upstream provider group.
 * Pass 2: diversify across distinct CDN hosts/clusters (e.g. CineJoy Light) before reusing a lower resolution on the same host.
 */
function pickTopCandidates(candidates, maxCount = 3) {
  const sorted = [...candidates].sort((a, b) => scoreStreamCandidate(b) - scoreStreamCandidate(a));
  const picked = [];
  const usedCanonicalUrls = new Set();
  const usedOriginGroups = new Set();
  const usedHosts = new Set();

  for (const item of sorted) {
    if (picked.length >= maxCount) break;
    if (!item.canonicalUrl || usedCanonicalUrls.has(item.canonicalUrl)) continue;
    if (usedOriginGroups.has(item.originGroup)) continue;
    usedOriginGroups.add(item.originGroup);
    usedCanonicalUrls.add(item.canonicalUrl);
    if (item.originHost) usedHosts.add(item.originHost);
    picked.push(item);
  }

  // Pass 2a: prefer distinct CDN hosts (e.g. CineJoy Light on lightspeed vs Polaris on erebus)
  for (const item of sorted) {
    if (picked.length >= maxCount) break;
    if (!item.canonicalUrl || usedCanonicalUrls.has(item.canonicalUrl)) continue;
    if (item.originHost && usedHosts.has(item.originHost)) continue;
    usedCanonicalUrls.add(item.canonicalUrl);
    if (item.originHost) usedHosts.add(item.originHost);
    picked.push(item);
  }

  // Pass 2b: fill any remaining slots with best unused candidate URL
  for (const item of sorted) {
    if (picked.length >= maxCount) break;
    if (!item.canonicalUrl || usedCanonicalUrls.has(item.canonicalUrl)) continue;
    usedCanonicalUrls.add(item.canonicalUrl);
    picked.push(item);
  }

  return picked;
}

function pickTopThreeSlots(candidates) {
  return pickTopCandidates(candidates, 3);
}

function summarizeCollectedRuns(completedRuns, originalLanguage = 'en') {
  const streamCandidates = [];
  const viSubMap = new Map();
  const enSubMap = new Map();

  for (const run of completedRuns) {
    const canDonateSubs = isReliableSubtitleDonor(run);

    for (const stream of run.streams) {
      if (stream.seasonMatch === false) continue;
      const canonicalUrl = extractCanonicalMediaUrl(stream.rawUrl || stream.playableUrl);
      const originGroup = inferOriginProviderGroup(run.providerKey, canonicalUrl);
      const entry = {
        providerKey: run.providerKey,
        originGroup,
        originHost: getHostname(canonicalUrl),
        canonicalUrl,
        stream,
        originalLanguage,
      };
      const streamAccepted = isBilingualCompatibleStream(entry);
      if (streamAccepted) {
        registerMediaHost(canonicalUrl);
        streamCandidates.push(entry);
      }

      // Collect subtitles either when this stream itself is accepted OR from a strongly matched subtitle donor (e.g. VSMOV with TMDB/exact-title match)
      if (canDonateSubs || streamAccepted) {
        const subs = Array.isArray(stream.subtitles) ? stream.subtitles : [];
        for (const s of subs) {
          if (!s?.url) continue;
          const bucket = classifySubtitleLang(s.lang, s.label);
          if (bucket !== 'vi' && bucket !== 'en') continue;
          registerMediaHost(s.url);
          const subCanonicalKey = extractCanonicalMediaUrl(s.url) || s.url;
          if (!viSubMap.has(subCanonicalKey) && bucket === 'vi') {
            viSubMap.set(subCanonicalKey, {
              id: s.id || `vi-${viSubMap.size + 1}`,
              lang: 'vi',
              langBucket: 'vi',
              label: s.label || 'Tiếng Việt',
              url: s.url,
              proxiedUrl: s.proxiedUrl || '',
              providerKey: run.providerKey,
              streamId: stream.id,
            });
          } else if (!enSubMap.has(subCanonicalKey) && bucket === 'en') {
            enSubMap.set(subCanonicalKey, {
              id: s.id || `en-${enSubMap.size + 1}`,
              lang: 'en',
              langBucket: 'en',
              label: s.label || 'English',
              url: s.url,
              proxiedUrl: s.proxiedUrl || '',
              providerKey: run.providerKey,
              streamId: stream.id,
            });
          }
        }
      }
    }
  }

  return { streamCandidates: mergeServerQualityGroups(streamCandidates), viSubMap, enSubMap };
}

const PRIMARY_PROVIDERS = new Set(['cinejoy', 'castletv']);

/**
 * Run providers in parallel with bounded hard timeout AND tiered early-settle.
 */
function runProvidersWithSmartEarlySettle({
  providerKeys,
  ctx,
  mediaType,
  season,
  episode,
  cleanOrigin,
  baseRuns = [],
  allowSingleGroupEarlySettle = false,
}) {
  return new Promise((resolve) => {
    const startTs = Date.now();
    const completedRuns = Array.isArray(baseRuns) ? [...baseRuns] : [];
    let pendingCount = providerKeys.length;
    let checking = false;
    let checkingRuns = -1;
    let settled = false;
    let strictTimer = null;
    let fallbackTimer = null;

    if (pendingCount === 0) {
      resolve(completedRuns);
      return;
    }

    const finish = () => {
      if (settled) return;
      settled = true;
      clearTimeout(hardTimer);
      if (strictTimer) clearTimeout(strictTimer);
      if (fallbackTimer) clearTimeout(fallbackTimer);
      resolve([...completedRuns]);
    };

    const getReadiness = () => {
      const { streamCandidates, viSubMap, enSubMap } = summarizeCollectedRuns(completedRuns, ctx.originalLanguage);
      const getCachedSig = (track) => {
        const cached = subSignatureCache.get(subtitleSignatureKey(track));
        return cached?.expiresAt > Date.now() && cached.sig.valid ? cached.sig : null;
      };
      const viList = [...viSubMap.values()];
      const enList = [...enSubMap.values()];
      const allSigs = [...viList, ...enList].map(getCachedSig).filter(Boolean);
      const maxCachedCue = Math.max(0, ...allSigs.map((s) => Number(s.effectiveCueCount ?? s.cueCount ?? 0)));
      const maxCachedEnd = Math.max(0, ...allSigs.map((s) => {
        const end = Number(s.p98EndSec || s.maxEndSec || 0);
        return end <= 21600 ? end : 0;
      }));
      const verified = (track) => {
        const s = getCachedSig(track);
        if (!s) return false;
        if ((s.sampleDialogueCount || 0) >= 10 && (s.nonLatinPct || 0) > 25) return false;
        if (
          track.langBucket === 'vi' &&
          (s.sampleDialogueCount || 0) >= 25 &&
          (s.avgCueLen || 0) >= 14 &&
          (s.viDiacriticPct || 0) < 30
        ) {
          return false;
        }
        const eff = Number(s.effectiveCueCount ?? s.cueCount ?? 0);
        const endSec = Number(s.p98EndSec || s.maxEndSec || 0);
        if (maxCachedCue >= 20 && eff < 15) return false;
        if (maxCachedCue >= 120 && eff < Math.max(30, Math.min(maxCachedCue, 2000) * 0.18)) return false;
        if (maxCachedEnd >= 900 && endSec > 0 && endSec < maxCachedEnd * 0.50) return false;
        return true;
      };

      const picked = pickTopCandidates(streamCandidates, 3);
      const uniqueGroups = new Set(picked.map((p) => p.originGroup));
      const cinejoyDone = !providerKeys.includes('cinejoy') || completedRuns.some((r) => r.providerKey === 'cinejoy');
      const hasCinejoy = uniqueGroups.has('cinejoy');
      const verifiedVi = viList.filter(verified);
      const verifiedEn = enList.filter(verified);
      const hasCompatibleCutPair =
        verifiedVi.length > 0 &&
        verifiedEn.length > 0 &&
        (!allowSingleGroupEarlySettle ||
          uniqueGroups.size >= 2 ||
          verifiedVi.some((vTrack) => {
            const sv = getCachedSig(vTrack);
            return verifiedEn.some((eTrack) => {
              const se = getCachedSig(eTrack);
              if (!sv?.valid || !se?.valid) return false;
              if ((sv.times?.length || 0) < 4 || (se.times?.length || 0) < 4) return true;
              const align = computeTimingAlignment(sv, se);
              return !align.incompatibleCut && align.score >= 120;
            });
          }));
      return {
        readyCount: picked.length,
        groupCount: uniqueGroups.size,
        hasCinejoy,
        cinejoyDone,
        picked,
        primary: picked[0],
        vi: viList,
        en: enList,
        hasVerifiedSubs: verifiedVi.length > 0 && verifiedEn.length > 0,
        hasCompatibleCutPair,
      };
    };

    const checkEarlyReady = () => {
      if (settled) return;
      if (pendingCount === 0) {
        finish();
        return;
      }
      const elapsed = Date.now() - startTs;
      const {
        readyCount,
        groupCount,
        hasCinejoy,
        cinejoyDone,
        picked,
        primary,
        vi,
        en,
        hasVerifiedSubs,
        hasCompatibleCutPair,
      } = getReadiness();
      const minStreams = allowSingleGroupEarlySettle ? 1 : 2;
      const minGroups = allowSingleGroupEarlySettle ? 1 : 2;
      if (readyCount < minStreams || groupCount < minGroups || !vi.length || !en.length) return;
      if (!(elapsed >= EARLY_SETTLE_STRICT_MS && (hasCinejoy || allowSingleGroupEarlySettle)) &&
          !(elapsed >= EARLY_SETTLE_FALLBACK_MS && cinejoyDone)) return;
      if (hasVerifiedSubs && hasCompatibleCutPair) return finish();
      if (checkingRuns === completedRuns.length || checking) return;
      checking = true;
      checkingRuns = completedRuns.length;
      computeSubtitleSyncScores({ pickedCandidates: picked, primaryCandidate: primary, allViSubs: vi, allEnSubs: en })
        .catch(() => {})
        .finally(() => { checking = false; checkEarlyReady(); });

    };

    const hardTimer = setTimeout(() => {
      const allPrimaryKeys = Array.from(new Set([
        ...providerKeys,
        ...completedRuns.map((r) => r.providerKey).filter(Boolean),
      ])).filter((k) => PRIMARY_PROVIDERS.has(k));
      const allPrimariesPendingOrTransient =
        allPrimaryKeys.length > 0 &&
        allPrimaryKeys.every((k) => {
          const run = completedRuns.find((r) => r.providerKey === k);
          return !run || run.transient;
        });
      if (allPrimariesPendingOrTransient) {
        completedRuns.push({ providerKey: '_timeout', transient: true, streams: [] });
      }
      finish();
    }, PROVIDER_TIMEOUT_MS);
    strictTimer = setTimeout(checkEarlyReady, EARLY_SETTLE_STRICT_MS);
    fallbackTimer = setTimeout(checkEarlyReady, EARLY_SETTLE_FALLBACK_MS);

    for (const providerKey of providerKeys) {
      const handler = PROVIDER_HANDLERS[providerKey];
      if (!handler) {
        pendingCount -= 1;
        checkEarlyReady();
        continue;
      }

      const trace = createTraceLogger(`bilingual.${providerKey}`);
      Promise.resolve()
        .then(() =>
          handler({
            ctx,
            type: mediaType,
            season,
            episode,
            serverOrigin: cleanOrigin,
            trace,
            subtitlesOnly: providerKey === 'vsmov' || providerKey === 'opensubtitles' || providerKey === 'subdl',
            fastMode: providerKey === 'cinejoy',
          })
        )
        .then((out) => {
          if (!settled) {
            completedRuns.push({
              providerKey,
              transient: !out?.ok && trace.getAll().some(log => log.status === 'error' || log.httpStatus >= 500 || log.httpStatus === 429),
              matched: out?.matched || null,
              streams: Array.isArray(out?.streams) ? out.streams : [],
            });
          }
        })
        .catch(() => {
          if (!settled) {
            completedRuns.push({ providerKey, transient: true, matched: null, streams: [] });
          }
        })
        .finally(() => {
          pendingCount -= 1;
          checkEarlyReady();
        });
    }
  });
}

function trimCacheIfNeeded() {
  while (responseCache.size >= MAX_CACHE_ENTRIES) {
    const oldestKey = responseCache.keys().next().value;
    if (!oldestKey) break;
    responseCache.delete(oldestKey);
  }
}

function normalizeEpochMs(val) {
  const num = Number(val);
  if (!Number.isFinite(num) || num <= 0) return 0;
  return num < 1e12 ? Math.floor(num * 1000) : Math.floor(num);
}

/**
 * Decode stream/subtitle URL token expiration (`?token=<b64>.<sig>` JSON `expires`, or `?expires`/`?exp`).
 * Returns Unix timestamp in milliseconds, or 0 if no explicit expiration is embedded.
 */
function extractUrlTokenExpiryMs(rawUrl) {
  const clean = String(rawUrl || '').trim();
  if (!clean) return 0;
  try {
    const parsed = new URL(clean);
    const tokenParam = parsed.searchParams.get('token');
    if (tokenParam) {
      const segments = tokenParam.split('.');
      for (const seg of segments.slice(0, 2)) {
        if (!seg || seg.length < 8) continue;
        try {
          const b64 = seg.replace(/-/g, '+').replace(/_/g, '/');
          const decoded = JSON.parse(Buffer.from(b64, 'base64').toString('utf8'));
          const expMs = normalizeEpochMs(decoded?.expires ?? decoded?.exp ?? decoded?.expiry);
          if (expMs > 0) return expMs;
        } catch {
          // segment is signature or non-JSON
        }
      }
    }

    for (const key of ['expires', 'exp', 'expiry', 'e']) {
      const val = parsed.searchParams.get(key);
      const expMs = normalizeEpochMs(val);
      if (expMs > 0) return expMs;
    }

    const hdnts = parsed.searchParams.get('hdnts') || '';
    const expMatch = hdnts.match(/(?:^|~)exp=(\d+)/i);
    if (expMatch) {
      const expMs = normalizeEpochMs(expMatch[1]);
      if (expMs > 0) return expMs;
    }
  } catch {
    return 0;
  }
  return 0;
}

function isExpiryStillFresh(expiresAtMs) {
  if (!expiresAtMs || expiresAtMs <= 0) return true;
  return Date.now() < (expiresAtMs - TOKEN_EXPIRY_SAFETY_BUFFER_MS);
}

function extractProxyMetaFromUrl(playableUrl, fallbackRawUrl = '') {
  const pUrl = String(playableUrl || '').trim();
  const rawFallback = String(fallbackRawUrl || '').trim();
  try {
    const parsed = new URL(pUrl);
    if (/\/hls-proxy$/i.test(parsed.pathname) && parsed.searchParams.get('url')) {
      return {
        rawUrl: parsed.searchParams.get('url') || rawFallback || pUrl,
        referer: parsed.searchParams.get('ref') || '',
        needsProxy: true,
        apid: Number(parsed.searchParams.get('apid') || 0) || 0,
      };
    }
  } catch {
    // ignore malformed URL
  }
  return {
    rawUrl: rawFallback || pUrl,
    referer: '',
    needsProxy: false,
    apid: 0,
  };
}

function rebaseProxyUrl(urlStr, targetOrigin) {
  const s = String(urlStr || '').trim();
  if (!s) return '';
  try {
    const parsed = new URL(s);
    if (/^(?:\/api\/(?:provider-resolver|bilingual))?\/hls-proxy$/i.test(parsed.pathname)) {
      const rawInner = parsed.searchParams.get('url') || '';
      const apid = Number(parsed.searchParams.get('apid') || 0) || 0;
      const cfOrigin = getBilingualHlsProxyOrigin();
      if (cfOrigin && apid <= 0 && !isSubdlZipUrl(rawInner)) {
        return `${cfOrigin}/hls-proxy${parsed.search}`;
      }
      const targetPath = parsed.pathname === '/hls-proxy' ? '/api/bilingual/hls-proxy' : parsed.pathname;
      return `${targetOrigin}${targetPath}${parsed.search}`;
    }
  } catch {
    // keep unchanged
  }
  return s;
}

function rebasePayloadOrigin(payload, targetOrigin) {
  if (!payload || typeof payload !== 'object') return payload;
  const cleanTarget = String(targetOrigin || '').replace(/\/+$/, '');
  if (!cleanTarget) return payload;

  const rebaseSub = (sub) => (sub ? { ...sub, proxiedUrl: rebaseProxyUrl(sub.proxiedUrl, cleanTarget) } : null);
  const rebaseVariants = (list) =>
    Array.isArray(list)
      ? list.map((q) => ({ ...q, playableUrl: rebaseProxyUrl(q.playableUrl, cleanTarget) }))
      : [];

  return {
    ...payload,
    servers: (payload.servers || []).map((s) => ({
      ...s,
      playableUrl: rebaseProxyUrl(s.playableUrl, cleanTarget),
      qualities: rebaseVariants(s.qualities),
      viSub: rebaseSub(s.viSub),
      enSub: rebaseSub(s.enSub),
      extraViSubs: (s.extraViSubs || []).map(rebaseSub),
      extraEnSubs: (s.extraEnSubs || []).map(rebaseSub),
      fallbacks: (s.fallbacks || []).map((fb) => ({
        ...fb,
        playableUrl: rebaseProxyUrl(fb.playableUrl, cleanTarget),
        qualities: rebaseVariants(fb.qualities),
        viSub: rebaseSub(fb.viSub),
        enSub: rebaseSub(fb.enSub),
      })),
    })),
    fallbacks: (payload.fallbacks || []).map((fb) => ({
      ...fb,
      playableUrl: rebaseProxyUrl(fb.playableUrl, cleanTarget),
      qualities: rebaseVariants(fb.qualities),
      viSub: rebaseSub(fb.viSub),
      enSub: rebaseSub(fb.enSub),
    })),
    viSubtitles: (payload.viSubtitles || []).map(rebaseSub),
    enSubtitles: (payload.enSubtitles || []).map(rebaseSub),
  };
}

function computePayloadMinExpiryMs(payload) {
  const expiries = [];
  for (const slot of payload?.servers || []) {
    if (!slot.available) continue;
    const urls = [slot.rawUrl, ...(slot.qualities || []).map(q => q.rawUrl),
      ...(slot.extraViSubs || []).map(sub => sub.url), ...(slot.extraEnSubs || []).map(sub => sub.url)];
    for (const url of urls) {
      const expiry = extractUrlTokenExpiryMs(url);
      if (expiry > 0) expiries.push(expiry);
    }
  }
  return expiries.length > 0 ? Math.min(...expiries) : 0;
}

function buildRedisResolveKey(mediaType, cleanId, normSeason, normEpisode) {
  return `bilingual:resolve:v11:${mediaType}:${cleanId}:s${normSeason}:e${normEpisode}`;
}

function buildRedisHintKey(mediaType, cleanId, normSeason, normEpisode) {
  return `bilingual:hint:v4:${mediaType}:${cleanId}:s${normSeason}:e${normEpisode}`;
}

async function readCachedPayload({ cacheKey, redisKey, cleanOrigin }) {
  const mem = responseCache.get(cacheKey);
  if (mem && mem.expiresAt > Date.now()) {
    const minExp = computePayloadMinExpiryMs(mem.payload);
    if (isExpiryStillFresh(minExp)) {
      return { ...mem.payload, cached: true };
    }
    responseCache.delete(cacheKey);
  }

  if (!hasRedisConfigured()) return null;
  try {
    const remote = await redis.get(redisKey);
    if (remote && typeof remote === 'object' && Array.isArray(remote.servers)) {
      const minExp = computePayloadMinExpiryMs(remote);
      if (!isExpiryStillFresh(minExp)) return null;
      const rebased = rebasePayloadOrigin({ ...remote, cached: true }, cleanOrigin);
      trimCacheIfNeeded();
      const ttlMs = minExp > 0
        ? Math.min(POSITIVE_CACHE_TTL_MS, Math.max(30_000, minExp - Date.now() - TOKEN_EXPIRY_SAFETY_BUFFER_MS))
        : (rebased.available ? POSITIVE_CACHE_TTL_MS : NEGATIVE_CACHE_TTL_MS);
      responseCache.set(cacheKey, { expiresAt: Date.now() + ttlMs, payload: rebased });
      return rebased;
    }
  } catch {
    // Redis optional — ignore errors
  }
  return null;
}

function extractQuickHintSubFlags({ viId = '', viUrl = '', enId = '', enUrl = '' } = {}) {
  const combinedVi = `${viId} ${viUrl}`;
  const combinedEn = `${enId} ${enUrl}`;
  const hasAny = (rx) => rx.test(combinedVi) || rx.test(combinedEn);
  return {
    needsVsmovSub: hasAny(/\bvsmov-/i) || /vsmov/i.test(viUrl) || /vsmov/i.test(enUrl),
    needsOpenSub: hasAny(/\bopensub(?:titles)?-/i) || /strem\.io|opensubtitles/i.test(viUrl) || /strem\.io|opensubtitles/i.test(enUrl),
    needsOnetouchSub: hasAny(/\b(?:ott|onetouch(?:tv)?)-/i) || /devcorp\.me|onetouchtv/i.test(viUrl) || /devcorp\.me|onetouchtv/i.test(enUrl),
    needsMegaplaySub: hasAny(/\b(?:mp|megaplay)-/i) || /megaplay/i.test(viUrl) || /megaplay/i.test(enUrl),
    needsSubdlSub: hasAny(/\bsubdl-/i) || /dl\.subdl\.com|subdl/i.test(viUrl) || /dl\.subdl\.com|subdl/i.test(enUrl),
  };
}

async function persistFullCacheAndHint({ cacheKey, redisKey, hintKey, payload }) {
  const isReady = Boolean(payload?.available && payload?.isBilingualReady);
  const minExp = computePayloadMinExpiryMs(payload);
  const localTtlMs = isReady
    ? (minExp > 0
        ? Math.min(POSITIVE_CACHE_TTL_MS, Math.max(30_000, minExp - Date.now() - TOKEN_EXPIRY_SAFETY_BUFFER_MS))
        : POSITIVE_CACHE_TTL_MS)
    : NEGATIVE_CACHE_TTL_MS;

  trimCacheIfNeeded();
  responseCache.set(cacheKey, {
    expiresAt: Date.now() + localTtlMs,
    payload,
  });

  if (!hasRedisConfigured()) return;
  try {
    const redisTtlSec = isReady
      ? Math.max(60, Math.floor(localTtlMs / 1000))
      : Math.max(30, Math.floor(localTtlMs / 1000));
    // Always sync Redis for confirmed empty resolves so stale positive entries cannot linger across workers.
    await redis.set(redisKey, payload, redisTtlSec);

    if (!isReady) return;
    const primaryProvider = payload?.servers?.[0]?.meta?.viaAdapter || '';
    const primaryViId = payload?.servers?.[0]?.viSub?.id || '';
    const primaryViUrl = payload?.servers?.[0]?.viSub?.url || '';
    const primaryEnId = payload?.servers?.[0]?.enSub?.id || '';
    const primaryEnUrl = payload?.servers?.[0]?.enSub?.url || '';
    if (primaryProvider) {
      const subFlags = extractQuickHintSubFlags({
        viId: primaryViId,
        viUrl: primaryViUrl,
        enId: primaryEnId,
        enUrl: primaryEnUrl,
      });
      await redis.set(
        hintKey,
        {
          provider: primaryProvider,
          ...subFlags,
          updatedAt: Date.now(),
        },
        PROVIDER_HINT_TTL_SEC
      );
    }
  } catch {
    // ignore Redis write failures
  }
}

function createEmptyBilingualSlot(slotNum) {
  return {
    slot: `bilingual-${slotNum}`,
    number: slotNum,
    label: `Server ${slotNum}`,
    available: false,
    playableUrl: '',
    rawUrl: '',
    quality: '',
    qualities: [],
    fallbacks: [],
    viSub: null,
    enSub: null,
    extraViSubs: [],
    extraEnSubs: [],
    meta: null,
  };
}

async function buildBilingualPayloadFromRuns({
  completedRuns,
  ctx,
  mediaType,
  season,
  episode,
  startedAt,
  extraMeta = {},
  deferNonPrimaryOutage = false,
}) {
  const { streamCandidates, viSubMap, enSubMap } = summarizeCollectedRuns(completedRuns, ctx.originalLanguage);
  const candidatePool = pickTopCandidates(streamCandidates, 5);
  const allViSubs = Array.from(viSubMap.values());
  const allEnSubs = Array.from(enSubMap.values());

  const { syncBoostByUrl, sigByUrl } = await computeSubtitleSyncScores({
    pickedCandidates: candidatePool,
    primaryCandidate: candidatePool[0] || null,
    allViSubs,
    allEnSubs,
  });

  const validViSubs = allViSubs.filter((s) => {
    const sig = sigByUrl.get(s.url);
    return sig?.valid && !sig.isSparseForced;
  });
  const validEnSubs = allEnSubs.filter((s) => {
    const sig = sigByUrl.get(s.url);
    return sig?.valid && !sig.isSparseForced;
  });

  const isSameStream = (sub, providerKey, streamId) =>
    Boolean(providerKey && streamId && sub.providerKey === providerKey && sub.streamId === streamId);

  // Cut-aware slot ranking: prefer slots whose video cut has a full-timeline compatible VI+EN pair.
  // When one native track is cut-mismatched/broken, fall back to cross-provider pairing and demote the broken native track.
  const evalPairList = (listA, listB) => {
    let best = null;
    for (const a of listA) {
      const sA = sigByUrl.get(a.url);
      const endA = Number(sA?.p98EndSec || sA?.maxEndSec || 0);
      for (const b of listB) {
        const sB = sigByUrl.get(b.url);
        const al = computeTimingAlignment(sA, sB);
        if (al.incompatibleCut || al.score < 0) continue;
        const pairTier = al.score >= 120 ? 2 : 1;
        const endB = Number(sB?.p98EndSec || sB?.maxEndSec || 0);
        const span = endA > 0 && endB > 0 ? Math.min(endA, endB) : Math.max(endA, endB);
        if (
          !best ||
          pairTier > best.tier ||
          (pairTier === best.tier && al.score > best.score) ||
          (pairTier === best.tier && al.score === best.score && span > best.span)
        ) {
          best = { tier: pairTier, score: al.score, span, bestA: a, bestB: b };
        }
      }
    }
    return best || { tier: 0, score: -1000, span: 0, bestA: null, bestB: null };
  };

  const analyzeSlotSubCompat = (pKey, sId) => {
    const empty = { tier: 1, anchor: null, brokenNativeUrls: new Set() };
    if (!validViSubs.length || !validEnSubs.length) return empty;

    const natEn = validEnSubs.filter((s) => isSameStream(s, pKey, sId));
    const natVi = validViSubs.filter((s) => isSameStream(s, pKey, sId));
    const isShortFixture =
      validViSubs.every((v) => (sigByUrl.get(v.url)?.times?.length || 0) < 4) ||
      validEnSubs.every((e) => (sigByUrl.get(e.url)?.times?.length || 0) < 4);
    if (isShortFixture) {
      return { tier: 2, anchor: natEn[0] || natVi[0] || null, brokenNativeUrls: new Set() };
    }

    if (natEn.length > 0 && natVi.length > 0) {
      const nativeRes = evalPairList(natVi, natEn);
      if (nativeRes.tier > 0) {
        return { tier: nativeRes.tier, anchor: nativeRes.bestB || natEn[0], brokenNativeUrls: new Set() };
      }
      const extEn = validEnSubs.filter((s) => !isSameStream(s, pKey, sId));
      const extVi = validViSubs.filter((s) => !isSameStream(s, pKey, sId));
      const crossVi = extEn.length > 0 ? evalPairList(natVi, extEn) : { tier: 0, score: -1000, span: 0, bestA: null };
      const crossEn = extVi.length > 0 ? evalPairList(extVi, natEn) : { tier: 0, score: -1000, span: 0, bestB: null };

      let pickViSide = false;
      if (crossVi.tier !== crossEn.tier) {
        pickViSide = crossVi.tier > crossEn.tier;
      } else if (Math.abs(crossVi.span - crossEn.span) >= 300) {
        pickViSide = crossVi.span > crossEn.span;
      } else {
        pickViSide = crossVi.score >= crossEn.score;
      }

      if (pickViSide && crossVi.tier > 0) {
        return { tier: crossVi.tier, anchor: crossVi.bestA || natVi[0], brokenNativeUrls: new Set(natEn.map((s) => s.url)) };
      }
      if (!pickViSide && crossEn.tier > 0) {
        return { tier: crossEn.tier, anchor: crossEn.bestB || natEn[0], brokenNativeUrls: new Set(natVi.map((s) => s.url)) };
      }
      return { tier: 0, anchor: null, brokenNativeUrls: new Set() };
    }

    if (natEn.length > 0) {
      const res = evalPairList(validViSubs, natEn);
      return { tier: res.tier, anchor: res.bestB || natEn[0], brokenNativeUrls: new Set() };
    }
    if (natVi.length > 0) {
      const res = evalPairList(natVi, validEnSubs);
      return { tier: res.tier, anchor: res.bestA || natVi[0], brokenNativeUrls: new Set() };
    }

    // No native subs on this stream: neutral tier (1) while preserving bestB anchor so VI & EN align to the same pair.
    const res = evalPairList(validViSubs, validEnSubs);
    return { tier: res.tier > 0 ? 1 : 0, anchor: res.tier > 0 ? (res.bestB || null) : null, brokenNativeUrls: new Set() };
  };

  const evalSlotCompatTier = (cand) => analyzeSlotSubCompat(cand.providerKey, cand.stream?.id || '').tier;

  const picked =
    candidatePool.length > 0 && validViSubs.length > 0 && validEnSubs.length > 0
      ? candidatePool
          .map((cand, idx) => ({ cand, idx, compatTier: evalSlotCompatTier(cand) }))
          .filter((x) => x.compatTier > 0)
          .sort((a, b) => b.compatTier - a.compatTier || a.idx - b.idx)
          .slice(0, 3)
          .map((x) => x.cand)
      : candidatePool.slice(0, 3);

  const formatSub = (sub, overrideAutoOffsetSec) => {
    if (!sub) return null;
    const referer = extractRefererFromProxiedUrl(sub.proxiedUrl);
    const autoOffsetSec =
      typeof overrideAutoOffsetSec === 'number'
        ? overrideAutoOffsetSec
        : (typeof sub.autoOffsetSec === 'number' ? sub.autoOffsetSec : 0);
    return {
      id: sub.id,
      lang: sub.lang,
      label: sub.label,
      url: sub.url,
      proxiedUrl: sub.proxiedUrl || '',
      referer,
      expiresAt: extractUrlTokenExpiryMs(sub.url),
      autoOffsetSec,
      sourceSig: signSavedSource({ url: sub.url, ref: referer, apid: 0 }),
    };
  };

  const rankRawSubs = (list, providerKey, streamId, anchorSig = null, usePrimarySync = true, brokenNativeUrls = null) =>
    [...list]
      .sort((a, b) => {
        const sigA = sigByUrl.get(a.url);
        const sigB = sigByUrl.get(b.url);
        const slotAlignA = anchorSig?.valid && sigA?.valid ? computeTimingAlignment(sigA, anchorSig) : null;
        const slotAlignB = anchorSig?.valid && sigB?.valid ? computeTimingAlignment(sigB, anchorSig) : null;

        // Same-stream subtitles come muxed/paired with this video cut, so cross-stream sync scores must not displace them
        // unless that specific native track was flagged as cut-mismatched against the working partner cut.
        const sameA = !brokenNativeUrls?.has(a.url) && isSameStream(a, providerKey, streamId) && sigA?.valid && !sigA?.isSparseForced && !sigA?.isMojibake && !slotAlignA?.incompatibleCut ? 1 : 0;
        const sameB = !brokenNativeUrls?.has(b.url) && isSameStream(b, providerKey, streamId) && sigB?.valid && !sigB?.isSparseForced && !sigB?.isMojibake && !slotAlignB?.incompatibleCut ? 1 : 0;
        if (sameA !== sameB) return sameB - sameA;

        const computeEffBoost = (sub, sig, align) => {
          if (brokenNativeUrls?.has(sub.url)) return { boost: -2500, penalty: -10000 };
          const mojiPenalty = sig?.isMojibake ? -2500 : 0;
          if (align) {
            if (align.incompatibleCut || align.score <= -200) return { boost: align.score, penalty: -10000 };
            const largeOffsetPenalty = Math.abs(align.autoOffsetSec || 0) >= 15 ? -90 : 0;
            const base = align.score >= 0 ? 100 + align.score : align.score;
            return { boost: base + mojiPenalty + largeOffsetPenalty, penalty: 0 };
          }
          const rawBoost = syncBoostByUrl.get(sub.url) || 0;
          const boost = (usePrimarySync ? rawBoost : (rawBoost < 0 ? rawBoost : 0)) + mojiPenalty;
          return { boost, penalty: rawBoost <= -200 ? -5000 : 0 };
        };

        const effA = computeEffBoost(a, sigA, slotAlignA);
        const effB = computeEffBoost(b, sigB, slotAlignB);
        return (scoreSubtitleTrack(b, providerKey, streamId, effB.boost) + effB.penalty) -
               (scoreSubtitleTrack(a, providerKey, streamId, effA.boost) + effA.penalty);
      })
      .slice(0, 6);

  const resolveSlotSubs = (providerKey, streamId, usePrimarySync = true) => {
    const compat = analyzeSlotSubCompat(providerKey, streamId);
    const brokenUrls = compat.brokenNativeUrls;
    const initialEn = rankRawSubs(validEnSubs, providerKey, streamId, null, usePrimarySync, brokenUrls);
    const fallbackAnchor = initialEn.find((s) => sigByUrl.get(s.url)?.valid) || initialEn[0] || null;
    const anchorTrack = compat.anchor || fallbackAnchor;
    const slotAnchorSig = sigByUrl.get(anchorTrack?.url) || null;
    const alignAnchorSig = compat.anchor ? slotAnchorSig : null;

    const rawEn = rankRawSubs(validEnSubs, providerKey, streamId, alignAnchorSig, usePrimarySync, brokenUrls);
    const rawVi = rankRawSubs(validViSubs, providerKey, streamId, alignAnchorSig, usePrimarySync, brokenUrls);

    const alignListToAnchor = (list, targetAnchor) => {
      const targetAnchorSig = targetAnchor ? sigByUrl.get(targetAnchor.url) : null;
      return list.map((sub) => {
        if ((!brokenUrls.has(sub.url) && isSameStream(sub, providerKey, streamId)) || (targetAnchor && sub.url === targetAnchor.url)) {
          return formatSub(sub, 0);
        }
        const subSig = sigByUrl.get(sub.url);
        const offset =
          targetAnchorSig?.valid && targetAnchorSig.times.length > 0 && subSig?.valid && subSig.times.length > 0
            ? computeTimingAlignment(subSig, targetAnchorSig).autoOffsetSec
            : 0;
        return formatSub(sub, offset);
      });
    };

    return {
      viRanked: alignListToAnchor(rawVi, anchorTrack),
      enRanked: alignListToAnchor(rawEn, anchorTrack),
    };
  };

  const hasViSub = validViSubs.length > 0;
  const hasEnSub = validEnSubs.length > 0;
  const isBilingualReady = picked.length > 0 && hasViSub && hasEnSub;

  if (!isBilingualReady) {
    const attemptedRuns = completedRuns.filter((r) => r.providerKey && r.providerKey !== '_timeout');
    const primaryRuns = attemptedRuns.filter((r) => PRIMARY_PROVIDERS.has(r.providerKey));
    const nonSubdlRuns = attemptedRuns.filter((r) => r.providerKey !== 'subdl');
    const primaryOutage =
      (primaryRuns.length > 0 && primaryRuns.every((r) => r.transient)) ||
      (nonSubdlRuns.length > 0 && nonSubdlRuns.every((r) => r.transient)) ||
      (attemptedRuns.length > 0 && attemptedRuns.every((r) => r.transient && !r.rateLimited)) ||
      completedRuns.some((r) => r.providerKey === '_timeout' && r.transient);
    const hasSideTransient = (subs) => {
      if (!subs.length) return false;
      const nonSubdlSigs = subs.filter((s) => s.providerKey !== 'subdl').map((s) => sigByUrl.get(s.url)).filter(Boolean);
      if (nonSubdlSigs.length > 0) return nonSubdlSigs.every((s) => s.transient);
      const allSigs = subs.map((s) => sigByUrl.get(s.url)).filter(Boolean);
      return allSigs.length > 0 && allSigs.every((s) => s.transient && !s.rateLimited);
    };
    const subtitleOutage =
      picked.length > 0 &&
      ((!hasViSub && hasSideTransient(allViSubs)) || (!hasEnSub && hasSideTransient(allEnSubs)));
    if (primaryOutage || (subtitleOutage && !deferNonPrimaryOutage)) {
      throw Object.assign(new Error('BILINGUAL_UPSTREAM_UNAVAILABLE'), { status: 503 });
    }
    return {
      ok: true,
      cached: false,
      totalMs: Date.now() - startedAt,
      tmdbId: ctx.tmdbId,
      type: mediaType,
      season,
      episode,
      originalLanguage: ctx.originalLanguage || 'en',
      available: false,
      hasViSub,
      hasEnSub,
      isBilingualReady: false,
      hasStreamCandidate: candidatePool.length > 0,
      hasSubtitleOutage: subtitleOutage,
      servers: [1, 2, 3].map(createEmptyBilingualSlot),
      fallbacks: [],
      viSubtitles: [],
      enSubtitles: [],
      ...extraMeta,
    };
  }

  const filterHdVariants = (variants) =>
    Array.isArray(variants)
      ? variants
          .filter((v) => !v?.height || v.height >= MIN_BILINGUAL_HEIGHT)
          .map((v) => {
            const vProxy = extractProxyMetaFromUrl(v.playableUrl, v.rawUrl);
            return {
              ...v,
              sourceSig: signSavedSource({ url: vProxy.rawUrl, ref: vProxy.referer, apid: vProxy.apid }),
            };
          })
      : [];

  const buildFallbackEntry = (candidate) => {
    const { viRanked, enRanked } = resolveSlotSubs(candidate.providerKey, candidate.stream.id, candidate === picked[0]);
    const proxyMeta = extractProxyMetaFromUrl(candidate.stream.playableUrl, candidate.stream.rawUrl);
    return {
      id: candidate.stream.id || '',
      playableUrl: candidate.stream.playableUrl,
      rawUrl: proxyMeta.rawUrl,
      referer: proxyMeta.referer,
      needsProxy: proxyMeta.needsProxy,
      apid: proxyMeta.apid,
      sourceSig: signSavedSource({ url: proxyMeta.rawUrl, ref: proxyMeta.referer, apid: proxyMeta.apid }),
      expiresAt: extractUrlTokenExpiryMs(proxyMeta.rawUrl),
      quality: candidate.stream.quality || 'HD',
      qualities: filterHdVariants(candidate.qualityVariants),
      viSub: viRanked[0] || null,
      enSub: enRanked[0] || null,
      meta: {
        provider: candidate.originGroup,
        viaAdapter: candidate.providerKey,
        streamId: candidate.stream.id || '',
        originHost: candidate.originHost,
        audio: candidate.stream.audio || '',
      },
    };
  };

  const fallbacks = picked.slice(1).map(buildFallbackEntry);

  const servers = [1, 2, 3].map((slotNum) => {
    const candidate = picked[slotNum - 1] || null;
    if (!candidate) {
      return createEmptyBilingualSlot(slotNum);
    }

    const { viRanked, enRanked } = resolveSlotSubs(candidate.providerKey, candidate.stream.id, candidate === picked[0]);
    const proxyMeta = extractProxyMetaFromUrl(candidate.stream.playableUrl, candidate.stream.rawUrl);

    return {
      slot: `bilingual-${slotNum}`,
      number: slotNum,
      label: `Server ${slotNum}`,
      available: true,
      playableUrl: candidate.stream.playableUrl,
      rawUrl: proxyMeta.rawUrl,
      referer: proxyMeta.referer,
      needsProxy: proxyMeta.needsProxy,
      apid: proxyMeta.apid,
      sourceSig: signSavedSource({ url: proxyMeta.rawUrl, ref: proxyMeta.referer, apid: proxyMeta.apid }),
      expiresAt: extractUrlTokenExpiryMs(proxyMeta.rawUrl),
      quality: candidate.stream.quality || 'HD',
      qualities: filterHdVariants(candidate.qualityVariants),
      fallbacks: slotNum === 1 ? fallbacks : [],
      viSub: viRanked[0] || null,
      enSub: enRanked[0] || null,
      extraViSubs: viRanked,
      extraEnSubs: enRanked,
      meta: {
        provider: candidate.originGroup,
        viaAdapter: candidate.providerKey,
        streamId: candidate.stream.id || '',
        originHost: candidate.originHost,
        audio: candidate.stream.audio || '',
      },
    };
  });

  const primaryAnchorProvider = picked[0]?.providerKey || '';
  const primaryAnchorStreamId = picked[0]?.stream?.id || '';
  const topSubs = resolveSlotSubs(primaryAnchorProvider, primaryAnchorStreamId, true);

  return {
    ok: true,
    cached: false,
    totalMs: Date.now() - startedAt,
    tmdbId: ctx.tmdbId,
    type: mediaType,
    season,
    episode,
    originalLanguage: ctx.originalLanguage || 'en',
    available: true,
    hasViSub: true,
    hasEnSub: true,
    isBilingualReady: true,
    servers,
    fallbacks,
    viSubtitles: topSubs.viRanked,
    enSubtitles: topSubs.enRanked,
    ...extraMeta,
  };
}

// A cache miss leaves availability unknown until playback is requested.
async function getBilingualAvailability({ type, tmdbId, season, episode, serverOrigin }) {
  const key = [serverOrigin, type, tmdbId, season, episode].join('|');
  const cached = await readCachedPayload({
    cacheKey: key, redisKey: buildRedisResolveKey(type, tmdbId, season, episode), cleanOrigin: serverOrigin,
  });
  return { available: cached ? Boolean(cached.isBilingualReady) : null };
}

function hasSubdlKeyConfigured() {
  return Boolean(process.env.SUBTITLE_API_KEY_SubDL || process.env.SUBDL_API_KEY);
}

async function runSubdlStage2({ ctx, mediaType, season, episode, cleanOrigin }) {
  const handler = PROVIDER_HANDLERS.subdl;
  if (!handler || !hasSubdlKeyConfigured() || isSubdlApiBlocked() || isSubdlDlBlocked()) {
    return null;
  }
  const trace = createTraceLogger('bilingual.subdl');
  let timer = null;
  try {
    const out = await Promise.race([
      handler({
        ctx,
        type: mediaType,
        season,
        episode,
        serverOrigin: cleanOrigin,
        trace,
        subtitlesOnly: true,
      }),
      new Promise((_, reject) => {
        timer = setTimeout(() => reject(new Error('SubDL Stage-2 timeout')), SUBDL_STAGE2_TIMEOUT_MS);
      }),
    ]);
    return {
      providerKey: 'subdl',
      transient: Boolean(!out?.ok && (out?.rateLimited || trace.getAll().some((l) => l.status === 'error' || l.httpStatus >= 500 || l.httpStatus === 429))),
      rateLimited: Boolean(out?.rateLimited),
      matched: out?.matched || null,
      streams: Array.isArray(out?.streams) ? out.streams : [],
    };
  } catch {
    return { providerKey: 'subdl', transient: true, rateLimited: false, matched: null, streams: [] };
  } finally {
    if (timer) clearTimeout(timer);
  }
}

async function resolveBilingualSources({
  type = 'movie',
  tmdbId,
  season = 1,
  episode = 1,
  serverOrigin,
  forceRefresh = false,
  seedCtx = null,
  seedRuns = null,
}) {
  const mediaType = type === 'tv' ? 'tv' : 'movie';
  const cleanId = String(tmdbId || '').trim();
  const normSeason = mediaType === 'tv' ? Math.max(1, Number(season) || 1) : 1;
  const normEpisode = mediaType === 'tv' ? Math.max(1, Number(episode) || 1) : 1;
  const cleanOrigin = String(serverOrigin || 'http://localhost:3001').replace(/\/+$/, '');
  const cacheKey = `${cleanOrigin}|${mediaType}|${cleanId}|${normSeason}|${normEpisode}`;
  const redisKey = buildRedisResolveKey(mediaType, cleanId, normSeason, normEpisode);
  const hintKey = buildRedisHintKey(mediaType, cleanId, normSeason, normEpisode);

  if (!forceRefresh) {
    const cached = await readCachedPayload({ cacheKey, redisKey, cleanOrigin });
    if (cached) return cached;
  }

  if (inflightRequests.has(cacheKey)) {
    return inflightRequests.get(cacheKey);
  }

  const job = (async () => {
    const startedAt = Date.now();
    const ctx = seedCtx || (await resolveTmdbContext(mediaType, cleanId)).context;

    // Stage 1: run core video + OpenSubtitles providers; keep SubDL as an on-demand Stage-2 fallback
    // so valid Stage-1 titles and video-less long-tail titles spend 0 SubDL daily quota.
    const providerKeys = ['cinejoy', 'castletv', 'onetouchtv', 'vsmov'];
    if (ctx.imdbId) {
      providerKeys.push('opensubtitles');
    }
    if (ctx.isAnimation || ctx.originalLanguage === 'ja') {
      providerKeys.push('megaplay');
    }

    const cleanSeedRuns = Array.isArray(seedRuns)
      ? seedRuns.filter((r) => {
          if (!r || r.transient || !r.providerKey) return false;
          if (r.providerKey === '_saved_subs') return true;
          if (!Object.hasOwn(PROVIDER_HANDLERS, r.providerKey)) return false;
          if (r.providerKey === 'cinejoy' && (!Array.isArray(r.streams) || r.streams.length === 0)) return false;
          return true;
        })
      : [];
    const seededProviderSet = new Set(cleanSeedRuns.map((r) => r.providerKey));
    const remainingProviderKeys = providerKeys.filter((k) => !seededProviderSet.has(k));

    const completedRuns = await runProvidersWithSmartEarlySettle({
      providerKeys: remainingProviderKeys,
      ctx,
      mediaType,
      season: normSeason,
      episode: normEpisode,
      cleanOrigin,
      baseRuns: cleanSeedRuns,
    });

    const canStage2Subdl = hasSubdlKeyConfigured() && !isSubdlApiBlocked() && !isSubdlDlBlocked();
    let payload = await buildBilingualPayloadFromRuns({
      completedRuns,
      ctx,
      mediaType,
      season: normSeason,
      episode: normEpisode,
      startedAt,
      deferNonPrimaryOutage: canStage2Subdl && !seededProviderSet.has('subdl'),
    });

    if (!payload.isBilingualReady && payload.hasStreamCandidate && canStage2Subdl && !seededProviderSet.has('subdl')) {
      const subdlRun = await runSubdlStage2({
        ctx,
        mediaType,
        season: normSeason,
        episode: normEpisode,
        cleanOrigin,
      });
      if (subdlRun && subdlRun.streams.length > 0) {
        completedRuns.push(subdlRun);
        payload = await buildBilingualPayloadFromRuns({
          completedRuns,
          ctx,
          mediaType,
          season: normSeason,
          episode: normEpisode,
          startedAt,
        });
      } else if (payload.hasSubtitleOutage) {
        throw Object.assign(new Error('BILINGUAL_UPSTREAM_UNAVAILABLE'), { status: 503 });
      }
    }

    if (payload && typeof payload === 'object') {
      delete payload.hasStreamCandidate;
      delete payload.hasSubtitleOutage;
    }

    await persistFullCacheAndHint({ cacheKey, redisKey, hintKey, payload });
    return payload;
  })();

  inflightRequests.set(cacheKey, job);
  try {
    return await job;
  } finally {
    inflightRequests.delete(cacheKey);
  }
}

function buildQuickProbeHeaders(referer = '') {
  const cleanRef = String(referer || '').trim();
  const headers = { 'User-Agent': BROWSER_UA, Accept: '*/*' };
  if (cleanRef && cleanRef.toLowerCase() !== 'none') {
    try {
      const refOrigin = new URL(cleanRef).origin;
      headers.Referer = cleanRef;
      headers.Origin = refOrigin;
    } catch {
      // ignore invalid referer
    }
  }
  return headers;
}

async function readQuickProbeSample(data, maxBytes = 512, timeoutMs = 1200) {
  if (!data) return { buf: Buffer.alloc(0), ended: false };
  if (Buffer.isBuffer(data)) return { buf: data.subarray(0, maxBytes), ended: data.length < maxBytes };
  if (typeof data === 'string') {
    const b = Buffer.from(data, 'utf8');
    return { buf: b.subarray(0, maxBytes), ended: b.length < maxBytes };
  }
  if (
    typeof data.on !== 'function' ||
    typeof data.once !== 'function' ||
    typeof data.removeListener !== 'function'
  ) {
    if (typeof data.destroy === 'function') data.destroy();
    return { buf: Buffer.alloc(0), ended: false };
  }
  return new Promise((resolve) => {
    const chunks = [];
    let total = 0;
    let settled = false;
    const finish = (ended) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      data.removeListener('data', onData);
      data.removeListener('end', onEnd);
      data.removeListener('error', onErr);
      data.on('error', () => {});
      if (typeof data.destroy === 'function') data.destroy();
      const joined = Buffer.concat(chunks);
      resolve({ buf: joined.subarray(0, maxBytes), ended });
    };
    const onData = (chunk) => {
      const b = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      chunks.push(b);
      total += b.length;
      if (total >= maxBytes) finish(false);
    };
    const onEnd = () => finish(true);
    const onErr = () => finish(false);
    const timer = setTimeout(() => finish(false), Math.max(200, timeoutMs));
    data.on('data', onData);
    data.once('end', onEnd);
    data.once('error', onErr);
  });
}

async function probeQuickStreamAsset(
  assetUrl,
  { headers, timeout = 1500, responseType = 'stream', probeOrigin = '', checkCors = false, checkMediaBytes = true } = {}
) {
  const res = await requestPublicUrl(assetUrl, {
    headers: { ...headers, Range: 'bytes=0-511' },
    timeout,
    responseType,
    validateStatus: () => true,
  }, true);
  let ok = res.status >= 200 && res.status < 300;
  if (ok && checkMediaBytes) {
    const { buf: sampleBuf, ended } = await readQuickProbeSample(res?.data, 512, timeout);
    const totalContentLength = parseHttpTotalLength(res?.headers);
    const ct = res?.headers?.['content-type'] || '';
    if (isCorruptImageOrNonMediaSegment(sampleBuf, ct, { ended, totalContentLength })) {
      ok = false;
    }
  } else if (res?.data && typeof res.data.destroy === 'function') {
    if (typeof res.data.on === 'function') res.data.on('error', () => {});
    res.data.destroy();
  }
  const corsBlocked =
    ok &&
    checkCors &&
    Boolean(probeOrigin) &&
    Boolean(res.headers && typeof res.headers === 'object') &&
    !isCorsAllowedForOrigin(res.headers['access-control-allow-origin'], probeOrigin);
  return { ok, corsBlocked };
}

async function quickProbeSavedVideo(
  rawUrl,
  referer = '',
  originalLanguage = '',
  { needsProxy: savedNeedsProxy = true, savedTime = 0 } = {}
) {
  const failResult = { ok: false, needsProxy: Boolean(savedNeedsProxy) };
  if (!rawUrl || !/^https?:\/\//i.test(rawUrl)) return failResult;
  const probeOrigin = getPublicProbeOrigin();
  const baseHeaders = buildQuickProbeHeaders(referer);
  const checkingDirectBrowser = !savedNeedsProxy && !referer;

  try {
    let effectiveNeedsProxy = Boolean(savedNeedsProxy || referer);
    let activeHeaders = checkingDirectBrowser ? { ...baseHeaders, Origin: probeOrigin } : baseHeaders;
    let res = await requestPublicUrl(rawUrl, {
      headers: activeHeaders,
      timeout: 1800,
      maxContentLength: 1024 * 1024,
      responseType: 'text',
      validateStatus: () => true,
    }, true);

    const hasValidBody = res.status >= 200 && res.status < 300 && typeof res.data === 'string' && res.data.includes('#EXTM3U');
    const manifestCorsBlocked =
      hasValidBody &&
      checkingDirectBrowser &&
      Boolean(res.headers && typeof res.headers === 'object') &&
      !isCorsAllowedForOrigin(res.headers['access-control-allow-origin'], probeOrigin);

    if (checkingDirectBrowser && (!hasValidBody || manifestCorsBlocked)) {
      effectiveNeedsProxy = true;
      activeHeaders = baseHeaders;
      if (!hasValidBody) {
        res = await requestPublicUrl(rawUrl, {
          headers: activeHeaders,
          timeout: 1800,
          maxContentLength: 1024 * 1024,
          responseType: 'text',
          validateStatus: () => true,
        }, true);
      }
    }

    if (res.status < 200 || res.status >= 300 || typeof res.data !== 'string' || !res.data.includes('#EXTM3U')) {
      return failResult;
    }

    const inspection = inspectPlaylistLines(res.data, res.config.url);
    if (inspection.variantHeights.length > 0 && inspection.maxVariantHeight < MIN_BILINGUAL_HEIGHT) {
      return failResult;
    }
    if (originalLanguage && !areAudioTracksCompatibleWithOrigin(inspection.audioTracks, originalLanguage)) {
      return failResult;
    }

    let mediaInspection = inspection;
    let targetUri = '';
    if (inspection.isMaster && inspection.variantEntries.length > 0) {
      const sorted = [...inspection.variantEntries].sort((a, b) => (b.height || 0) - (a.height || 0));
      targetUri = sorted[0]?.url || '';
    } else if (inspection.mediaSegments.length > 0) {
      targetUri = inspection.mediaSegments[0];
    }
    if (!targetUri) return failResult;

    if (inspection.isMaster) {
      const varRes = await requestPublicUrl(targetUri, {
        headers: activeHeaders,
        timeout: 1600,
        maxContentLength: 2 * 1024 * 1024,
        responseType: 'text',
        validateStatus: () => true,
      }, true);
      if (varRes.status < 200 || varRes.status >= 300 || typeof varRes.data !== 'string' || !varRes.data.includes('#EXTM3U')) {
        return failResult;
      }
      if (!effectiveNeedsProxy && varRes.headers && typeof varRes.headers === 'object' &&
          !isCorsAllowedForOrigin(varRes.headers['access-control-allow-origin'], probeOrigin)) {
        effectiveNeedsProxy = true;
      }
      mediaInspection = inspectPlaylistLines(varRes.data, varRes.config.url);
      if (!mediaInspection.mediaSegments.length) return failResult;
      targetUri = mediaInspection.mediaSegments[0];
    }

    const firstKeyUri = Array.isArray(mediaInspection.keyUris) ? mediaInspection.keyUris[0] : '';
    const resumeIndices = pickSegmentIndicesForResume(
      mediaInspection.mediaSegments,
      mediaInspection.mediaSegmentDurations,
      savedTime
    );
    const segmentProbeUris = [targetUri];
    for (const idx of resumeIndices) {
      const segUri = mediaInspection.mediaSegments[idx];
      if (segUri && !segmentProbeUris.includes(segUri)) {
        segmentProbeUris.push(segUri);
      }
    }
    const probeTasks = segmentProbeUris.map((segUri) =>
      probeQuickStreamAsset(segUri, {
        headers: activeHeaders,
        timeout: 1600,
        probeOrigin,
        checkCors: !effectiveNeedsProxy,
        checkMediaBytes: true,
      })
    );
    if (firstKeyUri) {
      probeTasks.push(
        probeQuickStreamAsset(firstKeyUri, {
          headers: activeHeaders,
          timeout: 1400,
          probeOrigin,
          checkCors: !effectiveNeedsProxy,
          checkMediaBytes: false,
        })
      );
    }

    const probeResults = await Promise.all(probeTasks);
    if (probeResults.some((item) => !item.ok)) {
      return failResult;
    }
    if (probeResults.some((item) => item.corsBlocked)) {
      effectiveNeedsProxy = true;
    }
    return { ok: true, needsProxy: effectiveNeedsProxy };
  } catch {
    return failResult;
  }
}

async function quickProbeSavedSub(subMeta) {
  if (!subMeta?.url || !/^https?:\/\//i.test(subMeta.url)) return { ok: false, sig: null };
  if (isSubdlZipUrl(subMeta.url)) {
    const zipRes = await fetchSubdlZipText(subMeta.url, { requestPublicUrl, timeout: 3800 });
    if (!zipRes.ok) return { ok: false, sig: null };
    const sig = extractVttTimingSignature(zipRes.text);
    if (sig.valid) setCachedSubtitleSignature(subMeta, sig);
    return { ok: sig.valid, sig };
  }
  try {
    const headers = buildQuickProbeHeaders(subMeta.referer);
    const res = await requestPublicUrl(subMeta.url, {
      headers,
      timeout: 2000,
      maxContentLength: 512 * 1024,
      responseType: 'text',
      validateStatus: () => true,
    }, true);
    if (res.status < 200 || res.status >= 300 || typeof res.data !== 'string') {
      return { ok: false, sig: null };
    }
    const sig = extractVttTimingSignature(sanitizeSubtitleText(res.data));
    if (sig.valid) setCachedSubtitleSignature(subMeta, sig);
    return { ok: sig.valid, sig };
  } catch {
    return { ok: false, sig: null };
  }
}

function buildValidSavedQuickPayload({
  cleanOrigin,
  startedAt,
  cleanId,
  mediaType,
  normSeason,
  normEpisode,
  savedMeta,
  rawUrl,
  referer,
  apid,
  minExp,
  savedVi,
  savedEn,
  recomputedViOffset,
  needsProxyOverride,
}) {
  const needsProxy = typeof needsProxyOverride === 'boolean'
    ? (needsProxyOverride || Boolean(referer))
    : Boolean(savedMeta.needsProxy || referer);
  const playableUrl = needsProxy
    ? buildProxyUrl(cleanOrigin, rawUrl, referer, { apid, registerHost: false })
    : rawUrl;
  const enSavedOffset = Number(savedEn.autoOffsetSec) || 0;

  const formatSavedSub = (sub, lang, computedOffset) => {
    if (!sub) return null;
    const subRef = String(sub.referer || '');
    return {
      id: sub.id || `${lang}-saved`,
      lang,
      label: sub.label || (lang === 'vi' ? 'Tiếng Việt' : 'English'),
      url: sub.url,
      proxiedUrl: buildProxyUrl(cleanOrigin, sub.url, subRef, { registerHost: false }),
      referer: subRef,
      sourceSig: sub.sourceSig,
      expiresAt: extractUrlTokenExpiryMs(sub.url),
      autoOffsetSec: typeof computedOffset === 'number' ? computedOffset : (Number(sub.autoOffsetSec) || 0),
    };
  };

  const viSub = formatSavedSub(savedVi, 'vi', recomputedViOffset);
  const enSub = formatSavedSub(savedEn, 'en', enSavedOffset);
  const slot1 = {
    slot: 'bilingual-1',
    number: 1,
    label: 'Server 1',
    available: true,
    playableUrl,
    rawUrl,
    referer,
    needsProxy,
    apid,
    sourceSig: savedMeta.sourceSig,
    expiresAt: minExp,
    quality: savedMeta.quality || 'HD',
    qualities: [],
    fallbacks: [],
    viSub,
    enSub,
    extraViSubs: viSub ? [viSub] : [],
    extraEnSubs: enSub ? [enSub] : [],
    meta: {
      provider: savedMeta.originGroup || savedMeta.provider || 'saved',
      viaAdapter: savedMeta.provider || '',
      streamId: '',
      originHost: getHostname(rawUrl),
      audio: '',
    },
  };

  return {
    ok: true,
    cached: false,
    quickChecked: true,
    quickStatus: 'valid',
    totalMs: Date.now() - startedAt,
    tmdbId: cleanId,
    type: mediaType,
    season: normSeason,
    episode: normEpisode,
    originalLanguage: savedMeta.originalLanguage || 'en',
    available: true,
    hasViSub: true,
    hasEnSub: true,
    isBilingualReady: true,
    servers: [slot1, createEmptyBilingualSlot(2), createEmptyBilingualSlot(3)],
    fallbacks: [],
    viSubtitles: viSub ? [viSub] : [],
    enSubtitles: enSub ? [enSub] : [],
  };
}

function buildReusableSavedSubRun(savedVi, savedEn, cleanOrigin) {
  const buildDonorTrack = (sub, lang) => ({
    id: sub.id || `${lang}-saved`,
    lang,
    label: sub.label || (lang === 'vi' ? 'Tiếng Việt' : 'English'),
    url: sub.url,
    proxiedUrl: buildProxyUrl(cleanOrigin, sub.url, String(sub.referer || ''), { registerHost: false }),
  });
  return {
    providerKey: '_saved_subs',
    transient: false,
    matched: { reliableMatch: true },
    streams: [{
      id: 'saved-donor',
      rawUrl: '',
      playableUrl: '',
      subtitleDonorOnly: true,
      subtitles: [
        buildDonorTrack(savedVi, 'vi'),
        buildDonorTrack(savedEn, 'en'),
      ],
    }],
  };
}

/**
 * Fast-path verification of a previously saved bilingual link/subtitles:
 * 1. Check warm RAM/Redis cache first.
 * 2. Reuse fresh token-bounded savedMeta immediately, or probe saved video/subtitles independently so live subs survive video expiry.
 * 3. Refresh targeted saved/hinted provider (~1.5-3s), reusing live saved subs first when available.
 * 4. Fall back to full resolveBilingualSources(), reusing TMDB context & clean Step 3 runs.
 */
async function quickCheckBilingualSource({ type = 'movie', tmdbId, season = 1, episode = 1, savedMeta, serverOrigin, forceRefresh = false, savedTime = 0 }) {
  const startedAt = Date.now();
  const mediaType = type === 'tv' ? 'tv' : 'movie';
  const cleanId = String(tmdbId || '').trim();
  const normSeason = mediaType === 'tv' ? Math.max(1, Number(season) || 1) : 1;
  const normEpisode = mediaType === 'tv' ? Math.max(1, Number(episode) || 1) : 1;
  const cleanOrigin = String(serverOrigin || 'http://localhost:3001').replace(/\/+$/, '');
  const cacheKey = `${cleanOrigin}|${mediaType}|${cleanId}|${normSeason}|${normEpisode}`;
  const redisKey = buildRedisResolveKey(mediaType, cleanId, normSeason, normEpisode);
  const hintKey = buildRedisHintKey(mediaType, cleanId, normSeason, normEpisode);

  // 1) Warm full cache hit (RAM / Redis) — returns cached strict ready/empty result immediately unless forceRefresh is set
  const cached = forceRefresh ? null : await readCachedPayload({ cacheKey, redisKey, cleanOrigin });
  if (cached) {
    if (cached.available && cached.isBilingualReady) {
      return { ...cached, quickChecked: false, totalMs: Date.now() - startedAt };
    }
    if (cached.ok && !cached.available) {
      return { ...cached, quickChecked: false, totalMs: Date.now() - startedAt };
    }
  }

  const rawUrl = typeof savedMeta?.rawUrl === 'string' ? savedMeta.rawUrl.trim() : '';
  const quickInflightKey = `${cacheKey}|${rawUrl}${forceRefresh ? '|force' : ''}`;
  if (quickInflightRequests.has(quickInflightKey)) {
    return quickInflightRequests.get(quickInflightKey);
  }

  const job = (async () => {
    // 2) Try server-signed saved stream + BOTH subtitles directly if >= 720p, token fresh, and audio valid
    const hasValidRaw = /^https?:\/\//i.test(rawUrl) && !LOW_RES_URL_OR_LABEL_RX.test(rawUrl);
    const savedHeight = parseQualityHeight(savedMeta?.quality);
    const hasAcceptableSavedHeight = savedHeight === 0 || savedHeight >= MIN_BILINGUAL_HEIGHT;
    const savedVi = savedMeta?.viSub?.url && /^https?:\/\//i.test(savedMeta.viSub.url) ? savedMeta.viSub : null;
    const savedEn = savedMeta?.enSub?.url && /^https?:\/\//i.test(savedMeta.enSub.url) ? savedMeta.enSub : null;
    const referer = String(savedMeta?.referer || '');
    const apid = Number(savedMeta?.apid) || 0;
    const viRef = String(savedVi?.referer || '');
    const enRef = String(savedEn?.referer || '');
    const hasTrustedSavedMeta =
      Boolean(savedMeta && savedVi && savedEn) &&
      verifySavedSource({ url: rawUrl, ref: referer, apid, sig: savedMeta.sourceSig }) &&
      verifySavedSource({ url: savedVi.url, ref: viRef, apid: 0, sig: savedVi.sourceSig }) &&
      verifySavedSource({ url: savedEn.url, ref: enRef, apid: 0, sig: savedEn.sourceSig });

    let reusableSubRun = null;

    if (hasTrustedSavedMeta && (forceRefresh || (hasValidRaw && hasAcceptableSavedHeight))) {
      const videoUrlExp = extractUrlTokenExpiryMs(rawUrl);
      const savedExpiresAt = Number(savedMeta.expiresAt) || 0;
      const viExp = extractUrlTokenExpiryMs(savedVi.url);
      const enExp = extractUrlTokenExpiryMs(savedEn.url);
      const effectiveVideoExp = videoUrlExp > 0 ? videoUrlExp : savedExpiresAt;
      const expiries = [savedExpiresAt, videoUrlExp, viExp, enExp].filter((x) => x > 0);
      const minExp = expiries.length > 0 ? Math.min(...expiries) : 0;

      const isVideoExplicitExpired = forceRefresh || (effectiveVideoExp > 0 && !isExpiryStillFresh(effectiveVideoExp));

      const [videoProbe, viProbe, enProbe] = await Promise.all([
        isVideoExplicitExpired
          ? Promise.resolve({ ok: false, needsProxy: Boolean(savedMeta.needsProxy) })
          : quickProbeSavedVideo(rawUrl, referer, savedMeta.originalLanguage || '', {
              needsProxy: Boolean(savedMeta.needsProxy),
              savedTime,
            }),
        quickProbeSavedSub(savedVi),
        quickProbeSavedSub(savedEn),
      ]);

      if (videoProbe.ok && viProbe.ok && enProbe.ok) {
        const enSavedOffset = Number(savedEn.autoOffsetSec) || 0;
        const recomputedViOffset =
          enSavedOffset === 0 &&
          viProbe.sig?.valid && viProbe.sig.times.length > 0 && enProbe.sig?.valid && enProbe.sig.times.length > 0
            ? computeTimingAlignment(viProbe.sig, enProbe.sig).autoOffsetSec
            : (Number(savedVi.autoOffsetSec) || 0);

        return buildValidSavedQuickPayload({
          cleanOrigin,
          startedAt,
          cleanId,
          mediaType,
          normSeason,
          normEpisode,
          savedMeta,
          rawUrl,
          referer,
          apid,
          minExp,
          savedVi,
          savedEn,
          recomputedViOffset,
          needsProxyOverride: videoProbe.needsProxy,
        });
      }

      if (viProbe.ok && enProbe.ok) {
        reusableSubRun = buildReusableSavedSubRun(savedVi, savedEn, cleanOrigin);
      }
    }

    // 3) Saved link expired or failed probe — do targeted single-provider refresh using saved provider or Redis hint
    let hintProvider = typeof savedMeta?.provider === 'string' ? savedMeta.provider.trim() : '';
    const subFlags = extractQuickHintSubFlags({
      viId: savedVi?.id || '',
      viUrl: savedVi?.url || '',
      enId: savedEn?.id || '',
      enUrl: savedEn?.url || '',
    });
    if (hasRedisConfigured()) {
      try {
        const remoteHint = await redis.get(hintKey);
        if (remoteHint && typeof remoteHint === 'object') {
          if ((!hintProvider || !Object.hasOwn(PROVIDER_HANDLERS, hintProvider)) &&
              remoteHint.provider && Object.hasOwn(PROVIDER_HANDLERS, remoteHint.provider)) {
            hintProvider = remoteHint.provider;
          }
          for (const flagKey of ['needsVsmovSub', 'needsOpenSub', 'needsOnetouchSub', 'needsMegaplaySub', 'needsSubdlSub']) {
            subFlags[flagKey] = Boolean(subFlags[flagKey] || remoteHint[flagKey]);
          }
        }
      } catch {
        // ignore hint read failure
      }
    }

    let seedCtx = null;
    const seedRuns = [];
    if (reusableSubRun) {
      seedRuns.push(reusableSubRun);
    }

    if (hintProvider && Object.hasOwn(PROVIDER_HANDLERS, hintProvider)) {
      try {
        const tmdbResolved = await resolveTmdbContext(mediaType, cleanId);
        const ctx = tmdbResolved.context;
        seedCtx = ctx;

        const isReusableRun = (run) =>
          Boolean(run && !run.transient && run.providerKey && run.providerKey !== '_timeout');

        // 3a) When both saved subtitles are still alive, refresh ONLY the single video provider first
        if (reusableSubRun) {
          const videoOnlyRuns = await runProvidersWithSmartEarlySettle({
            providerKeys: [hintProvider],
            ctx,
            mediaType,
            season: normSeason,
            episode: normEpisode,
            cleanOrigin,
            baseRuns: seedRuns,
            allowSingleGroupEarlySettle: true,
          });
          for (const run of videoOnlyRuns) {
            if (isReusableRun(run) && !seedRuns.some((s) => s.providerKey === run.providerKey)) {
              seedRuns.push(run);
            }
          }
          const videoOnlyPayload = await buildBilingualPayloadFromRuns({
            completedRuns: videoOnlyRuns,
            ctx,
            mediaType,
            season: normSeason,
            episode: normEpisode,
            startedAt,
            extraMeta: {
              quickChecked: true,
              quickStatus: 'refreshed',
            },
          });
          if (videoOnlyPayload.available && videoOnlyPayload.isBilingualReady) {
            await persistFullCacheAndHint({ cacheKey, redisKey, hintKey, payload: videoOnlyPayload });
            return videoOnlyPayload;
          }
        }

        // 3b) Otherwise (or if saved subs didn't match the refreshed video cut), fetch hinted sub partners too
        const fastKeys = [hintProvider];
        const pushUniqueKey = (k) => {
          if (k && Object.hasOwn(PROVIDER_HANDLERS, k) && !fastKeys.includes(k)) {
            fastKeys.push(k);
          }
        };
        if (subFlags.needsVsmovSub) pushUniqueKey('vsmov');
        if (subFlags.needsOpenSub && ctx.imdbId) pushUniqueKey('opensubtitles');
        if (subFlags.needsOnetouchSub) pushUniqueKey('onetouchtv');
        if (subFlags.needsMegaplaySub) pushUniqueKey('megaplay');
        if (
          !subFlags.needsVsmovSub &&
          !subFlags.needsOpenSub &&
          !subFlags.needsOnetouchSub &&
          hintProvider !== 'cinejoy' &&
          hintProvider !== 'megaplay'
        ) {
          pushUniqueKey('vsmov');
          if (ctx.imdbId) pushUniqueKey('opensubtitles');
        }
        if (subFlags.needsSubdlSub && hasSubdlKeyConfigured() && !isSubdlApiBlocked() && !isSubdlDlBlocked()) {
          pushUniqueKey('subdl');
        }

        const alreadySeeded = new Set(seedRuns.map((r) => r.providerKey));
        const remainingFastKeys = fastKeys.filter((k) => !alreadySeeded.has(k));

        if (remainingFastKeys.length > 0) {
          const fastRuns = await runProvidersWithSmartEarlySettle({
            providerKeys: remainingFastKeys,
            ctx,
            mediaType,
            season: normSeason,
            episode: normEpisode,
            cleanOrigin,
            baseRuns: seedRuns,
            allowSingleGroupEarlySettle: true,
          });

          for (const run of fastRuns) {
            if (isReusableRun(run) && !seedRuns.some((s) => s.providerKey === run.providerKey)) {
              seedRuns.push(run);
            }
          }

          const fastPayload = await buildBilingualPayloadFromRuns({
            completedRuns: fastRuns,
            ctx,
            mediaType,
            season: normSeason,
            episode: normEpisode,
            startedAt,
            extraMeta: {
              quickChecked: true,
              quickStatus: 'refreshed',
            },
          });

          if (fastPayload.available && fastPayload.isBilingualReady) {
            await persistFullCacheAndHint({ cacheKey, redisKey, hintKey, payload: fastPayload });
            return fastPayload;
          }
        }
      } catch {
        // Fall through to full multi-provider resolve
      }
    }

    // 4) Fallback to full multi-provider resolve (reusing TMDB ctx + clean Step 3 runs)
    const full = await resolveBilingualSources({
      type: mediaType,
      tmdbId: cleanId,
      season: normSeason,
      episode: normEpisode,
      serverOrigin: cleanOrigin,
      forceRefresh: true,
      seedCtx,
      seedRuns,
    });
    return { ...full, quickChecked: false, quickStatus: 'full_fallback' };
  })();

  quickInflightRequests.set(quickInflightKey, job);
  try {
    return await job;
  } finally {
    quickInflightRequests.delete(quickInflightKey);
  }
}

module.exports = {
  getBilingualAvailability,
  resolveBilingualSources,
  quickCheckBilingualSource,
  extractUrlTokenExpiryMs,
};
