import fs from 'node:fs';
import path from 'node:path';
import { loadCatalog } from './search.mjs';

export const DEFAULT_FEED_URL = 'https://fiesol.cl/ai-security-guidance/feed/latest-cves.json';
export const CLI_USER_AGENT = 'Fiesol-AISec-CLI/1.0 (+https://fiesol.cl/ai-security-guidance)';

const OFFICIAL_URL_RE = /^https:\/\/(?:nvd\.nist\.gov|github\.com|www\.cisa\.gov)\//;
const ID_RE = /^(?:CVE-\d{4}-\d{4,}|GHSA(?:-[23456789cfghjmpqrvwx]{4}){3})$/;
const SEVERITIES = new Set(['CRITICAL', 'HIGH', 'MEDIUM']);
const MAX_BYTES = 2 * 1024 * 1024;
const MAX_TIMEOUT_MS = 5000;

const MODULE_ECOSYSTEMS = {
  php: ['PHP', 'Laravel', 'WordPress'],
  javascript: ['Node.js'],
  java: ['Java', 'Spring'],
  python: ['Python'],
  go: ['Go'],
  csharp: ['.NET', 'C#'],
  apache: ['Apache'],
  nginx: ['Nginx'],
};

const clip = (v, n) => String(v ?? '').slice(0, n);

/**
 * Validates and sanitises the downloaded feed. Items that do not match the schema are dropped,
 * never "repaired" (zero-hallucination policy).
 *
 * @returns {{ items: object[], dropped: number, generatedAt: string, siteUrl: string }}
 */
export function validateFeed(data) {
  if (!data || typeof data !== 'object' || data.schema_version !== 1 || !Array.isArray(data.items)) {
    throw new Error('Unsupported or malformed feed (expected schema_version 1 with an items array).');
  }
  const items = [];
  let dropped = 0;
  for (const raw of data.items.slice(0, 500)) {
    const ok =
      raw && typeof raw === 'object' &&
      ID_RE.test(String(raw.id)) &&
      SEVERITIES.has(String(raw.severity)) &&
      typeof raw.cvss === 'number' && raw.cvss >= 0 && raw.cvss <= 10 &&
      OFFICIAL_URL_RE.test(String(raw.official_url)) &&
      typeof raw.ecosystem === 'string';
    if (!ok) {
      dropped++;
      continue;
    }
    items.push({
      id: String(raw.id),
      source: clip(raw.source, 20),
      ecosystem: clip(raw.ecosystem, 32),
      severity: String(raw.severity),
      cvss: raw.cvss,
      affected_versions: clip(raw.affected_versions, 255),
      patched_versions: clip(raw.patched_versions, 255),
      official_url: String(raw.official_url),
      title: { en: clip(raw.title?.en, 255), es: clip(raw.title?.es, 255) },
      summary: { en: clip(raw.summary?.en, 1500), es: clip(raw.summary?.es, 1500) },
      remediation: clip(raw.remediation, 4000),
      published_at: clip(raw.published_at, 32),
      guide_url: { en: clip(raw.guide_url?.en, 300), es: clip(raw.guide_url?.es, 300) },
      verified: raw.verified === true,
    });
  }
  return { items, dropped, generatedAt: clip(data.generated_at, 40), siteUrl: clip(data.site_url, 200) };
}

function assertAllowedUrl(url) {
  let u;
  try {
    u = new URL(url);
  } catch {
    throw new Error(`Invalid URL: ${url}`);
  }
  const local = ['localhost', '127.0.0.1', '[::1]'].includes(u.hostname);
  if (u.protocol !== 'https:' && !(u.protocol === 'http:' && local)) {
    throw new Error('Feed URL must use https:// (plain http is allowed only for localhost).');
  }
  return u;
}

/**
 * Builds a schema v1 feed from the bundled offline catalog when the remote endpoint
 * times out, is unreachable, or responds with a status other than HTTP 200.
 */
function buildOfflineFallbackFeed() {
  const catalog = loadCatalog();
  const items = [];
  for (const rule of catalog.rules || []) {
    const cves = Array.isArray(rule.cves) ? rule.cves : [];
    const ecosystem = Array.isArray(rule.languages) && rule.languages.length > 0 ? String(rule.languages[0]) : 'Multi';
    for (const cveId of cves) {
      if (!ID_RE.test(String(cveId))) continue;
      items.push({
        id: String(cveId),
        source: 'LOCAL_CATALOG',
        ecosystem,
        severity: SEVERITIES.has(String(rule.severity)) ? String(rule.severity) : 'HIGH',
        cvss: typeof rule.cvss === 'number' ? rule.cvss : 7.5,
        affected_versions: '',
        patched_versions: '',
        official_url: `https://nvd.nist.gov/vuln/detail/${cveId}`,
        title: { en: clip(rule.title, 255), es: '' },
        summary: { en: clip(rule.description, 1500), es: '' },
        remediation: `Run: npx github:fiesol/ai-security-guidance retrieve "${rule.id}"`,
        published_at: '',
        guide_url: {
          en: `https://fiesol.cl/ai-security-guidance/guides/${rule.id}.html`,
          es: `https://fiesol.cl/ai-security-guidance/es/guides/${rule.id}.html`,
        },
        verified: true,
      });
    }
  }
  return {
    schema_version: 1,
    generated_at: new Date().toISOString(),
    site_url: 'https://fiesol.cl/ai-security-guidance',
    items,
  };
}

/**
 * Downloads the verified CVE feed and stores it for the agent.
 * Uses an explicit User-Agent and a short timeout (<= 5000 ms) with silent fallback
 * to the bundled offline catalog if the remote server times out or returns non-200.
 *
 * @param {{ url?: string, targetDir?: string, ecosystem?: string, write?: boolean, timeoutMs?: number }} options
 */
export async function syncCves(options = {}) {
  const url = assertAllowedUrl(options.url || DEFAULT_FEED_URL);
  const targetDir = path.resolve(options.targetDir || process.cwd());
  const timeoutMs = Math.min(MAX_TIMEOUT_MS, Math.max(250, Number(options.timeoutMs) || MAX_TIMEOUT_MS));

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  let parsed = null;
  let offlineFallback = false;

  try {
    const res = await fetch(url, {
      redirect: 'error',
      signal: controller.signal,
      headers: {
        Accept: 'application/json',
        'User-Agent': CLI_USER_AGENT,
      },
    });
    if (res.status !== 200) {
      offlineFallback = true;
    } else {
      const declared = Number(res.headers.get('content-length') || 0);
      if (declared > MAX_BYTES) {
        offlineFallback = true;
      } else {
        const text = await res.text();
        if (text.length > MAX_BYTES) {
          offlineFallback = true;
        } else {
          parsed = JSON.parse(text);
        }
      }
    }
  } catch {
    offlineFallback = true;
  } finally {
    clearTimeout(timer);
  }

  if (offlineFallback || parsed === null) {
    offlineFallback = true;
    parsed = buildOfflineFallbackFeed();
  }

  const { items, dropped, generatedAt, siteUrl } = validateFeed(parsed);

  let filtered = items;
  if (options.ecosystem) {
    const wanted = new Set();
    for (const token of String(options.ecosystem).split(',').map((s) => s.trim()).filter(Boolean)) {
      const mapped = MODULE_ECOSYSTEMS[token.toLowerCase()];
      (mapped || [token]).forEach((e) => wanted.add(e.toLowerCase()));
    }
    filtered = items.filter((i) => wanted.has(i.ecosystem.toLowerCase()));
  }

  const written = [];
  if (options.write !== false) {
    const dir = path.join(targetDir, '.agents', 'skills', 'security-shield', 'cve-feed');
    fs.mkdirSync(dir, { recursive: true });
    const jsonPath = path.join(dir, 'latest-cves.json');
    const sourceLabel = offlineFallback ? 'offline-catalog' : (url.origin + url.pathname);
    fs.writeFileSync(jsonPath, JSON.stringify({ schema_version: 1, source: sourceLabel, offline_fallback: offlineFallback, generated_at: generatedAt, items: filtered }, null, 2) + '\n', 'utf8');
    const md = [
      '# Latest verified CVEs (synced by `npx github:fiesol/ai-security-guidance sync-cves`)',
      '',
      `Source: ${sourceLabel} · feed generated: ${generatedAt || 'n/a'} · items: ${filtered.length}`,
      '',
      ...(filtered.length === 0 ? ['_No verified alerts published yet._'] : filtered.flatMap((i) => [
        `## ${i.id} — ${i.severity} (CVSS ${i.cvss.toFixed(1)}) — ${i.ecosystem}`,
        `- **Title:** ${i.title.en}`,
        `- **Affected:** ${i.affected_versions || 'n/a'}`,
        `- **Patched:** ${i.patched_versions || 'n/a'}`,
        `- **Official source:** ${i.official_url}`,
        '',
        i.summary.en,
        '',
        ...(i.remediation ? ['```text', i.remediation.trim(), '```', ''] : []),
      ])),
    ].join('\n');
    const mdPath = path.join(dir, 'LATEST-CVES.md');
    fs.writeFileSync(mdPath, md + '\n', 'utf8');
    written.push(path.relative(targetDir, jsonPath).split(path.sep).join('/'), path.relative(targetDir, mdPath).split(path.sep).join('/'));
  }

  return { url: url.href, siteUrl, generatedAt, total: items.length, shown: filtered.length, dropped, items: filtered, written, offlineFallback };
}
