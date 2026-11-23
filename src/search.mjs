import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const RULES_DIR = path.resolve(__dirname, '..', 'rules');
const INDEX_PATH = path.join(RULES_DIR, 'index.json');

const SYNONYM_MAP = {
  sqli: ['sql', 'injection', 'prepared', 'pdo'],
  xss: ['cross-site', 'scripting', 'htmlspecialchars', 'csp', 'escaping'],
  idor: ['access', 'control', 'authorization', 'authz', 'bola', 'ownership'],
  bola: ['access', 'control', 'authorization', 'idor'],
  rce: ['remote', 'code', 'execution', 'cgi', 'argument', 'injection', 'deserialization', 'uploads'],
  htaccess: ['directory', 'hardening', 'uploads', 'indexes', '403', 'forbidden', 'apache'],
  '403': ['forbidden', 'htaccess', 'directory', 'hardening', 'index.html'],
  upload: ['uploads', 'file', 'magic', 'bytes', 'mime', 'finfo', 'htaccess'],
  uploads: ['upload', 'file', 'magic', 'bytes', 'mime', 'htaccess', 'directory'],
  csrf: ['token', 'hash_equals', 'cookie', 'samesite', 'brute', 'force'],
  ssrf: ['axios', 'uricomponentsbuilder', 'fetch', 'url'],
  env: ['.env', 'secrets', 'gitignore', 'credentials', 'dotfiles'],
};

let cachedCatalog = null;

/**
 * Loads and caches the rules catalog from rules/index.json.
 */
export function loadCatalog() {
  if (cachedCatalog) {
    return cachedCatalog;
  }
  const raw = fs.readFileSync(INDEX_PATH, 'utf8');
  cachedCatalog = JSON.parse(raw);
  return cachedCatalog;
}

/**
 * Tokenizes a query string into normalized alphanumeric search tokens,
 * expanding domain synonyms for higher recall with minimal token overhead.
 *
 * @param {string} text
 * @returns {string[]}
 */
function tokenizeQuery(text) {
  const baseTokens = String(text || '')
    .toLowerCase()
    .replace(/[^a-z0-9._-]+/g, ' ')
    .trim()
    .split(/\s+/)
    .filter((t) => t.length > 1);

  const expanded = new Set(baseTokens);
  for (const token of baseTokens) {
    const clean = token.replace(/^\.+|\.+$/g, '');
    if (clean.length > 1) {
      expanded.add(clean);
    }
    if (SYNONYM_MAP[clean]) {
      for (const syn of SYNONYM_MAP[clean]) {
        expanded.add(syn);
      }
    }
  }
  return Array.from(expanded);
}

/**
 * Searches the local security rules catalog and ranks matches by token relevance.
 *
 * @param {string} query
 * @param {{ limit?: number }} options
 * @returns {Array<{ id: string, title: string, category: string, severity: string, cvss: number, cves: string[], description: string, score: number }>}
 */
export function searchRules(query, options = {}) {
  const limit = Number.isInteger(options.limit) && options.limit > 0 ? options.limit : 5;
  const catalog = loadCatalog();
  const rawQueryLower = String(query || '').toLowerCase().trim();
  const tokens = tokenizeQuery(rawQueryLower);

  if (tokens.length === 0) {
    return catalog.rules.slice(0, limit).map((rule) => ({
      id: rule.id,
      title: rule.title,
      category: rule.category,
      severity: rule.severity,
      cvss: rule.cvss,
      cves: rule.cves,
      description: rule.description,
    }));
  }

  const scored = [];

  for (const rule of catalog.rules) {
    let score = 0;
    const idLower = rule.id.toLowerCase();
    const titleLower = rule.title.toLowerCase();
    const descLower = rule.description.toLowerCase();
    const tagsLower = (rule.tags || []).map((t) => t.toLowerCase());
    const langsLower = (rule.languages || []).map((l) => l.toLowerCase());
    const cvesLower = (rule.cves || []).map((c) => c.toLowerCase());

    // Exact or substring query bonus
    if (idLower === rawQueryLower || cvesLower.includes(rawQueryLower)) {
      score += 100;
    } else if (idLower.includes(rawQueryLower) || titleLower.includes(rawQueryLower)) {
      score += 45;
    } else if (tagsLower.some((t) => t === rawQueryLower)) {
      score += 40;
    }

    for (const token of tokens) {
      if (cvesLower.some((cve) => cve === token || cve.includes(token))) {
        score += 35;
      }
      if (idLower.includes(token)) {
        score += 18;
      }
      if (titleLower.includes(token)) {
        score += 14;
      }
      if (tagsLower.some((tag) => tag === token)) {
        score += 16;
      } else if (tagsLower.some((tag) => tag.includes(token))) {
        score += 9;
      }
      if (langsLower.includes(token)) {
        score += 12;
      }
      if (descLower.includes(token)) {
        score += 6;
      }
    }

    if (score > 0 && rule.scope === 'core') {
      score += 8; // universal laws win ties against language/server modules
    }

    if (score > 0) {
      scored.push({
        id: rule.id,
        title: rule.title,
        category: rule.category,
        severity: rule.severity,
        cvss: rule.cvss,
        cves: rule.cves,
        description: rule.description,
        _score: score,
      });
    }
  }

  scored.sort((a, b) => b._score - a._score || b.cvss - a.cvss);

  return scored.slice(0, limit).map(({ _score, ...publicFields }) => publicFields);
}

/**
 * Retrieves the full markdown content of one or more comma-separated rule IDs.
 *
 * @param {string|string[]} idsInput
 * @returns {{ found: Array<{ id: string, title: string, category: string, severity: string, content: string }>, missing: string[] }}
 */
export function retrieveRules(idsInput) {
  const catalog = loadCatalog();
  const idList = Array.isArray(idsInput)
    ? idsInput
    : String(idsInput || '')
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean);

  const found = [];
  const missing = [];

  for (const requestedId of idList) {
    const normalized = requestedId.toLowerCase();
    const entry = catalog.rules.find(
      (r) =>
        r.id.toLowerCase() === normalized ||
        (r.cves && r.cves.some((cve) => cve.toLowerCase() === normalized))
    );

    if (!entry) {
      missing.push(requestedId);
      continue;
    }

    const filePath = path.join(RULES_DIR, entry.file);
    if (!fs.existsSync(filePath)) {
      missing.push(requestedId);
      continue;
    }

    const content = fs.readFileSync(filePath, 'utf8');
    found.push({
      id: entry.id,
      title: entry.title,
      category: entry.category,
      severity: entry.severity,
      cvss: entry.cvss,
      cves: entry.cves,
      content,
    });
  }

  return { found, missing };
}

/**
 * Lists all rules in the catalog, optionally filtered by category.
 *
 * @param {{ category?: string }} options
 */
export function listRules(options = {}) {
  const catalog = loadCatalog();
  let rules = options.category
    ? catalog.rules.filter((r) => r.category === options.category)
    : catalog.rules;
  if (options.module) {
    rules = rules.filter((r) => r.module === options.module);
  }

  return rules.map((r) => ({
    id: r.id,
    title: r.title,
    category: r.category,
    lawNumber: r.lawNumber,
    scope: r.scope,
    module: r.module,
    severity: r.severity,
    cvss: r.cvss,
    cves: r.cves,
    languages: r.languages,
    description: r.description,
  }));
}
