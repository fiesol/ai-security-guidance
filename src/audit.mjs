// aisec-audit-ignore-file: this scanner necessarily contains the dangerous patterns it searches for.
import fs from 'node:fs';
import path from 'node:path';
import { getCliMessages } from './i18n.mjs';

export const SEVERITIES = ['CRITICAL', 'HIGH', 'MEDIUM'];

const SKIP_DIRS = new Set(['.git', 'node_modules', 'vendor', '.cache', '__pycache__', '.venv', 'venv', 'target', 'obj']);
const DIR_CHECK_EXCLUDE = new Set(['.agents', '.cursor', '.claude', '.github', '.vscode', '.idea', 'src', 'tests', 'migrations', 'prisma', 'node_modules']);
const CODE_EXTS = new Set(['.php', '.phtml', '.inc', '.js', '.mjs', '.cjs', '.jsx', '.ts', '.tsx', '.py', '.java', '.go', '.cs']);
const UPLOAD_DIRS = new Set(['uploads', 'upload', 'images', 'img', 'media', 'files', 'attachments']);
const STATIC_DIRS = new Set(['assets', 'static']);
const SCRIPT_EXTS = new Set(['.php', '.phtml', '.phar', '.php3', '.php4', '.php5', '.php7', '.php8', '.py', '.sh', '.cgi', '.pl', '.asp', '.aspx', '.jsp']);
const TEST_DIRS = new Set(['tests', 'test', '__tests__', 'fixtures', 'node_modules']);
const MAX_FILE_BYTES = 1024 * 1024;

const P = (ids, severity, id, title, regex, exts) => ({ severity, id, title, regex, exts: new Set(exts), ids });
const JS = ['.js', '.mjs', '.cjs', '.jsx', '.ts', '.tsx'];
const ALL = [...CODE_EXTS];
const SQL_HEAD = '(?:SELECT\\b[^"\'`\\n]*\\bFROM|INSERT\\s+INTO|UPDATE\\s+\\w+\\s+SET|DELETE\\s+FROM)';

const CODE_PATTERNS = [
  P(0, 'CRITICAL', 'CODE_EVAL', 'eval() executes dynamic code', /(?<![\w$.>:])eval\s*\(/, ['.php', '.py', ...JS]),
  P(0, 'CRITICAL', 'CODE_UNSERIALIZE', 'unserialize() on untrusted data enables object-injection RCE (use json_decode)', /(?<![\w>:$])unserialize\s*\(/, ['.php', '.phtml', '.inc']),
  P(0, 'CRITICAL', 'CODE_PICKLE', 'pickle/marshal/unsafe yaml.load deserialization (use json / yaml.safe_load)', /\b(?:pickle|marshal)\.loads?\s*\(|\byaml\.load\s*\((?![^)]*Loader\s*=\s*(?:yaml\.)?C?SafeLoader)/, ['.py']),
  P(0, 'CRITICAL', 'CODE_BINARYFORMATTER', 'BinaryFormatter/NetDataContractSerializer are unsafe deserializers', /\b(?:BinaryFormatter|NetDataContractSerializer|LosFormatter)\b/, ['.cs']),
  P(0, 'CRITICAL', 'CODE_OBJECTINPUTSTREAM', 'ObjectInputStream without an ObjectInputFilter allowlist', /new\s+ObjectInputStream\s*\(/, ['.java']),
  P(0, 'CRITICAL', 'CODE_INCLUDE_USER_INPUT', 'include/require built from request input (LFI/RCE)', /\b(?:include|require)(?:_once)?\b\s*\(?\s*[^;\n]*\$_(?:GET|POST|REQUEST|COOKIE)/, ['.php', '.phtml', '.inc']),
  P(0, 'CRITICAL', 'SECRET_AWS_KEY', 'Hard-coded AWS access key id', /\bAKIA[0-9A-Z]{16}\b/, ALL),
  P(0, 'CRITICAL', 'SECRET_PRIVATE_KEY', 'Private key material committed in source', /-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----/, ALL),
  P(0, 'HIGH', 'CODE_SHELL_EXEC_PHP', 'Shell execution function (use proc_open with an argument array)', /(?<![\w>:$.])(?:shell_exec|system|passthru|popen|pcntl_exec|exec)\s*\(/, ['.php', '.phtml', '.inc']),
  P(0, 'HIGH', 'CODE_SHELL_EXEC_PY', 'os.system/os.popen/subprocess(shell=True) enables command injection', /\bos\.(?:system|popen)\s*\(|subprocess\.\w+\([^)]*shell\s*=\s*True/, ['.py']),
  P(0, 'HIGH', 'CODE_SHELL_EXEC_JS', 'child_process.exec/execSync spawns a shell (use execFile with an args array)', /child_process['"]?\)?\s*\.\s*exec(?:Sync)?\s*\(|(?<![\w$.])execSync\s*\(/, JS),
  P(0, 'HIGH', 'CODE_SHELL_EXEC_JAVA', 'Runtime.exec() with a command string', /Runtime\.getRuntime\(\)\.exec\s*\(/, ['.java']),
  P(0, 'HIGH', 'CODE_SHELL_EXEC_GO', 'exec.Command through a shell interpreter', /exec\.Command\(\s*"(?:sh|bash|cmd|powershell)"/, ['.go']),
  P(0, 'HIGH', 'CODE_SHELL_EXEC_CS', 'Process.Start with a command string', /Process\.Start\s*\(/, ['.cs']),
  P(0, 'HIGH', 'CODE_NEW_FUNCTION', 'new Function() compiles dynamic code', /new\s+Function\s*\(/, JS),
  P(0, 'HIGH', 'CODE_SQL_CONCAT', 'SQL built by string concatenation (use prepared statements)', new RegExp(`["'\`]\\s*${SQL_HEAD}\\b[^"'\`\\n]*["'\`]\\s*(?:\\.|\\+)\\s*[$\\w(]`, 'i'), ALL),
  P(0, 'HIGH', 'CODE_SQL_INTERPOLATION', 'SQL with interpolated variables (use prepared statements)', new RegExp(`["'\`]\\s*${SQL_HEAD}\\b[^"'\`\\n]*(?:\\$\\{|\\{\\$|\\$[a-zA-Z_]\\w*|%s|%\\()`, 'i'), ALL),
  P(0, 'HIGH', 'CODE_XSS_REACT', 'dangerouslySetInnerHTML renders raw HTML', /dangerouslySetInnerHTML/, JS),
  P(0, 'HIGH', 'CODE_XSS_INNERHTML', 'innerHTML assignment with dynamic data', /\.innerHTML\s*=(?!=)/, JS),
  P(0, 'HIGH', 'CODE_XSS_DOCWRITE', 'document.write() with dynamic data', /document\.write(?:ln)?\s*\(/, JS),
  P(0, 'HIGH', 'CODE_XSS_ECHO_REQUEST', 'Request input echoed without escaping', /(?:\becho\s+|<\?=\s*)\$_(?:GET|POST|REQUEST|COOKIE)/, ['.php', '.phtml', '.inc']),
  P(0, 'HIGH', 'CODE_UPLOAD_RAW_NAME', 'Uploaded file saved under the client-supplied name', /move_uploaded_file\s*\([^;]*\$_FILES\s*\[[^\]]+\]\s*\[\s*['"]name['"]\s*\]/, ['.php', '.phtml', '.inc']),
  P(0, 'HIGH', 'CODE_TLS_VERIFY_OFF', 'TLS certificate verification disabled', /InsecureSkipVerify\s*:\s*true|\bverify\s*=\s*False\b|rejectUnauthorized\s*:\s*false|CURLOPT_SSL_VERIFYPEER\s*,\s*(?:false|0)\b/, ALL),
  P(0, 'MEDIUM', 'CODE_XSS_RAW_HELPERS', 'Raw/unescaped HTML helper (Html.Raw / mark_safe)', /\bHtml\.Raw\s*\(|\bmark_safe\s*\(/, ['.cs', '.py']),
];

const CREDENTIAL_RE = /(?:password|passwd|pwd|secret|api[_-]?key|token)\s*[:=]\s*["'][^"'\s$]{8,}["']/i;
const PLACEHOLDER_RE = /CHANGE_ME|change-me|changeme|example|your[_-]|xxx|<[^>]+>|getenv|environ|process\.env|\.\.\.|placeholder|dummy|sample/i;
const COMMENT_RE = /^\s*(?:\/\/|#|\*|\/\*|<!--)/;

function toPosix(p) {
  return p.split(path.sep).join('/');
}

function readText(file) {
  try {
    const st = fs.statSync(file);
    if (!st.isFile() || st.size > MAX_FILE_BYTES) return null;
    return fs.readFileSync(file, 'utf8');
  } catch {
    return null;
  }
}

/** Minimal .gitignore matcher (basename patterns, negation, simple globs) sufficient for secret files. */
function buildGitignoreMatcher(root) {
  const text = readText(path.join(root, '.gitignore'));
  const rules = [];
  if (text) {
    for (const rawLine of text.split(/\r?\n/)) {
      const line = rawLine.trim();
      if (!line || line.startsWith('#')) continue;
      const negate = line.startsWith('!');
      let pattern = (negate ? line.slice(1) : line).replace(/^\//, '');
      if (pattern.endsWith('/')) continue;
      const re = new RegExp(
        '^' + pattern.split('/').pop().replace(/[.+^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*').replace(/\?/g, '.') + '$'
      );
      rules.push({ negate, re });
    }
  }
  return {
    exists: text !== null,
    ignored(basename) {
      let result = false;
      for (const r of rules) {
        if (r.re.test(basename)) result = !r.negate;
      }
      return result;
    },
  };
}

const SECRET_NAME_RE = /^(?:\.env(?:\..+)?|id_rsa|id_ed25519|credentials\.json|service-account.*\.json|.*\.(?:pem|key|p12|pfx|kdbx))$/i;
const SECRET_SAFE_RE = /\.(?:example|sample|template|dist)$/i;

/**
 * Compares two dotted semantic versions (e.g. "4.5.9" vs "4.6.1").
 * Returns -1 if a < b, 0 if equal, 1 if a > b, or null if either is not numeric semver.
 */
export function compareSemver(a, b) {
  const parse = (v) => {
    const clean = String(v || '').trim().replace(/^[vV^~=><\s]+/, '').split(/[-+]/)[0];
    if (!/^\d+(?:\.\d+)*$/.test(clean)) return null;
    return clean.split('.').map((n) => Number.parseInt(n, 10));
  };
  const pa = parse(a);
  const pb = parse(b);
  if (!pa || !pb) return null;
  const len = Math.max(pa.length, pb.length);
  for (let i = 0; i < len; i++) {
    const na = pa[i] ?? 0;
    const nb = pb[i] ?? 0;
    if (na < nb) return -1;
    if (na > nb) return 1;
  }
  return 0;
}

/**
 * Evaluates whether an installed semantic version falls inside an affected range expression
 * (supports "< 4.6.1", "<= 4.6.0", "= 4.5.9", ">= 1.0.0 < 4.6.1", and ";"-separated ranges).
 */
export function isVersionInAffectedRange(installedVersion, affectedRange) {
  if (!installedVersion || !affectedRange) return false;
  const clauses = String(affectedRange).split(/[;,]/).map((s) => s.trim()).filter(Boolean);
  for (const clause of clauses) {
    const constraints = [];
    const re = /(<=|<|>=|>|=)?\s*v?(\d+\.\d+(?:\.\d+)*)/g;
    let m;
    while ((m = re.exec(clause)) !== null) {
      constraints.push({ op: m[1] || '=', ver: m[2] });
    }
    if (constraints.length === 0) continue;
    const matchesAll = constraints.every(({ op, ver }) => {
      const cmp = compareSemver(installedVersion, ver);
      if (cmp === null) return false;
      if (op === '<') return cmp < 0;
      if (op === '<=') return cmp <= 0;
      if (op === '>') return cmp > 0;
      if (op === '>=') return cmp >= 0;
      return cmp === 0;
    });
    if (matchesAll) return true;
  }
  return false;
}

function normalizeComponentToken(str) {
  return String(str || '').toLowerCase().replace(/[^a-z0-9]+/g, ' ').trim();
}

/**
 * Extracts installed packages, plugins, and themes from local project manifests:
 *   - npm: package.json, package-lock.json
 *   - Composer: composer.json, composer.lock
 *   - WordPress: wp-content/plugins/* (*.php, readme.txt), wp-content/themes/* (style.css)
 */
export function extractInstalledComponents(rootDir) {
  const root = path.resolve(rootDir);
  const items = [];
  const seen = new Set();
  const pushItem = (ecosystem, name, slug, version, file) => {
    const cleanVer = String(version || '').trim().replace(/^[vV^~=\s]+/, '');
    if (!name || !/^\d+\.\d+/.test(cleanVer)) return;
    const key = `${ecosystem}:${normalizeComponentToken(name)}:${cleanVer}`;
    if (seen.has(key)) return;
    seen.add(key);
    items.push({ ecosystem, name: String(name).trim(), slug: String(slug || '').trim(), version: cleanVer, file });
  };

  // 1) package.json
  const pkgPath = path.join(root, 'package.json');
  const pkgText = readText(pkgPath);
  if (pkgText) {
    try {
      const pkg = JSON.parse(pkgText);
      for (const sec of ['dependencies', 'devDependencies']) {
        for (const [dep, ver] of Object.entries(pkg?.[sec] || {})) {
          if (typeof ver === 'string') pushItem('Node.js', dep, dep, ver, pkgPath);
        }
      }
    } catch { /* ignore invalid json */ }
  }

  // 2) package-lock.json
  const lockPath = path.join(root, 'package-lock.json');
  const lockText = readText(lockPath);
  if (lockText) {
    try {
      const lock = JSON.parse(lockText);
      for (const [pkgKey, meta] of Object.entries(lock?.packages || {})) {
        if (!pkgKey || !meta || typeof meta.version !== 'string') continue;
        const idx = pkgKey.lastIndexOf('node_modules/');
        const name = idx !== -1 ? pkgKey.slice(idx + 'node_modules/'.length) : pkgKey;
        if (name) pushItem('Node.js', name, name, meta.version, lockPath);
      }
    } catch { /* ignore invalid json */ }
  }

  // 3) composer.json
  const compPath = path.join(root, 'composer.json');
  const compText = readText(compPath);
  if (compText) {
    try {
      const comp = JSON.parse(compText);
      for (const [dep, ver] of Object.entries(comp?.require || {})) {
        if (dep === 'php' || dep.startsWith('ext-') || typeof ver !== 'string') continue;
        pushItem('PHP', dep, dep.split('/').pop() || dep, ver, compPath);
      }
    } catch { /* ignore invalid json */ }
  }

  // 4) composer.lock
  const compLockPath = path.join(root, 'composer.lock');
  const compLockText = readText(compLockPath);
  if (compLockText) {
    try {
      const cl = JSON.parse(compLockText);
      for (const list of [cl?.packages || [], cl?.['packages-dev'] || []]) {
        for (const p of list) {
          if (p?.name && p?.version) pushItem('PHP', p.name, String(p.name).split('/').pop() || p.name, p.version, compLockPath);
        }
      }
    } catch { /* ignore invalid json */ }
  }

  // 5) WordPress plugins (wp-content/plugins/*/*.php and readme.txt)
  const wpPluginsDir = path.join(root, 'wp-content', 'plugins');
  if (fs.existsSync(wpPluginsDir) && fs.statSync(wpPluginsDir).isDirectory()) {
    let dirs = [];
    try { dirs = fs.readdirSync(wpPluginsDir, { withFileTypes: true }); } catch { dirs = []; }
    for (const d of dirs) {
      if (!d.isDirectory()) continue;
      const pluginDir = path.join(wpPluginsDir, d.name);
      const slug = d.name;
      let foundPhp = false;
      try {
        for (const f of fs.readdirSync(pluginDir, { withFileTypes: true })) {
          if (!f.isFile() || !f.name.toLowerCase().endsWith('.php')) continue;
          const phpFile = path.join(pluginDir, f.name);
          const head = (readText(phpFile) || '').slice(0, 8192);
          const nameM = head.match(/^\s*\*?\s*Plugin Name:\s*(.+)$/im);
          const verM = head.match(/^\s*\*?\s*Version:\s*([^\r\n]+)/im);
          if (nameM && verM) {
            pushItem('WordPress', nameM[1].trim(), slug, verM[1].trim(), phpFile);
            foundPhp = true;
            break;
          }
        }
      } catch { /* ignore */ }
      if (!foundPhp) {
        const readmePath = path.join(pluginDir, 'readme.txt');
        const head = (readText(readmePath) || '').slice(0, 8192);
        const titleM = head.match(/^===\s*(.+?)\s*===/m);
        const tagM = head.match(/^\s*Stable tag:\s*([^\r\n]+)/im);
        if (tagM) {
          pushItem('WordPress', titleM ? titleM[1].trim() : slug, slug, tagM[1].trim(), readmePath);
        }
      }
    }
  }

  // 6) WordPress themes (wp-content/themes/*/style.css)
  const wpThemesDir = path.join(root, 'wp-content', 'themes');
  if (fs.existsSync(wpThemesDir) && fs.statSync(wpThemesDir).isDirectory()) {
    let dirs = [];
    try { dirs = fs.readdirSync(wpThemesDir, { withFileTypes: true }); } catch { dirs = []; }
    for (const d of dirs) {
      if (!d.isDirectory()) continue;
      const cssPath = path.join(wpThemesDir, d.name, 'style.css');
      const head = (readText(cssPath) || '').slice(0, 8192);
      const nameM = head.match(/^\s*\*?\s*Theme Name:\s*(.+)$/im);
      const verM = head.match(/^\s*\*?\s*Version:\s*([^\r\n]+)/im);
      if (nameM && verM) {
        pushItem('WordPress', nameM[1].trim(), d.name, verM[1].trim(), cssPath);
      }
    }
  }

  return items;
}

function ecosystemsCompatible(installedEco, cveEco) {
  const a = String(installedEco || '').toLowerCase();
  const b = String(cveEco || '').toLowerCase();
  if (!b || b === 'multi') return true;
  if (a === b) return true;
  if (a === 'wordpress' && b === 'php') return true;
  if (a === 'php' && (b === 'laravel' || b === 'wordpress' || b === 'composer')) return true;
  if (a === 'node.js' && (b === 'javascript' || b === 'npm' || b === 'nodejs')) return true;
  return false;
}

function correlateInstalledCves(root, add) {
  const feedPath = path.join(root, '.agents', 'skills', 'security-shield', 'cve-feed', 'latest-cves.json');
  const feedText = readText(feedPath);
  if (!feedText) return;
  let feed;
  try {
    feed = JSON.parse(feedText);
  } catch {
    return;
  }
  const cveItems = Array.isArray(feed?.items) ? feed.items : [];
  if (cveItems.length === 0) return;

  const components = extractInstalledComponents(root);
  if (components.length === 0) return;

  const emitted = new Set();
  for (const cve of cveItems) {
    const cveId = String(cve?.id || '');
    const affRange = String(cve?.affected_versions || '');
    if (!cveId || !affRange) continue;

    const haystack = normalizeComponentToken([
      cve?.title?.en || '',
      cve?.title?.es || '',
      cve?.affected_versions || '',
      cve?.summary?.en || '',
    ].join(' '));

    for (const comp of components) {
      if (!ecosystemsCompatible(comp.ecosystem, cve.ecosystem)) continue;
      const normName = normalizeComponentToken(comp.name);
      const normSlug = normalizeComponentToken(comp.slug);
      const nameMatched = (normName.length >= 3 && haystack.includes(normName))
        || (normSlug.length >= 4 && haystack.includes(normSlug));
      if (!nameMatched) continue;

      if (!isVersionInAffectedRange(comp.version, affRange)) continue;

      const dedupKey = `${cveId}::${normName}`;
      if (emitted.has(dedupKey)) continue;
      emitted.add(dedupKey);

      const sev = cve.severity === 'CRITICAL' ? 'CRITICAL' : 'HIGH';
      const cvss = Number(cve.cvss || 0).toFixed(1);
      const patched = String(cve.patched_versions || '').trim();
      const patchHint = patched ? `Upgrade to ${patched}` : `Upgrade beyond ${affRange}`;
      const guideUrl = cve?.guide_url?.en || 'https://fiesol.cl/ai-security-guidance/';
      add(
        sev,
        'CVE_DEPENDENCY_MATCH',
        `${cveId} (${sev}, CVSS ${cvss}): ${comp.name} ${comp.version} is within vulnerable range (${affRange}). ${patchHint} — ${guideUrl}`,
        comp.file
      );
    }
  }
}

/**
 * Recursively audits a project from its root.
 *
 * @param {string} rootDir
 * @param {{ skip?: string[], ignore?: string[], failOn?: 'critical'|'high'|'medium'|'none' }} options
 */
export function runAudit(rootDir, options = {}) {
  const root = path.resolve(rootDir);
  const skipChecks = new Set((options.skip || []).map((s) => s.toLowerCase()));
  const ignoreNames = new Set((options.ignore || []).map((s) => s.toLowerCase()));
  const failOn = (options.failOn || 'critical').toLowerCase();

  const findings = [];
  const stats = { directories: 0, files: 0, codeFiles: 0 };
  const add = (severity, id, message, file, line) =>
    findings.push({ severity, id, message, path: toPosix(path.relative(root, file) || '.'), ...(line ? { line } : {}) });

  const htaccessCache = new Map();
  const htaccessOf = (dir) => {
    if (!htaccessCache.has(dir)) htaccessCache.set(dir, readText(path.join(dir, '.htaccess')));
    return htaccessCache.get(dir);
  };
  const chainHtaccess = (dir) => {
    const list = [];
    let cur = dir;
    while (cur.startsWith(root)) {
      const text = htaccessOf(cur);
      if (text) list.push(text);
      if (cur === root) break;
      cur = path.dirname(cur);
    }
    return list;
  };

  const gitignore = buildGitignoreMatcher(root);
  const secretFiles = [];

  const dirIsProtected = (dir) => {
    const hasIndex = ['index.html', 'index.htm', 'index.php'].some((n) => fs.existsSync(path.join(dir, n)));
    const ht = htaccessOf(dir);
    const hasNoIndexes = !!ht && /^\s*Options\s+[^#\n]*-Indexes/im.test(ht);
    return { hasIndex, hasNoIndexes };
  };

  const walk = (dir, relSegments) => {
    stats.directories++;
    const name = path.basename(dir).toLowerCase();

    if (!skipChecks.has('dirs')) {
      const relLower = relSegments.map((s) => s.toLowerCase());
      const isExcludedFromDirCheck = dir !== root && (DIR_CHECK_EXCLUDE.has(name) || relLower.some((s) => DIR_CHECK_EXCLUDE.has(s)));

      if (!isExcludedFromDirCheck) {
        const { hasIndex, hasNoIndexes } = dirIsProtected(dir);
        if (!hasIndex && !hasNoIndexes) {
          add('HIGH', 'DIR_UNPROTECTED', 'Directory has neither a 403/index file nor ".htaccess" with "Options -Indexes" (listing/"Index of" exposure)', dir);
        } else if (!hasNoIndexes) {
          add('MEDIUM', 'DIR_NO_INDEXES_RULE', 'Directory has no ".htaccess" with "Options -Indexes" (relies only on an index file)', dir);
        } else if (!hasIndex) {
          add('MEDIUM', 'DIR_NO_403_INDEX', 'Directory has no 403 index.html fallback (relies only on .htaccess overrides)', dir);
        }
      }

      if (dir === root) {
        const ht = htaccessOf(dir);
        if (ht && !/<FilesMatch[^\n]*(?:\^\\\.|env)/i.test(ht)) {
          add('MEDIUM', 'ROOT_SENSITIVE_FILES_NOT_BLOCKED', 'Root .htaccess does not deny dotfiles / .env / sensitive file types', dir);
        }
      }

      const segs = [...relSegments, name].map((s) => s.toLowerCase());
      const uploadLike = segs.some((s) => UPLOAD_DIRS.has(s));
      const staticLike = !uploadLike && segs.some((s) => STATIC_DIRS.has(s));
      if (uploadLike || staticLike) {
        const blocked = chainHtaccess(dir).some((t) =>
          /php_flag\s+engine\s+off|RemoveHandler[^\n]*\.php|<FilesMatch[^>\n]*php|^\s*Require\s+all\s+denied/im.test(t)
        );
        if (!blocked) {
          add(uploadLike ? 'CRITICAL' : 'HIGH', 'RESOURCE_DIR_SCRIPTS_ALLOWED',
            `${uploadLike ? 'Upload/media' : 'Asset'} directory does not block script execution (.php/.phtml/.py/.sh/.cgi/.pl)`, dir);
        }
      }
    }

    let entries = [];
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    const segs = [...relSegments, name].map((s) => s.toLowerCase());
    const inResourceDir = segs.some((s) => UPLOAD_DIRS.has(s) || STATIC_DIRS.has(s));
    const inUploadDir = segs.some((s) => UPLOAD_DIRS.has(s));

    for (const entry of entries) {
      const full = path.join(dir, entry.name);
      const lower = entry.name.toLowerCase();

      if (entry.isSymbolicLink()) continue;
      if (entry.isDirectory()) {
        if (SKIP_DIRS.has(lower) || ignoreNames.has(lower)) continue;
        walk(full, [...relSegments, name]);
        continue;
      }
      if (!entry.isFile()) continue;
      stats.files++;
      const ext = path.extname(lower);

      if (!skipChecks.has('dirs') && inResourceDir && SCRIPT_EXTS.has(ext)) {
        add(inUploadDir ? 'CRITICAL' : 'HIGH', 'RESOURCE_DIR_EXECUTABLE_FILE', `Executable script (${ext}) stored inside a resource/upload directory`, full);
      }

      if (!skipChecks.has('secrets') && SECRET_NAME_RE.test(entry.name) && !SECRET_SAFE_RE.test(entry.name)) {
        secretFiles.push({ full, dir, name: entry.name });
      }

      if (!skipChecks.has('code') && CODE_EXTS.has(ext)) {
        const inTestDir = segs.some((s) => TEST_DIRS.has(s));
        if (inTestDir || /\.min\.(?:js|css)$/.test(lower) || /(?:^|[-_.])(?:test|spec)[-_.]/.test(lower)) continue;
        scanCodeFile(full);
      }
    }
  };

  const scanCodeFile = (file) => {
    const text = readText(file);
    if (text === null) return;
    stats.codeFiles++;
    const lines = text.split(/\r?\n/);
    if (lines.slice(0, 5).some((l) => l.includes('aisec-audit-ignore-file'))) return;
    const ext = path.extname(file).toLowerCase();

    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      if (COMMENT_RE.test(line)) continue;
      if (line.includes('aisec-audit-ignore') || (i > 0 && lines[i - 1].includes('aisec-audit-ignore'))) continue;

      for (const p of CODE_PATTERNS) {
        if (p.exts.has(ext) && p.regex.test(line)) add(p.severity, p.id, p.title, file, i + 1);
      }
      if (CREDENTIAL_RE.test(line) && !PLACEHOLDER_RE.test(line)) {
        add('MEDIUM', 'SECRET_HARDCODED_CREDENTIAL', 'Possible hard-coded credential (load it from the environment)', file, i + 1);
      }
    }
  };

  walk(root, []);

  if (!skipChecks.has('cves')) {
    correlateInstalledCves(root, add);
  }

  if (!skipChecks.has('secrets')) {
    if (secretFiles.length > 0 && !gitignore.exists) {
      add('MEDIUM', 'GITIGNORE_MISSING', 'No .gitignore at the project root while secret files exist', root);
    }
    for (const s of secretFiles) {
      if (!gitignore.ignored(s.name)) {
        add('CRITICAL', 'SECRET_NOT_GITIGNORED', `Secret file "${s.name}" is not excluded by .gitignore (would be committed)`, s.full);
      }
      const blocked = chainHtaccess(s.dir).some((t) => /<FilesMatch[^\n]*(?:\^\\\.|env|pem|key)|^\s*Require\s+all\s+denied/im.test(t));
      if (!blocked) {
        add('HIGH', 'SECRET_WEB_EXPOSED', `Secret file "${s.name}" is not blocked by any .htaccess rule (downloadable over HTTP)`, s.full);
      }
    }
  }

  const rank = { CRITICAL: 0, HIGH: 1, MEDIUM: 2 };
  findings.sort((a, b) => rank[a.severity] - rank[b.severity] || a.path.localeCompare(b.path) || (a.line || 0) - (b.line || 0));

  const counts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0 };
  for (const f of findings) counts[f.severity]++;

  const thresholds = { critical: ['CRITICAL'], high: ['CRITICAL', 'HIGH'], medium: ['CRITICAL', 'HIGH', 'MEDIUM'], none: [] };
  const failing = (thresholds[failOn] || thresholds.critical).reduce((n, s) => n + counts[s], 0);

  return {
    root,
    stats,
    counts,
    findings,
    failOn,
    passed: failing === 0,
    exitCode: failing === 0 ? 0 : 2,
    skippedDirs: [...SKIP_DIRS],
  };
}

const REMEDIATION_MAP = {
  CVE_DEPENDENCY_MATCH: 'Update the affected dependency/plugin to the patched version listed above, verify lockfiles, and consult the verified advisory at https://fiesol.cl/ai-security-guidance/.',
  DIR_UNPROTECTED: 'Run `npx github:fiesol/ai-security-guidance harden-dir . --recursive` (or configure Nginx `autoindex off;`) so every web-accessible directory returns 403 instead of listing files.',
  DIR_NO_INDEXES_RULE: 'Add `Options -Indexes -MultiViews` to `.htaccess` in this directory (or `autoindex off;` on Nginx).',
  DIR_NO_403_INDEX: 'Add a static 403 Forbidden `index.html` fallback inside this directory.',
  ROOT_SENSITIVE_FILES_NOT_BLOCKED: 'Block dotfiles (`.env`, `.git*`) and sensitive extensions (`.sql`, `.bak`, `.log`, `.md`, `.ini`) in the root `.htaccess` or Nginx server block.',
  RESOURCE_DIR_SCRIPTS_ALLOWED: 'Disable script execution in upload/media/asset folders (`php_flag engine off`, `RemoveHandler`, `<FilesMatch>` deny rules, or Nginx `location ~* \\.php$ { deny all; }`).',
  RESOURCE_DIR_EXECUTABLE_FILE: 'Remove executable scripts from upload/media directories immediately and validate future uploads by magic bytes + random UUID filenames.',
  SECRET_NOT_GITIGNORED: 'Add this secret file pattern to `.gitignore` immediately and rotate any exposed credentials if already committed.',
  SECRET_WEB_EXPOSED: 'Move secret files outside the web root and block dotfiles via `.htaccess` / Nginx.',
  SECRET_AWS_KEY: 'Remove the hard-coded AWS access key, rotate it in IAM immediately, and load credentials from environment variables.',
  SECRET_PRIVATE_KEY: 'Remove private key material from source code, rotate the key pair, and inject secrets via environment/secret manager.',
  SECRET_HARDCODED_CREDENTIAL: 'Replace the hard-coded secret with an environment variable (`getenv` / `process.env`) stored outside version control.',
  GITIGNORE_MISSING: 'Create a `.gitignore` at the project root excluding `.env*`, `*.pem`, `*.key`, `*.log`, and `*.gz`.',
  CODE_EVAL: 'Eliminate `eval()` and replace with safe parsing, explicit dispatch maps, or structured expressions.',
  CODE_UNSERIALIZE: 'Replace `unserialize()` with `json_decode($input, true, 512, JSON_THROW_ON_ERROR)` and strict schema validation.',
  CODE_PICKLE: 'Replace `pickle`/`marshal`/`yaml.load` with `json.loads` or `yaml.safe_load`.',
  CODE_BINARYFORMATTER: 'Migrate away from `BinaryFormatter` to `System.Text.Json` with explicit DTO types.',
  CODE_OBJECTINPUTSTREAM: 'Replace Java `ObjectInputStream` with JSON deserialization or enforce a strict `ObjectInputFilter` allowlist.',
  CODE_INCLUDE_USER_INPUT: 'Never pass request input to `include`/`require`. Map allowed views through a strict hardcoded allowlist.',
  CODE_SHELL_EXEC_PHP: 'Avoid shell execution; if unavoidable, use `proc_open` with an explicit argument array (no shell interpolation) and strict allowlists.',
  CODE_SHELL_EXEC_PY: 'Use `subprocess.run([...], shell=False)` with validated arguments instead of `os.system` or `shell=True`.',
  CODE_SHELL_EXEC_JS: 'Use `child_process.execFile` / `spawn` with an argument array (`shell: false`) instead of `exec`/`execSync`.',
  CODE_SHELL_EXEC_JAVA: 'Use `ProcessBuilder` with separate argument strings and validated inputs instead of `Runtime.exec(String)`.',
  CODE_SHELL_EXEC_GO: 'Call binaries directly with `exec.Command(bin, arg1, arg2)` without invoking `sh`/`bash`/`cmd`.',
  CODE_SHELL_EXEC_CS: 'Set `UseShellExecute = false` and pass arguments via `ProcessStartInfo.ArgumentList`.',
  CODE_NEW_FUNCTION: 'Remove `new Function()` and replace with static functions or safe data-driven logic.',
  CODE_SQL_CONCAT: 'Convert string-concatenated SQL into parameterized prepared statements (`PDO::prepare` with `ATTR_EMULATE_PREPARES => false`, `$1`, `?`).',
  CODE_SQL_INTERPOLATION: 'Convert interpolated SQL into parameterized prepared statements; use an allowlist map for dynamic column/sort names.',
  CODE_XSS_REACT: 'Avoid `dangerouslySetInnerHTML`; render text nodes or sanitize HTML with DOMPurify before rendering.',
  CODE_XSS_INNERHTML: 'Replace `.innerHTML =` with `.textContent =` or safe DOM element creation (`document.createElement`).',
  CODE_XSS_DOCWRITE: 'Remove `document.write()` and update the DOM using safe text nodes.',
  CODE_XSS_ECHO_REQUEST: 'Escape all dynamic output with `htmlspecialchars($val, ENT_QUOTES | ENT_SUBSTITUTE, "UTF-8")`.',
  CODE_UPLOAD_RAW_NAME: 'Validate file magic bytes (`finfo_file`), reject double extensions, and save under a random UUID/SHA-256 filename.',
  CODE_TLS_VERIFY_OFF: 'Re-enable TLS certificate verification and configure a valid CA bundle instead of disabling peer verification.',
  CODE_XSS_RAW_HELPERS: 'Avoid `Html.Raw` / `mark_safe` on untrusted data; sanitize strictly before marking safe.',
};

export function getRemediationSteps(findingId) {
  return REMEDIATION_MAP[findingId] || 'Review this finding against the 7 Universal Security Laws at https://fiesol.cl/ai-security-guidance/';
}

export function resolveAuditReportPath(rootDir) {
  const root = path.resolve(rootDir);
  const skillDir = path.join(root, '.agents', 'skills', 'security-shield');
  if (fs.existsSync(skillDir) && fs.statSync(skillDir).isDirectory()) {
    return {
      absPath: path.join(skillDir, 'AUDIT-REPORT.md'),
      relPath: '.agents/skills/security-shield/AUDIT-REPORT.md',
    };
  }
  return {
    absPath: path.join(root, 'SECURITY-AUDIT-REPORT.md'),
    relPath: 'SECURITY-AUDIT-REPORT.md',
  };
}

export function buildAgentRemediationPrompt(relReportPath, lang = 'en') {
  if (lang === 'es') {
    return `Lee ${relReportPath} y .agents/skills/security-shield/cve-feed/LATEST-CVES.md. Corrige todos los hallazgos CRITICAL y HIGH, aplicando los parches recomendados para los CVEs detectados en dependencias y las 7 Leyes de Seguridad sin romper la lógica de negocio. Pide confirmación antes de tocar archivos .env, certificados o configuración de servidor.`;
  }
  return `Read ${relReportPath} and .agents/skills/security-shield/cve-feed/LATEST-CVES.md. Remediate all CRITICAL and HIGH findings, applying the verified patches for detected dependency CVEs and enforcing the 7 Security Laws without breaking business logic. Ask for confirmation before modifying .env files, certificates, or server configuration.`;
}

export function writeAuditReportMarkdown(result, lang = 'en') {
  const { absPath, relPath } = resolveAuditReportPath(result.root);
  const prompt = buildAgentRemediationPrompt(relPath, lang);
  const msg = getCliMessages(lang);
  const nowIso = new Date().toISOString();

  const lines = [
    '# AI Security Guidance — Audit Report',
    '',
    `- **Generated:** ${nowIso}`,
    `- **Project Root:** \`${toPosix(result.root)}\``,
    `- **Scanned:** ${result.stats.directories} directories, ${result.stats.files} files (${result.stats.codeFiles} code files)`,
    `- **Result:** ${result.passed ? 'PASS (exit 0)' : 'FAIL (exit 2)'} (\`--fail-on=${result.failOn}\`)`,
    '- **Official Standard & Guides:** [https://fiesol.cl/ai-security-guidance/](https://fiesol.cl/ai-security-guidance/) · [7 Security Laws](https://fiesol.cl/ai-security-guidance/#security-laws) · [Verified CVEs](https://fiesol.cl/ai-security-guidance/#verified-cves)',
    '',
    '## Severity Summary',
    '',
    '| Severity | Count |',
    '| --- | ---: |',
    `| CRITICAL | ${result.counts.CRITICAL} |`,
    `| HIGH | ${result.counts.HIGH} |`,
    `| MEDIUM | ${result.counts.MEDIUM} |`,
    '',
  ];

  for (const sev of SEVERITIES) {
    const list = result.findings.filter((f) => f.severity === sev);
    lines.push(`## ${sev} (${list.length})`, '');
    if (list.length === 0) {
      lines.push('_No findings in this severity._', '');
      continue;
    }
    for (const f of list) {
      const loc = f.line ? `\`${f.path}:${f.line}\`` : `\`${f.path}\``;
      lines.push(`- **[${f.id}]** ${loc} — ${f.message}`);
      lines.push(`  - **Remediation:** ${getRemediationSteps(f.id)}`);
    }
    lines.push('');
  }

  lines.push(
    msg.mdPromptHeading,
    '',
    '```text',
    prompt,
    '```',
    ''
  );

  fs.mkdirSync(path.dirname(absPath), { recursive: true });
  fs.writeFileSync(absPath, lines.join('\n'), 'utf8');
  return { absPath, relPath, prompt };
}

export function formatAuditReport(result, reportInfo = null, lang = 'en') {
  const msg = getCliMessages(lang);
  const out = [];
  out.push('AI Security Guidance — project audit');
  out.push(`Root:    ${result.root}`);
  out.push(`Scanned: ${result.stats.directories} directories, ${result.stats.files} files (${result.stats.codeFiles} code files)`);
  out.push(`Skipped: ${result.skippedDirs.join(', ')} (third-party / VCS internals)`);
  out.push('');
  for (const sev of SEVERITIES) {
    const list = result.findings.filter((f) => f.severity === sev);
    out.push(`${sev} (${list.length})`);
    if (list.length === 0) {
      out.push('  none');
      out.push('');
      continue;
    }
    const nonDir = list.filter((f) => f.id !== 'DIR_UNPROTECTED');
    const dirUnprotected = list.filter((f) => f.id === 'DIR_UNPROTECTED');

    for (const f of nonDir) {
      out.push(`  [${f.id}] ${f.path}${f.line ? ':' + f.line : ''} — ${f.message}`);
    }
    if (dirUnprotected.length > 0) {
      const sample = dirUnprotected.slice(0, 5);
      for (const f of sample) {
        out.push(`  [${f.id}] ${f.path} — ${f.message}`);
      }
      if (dirUnprotected.length > 5) {
        out.push(`  ... (+${dirUnprotected.length - 5} more unprotected directories, total ${dirUnprotected.length}; fix all with: npx github:fiesol/ai-security-guidance harden-dir . --recursive)`);
      }
    }
    out.push('');
  }
  out.push(`Summary: ${result.counts.CRITICAL} critical, ${result.counts.HIGH} high, ${result.counts.MEDIUM} medium — fail-on=${result.failOn} → ${result.passed ? 'PASS (exit 0)' : 'FAIL (exit 2)'}`);
  if (!result.passed || result.findings.length > 0) {
    out.push('Fix directory findings with: npx github:fiesol/ai-security-guidance harden-dir . --recursive');
  }
  if (reportInfo && reportInfo.relPath) {
    out.push('');
    out.push(msg.reportWritten(reportInfo.relPath));
    out.push('');
    out.push(msg.promptHeader);
    out.push(reportInfo.prompt);
  }
  return out.join('\n');
}
