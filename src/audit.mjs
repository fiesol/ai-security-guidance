// aisec-audit-ignore-file: this scanner necessarily contains the dangerous patterns it searches for.
import fs from 'node:fs';
import path from 'node:path';

export const SEVERITIES = ['CRITICAL', 'HIGH', 'MEDIUM'];

const SKIP_DIRS = new Set(['.git', 'node_modules', 'vendor', '.cache', '__pycache__', '.venv', 'venv', 'target', 'obj']);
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
      const { hasIndex, hasNoIndexes } = dirIsProtected(dir);
      if (!hasIndex && !hasNoIndexes) {
        add('HIGH', 'DIR_UNPROTECTED', 'Directory has neither a 403/index file nor ".htaccess" with "Options -Indexes" (listing/"Index of" exposure)', dir);
      } else if (!hasNoIndexes) {
        add('MEDIUM', 'DIR_NO_INDEXES_RULE', 'Directory has no ".htaccess" with "Options -Indexes" (relies only on an index file)', dir);
      } else if (!hasIndex) {
        add('MEDIUM', 'DIR_NO_403_INDEX', 'Directory has no 403 index.html fallback (relies only on .htaccess overrides)', dir);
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

export function formatAuditReport(result) {
  const out = [];
  out.push('AI Security Guidance — project audit');
  out.push(`Root:    ${result.root}`);
  out.push(`Scanned: ${result.stats.directories} directories, ${result.stats.files} files (${result.stats.codeFiles} code files)`);
  out.push(`Skipped: ${result.skippedDirs.join(', ')} (third-party / VCS internals)`);
  out.push('');
  for (const sev of SEVERITIES) {
    const list = result.findings.filter((f) => f.severity === sev);
    out.push(`${sev} (${list.length})`);
    for (const f of list) out.push(`  [${f.id}] ${f.path}${f.line ? ':' + f.line : ''} — ${f.message}`);
    if (list.length === 0) out.push('  none');
    out.push('');
  }
  out.push(`Summary: ${result.counts.CRITICAL} critical, ${result.counts.HIGH} high, ${result.counts.MEDIUM} medium — fail-on=${result.failOn} → ${result.passed ? 'PASS (exit 0)' : 'FAIL (exit 2)'}`);
  if (!result.passed || result.findings.length > 0) {
    out.push('Fix directory findings with: npx github:fiesol/ai-security-guidance harden-dir . --recursive');
  }
  return out.join('\n');
}
