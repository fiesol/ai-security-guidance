import fs from 'node:fs';
import path from 'node:path';
import readline from 'node:readline';
import { fileURLToPath } from 'node:url';
import { loadCatalog, retrieveRules } from './search.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const TEMPLATES_DIR = path.resolve(__dirname, '..', 'templates');

const MARKER_START = '<!-- AI-SECURITY-GUIDANCE:START -->';
const MARKER_END = '<!-- AI-SECURITY-GUIDANCE:END -->';
const MODULES_DIR_REL = '.agents/skills/security-shield/modules';

export const SUPPORTED_AGENTS = {
  antigravity: {
    id: 'antigravity',
    name: 'Antigravity IDE',
    detectPaths: ['.agents', '.gemini/antigravity'],
    instructionFile: 'AGENTS.md',
    skillDir: '.agents/skills/security-shield',
  },
  cursor: {
    id: 'cursor',
    name: 'Cursor',
    detectPaths: ['.cursor', '.cursorrules'],
    instructionFile: 'AGENTS.md',
    extraRuleFile: '.cursor/rules/security-shield.mdc',
    skillDir: '.agents/skills/security-shield',
  },
  claude: {
    id: 'claude',
    name: 'Claude Code',
    detectPaths: ['.claude', 'CLAUDE.md'],
    instructionFile: 'CLAUDE.md',
    secondaryInstructionFile: 'AGENTS.md',
    skillDir: '.agents/skills/security-shield',
  },
  vscode: {
    id: 'vscode',
    name: 'VS Code / GitHub Copilot',
    detectPaths: ['.vscode', '.github/copilot-instructions.md'],
    instructionFile: '.github/copilot-instructions.md',
    secondaryInstructionFile: 'AGENTS.md',
    skillDir: '.agents/skills/security-shield',
  },
  gemini: {
    id: 'gemini',
    name: 'Gemini CLI',
    detectPaths: ['.gemini', 'GEMINI.md'],
    instructionFile: 'GEMINI.md',
    secondaryInstructionFile: 'AGENTS.md',
    skillDir: '.agents/skills/security-shield',
  },
};

// ---------------------------------------------------------------------------
// Multi-language modules
// ---------------------------------------------------------------------------
const LANG_ALIASES = {
  js: 'javascript', ts: 'javascript', typescript: 'javascript', node: 'javascript', nodejs: 'javascript', 'node.js': 'javascript',
  py: 'python', python3: 'python',
  golang: 'go',
  cs: 'csharp', 'c#': 'csharp', dotnet: 'csharp', '.net': 'csharp', aspnet: 'csharp',
  htaccess: 'apache', httpd: 'apache',
  spring: 'java', kotlin: 'java',
  laravel: 'php', wordpress: 'php', composer: 'php',
};

/** @returns {Record<string, {label: string, kind: string, guides: string[]}>} */
export function getModuleRegistry() {
  return loadCatalog().modules || {};
}

/**
 * Normalises a comma-separated / array language list into valid module ids.
 * @param {string|string[]} input
 * @returns {string[]}
 */
export function parseLangList(input) {
  const registry = getModuleRegistry();
  const raw = Array.isArray(input) ? input : String(input || '').split(',');
  const out = [];
  for (const item of raw) {
    const key = item.trim().toLowerCase();
    if (!key) continue;
    const id = registry[key] ? key : LANG_ALIASES[key];
    if (!id || !registry[id]) {
      throw new Error(`Unknown language/module "${item.trim()}". Valid: ${Object.keys(registry).join(', ')}`);
    }
    if (!out.includes(id)) out.push(id);
  }
  return out;
}

const DETECT_SKIP_DIRS = new Set([
  'node_modules', 'vendor', '.git', 'dist', 'build', 'target', 'bin', 'obj', '.venv', 'venv',
  '__pycache__', '.idea', '.next', 'coverage',
]);

const DETECT_FILES = {
  php: { names: ['composer.json', 'composer.lock'], exts: ['.php'] },
  javascript: { names: ['package.json', 'tsconfig.json'], exts: ['.ts', '.tsx', '.jsx', '.mjs', '.cjs'] },
  python: { names: ['requirements.txt', 'pyproject.toml', 'pipfile', 'setup.py', 'setup.cfg', 'poetry.lock'], exts: ['.py'] },
  java: { names: ['pom.xml', 'build.gradle', 'build.gradle.kts', 'settings.gradle', 'settings.gradle.kts'], exts: ['.java'] },
  go: { names: ['go.mod', 'go.sum'], exts: ['.go'] },
  csharp: { names: ['global.json'], exts: ['.csproj', '.sln', '.cs'] },
  apache: { names: ['.htaccess'], exts: [] },
  nginx: { names: ['nginx.conf'], exts: [] },
};

/**
 * Detects the languages / web servers used by a project by reading manifests and file extensions
 * (bounded walk: depth 4, 4000 entries, no dependency folders).
 *
 * @param {string} targetDir
 * @returns {string[]} module ids in registry order
 */
export function detectProjectModules(targetDir) {
  const found = new Set();
  let budget = 4000;

  const walk = (dir, depth) => {
    if (depth > 4 || budget <= 0) return;
    let entries;
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const entry of entries) {
      if (budget-- <= 0) return;
      const lower = entry.name.toLowerCase();
      if (entry.isDirectory()) {
        if (DETECT_SKIP_DIRS.has(lower)) continue;
        if (lower === 'nginx') found.add('nginx');
        walk(path.join(dir, entry.name), depth + 1);
        continue;
      }
      if (!entry.isFile()) continue;
      const ext = path.extname(lower);
      for (const [id, rule] of Object.entries(DETECT_FILES)) {
        if (rule.names.includes(lower) || rule.exts.includes(ext)) found.add(id);
      }
      if (ext === '.conf' && /(^|[\\/])(nginx|conf\.d|sites-available|sites-enabled)([\\/]|$)/i.test(dir)) {
        try {
          const head = fs.readFileSync(path.join(dir, entry.name), 'utf8').slice(0, 65536);
          if (/\bserver\s*\{/.test(head) && /\blisten\b/.test(head)) found.add('nginx');
        } catch { /* unreadable config: ignore */ }
      }
    }
  };

  walk(targetDir, 0);
  return Object.keys(getModuleRegistry()).filter((id) => found.has(id));
}

/** Markdown block listing installed modules (injected into AGENTS.md and SKILL.md templates). */
function renderModulesBlock(moduleIds) {
  const registry = getModuleRegistry();
  if (moduleIds.length === 0) {
    return '_None detected — the Universal Core (7 Laws) is active. Add modules with `npx github:fiesol/ai-security-guidance install --lang=php,python` or `--full`._';
  }
  return moduleIds
    .map((id) => `- \`${id}\` — ${registry[id].label} → \`${MODULES_DIR_REL}/${id}.md\``)
    .join('\n');
}

function renderTemplate(template, moduleIds) {
  return template.replaceAll('{{INSTALLED_MODULES}}', renderModulesBlock(moduleIds));
}

/** Writes one consolidated markdown file per module (guides concatenated) so agents load only what they need. */
function writeModuleFiles(targetDir, moduleIds) {
  const registry = getModuleRegistry();
  const written = [];
  const dir = path.join(targetDir, MODULES_DIR_REL);
  fs.mkdirSync(dir, { recursive: true });
  for (const id of moduleIds) {
    const { found } = retrieveRules(registry[id].guides);
    const body = found.map((g) => g.content.trim()).join('\n\n---\n\n');
    const file = path.join(dir, `${id}.md`);
    const existed = fs.existsSync(file);
    fs.writeFileSync(file, `<!-- ai-security-guidance module: ${id} -->\n\n${body}\n`, 'utf8');
    written.push({ path: path.relative(targetDir, file).split(path.sep).join('/'), status: existed ? 'updated' : 'created' });
  }
  return written;
}

// ---------------------------------------------------------------------------
// Agents detection / instruction files
// ---------------------------------------------------------------------------
export function detectInstalledAgents(targetDir) {
  const detected = [];
  for (const [id, cfg] of Object.entries(SUPPORTED_AGENTS)) {
    const found = cfg.detectPaths.some((rel) => fs.existsSync(path.join(targetDir, rel)));
    if (found) {
      detected.push(id);
    }
  }
  return detected.length > 0 ? detected : ['antigravity'];
}

function upsertInstructionFile(filePath, templateContent) {
  const parentDir = path.dirname(filePath);
  fs.mkdirSync(parentDir, { recursive: true });

  if (!fs.existsSync(filePath)) {
    fs.writeFileSync(filePath, templateContent, 'utf8');
    return 'created';
  }

  const existing = fs.readFileSync(filePath, 'utf8');
  const startIdx = templateContent.indexOf(MARKER_START);
  const endIdx = templateContent.indexOf(MARKER_END);
  const blockToInject =
    startIdx !== -1 && endIdx !== -1
      ? templateContent.slice(startIdx, endIdx + MARKER_END.length)
      : templateContent;

  const existingStart = existing.indexOf(MARKER_START);
  const existingEnd = existing.indexOf(MARKER_END);

  if (existingStart !== -1 && existingEnd !== -1 && existingEnd > existingStart) {
    const updated =
      existing.slice(0, existingStart) +
      blockToInject +
      existing.slice(existingEnd + MARKER_END.length);
    fs.writeFileSync(filePath, updated, 'utf8');
    return 'updated';
  }

  if (existing.includes('7 Non-Negotiable Security Laws')) {
    return 'updated';
  }

  const separator = existing.endsWith('\n') ? '\n' : '\n\n';
  fs.writeFileSync(filePath, `${existing}${separator}${blockToInject}\n`, 'utf8');
  return 'updated';
}

async function promptAgentSelection(detected) {
  const rl = readline.createInterface({ input: process.stdin, output: process.stdout });

  const menu = [
    '',
    '=== Fiesol AI Security Guidance Installer ===',
    `Detected environment(s): ${detected.join(', ')}`,
    '',
    'Select target AI coding agent(s) to install AGENTS.md & security-shield skill:',
    '  [1] Antigravity IDE   (AGENTS.md + .agents/skills/security-shield/)',
    '  [2] Cursor            (AGENTS.md + .cursor/rules/ + .agents/skills/)',
    '  [3] Claude Code       (CLAUDE.md + AGENTS.md + .agents/skills/)',
    '  [4] VS Code / Copilot (.github/copilot-instructions.md + AGENTS.md + .agents/skills/)',
    '  [5] Gemini CLI        (GEMINI.md + AGENTS.md + .agents/skills/)',
    '  [6] All Agents        (Install across all 5 agent configurations)',
    '',
  ].join('\n');

  process.stdout.write(menu);

  const answer = await new Promise((resolve) => {
    rl.question('Enter choice [1-6] (default: 1): ', (ans) => {
      rl.close();
      resolve(String(ans || '').trim());
    });
  });

  const map = {
    '1': ['antigravity'],
    '2': ['cursor'],
    '3': ['claude'],
    '4': ['vscode'],
    '5': ['gemini'],
    '6': Object.keys(SUPPORTED_AGENTS),
  };

  return map[answer] || detected;
}

/**
 * Installs the Universal Core (always) + language/server modules, for the chosen agent(s).
 *   - default            : modules auto-detected from the project manifests
 *   - options.lang       : explicit list (e.g. "php,python")
 *   - options.full       : every module in the catalog
 *
 * @param {{ targetDir?: string, agent?: string, interactive?: boolean, lang?: string|string[], full?: boolean }} options
 */
export async function installSecurityGuidance(options = {}) {
  const targetDir = path.resolve(options.targetDir || process.cwd());
  const detected = detectInstalledAgents(targetDir);

  let selectedAgents = [];

  if (options.agent) {
    const requested = options.agent.toLowerCase().trim();
    if (requested === 'all') {
      selectedAgents = Object.keys(SUPPORTED_AGENTS);
    } else {
      const split = requested
        .split(',')
        .map((s) => s.trim())
        .filter((s) => SUPPORTED_AGENTS[s]);
      if (split.length === 0) {
        throw new Error(
          `Unsupported --agent "${options.agent}". Valid options: antigravity, cursor, claude, vscode, gemini, all`
        );
      }
      selectedAgents = split;
    }
  } else if (options.interactive && process.stdin.isTTY && process.stdout.isTTY) {
    selectedAgents = await promptAgentSelection(detected);
  } else {
    selectedAgents = detected;
  }

  // Modules (validated before anything is written)
  const registry = getModuleRegistry();
  let modules;
  let moduleSource;
  if (options.full) {
    modules = Object.keys(registry);
    moduleSource = 'full';
  } else if (options.lang) {
    modules = parseLangList(options.lang);
    moduleSource = 'flag';
  } else {
    modules = detectProjectModules(targetDir);
    moduleSource = 'auto-detected';
  }

  const agentsTemplate = renderTemplate(fs.readFileSync(path.join(TEMPLATES_DIR, 'AGENTS.md'), 'utf8'), modules);
  const skillTemplate = renderTemplate(
    fs.readFileSync(path.join(TEMPLATES_DIR, 'skills', 'security-shield', 'SKILL.md'), 'utf8'),
    modules
  );

  const filesWritten = [];

  const agentsMdPath = path.join(targetDir, 'AGENTS.md');
  const agentsStatus = upsertInstructionFile(agentsMdPath, agentsTemplate);
  filesWritten.push({ path: path.relative(targetDir, agentsMdPath), status: agentsStatus });

  const skillFilePath = path.join(targetDir, '.agents', 'skills', 'security-shield', 'SKILL.md');
  fs.mkdirSync(path.dirname(skillFilePath), { recursive: true });
  const skillExists = fs.existsSync(skillFilePath);
  fs.writeFileSync(skillFilePath, skillTemplate, 'utf8');
  filesWritten.push({
    path: path.relative(targetDir, skillFilePath),
    status: skillExists ? 'updated' : 'created',
  });

  filesWritten.push(...writeModuleFiles(targetDir, modules));

  for (const agentId of selectedAgents) {
    const cfg = SUPPORTED_AGENTS[agentId];
    if (!cfg) continue;

    if (cfg.instructionFile && cfg.instructionFile !== 'AGENTS.md') {
      const instPath = path.join(targetDir, cfg.instructionFile);
      const st = upsertInstructionFile(instPath, agentsTemplate);
      filesWritten.push({ path: path.relative(targetDir, instPath), status: st });
    }

    if (cfg.extraRuleFile) {
      const cursorPath = path.join(targetDir, cfg.extraRuleFile);
      fs.mkdirSync(path.dirname(cursorPath), { recursive: true });
      const mdcContent = [
        '---',
        'description: Mandatory AI Security Guidance Laws (recursive .htaccess/403 hardening, magic-byte uploads, 100% prepared statements, IDOR, XSS/CSP, secrets & supply chain, CSRF)',
        'globs: "**/*"',
        'alwaysApply: true',
        '---',
        '',
        agentsTemplate,
      ].join('\n');
      const existed = fs.existsSync(cursorPath);
      fs.writeFileSync(cursorPath, mdcContent, 'utf8');
      filesWritten.push({
        path: path.relative(targetDir, cursorPath),
        status: existed ? 'updated' : 'created',
      });
    }
  }

  return {
    targetDir,
    selectedAgents,
    modules,
    moduleSource,
    core: 'universal-7-laws',
    filesWritten,
  };
}

// ---------------------------------------------------------------------------
// Directory hardening (Law 1) — single directory and recursive tree
// ---------------------------------------------------------------------------
const FILESMATCH_SCRIPTS_UPLOADS =
  '<FilesMatch "(?i)(\\.(php[0-9s]?|phtml|phar|inc|py|sh|bash|cgi|pl|asp|aspx|jsp|jspx|shtml|fcgi|exe|bat|cmd|com|dll|vbs|js|mjs|cjs|htaccess|htpasswd|ini|log|sql|env|bak|swp)$|^\\.)">';
const FILESMATCH_SCRIPTS_STATIC =
  '<FilesMatch "(?i)(\\.(php[0-9s]?|phtml|phar|inc|py|sh|cgi|pl|asp|aspx|jsp|htaccess|htpasswd|ini|log|sql|env|bak)$|^\\.)">';

function denyBlock(indent = '') {
  return [
    `${indent}<IfModule mod_authz_core.c>`,
    `${indent}    Require all denied`,
    `${indent}</IfModule>`,
    `${indent}<IfModule !mod_authz_core.c>`,
    `${indent}    Order allow,deny`,
    `${indent}    Deny from all`,
    `${indent}</IfModule>`,
  ];
}

function buildHtaccess(mode) {
  const header = (title, desc) => [
    '# ==============================================================================',
    `# AI SECURITY GUIDANCE - LAW 1: ${title}`,
    `# ${desc}`,
    '# ==============================================================================',
  ];

  if (mode === 'uploads') {
    return [
      ...header('UPLOADS & IMAGES DIRECTORY HARDENING', 'Disables directory browsing AND prevents execution of any uploaded script.'),
      'Options -Indexes -MultiViews -ExecCGI',
      'DirectoryIndex disabled',
      '',
      '<IfModule mod_php.c>',
      '    php_flag engine off',
      '</IfModule>',
      '<IfModule mod_php8.c>',
      '    php_flag engine off',
      '</IfModule>',
      '',
      'RemoveHandler .php .phtml .php3 .php4 .php5 .php7 .php8 .phar .py .sh .cgi .pl .asp .aspx .jsp',
      'RemoveType .php .phtml .php3 .php4 .php5 .php7 .php8 .phar .py .sh .cgi .pl .asp .aspx .jsp',
      '',
      FILESMATCH_SCRIPTS_UPLOADS,
      ...denyBlock('    '),
      '</FilesMatch>',
      '',
      '<IfModule mod_headers.c>',
      '    Header set X-Content-Type-Options "nosniff"',
      '    Header set Content-Security-Policy "default-src \'none\'; style-src \'unsafe-inline\'; sandbox"',
      '</IfModule>',
      '',
    ].join('\n');
  }

  if (mode === 'static') {
    return [
      ...header('STATIC ASSETS DIRECTORY HARDENING', 'Allows CSS/JS/Font/Image delivery while blocking directory listing & scripts.'),
      'Options -Indexes -MultiViews -ExecCGI',
      'DirectoryIndex disabled',
      '',
      '<IfModule mod_php.c>',
      '    php_flag engine off',
      '</IfModule>',
      '<IfModule mod_php8.c>',
      '    php_flag engine off',
      '</IfModule>',
      '',
      FILESMATCH_SCRIPTS_STATIC,
      ...denyBlock('    '),
      '</FilesMatch>',
      '',
      '<IfModule mod_headers.c>',
      '    Header set X-Content-Type-Options "nosniff"',
      '</IfModule>',
      '',
    ].join('\n');
  }

  if (mode === 'index-only') {
    return [
      ...header('DIRECTORY LISTING DISABLED', 'No "Index of" page: Apache answers 403 Forbidden for this folder.'),
      'Options -Indexes -MultiViews -ExecCGI',
      'DirectoryIndex disabled',
      '',
    ].join('\n');
  }

  if (mode === 'root') {
    return [
      ...header('PROJECT ROOT HARDENING', 'Root folder returns 403, sensitive files and internal folders are never served.'),
      'Options -Indexes -MultiViews -ExecCGI',
      'DirectoryIndex disabled',
      '',
      '# Dotfiles (.env, .git*, .htpasswd ...)',
      '<FilesMatch "^\\.">',
      ...denyBlock('    '),
      '</FilesMatch>',
      '',
      '# Sensitive file types',
      '<FilesMatch "(?i)\\.(env|md|sql|sqlite|dump|bak|old|orig|swp|log|ini|json|mjs|cjs|lock|sh|py|ya?ml|toml|pem|key|crt)$">',
      ...denyBlock('    '),
      '</FilesMatch>',
      '',
      '# Hidden / internal directories',
      '<IfModule mod_alias.c>',
      '    RedirectMatch 403 (?i)/(\\.git|\\.agents|\\.gemini|node_modules|vendor|config|database|scripts|collector-bots|web-portal|cli-package|logs|backups|tmp)(/|$)',
      '</IfModule>',
      '',
    ].join('\n');
  }

  // deny-all
  return [
    ...header('INTERNAL DIRECTORY TOTAL HTTP LOCKDOWN', 'Blocks 100% of direct HTTP access to this folder.'),
    'Options -Indexes -MultiViews -ExecCGI',
    'DirectoryIndex disabled',
    '',
    ...denyBlock(''),
    '',
  ].join('\n');
}

const FORBIDDEN_INDEX_HTML = [
  '<!DOCTYPE html>',
  '<html lang="en">',
  '<head>',
  '  <meta charset="UTF-8">',
  '  <meta name="viewport" content="width=device-width, initial-scale=1.0">',
  '  <meta name="color-scheme" content="light dark">',
  '  <meta name="robots" content="noindex, nofollow">',
  '  <title>403 Forbidden — Directory Access Denied</title>',
  '  <style>',
  '    :root{color-scheme:light dark}',
  '    body{font-family:system-ui,-apple-system,sans-serif;display:flex;align-items:center;justify-content:center;height:100vh;margin:0;text-align:center}',
  '    .box{max-width:460px;padding:2rem;border:1px solid #64748b;border-radius:12px}',
  '    h1{color:#dc2626;font-size:1.5rem;margin:0 0 .75rem}',
  '    p{line-height:1.5;margin:0}',
  '  </style>',
  '</head>',
  '<body>',
  '  <div class="box">',
  '    <h1>403 Forbidden</h1>',
  '    <p>Direct directory listing is strictly prohibited by Fiesol AI Security Guidance policy.</p>',
  '  </div>',
  '</body>',
  '</html>',
  '',
].join('\n');

/**
 * Generates hardened .htaccess and 403 Forbidden index.html files inside a directory (Law 1).
 *
 * @param {string} dirPath Target directory to harden
 * @param {'uploads' | 'static' | 'deny-all' | 'index-only' | 'root'} mode Hardening profile
 * @param {{ preserve?: boolean }} options preserve=true keeps existing files (only fills the gaps)
 */
export function hardenDirectory(dirPath, mode = 'uploads', options = {}) {
  const validModes = ['uploads', 'static', 'deny-all', 'index-only', 'root'];
  const normalizedMode = validModes.includes(mode) ? mode : 'uploads';
  const resolvedDir = path.resolve(dirPath);
  fs.mkdirSync(resolvedDir, { recursive: true });

  const htaccessPath = path.join(resolvedDir, '.htaccess');
  const indexPath = path.join(resolvedDir, 'index.html');
  const generated = buildHtaccess(normalizedMode);
  const actions = { htaccess: 'written', index: 'written' };

  if (!options.preserve) {
    fs.writeFileSync(htaccessPath, generated, 'utf8');
    fs.writeFileSync(indexPath, FORBIDDEN_INDEX_HTML, 'utf8');
  } else {
    if (!fs.existsSync(htaccessPath)) {
      fs.writeFileSync(htaccessPath, generated, 'utf8');
      actions.htaccess = 'created';
    } else {
      const current = fs.readFileSync(htaccessPath, 'utf8');
      const needsIndexes = !/^\s*Options\s+[^#\n]*-Indexes/im.test(current);
      const needsExecBlock =
        (normalizedMode === 'uploads' || normalizedMode === 'static') &&
        !/php_flag\s+engine\s+off|RemoveHandler[^\n]*\.php|<FilesMatch[^>\n]*php|Require\s+all\s+denied/i.test(current);
      if (needsIndexes || needsExecBlock) {
        fs.writeFileSync(htaccessPath, `${generated}\n# --- previous rules ---\n${current}`, 'utf8');
        actions.htaccess = 'repaired';
      } else {
        actions.htaccess = 'kept';
      }
    }
    const hasIndex = ['index.html', 'index.htm', 'index.php'].some((n) => fs.existsSync(path.join(resolvedDir, n)));
    if (!hasIndex) {
      fs.writeFileSync(indexPath, FORBIDDEN_INDEX_HTML, 'utf8');
      actions.index = 'created';
    } else {
      actions.index = 'kept';
    }
  }

  return {
    directory: resolvedDir,
    mode: normalizedMode,
    htaccessPath,
    indexPath,
    actions,
  };
}

const TREE_SKIP = new Set(['.git', 'node_modules', 'vendor']);
const TREE_INTERNAL = new Set([
  'config', 'database', 'scripts', 'collector-bots', 'web-portal', 'cli-package', '.agents', '.gemini', '.claude',
  '.cursor', '.github', 'includes', 'src', 'lib', 'logs', 'backups', 'tmp', 'temp', 'tests', 'test', 'sources',
]);
const TREE_UPLOADS = new Set(['uploads', 'upload', 'images', 'img', 'media', 'files', 'attachments']);
const TREE_STATIC = new Set(['assets', 'static', 'css', 'js', 'fonts']);

/**
 * Hardens the project ROOT and EVERY subdirectory (recursive). Existing .htaccess / index files are preserved
 * (and repaired if they lack Options -Indexes or the script-execution block).
 *
 * @param {string} rootDir
 * @param {{ preserve?: boolean }} options
 * @returns {Array<ReturnType<typeof hardenDirectory>>}
 */
export function hardenTree(rootDir, options = {}) {
  const preserve = options.preserve !== false;
  const root = path.resolve(rootDir);
  const reports = [];

  const modeFor = (name, parentMode) => {
    const lower = name.toLowerCase();
    if (parentMode === 'deny-all') return 'deny-all';
    if (TREE_UPLOADS.has(lower)) return 'uploads';
    if (TREE_STATIC.has(lower)) return parentMode === 'uploads' ? 'uploads' : 'static';
    if (TREE_INTERNAL.has(lower)) return 'deny-all';
    if (parentMode === 'uploads') return 'uploads';
    if (parentMode === 'static') return 'static';
    return 'index-only';
  };

  const walk = (dir, mode) => {
    reports.push(hardenDirectory(dir, mode, { preserve }));
    let entries = [];
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const entry of entries) {
      if (!entry.isDirectory() || entry.isSymbolicLink() || TREE_SKIP.has(entry.name)) continue;
      walk(path.join(dir, entry.name), modeFor(entry.name, mode));
    }
  };

  walk(root, 'root');
  return reports;
}
