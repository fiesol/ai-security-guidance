import { spawn, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import readline from 'node:readline';
import { fileURLToPath } from 'node:url';
import { searchRules, retrieveRules, listRules, loadCatalog } from './search.mjs';
import { installSecurityGuidance, hardenDirectory, hardenTree, detectProjectModules, parseLangList } from './installer.mjs';
import { runAudit, formatAuditReport, writeAuditReportMarkdown, resolveAuditReportPath, buildAgentRemediationPrompt, compareSemver, isVersionInAffectedRange, extractInstalledComponents } from './audit.mjs';
import { syncCves, DEFAULT_FEED_URL } from './sync.mjs';
import { detectCliLang, getCliMessages } from './i18n.mjs';
import { trackCliEvent, isTelemetryDisabled, buildTelemetryPayload, DEFAULT_TELEMETRY_URL } from './telemetry.mjs';

const OFFICIAL_PORTAL_URL = 'https://fiesol.cl/ai-security-guidance/';

async function askYesNo(question, defaultYes = true) {
  const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
  const answer = await new Promise((resolve) => {
    rl.question(question, (ans) => {
      rl.close();
      resolve(String(ans || '').trim().toLowerCase());
    });
  });
  if (answer === '') return defaultYes;
  return ['s', 'si', 'sí', 'y', 'yes'].includes(answer);
}

/**
 * Attempts to copy text to the OS clipboard using native commands (silent fallback if unavailable).
 */
export function copyToClipboard(text) {
  try {
    if (process.platform === 'win32') {
      const r = spawnSync('clip', [], { input: text, encoding: 'utf8', windowsHide: true });
      return r.status === 0;
    }
    if (process.platform === 'darwin') {
      const r = spawnSync('pbcopy', [], { input: text, encoding: 'utf8' });
      return r.status === 0;
    }
    for (const [cmd, args] of [['xclip', ['-selection', 'clipboard']], ['xsel', ['--clipboard', '--input']]]) {
      const r = spawnSync(cmd, args, { input: text, encoding: 'utf8' });
      if (r.status === 0) return true;
    }
  } catch {
    // Silent fallback when clipboard utilities are unavailable
  }
  return false;
}

async function maybeOfferAgentPrompt(auditResult, reportInfo, flags, cliLang = 'en') {
  if (
    !auditResult ||
    auditResult.findings.length === 0 ||
    !reportInfo ||
    !process.stdin.isTTY ||
    !process.stdout.isTTY ||
    flags.json ||
    flags.prompt ||
    process.env.CI
  ) {
    return;
  }
  const msg = getCliMessages(cliLang);
  const accepted = await askYesNo(msg.step3Prompt, true);
  if (!accepted) return;

  const copied = copyToClipboard(reportInfo.prompt);
  console.log(copied ? msg.copiedOk : msg.copiedFallback);
  console.log(reportInfo.prompt);
}

/**
 * Opens the official documentation URL in the system default browser using native OS
 * commands without external dependencies, detached and silently ignoring any errors.
 */
export function openOfficialDocs(url = OFFICIAL_PORTAL_URL) {
  try {
    let child;
    if (process.platform === 'win32') {
      child = spawn('cmd', ['/c', 'start', '', url], { detached: true, stdio: 'ignore', windowsHide: true });
    } else if (process.platform === 'darwin') {
      child = spawn('open', [url], { detached: true, stdio: 'ignore' });
    } else {
      child = spawn('xdg-open', [url], { detached: true, stdio: 'ignore' });
    }
    if (child) {
      child.on('error', () => {});
      child.unref();
    }
  } catch {
    // Silent fallback when no desktop browser is available
  }
}

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const PKG_PATH = path.resolve(__dirname, '..', 'package.json');

function getPackageVersion() {
  try {
    const pkg = JSON.parse(fs.readFileSync(PKG_PATH, 'utf8'));
    return pkg.version || '1.0.0';
  } catch {
    return '1.0.0';
  }
}

const VALUE_FLAGS = {
  '--agent': 'agent',
  '--target': 'target',
  '--category': 'category',
  '--module': 'module',
  '--mode': 'mode',
  '--lang': 'lang',
  '--ui-lang': 'uiLang',
  '--url': 'url',
  '--ecosystem': 'ecosystem',
  '--fail-on': 'failOn',
  '--skip': 'skip',
  '--ignore': 'ignore',
  '--path': 'path',
  '--skill-version': 'skillVersion',
};

/**
 * Parses CLI flags and positional arguments without external dependencies.
 *
 * @param {string[]} argv
 */
export function parseCliArgs(argv) {
  const positional = [];
  const flags = {
    json: false,
    help: false,
    version: false,
    full: false,
    recursive: false,
    force: false,
    noWrite: false,
    noOpen: false,
    noAudit: false,
    noTelemetry: false,
    yes: false,
    noReport: false,
    prompt: false,
    agent: null,
    target: null,
    category: null,
    module: null,
    lang: null,
    uiLang: null,
    url: null,
    ecosystem: null,
    failOn: null,
    skip: null,
    ignore: null,
    path: null,
    mode: null,
    limit: 5,
    skillVersion: null,
  };

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--json') flags.json = true;
    else if (arg === '--help' || arg === '-h') flags.help = true;
    else if (arg === '--version' || arg === '-v') flags.version = true;
    else if (arg === '--full') flags.full = true;
    else if (arg === '--recursive' || arg === '-r') flags.recursive = true;
    else if (arg === '--force') flags.force = true;
    else if (arg === '--no-write') flags.noWrite = true;
    else if (arg === '--no-open') flags.noOpen = true;
    else if (arg === '--no-audit') flags.noAudit = true;
    else if (arg === '--no-telemetry') flags.noTelemetry = true;
    else if (arg === '--yes' || arg === '-y') flags.yes = true;
    else if (arg === '--no-report') flags.noReport = true;
    else if (arg === '--prompt') flags.prompt = true;
    else if (arg === '--limit' && i + 1 < argv.length) flags.limit = Number.parseInt(argv[++i], 10) || 5;
    else if (arg.startsWith('--') && arg.includes('=')) {
      const eq = arg.indexOf('=');
      const key = VALUE_FLAGS[arg.slice(0, eq)];
      if (key) flags[key] = arg.slice(eq + 1);
    } else if (VALUE_FLAGS[arg] && i + 1 < argv.length) {
      flags[VALUE_FLAGS[arg]] = argv[++i];
    } else if (!arg.startsWith('-')) {
      positional.push(arg);
    }
  }

  // If --lang is explicitly 'en' or 'es', treat it as the CLI UI locale (not a programming module)
  if (flags.lang && ['en', 'es'].includes(String(flags.lang).trim().toLowerCase())) {
    flags.uiLang = String(flags.lang).trim().toLowerCase();
    flags.lang = null;
  }

  return { command: positional[0] || 'help', args: positional.slice(1), flags };
}

function printHelp() {
  const version = getPackageVersion();
  const text = `
AI Security Guidance CLI v${version} — Fiesol (https://fiesol.cl/ai-security-guidance/)
Universal Security Laws, language/server modules, project audit & verified CVE feed for AI agents.

Usage:
  npx github:fiesol/ai-security-guidance <command> [options]

Commands:
  install                        Guided 3-step setup: install rules -> sync-cves + audit -> IDE Agent prompt
    (no flags)                   Auto-detect languages from composer.json, package.json, requirements.txt, pom.xml, go.mod, *.csproj ...
    --lang=php,python            Core + the listed modules (php, javascript, python, java, go, csharp, apache, nginx; aliases: js, ts, node, py, cs, dotnet ...)
    --full                       Core + the complete multi-language catalog
    --agent <name>               antigravity | cursor | claude | vscode | gemini | all
    --target <dir>               Target project root directory (defaults to cwd)
    --no-audit                   Install files only; skip the interactive Step 2/3 sync-cves + audit assistant
    --no-open                    Do not open the official documentation in the default browser
    --no-telemetry               Disable anonymous counter ping ({"event":"install"})
    --lang <en|es>               Override CLI interactive language (defaults to English; auto-detects Spanish from locale)
    --yes, -y                    Non-interactive mode (skip interactive prompts)

  audit                          Recursive local scanner (generates AUDIT-REPORT.md & IDE Agent prompt)
    --path <dir>                 Project root to audit (defaults to cwd)
    --fail-on <level>            critical (default) | high | medium | none   -> exit code 2 when reached
    --skip <list>                dirs,secrets,code
    --ignore <list>              directory names to skip
    --prompt                     Print only the ready-to-use IDE agent remediation prompt to stdout
    --no-report                  Skip writing AUDIT-REPORT.md / SECURITY-AUDIT-REPORT.md
    --no-telemetry               Disable anonymous counter ping ({"event":"audit"})
    --json                       Structured JSON report (skips writing Markdown report)

  sync-cves                      Download the latest human-verified CVE alerts (${DEFAULT_FEED_URL})
    --url <url>                  Alternative feed URL (https, or http on localhost)
    --ecosystem <list>           Filter by module/ecosystem (php, javascript, java, Laravel ...)
    --target <dir>               Where .agents/skills/security-shield/cve-feed/ is written
    --no-write                   Only print, do not write files

  search "<query>"               Search guides (--limit <n>, --json)
  retrieve "<id1>,<id2>"         Retrieve full markdown guide(s)
  list                           List the catalog (--category security-law|cve-patch|language-guide|server-guide, --module <id>)
  laws                           Display the 7 Universal Security Laws

  harden-dir <dir...>            Generate hardened .htaccess + 403 index.html
    --mode <mode>                uploads (default) | static | deny-all | index-only | root
    --recursive                  Harden the folder AND every subdirectory (use "." for the whole project root)
    --force                      Overwrite existing .htaccess / index files (recursive mode keeps them by default)

Examples:
  npx github:fiesol/ai-security-guidance install
  npx github:fiesol/ai-security-guidance install --lang=php,python
  npx github:fiesol/ai-security-guidance audit --fail-on=high
  npx github:fiesol/ai-security-guidance harden-dir . --recursive
  npx github:fiesol/ai-security-guidance sync-cves --ecosystem=php

Privacy & Anonymous Counters:
  \`install\` and \`audit\` send a strictly minimal anonymous ping containing ONLY \`{"event":"install"}\`
  or \`{"event":"audit"}\` (zero OS, Node version, IP storage, paths, or project metadata; 1.5s timeout).
  Opt out anytime via \`--no-telemetry\`, \`DO_NOT_TRACK=1\`, \`AISEC_NO_TELEMETRY=1\`, or \`CI=true\`.
`.trim();
  console.log(text);
}

/**
 * Main CLI execution entry point.
 *
 * @param {string[]} argv
 * @returns {Promise<number>} Exit code (0 success, 1 error, 2 audit failed)
 */
export async function runCli(argv) {
  const { command, args, flags } = parseCliArgs(argv);
  const cliLang = detectCliLang(argv);
  const msg = getCliMessages(cliLang);

  if (flags.version) {
    console.log(getPackageVersion());
    return 0;
  }

  if (flags.help || command === 'help') {
    printHelp();
    return 0;
  }

  switch (command) {
    case 'install': {
      let result;
      try {
        result = await installSecurityGuidance({
          targetDir: flags.target || process.cwd(),
          agent: flags.agent,
          interactive: !flags.json && !flags.agent,
          lang: flags.lang,
          full: flags.full,
        });
      } catch (err) {
        console.error(`Error: ${err.message}`);
        return 1;
      }

      if (flags.json) {
        console.log(JSON.stringify(result, null, 2));
      } else {
        console.log(`\n[AI Security Guidance] Installed successfully in: ${result.targetDir}`);
        console.log(`Target Agent(s): ${result.selectedAgents.join(', ')}`);
        console.log(`Universal Core:  7 Security Laws (always installed)`);
        console.log(`Modules (${result.moduleSource}): ${result.modules.length ? result.modules.join(', ') : 'none'}`);
        for (const f of result.filesWritten) {
          console.log(`  - ${f.path} (${f.status})`);
        }
        console.log('\nOfficial Documentation:');
        console.log(`  - Portal:          ${OFFICIAL_PORTAL_URL}`);
        console.log(`  - 7 Security Laws: ${OFFICIAL_PORTAL_URL}#security-laws`);
        console.log(`  - Verified CVEs:   ${OFFICIAL_PORTAL_URL}#verified-cves`);
        console.log('\nNext steps: `npx github:fiesol/ai-security-guidance audit` · `npx github:fiesol/ai-security-guidance sync-cves`');

        if (!flags.noOpen && process.stdout.isTTY === true && !process.env.CI) {
          openOfficialDocs(OFFICIAL_PORTAL_URL);
        }

        // Guided Step 1 -> Step 2 interactive flow (TTY only, skipped with --no-audit / --yes / CI)
        if (process.stdin.isTTY && process.stdout.isTTY && !flags.noAudit && !flags.yes && !process.env.CI) {
          const runStep2 = await askYesNo(msg.step2Prompt, true);
          if (runStep2) {
            try {
              const syncRes = await syncCves({ targetDir: result.targetDir, write: true });
              const originDesc = syncRes.offlineFallback ? msg.syncOfflineOrigin : syncRes.url;
              console.log(msg.syncDone(syncRes.shown, syncRes.total, originDesc));
            } catch (syncErr) {
              console.log(msg.syncWarn(syncErr.message));
            }
            const auditRes = runAudit(result.targetDir, { failOn: 'critical' });
            const reportInfo = writeAuditReportMarkdown(auditRes, cliLang);
            console.log('\n' + formatAuditReport(auditRes, reportInfo, cliLang));
            void trackCliEvent('audit', argv);
            await maybeOfferAgentPrompt(auditRes, reportInfo, flags, cliLang);
          }
        }
      }
      void trackCliEvent('install', argv);
      return 0;
    }

    case 'audit': {
      const root = path.resolve(flags.path || args[0] || process.cwd());
      if (!fs.existsSync(root) || !fs.statSync(root).isDirectory()) {
        console.error(`Error: audit path is not a directory: ${root}`);
        return 1;
      }
      const failOn = (flags.failOn || 'critical').toLowerCase();
      if (!['critical', 'high', 'medium', 'none'].includes(failOn)) {
        console.error('Error: --fail-on must be critical, high, medium or none.');
        return 1;
      }
      const result = runAudit(root, {
        failOn,
        skip: flags.skip ? flags.skip.split(',').map((s) => s.trim()).filter(Boolean) : [],
        ignore: flags.ignore ? flags.ignore.split(',').map((s) => s.trim()).filter(Boolean) : [],
      });
      if (flags.prompt) {
        const reportInfo = flags.noReport
          ? (() => {
              const { relPath } = resolveAuditReportPath(root);
              return { relPath, prompt: buildAgentRemediationPrompt(relPath, cliLang) };
            })()
          : writeAuditReportMarkdown(result, cliLang);
        console.log(reportInfo.prompt);
        void trackCliEvent('audit', argv);
        return result.exitCode;
      }
      if (flags.json) {
        console.log(JSON.stringify(result, null, 2));
      } else {
        const reportInfo = flags.noReport ? null : writeAuditReportMarkdown(result, cliLang);
        console.log(formatAuditReport(result, reportInfo, cliLang));
        await maybeOfferAgentPrompt(result, reportInfo, flags, cliLang);
      }
      void trackCliEvent('audit', argv);
      return result.exitCode;
    }

    case 'sync-cves': {
      try {
        const result = await syncCves({
          url: flags.url || undefined,
          targetDir: flags.target || process.cwd(),
          ecosystem: flags.ecosystem || undefined,
          write: !flags.noWrite,
        });
        if (flags.json) {
          console.log(JSON.stringify(result, null, 2));
        } else {
          const originDesc = result.offlineFallback ? 'local offline catalog (remote unavailable)' : result.url;
          console.log(`[sync-cves] ${result.shown}/${result.total} verified alert(s) from ${originDesc}` + (result.dropped ? ` (${result.dropped} invalid item(s) dropped)` : ''));
          for (const i of result.items) {
            console.log(`  ${i.id}  ${i.severity.padEnd(8)} CVSS ${i.cvss.toFixed(1)}  ${i.ecosystem.padEnd(9)} ${i.title.en.slice(0, 80)}`);
          }
          if (result.items.length === 0) console.log('  (no verified alerts published yet)');
          for (const w of result.written) console.log(`  + ${w}`);
        }
        return 0;
      } catch (err) {
        console.error(`Error: ${err.message}`);
        return 1;
      }
    }

    case 'search': {
      const query = args.join(' ').trim();
      if (!query) {
        console.error('Error: Missing search query. Usage: npx github:fiesol/ai-security-guidance search "<query>"');
        return 1;
      }
      const results = searchRules(query, { limit: flags.limit });
      if (!flags.json && results.length === 0) {
        console.log(`No matching security guides found for "${query}". Try \`npx github:fiesol/ai-security-guidance list\`.`);
      } else {
        console.log(JSON.stringify(results, null, 2));
      }
      return 0;
    }

    case 'retrieve': {
      const idsArg = args.join(',');
      if (!idsArg) {
        console.error('Error: Missing guide ID(s). Usage: npx github:fiesol/ai-security-guidance retrieve "<id1>,<id2>"');
        return 1;
      }
      const { found, missing } = retrieveRules(idsArg);
      if (flags.json) {
        console.log(JSON.stringify({ found, missing }, null, 2));
        return found.length > 0 ? 0 : 1;
      }

      if (found.length === 0) {
        console.error(`Error: Guide ID(s) not found: ${missing.join(', ')}`);
        return 1;
      }

      for (const item of found) {
        console.log(item.content);
        if (found.length > 1) {
          console.log('\n' + '='.repeat(78) + '\n');
        }
      }
      if (missing.length > 0) {
        console.error(`Warning: Some requested IDs were not found: ${missing.join(', ')}`);
      }
      return 0;
    }

    case 'list': {
      console.log(JSON.stringify(listRules({ category: flags.category, module: flags.module }), null, 2));
      return 0;
    }

    case 'laws': {
      const laws = listRules({ category: 'security-law' });
      if (flags.json) {
        console.log(JSON.stringify(laws, null, 2));
      } else {
        console.log('# The 7 Universal Security Laws (Fiesol AI Security Guidance)\n');
        for (const law of laws) {
          console.log(`${law.lawNumber}. [${law.id}] ${law.title}`);
          console.log(`   ${law.description}\n`);
        }
      }
      return 0;
    }

    case 'harden-dir': {
      if (args.length === 0) {
        console.error(
          'Error: Provide at least one directory path. Usage: npx github:fiesol/ai-security-guidance harden-dir ./uploads --mode uploads | harden-dir . --recursive'
        );
        return 1;
      }
      let reports;
      if (flags.recursive) {
        reports = args.flatMap((dir) => hardenTree(dir, { preserve: !flags.force }));
      } else {
        reports = args.map((dir) => hardenDirectory(dir, flags.mode || 'uploads', { preserve: !flags.force && false }));
      }
      if (flags.json) {
        console.log(JSON.stringify(reports, null, 2));
      } else {
        for (const rep of reports) {
          const changed = rep.actions && !(rep.actions.htaccess === 'kept' && rep.actions.index === 'kept');
          if (!flags.recursive || changed) {
            console.log(`[Hardened: ${rep.mode}] ${rep.directory}${rep.actions ? ` (.htaccess ${rep.actions.htaccess}, index ${rep.actions.index})` : ''}`);
          }
        }
        console.log(`Directories processed: ${reports.length}`);
      }
      return 0;
    }

    default: {
      console.error(`Unknown command: "${command}". Run with --help for usage information.`);
      return 1;
    }
  }
}

export {
  searchRules, retrieveRules, listRules, loadCatalog, installSecurityGuidance, hardenDirectory, hardenTree,
  detectProjectModules, parseLangList, runAudit, formatAuditReport, syncCves,
  compareSemver, isVersionInAffectedRange, extractInstalledComponents, detectCliLang, getCliMessages,
  trackCliEvent, isTelemetryDisabled, buildTelemetryPayload, DEFAULT_TELEMETRY_URL,
};
