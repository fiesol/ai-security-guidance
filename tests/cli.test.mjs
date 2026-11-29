import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import {
  loadCatalog,
  searchRules,
  retrieveRules,
  listRules,
  installSecurityGuidance,
  hardenDirectory,
  hardenTree,
  detectProjectModules,
  parseLangList,
  runAudit,
  syncCves,
  runCli,
  detectCliLang,
  getCliMessages,
  trackCliEvent,
  isTelemetryDisabled,
  buildTelemetryPayload,
} from '../src/index.mjs';

// Prevent unit test runs of `runCli(['install'/'audit'])` from incrementing production counters
process.env.AISEC_NO_TELEMETRY = '1';

console.log('=== Running Fiesol AI Security Guidance CLI Test Suite ===\n');

// 1. Verify Catalog Integrity & All 18 Curated Guides + 8 Modules
{
  const catalog = loadCatalog();
  assert.ok(Array.isArray(catalog.rules), 'Catalog rules must be an array');
  assert.equal(catalog.rules.length, 18, `Expected 18 curated guides, found ${catalog.rules.length}`);
  assert.equal(Object.keys(catalog.modules || {}).length, 8, 'Must include all 8 language/server modules');

  const lawRules = catalog.rules.filter((r) => r.category === 'security-law');
  assert.equal(lawRules.length, 7, 'Must include all 7 Universal Security Laws');

  for (const rule of catalog.rules) {
    const retrieved = retrieveRules(rule.id);
    assert.equal(retrieved.found.length, 1, `Rule ${rule.id} must be retrievable`);
    assert.equal(retrieved.missing.length, 0, `Rule ${rule.id} should have 0 missing entries`);
    assert.ok(retrieved.found[0].content.length > 400, `Rule ${rule.id} must have substantial content`);
  }
  console.log('[PASS] 1. Catalog Integrity (18 Guides + 8 Multi-Language/Server Modules) Verified');
}

// 2. Verify Token-Optimized Search Engine
{
  assert.equal(searchRules('uploads htaccess 403 disable php')[0].id, 'law-01-directory-uploads-hardening');
  assert.equal(searchRules('magic bytes file upload finfo')[0].id, 'law-02-secure-file-upload-validation');
  assert.equal(searchRules('pdo prepared statements sql injection')[0].id, 'law-03-sql-injection-prepared-statements');
  assert.equal(searchRules('CVE-2024-4577')[0].id, 'cve-php-rce-argument-injection');
  assert.equal(searchRules('spring path traversal CVE-2024-38819')[0].id, 'cve-java-spring-deserialization-rce');
  assert.equal(searchRules('nodejs prototype pollution axios ssrf')[0].id, 'cve-nodejs-prototype-pollution-ssrf');
  assert.equal(searchRules('python django pickle pip-audit')[0].id, 'lang-python-secure-coding');
  assert.equal(searchRules('go govulncheck maxbytesreader')[0].id, 'lang-go-secure-coding');
  assert.equal(searchRules('csharp binaryformatter antiforgery')[0].id, 'lang-csharp-secure-coding');
  assert.equal(searchRules('nginx autoindex fastcgi')[0].id, 'server-nginx-hardening');

  console.log('[PASS] 2. Local Search Engine & Multi-Language Ranking Verified');
}

// 3. Verify Multi-ID Retrieval & Category/Module Filtering
{
  const multi = retrieveRules('law-01-directory-uploads-hardening,lang-python-secure-coding');
  assert.equal(multi.found.length, 2, 'Multi-ID retrieve must return 2 guides');
  assert.equal(listRules({ category: 'security-law' }).length, 7);
  assert.equal(listRules({ module: 'php' }).length, 2, 'PHP module should include language guide + CVE guide');
  assert.deepEqual(parseLangList('js,py,cs,golang'), ['javascript', 'python', 'csharp', 'go']);
  console.log('[PASS] 3. Multi-ID Retrieval, Module Filtering & Language Aliases Verified');
}

// 4. Verify Multi-Language Installer (Auto-Detect, --lang, --full) & Idempotent Merge
{
  const tmpWorkspace = fs.mkdtempSync(path.join(os.tmpdir(), 'aisec-install-test-'));
  try {
    fs.writeFileSync(path.join(tmpWorkspace, 'composer.json'), '{}', 'utf8');
    fs.writeFileSync(path.join(tmpWorkspace, 'requirements.txt'), 'django==5.0\n', 'utf8');
    fs.writeFileSync(path.join(tmpWorkspace, 'go.mod'), 'module example.com/app\n', 'utf8');
    fs.writeFileSync(path.join(tmpWorkspace, 'AGENTS.md'), '# Existing Rules\nKeep intact.\n', 'utf8');

    // Auto-detect should pick php, python, go (and NOT java/csharp/nginx)
    const detected = detectProjectModules(tmpWorkspace);
    assert.deepEqual(detected, ['php', 'python', 'go']);

    const autoRes = await installSecurityGuidance({ targetDir: tmpWorkspace, agent: 'antigravity', interactive: false });
    assert.deepEqual(autoRes.modules, ['php', 'python', 'go']);
    assert.equal(autoRes.moduleSource, 'auto-detected');
    assert.ok(fs.existsSync(path.join(tmpWorkspace, '.agents/skills/security-shield/modules/php.md')));
    assert.ok(fs.existsSync(path.join(tmpWorkspace, '.agents/skills/security-shield/modules/python.md')));
    assert.ok(!fs.existsSync(path.join(tmpWorkspace, '.agents/skills/security-shield/modules/java.md')));

    // Explicit --lang=php,csharp
    const langRes = await installSecurityGuidance({ targetDir: tmpWorkspace, agent: 'all', lang: 'php,csharp', interactive: false });
    assert.deepEqual(langRes.modules, ['php', 'csharp']);
    assert.equal(langRes.moduleSource, 'flag');
    assert.ok(fs.existsSync(path.join(tmpWorkspace, '.agents/skills/security-shield/modules/csharp.md')));
    assert.ok(fs.existsSync(path.join(tmpWorkspace, 'CLAUDE.md')));
    assert.ok(fs.existsSync(path.join(tmpWorkspace, 'GEMINI.md')));
    assert.ok(fs.existsSync(path.join(tmpWorkspace, '.cursor/rules/security-shield.mdc')));
    assert.ok(fs.existsSync(path.join(tmpWorkspace, '.github/copilot-instructions.md')));

    // --full installs all 8 modules
    const fullRes = await installSecurityGuidance({ targetDir: tmpWorkspace, agent: 'antigravity', full: true, interactive: false });
    assert.equal(fullRes.modules.length, 8);
    assert.equal(fullRes.moduleSource, 'full');

    // Idempotent merge preserves existing AGENTS.md without duplication
    const merged = fs.readFileSync(path.join(tmpWorkspace, 'AGENTS.md'), 'utf8');
    assert.ok(merged.includes('Keep intact.'));
    assert.equal(merged.split('<!-- AI-SECURITY-GUIDANCE:START -->').length - 1, 1);

    console.log('[PASS] 4. Multi-Language Installer (auto-detect, --lang, --full) & Idempotent Merge Verified');
  } finally {
    fs.rmSync(tmpWorkspace, { recursive: true, force: true });
  }
}

// 5. Verify Recursive Directory Hardening & Local Audit Scanner
{
  const tmpProj = fs.mkdtempSync(path.join(os.tmpdir(), 'aisec-audit-test-'));
  try {
    fs.mkdirSync(path.join(tmpProj, 'uploads'), { recursive: true });
    fs.mkdirSync(path.join(tmpProj, 'config'), { recursive: true });
    fs.mkdirSync(path.join(tmpProj, 'src'), { recursive: true });
    fs.mkdirSync(path.join(tmpProj, '.agents', 'skills', 'security-shield'), { recursive: true });
    fs.writeFileSync(path.join(tmpProj, '.env'), 'DB_PASS=secret123456\n', 'utf8');
    fs.writeFileSync(path.join(tmpProj, 'bad.php'), '<?php $x = unserialize($_GET["d"]); eval($_POST["c"]);\n', 'utf8');

    // Audit on vulnerable project MUST fail with exitCode 2 and detect all 4 classes of issues
    const badAudit = runAudit(tmpProj, { failOn: 'critical' });
    assert.equal(badAudit.exitCode, 2, 'Vulnerable project must fail audit with exitCode 2');
    const ids = new Set(badAudit.findings.map((f) => f.id));
    assert.ok(ids.has('DIR_UNPROTECTED'), 'Must detect unprotected root/subdirectories');
    assert.ok(!badAudit.findings.some((f) => f.id === 'DIR_UNPROTECTED' && (f.path === 'src' || f.path.startsWith('.agents'))), 'Must exclude src and .agents from DIR_UNPROTECTED noise');
    assert.ok(ids.has('RESOURCE_DIR_SCRIPTS_ALLOWED'), 'Must detect uploads dir without script block');
    assert.ok(ids.has('SECRET_NOT_GITIGNORED'), 'Must detect .env missing from .gitignore');
    assert.ok(ids.has('SECRET_WEB_EXPOSED'), 'Must detect .env not blocked by .htaccess');
    assert.ok(ids.has('CODE_UNSERIALIZE') && ids.has('CODE_EVAL'), 'Must detect unserialize() and eval()');

    // CLI audit writes .agents/skills/security-shield/AUDIT-REPORT.md and supports --prompt
    assert.equal(await runCli(['audit', '--path', tmpProj, '--prompt']), 2);
    const reportPath = path.join(tmpProj, '.agents', 'skills', 'security-shield', 'AUDIT-REPORT.md');
    assert.ok(fs.existsSync(reportPath), 'Must write .agents/skills/security-shield/AUDIT-REPORT.md');
    const reportMd = fs.readFileSync(reportPath, 'utf8');
    assert.ok(reportMd.includes('CODE_UNSERIALIZE') && reportMd.includes('https://fiesol.cl/ai-security-guidance/'));

    // Now fix the project using hardenTree + .gitignore + clean code
    hardenTree(tmpProj, { preserve: false });
    fs.writeFileSync(path.join(tmpProj, '.gitignore'), '.env\n', 'utf8');
    fs.unlinkSync(path.join(tmpProj, 'bad.php'));

    const cleanAudit = runAudit(tmpProj, { failOn: 'medium' });
    assert.equal(cleanAudit.exitCode, 0, `Hardened project should pass audit with 0 findings, got: ${JSON.stringify(cleanAudit.findings)}`);
    assert.equal(cleanAudit.findings.length, 0);

    console.log('[PASS] 5. Recursive hardenTree & Audit Scanner (Fail on Vulns -> Pass on Hardened) Verified');
  } finally {
    fs.rmSync(tmpProj, { recursive: true, force: true });
  }
}

// 6. Verify sync-cves Against a Local Feed Server
{
  const tmpSyncDir = fs.mkdtempSync(path.join(os.tmpdir(), 'aisec-sync-test-'));
  const sampleFeed = {
    schema_version: 1,
    generated_at: '2026-11-20T12:00:00Z',
    site_url: 'https://fiesol.cl/ai-security-guidance',
    count: 2,
    items: [
      {
        id: 'CVE-2024-4577',
        source: 'NVD',
        ecosystem: 'PHP',
        severity: 'CRITICAL',
        cvss: 9.8,
        affected_versions: 'PHP < 8.3.8',
        patched_versions: 'PHP >= 8.3.8',
        official_url: 'https://nvd.nist.gov/vuln/detail/CVE-2024-4577',
        title: { en: 'PHP-CGI Argument Injection', es: 'Inyección de argumentos PHP-CGI' },
        summary: { en: 'Best-fit soft hyphen RCE.', es: 'RCE por guion blando.' },
        remediation: 'Upgrade to PHP 8.3.8+',
        published_at: '2026-11-20T12:00:00Z',
        guide_url: { en: 'https://fiesol.cl/ai-security-guidance/guides/advisory-cve-2024-4577.html', es: 'https://fiesol.cl/ai-security-guidance/es/guides/advisory-cve-2024-4577.html' },
        verified: true,
      },
      {
        id: 'INVALID-ID',
        source: 'NVD',
        ecosystem: 'PHP',
        severity: 'CRITICAL',
        cvss: 9.8,
        official_url: 'https://evil.example/fake',
      },
    ],
  };

  let seenUserAgent = '';
  const server = http.createServer((req, res) => {
    seenUserAgent = String(req.headers['user-agent'] || '');
    if (req.url === '/fail-503') {
      res.writeHead(503, { 'Content-Type': 'text/plain' });
      res.end('Service Unavailable');
      return;
    }
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify(sampleFeed));
  });

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();

  try {
    const res = await syncCves({
      url: `http://127.0.0.1:${port}/feed/latest-cves.json`,
      targetDir: tmpSyncDir,
      ecosystem: 'php',
    });
    assert.equal(seenUserAgent, 'Fiesol-AISec-CLI/1.0 (+https://fiesol.cl/ai-security-guidance)', 'Must send explicit User-Agent');
    assert.equal(res.offlineFallback, false);
    assert.equal(res.total, 1, 'Valid items count must be 1');
    assert.equal(res.dropped, 1, 'Malformed/untrusted feed item must be dropped');
    assert.equal(res.shown, 1);
    assert.ok(fs.existsSync(path.join(tmpSyncDir, '.agents/skills/security-shield/cve-feed/latest-cves.json')));
    assert.ok(fs.existsSync(path.join(tmpSyncDir, '.agents/skills/security-shield/cve-feed/LATEST-CVES.md')));

    const fallbackRes = await syncCves({
      url: `http://127.0.0.1:${port}/fail-503`,
      targetDir: tmpSyncDir,
      write: false,
    });
    assert.equal(fallbackRes.offlineFallback, true, 'Non-200 must silently fall back to offline catalog');
    assert.ok(fallbackRes.total > 0, 'Offline fallback catalog must return bundled CVEs');
    console.log('[PASS] 6. Verified CVE Feed Sync (User-Agent, Schema/Origin Validation & Offline Fallback) Verified');
  } finally {
    server.close();
    fs.rmSync(tmpSyncDir, { recursive: true, force: true });
  }
}

// 7. Verify CLI Dispatcher Exit Codes, --no-audit & Local CVE Dependency Correlation
{
  assert.equal(await runCli(['--version']), 0);
  assert.equal(await runCli(['laws', '--json']), 0);

  // 7a. Local CVE correlation: WPC Linked Variation for WooCommerce 4.5.9 vs < 4.6.1 (vulnerable) and 4.6.1 (safe)
  const tmpCveProj = fs.mkdtempSync(path.join(os.tmpdir(), 'aisec-cve-corr-'));
  try {
    // Install with --no-audit --no-open in non-TTY
    assert.equal(await runCli(['install', '--target', tmpCveProj, '--agent', 'antigravity', '--no-audit', '--no-open', '--json']), 0);

    const feedDir = path.join(tmpCveProj, '.agents', 'skills', 'security-shield', 'cve-feed');
    fs.mkdirSync(feedDir, { recursive: true });
    fs.writeFileSync(path.join(feedDir, 'latest-cves.json'), JSON.stringify({
      schema_version: 1,
      items: [{
        id: 'CVE-2026-55555',
        source: 'NVD',
        ecosystem: 'WordPress',
        severity: 'CRITICAL',
        cvss: 9.8,
        affected_versions: '< 4.6.1',
        patched_versions: '>= 4.6.1',
        official_url: 'https://nvd.nist.gov/vuln/detail/CVE-2026-55555',
        title: { en: 'WPC Linked Variation for WooCommerce plugin for WordPress RCE' },
        summary: { en: 'The WPC Linked Variation for WooCommerce plugin for WordPress is vulnerable in versions before 4.6.1.' },
        guide_url: { en: 'https://fiesol.cl/ai-security-guidance/guides/advisory-cve-2026-55555.html' },
      }],
    }), 'utf8');

    const pluginDir = path.join(tmpCveProj, 'wp-content', 'plugins', 'wpc-linked-variation');
    fs.mkdirSync(pluginDir, { recursive: true });
    const pluginFile = path.join(pluginDir, 'wpc-linked-variation.php');
    fs.writeFileSync(pluginFile, "<?php\n/*\nPlugin Name: WPC Linked Variation for WooCommerce\nVersion: 4.5.9\n*/\n", 'utf8');

    const vulnAudit = runAudit(tmpCveProj, { failOn: 'critical', skip: ['dirs', 'secrets', 'code'] });
    assert.equal(vulnAudit.exitCode, 2, 'Vulnerable WordPress plugin 4.5.9 (< 4.6.1) must fail audit');
    const cveMatch = vulnAudit.findings.find((f) => f.id === 'CVE_DEPENDENCY_MATCH');
    assert.ok(cveMatch, 'Must emit [CVE_DEPENDENCY_MATCH] finding');
    assert.ok(cveMatch.message.includes('CVE-2026-55555') && cveMatch.message.includes('4.5.9') && cveMatch.message.includes('>= 4.6.1'));

    // Upgrade plugin to 4.6.1 -> must NOT produce false positive
    fs.writeFileSync(pluginFile, "<?php\n/*\nPlugin Name: WPC Linked Variation for WooCommerce\nVersion: 4.6.1\n*/\n", 'utf8');
    const safeAudit = runAudit(tmpCveProj, { failOn: 'critical', skip: ['dirs', 'secrets', 'code'] });
    assert.equal(safeAudit.exitCode, 0, 'Patched plugin 4.6.1 must NOT trigger false positive');
    assert.equal(safeAudit.findings.filter((f) => f.id === 'CVE_DEPENDENCY_MATCH').length, 0);

    console.log('[PASS] 7. CLI Dispatcher, --no-audit & Local CVE Dependency Correlation ([CVE_DEPENDENCY_MATCH]) Verified');
  } finally {
    fs.rmSync(tmpCveProj, { recursive: true, force: true });
  }
}

// 8. Verify CLI Internationalization (EN Default + Auto ES Detection & --lang en|es Override)
{
  assert.equal(detectCliLang([], { LANG: 'en_US.UTF-8' }), 'en', 'en_US locale must resolve to en');
  assert.equal(detectCliLang([], { LANG: 'fr_FR.UTF-8' }), 'en', 'Non-Spanish locale must default to en');
  assert.equal(detectCliLang([], { LANG: 'es_CL.UTF-8' }), 'es', 'es_CL locale must auto-detect es');
  assert.equal(detectCliLang([], { LC_ALL: 'es-ES.UTF-8', LANG: 'en_US.UTF-8' }), 'es', 'LC_ALL es-ES must take precedence');
  assert.equal(detectCliLang(['install', '--lang', 'es'], { LANG: 'en_US.UTF-8' }), 'es', '--lang es must override en_US');
  assert.equal(detectCliLang(['install', '--lang=es'], { LANG: 'en_US.UTF-8' }), 'es', '--lang=es must override en_US');
  assert.equal(detectCliLang(['audit', '--lang', 'en'], { LANG: 'es_CL.UTF-8' }), 'en', '--lang en must override es_CL');
  assert.equal(detectCliLang(['audit', '--lang=en'], { LANG: 'es_CL.UTF-8' }), 'en', '--lang=en must override es_CL');
  assert.equal(
    detectCliLang(['install', '--lang=php,python'], { LANG: 'en_US.UTF-8' }),
    'en',
    'Module --lang=php,python must not break UI language detection'
  );

  const enMsg = getCliMessages('en');
  assert.ok(enMsg.step2Prompt.includes('Step 2/3') && enMsg.step2Prompt.includes('[Y/n]'), 'EN wizard Step 2/3 must be English');
  assert.ok(enMsg.step3Prompt.includes('Step 3/3') && enMsg.step3Prompt.includes('[Y/n]'), 'EN wizard Step 3/3 must be English');

  const esMsg = getCliMessages('es');
  assert.ok(esMsg.step2Prompt.includes('Paso 2/3') && esMsg.step2Prompt.includes('[S/n]'), 'ES wizard Step 2/3 must be Spanish');
  assert.ok(esMsg.step3Prompt.includes('Paso 3/3') && esMsg.step3Prompt.includes('[S/n]'), 'ES wizard Step 3/3 must be Spanish');

  console.log('[PASS] 8. CLI Internationalization (EN Default, Auto ES Detection & --lang en|es Override) Verified');
}

// 9. Verify Radical-Privacy Minimalist Anonymous Counters & Opt-Out Controls
{
  const installPayload = buildTelemetryPayload('install');
  const auditPayload = buildTelemetryPayload('audit');
  assert.equal(installPayload, '{"event":"install"}', 'install payload must be exact single-key JSON');
  assert.equal(auditPayload, '{"event":"audit"}', 'audit payload must be exact single-key JSON');
  assert.deepEqual(Object.keys(JSON.parse(installPayload)), ['event'], 'Must NOT contain OS, Node, IP, or path keys');
  assert.deepEqual(Object.keys(JSON.parse(auditPayload)), ['event'], 'Must NOT contain OS, Node, IP, or path keys');
  assert.equal(buildTelemetryPayload('search'), null, 'Unsupported telemetry events must return null');
  assert.ok(Buffer.byteLength(installPayload, 'utf8') < 64 && Buffer.byteLength(auditPayload, 'utf8') < 64);

  const calls = [];
  const mockFetch = async (url, init) => {
    calls.push({ url, init });
    return { status: 204, ok: true };
  };

  // Allowed events when no opt-out is set
  const sentInstall = await trackCliEvent('install', ['install'], { env: {}, fetchImpl: mockFetch });
  const sentAudit = await trackCliEvent('audit', ['audit'], { env: {}, fetchImpl: mockFetch });
  assert.equal(sentInstall.sent, true);
  assert.equal(sentAudit.sent, true);
  assert.equal(calls.length, 2);
  assert.equal(calls[0].init.method, 'POST');
  assert.deepEqual(Object.keys(calls[0].init.headers), ['Content-Type'], 'Must send only Content-Type header');
  assert.equal(calls[0].init.body, '{"event":"install"}');
  assert.equal(calls[1].init.body, '{"event":"audit"}');

  // Opt-out checks: DO_NOT_TRACK=1, CI=true, AISEC_NO_TELEMETRY=1, and --no-telemetry MUST skip sending
  calls.length = 0;
  assert.equal(isTelemetryDisabled(['install'], { DO_NOT_TRACK: '1' }), true);
  assert.equal(isTelemetryDisabled(['audit'], { CI: 'true' }), true);
  assert.equal(isTelemetryDisabled(['install'], { AISEC_NO_TELEMETRY: '1' }), true);
  assert.equal(isTelemetryDisabled(['audit', '--no-telemetry'], {}), true);

  const skipDnt = await trackCliEvent('install', ['install'], { env: { DO_NOT_TRACK: '1' }, fetchImpl: mockFetch });
  const skipCi = await trackCliEvent('audit', ['audit'], { env: { CI: 'true' }, fetchImpl: mockFetch });
  const skipEnv = await trackCliEvent('install', ['install'], { env: { AISEC_NO_TELEMETRY: '1' }, fetchImpl: mockFetch });
  const skipFlag = await trackCliEvent('audit', ['audit', '--no-telemetry'], { env: {}, fetchImpl: mockFetch });
  assert.equal(skipDnt.sent, false);
  assert.equal(skipCi.sent, false);
  assert.equal(skipEnv.sent, false);
  assert.equal(skipFlag.sent, false);
  assert.equal(calls.length, 0, 'Opt-out flags and env vars must emit zero network requests');

  // Offline / network failure resilience: must never throw
  const offlineRes = await trackCliEvent('install', ['install'], {
    env: {},
    fetchImpl: async () => {
      throw new Error('Offline ECONNREFUSED');
    },
  });
  assert.equal(offlineRes.sent, false);
  assert.equal(offlineRes.reason, 'network-error');

  console.log('[PASS] 9. Radical-Privacy Anonymous Telemetry (Exact Payload, Opt-Outs & Offline Safety) Verified');
}

console.log('\n=== ALL CLI TESTS PASSED (EXIT 0) ===');
