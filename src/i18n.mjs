/**
 * ==============================================================================
 * FIESOL AI SECURITY GUIDANCE — CLI INTERNATIONALIZATION (EN default + ES auto)
 * File: cli-package/src/i18n.mjs
 * ==============================================================================
 */

const UI_LANGS = new Set(['en', 'es']);

/**
 * Detects the active CLI UI language:
 *   Priority 1: Explicit CLI flag --lang en|es (or --lang=en|es / --ui-lang=en|es)
 *   Priority 2: Environment variables LC_ALL, LC_MESSAGES, LANG (or system Intl locale when unset)
 *   Default   : 'en' (universal standard English)
 *
 * @param {string[]} argv
 * @param {Record<string, string | undefined>} env
 * @returns {'en' | 'es'}
 */
export function detectCliLang(argv = [], env = process.env) {
  const args = Array.isArray(argv) ? argv : [];
  for (let i = 0; i < args.length; i++) {
    const arg = String(args[i] || '');
    if (arg.startsWith('--lang=') || arg.startsWith('--ui-lang=')) {
      const val = arg.slice(arg.indexOf('=') + 1).trim().toLowerCase();
      if (UI_LANGS.has(val)) return /** @type {'en' | 'es'} */ (val);
    } else if ((arg === '--lang' || arg === '--ui-lang') && i + 1 < args.length) {
      const val = String(args[i + 1] || '').trim().toLowerCase();
      if (UI_LANGS.has(val)) return /** @type {'en' | 'es'} */ (val);
    }
  }

  const envLocale = (env?.LC_ALL || env?.LC_MESSAGES || env?.LANG || '').trim();
  if (envLocale !== '') {
    return envLocale.toLowerCase().startsWith('es') ? 'es' : 'en';
  }

  try {
    const intlLocale = Intl.DateTimeFormat().resolvedOptions().locale || '';
    if (intlLocale.toLowerCase().startsWith('es')) {
      return 'es';
    }
  } catch {
    // Fallback to English if Intl is unavailable
  }

  return 'en';
}

/**
 * Returns localized interactive wizard and report strings for the given CLI language.
 *
 * @param {'en' | 'es'} lang
 */
export function getCliMessages(lang = 'en') {
  if (lang === 'es') {
    return {
      lang: 'es',
      step2Prompt: '\nPaso 2/3 — ¿Deseas descargar los CVEs verificados y auditar este proyecto ahora? [S/n]: ',
      step3Prompt: '\nPaso 3/3 — ¿Deseas generar y copiar el prompt listo para que tu Agente IDE repare estos hallazgos? [S/n]: ',
      copiedOk: '\n[✓] Prompt copiado al portapapeles. Pégalo en Antigravity, Cursor, Claude Code o Copilot:\n',
      copiedFallback: '\n[i] Copia y pega el siguiente prompt en Antigravity, Cursor, Claude Code o Copilot:\n',
      syncOfflineOrigin: 'catálogo offline local',
      syncDone: (shown, total, origin) => `\n[sync-cves] ${shown}/${total} CVE(s) verificados sincronizados desde ${origin}`,
      syncWarn: (msg) => `\n[sync-cves] Aviso: no fue posible sincronizar CVEs (${msg}). Continuando auditoría local...`,
      reportWritten: (relPath) => `Reporte accionable guardado en: ${relPath}`,
      promptHeader: '=== Prompt listo para tu Agente IDE ===',
      mdPromptHeading: '## Prompt listo para tu Agente IDE',
    };
  }

  return {
    lang: 'en',
    step2Prompt: '\nStep 2/3 — Download verified CVEs and audit this project now? [Y/n]: ',
    step3Prompt: '\nStep 3/3 — Generate and copy the remediation prompt for your IDE Agent? [Y/n]: ',
    copiedOk: '\n[✓] Prompt copied to clipboard. Paste it into Antigravity, Cursor, Claude Code, or Copilot:\n',
    copiedFallback: '\n[i] Copy and paste the following prompt into Antigravity, Cursor, Claude Code, or Copilot:\n',
    syncOfflineOrigin: 'local offline catalog',
    syncDone: (shown, total, origin) => `\n[sync-cves] Synced ${shown}/${total} verified CVE(s) from ${origin}`,
    syncWarn: (msg) => `\n[sync-cves] Notice: could not sync CVEs (${msg}). Continuing local audit...`,
    reportWritten: (relPath) => `Actionable report written to: ${relPath}`,
    promptHeader: '=== Ready-to-Use IDE Agent Prompt ===',
    mdPromptHeading: '## Ready-to-Use IDE Agent Prompt',
  };
}
