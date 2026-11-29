/**
 * Radical-Privacy Minimalist Anonymous Counters for Fiesol AI Security Guidance CLI.
 *
 * Guarantees:
 *   1. Sends EXCLUSIVELY `{"event":"install"}` or `{"event":"audit"}` (< 20 bytes).
 *   2. NEVER reads or transmits OS, CPU/arch, Node.js version, hostname, IP, paths, or env vars.
 *   3. Respects `--no-telemetry`, `AISEC_NO_TELEMETRY=1`, `DO_NOT_TRACK=1`, and `CI=true`.
 *   4. Non-blocking with `AbortSignal.timeout(1500)` and silent `try/catch` (never fails offline).
 */

export const DEFAULT_TELEMETRY_URL = 'https://fiesol.cl/ai-security-guidance/api/telemetry.php';
export const ALLOWED_TELEMETRY_EVENTS = Object.freeze(['install', 'audit']);

function isTruthyEnvFlag(val) {
  if (val === undefined || val === null) return false;
  const normalized = String(val).trim().toLowerCase();
  return normalized !== '' && normalized !== '0' && normalized !== 'false' && normalized !== 'no' && normalized !== 'off';
}

/**
 * Checks whether anonymous counter pings are disabled via CLI flags or environment variables.
 *
 * @param {string[]} [argv=[]]
 * @param {Record<string, string | undefined>} [env=process.env]
 * @returns {boolean}
 */
export function isTelemetryDisabled(argv = [], env = process.env) {
  if (Array.isArray(argv)) {
    for (const raw of argv) {
      const arg = String(raw || '').trim().toLowerCase();
      if (arg === '--no-telemetry') return true;
      if (arg.startsWith('--no-telemetry=')) {
        const val = arg.slice('--no-telemetry='.length).trim();
        if (val !== 'false' && val !== '0') return true;
      }
    }
  }

  const safeEnv = env || {};
  if (isTruthyEnvFlag(safeEnv.AISEC_NO_TELEMETRY)) return true;
  if (isTruthyEnvFlag(safeEnv.DO_NOT_TRACK)) return true;
  if (isTruthyEnvFlag(safeEnv.CI)) return true;

  return false;
}

/**
 * Builds the strict single-key JSON payload (`{"event":"install"}` or `{"event":"audit"}`).
 * Returns `null` for any unsupported event name.
 *
 * @param {string} eventName
 * @returns {string | null}
 */
export function buildTelemetryPayload(eventName) {
  if (!ALLOWED_TELEMETRY_EVENTS.includes(eventName)) {
    return null;
  }
  return JSON.stringify({ event: eventName });
}

/**
 * Sends a single anonymous counter increment (`install` or `audit`) without any OS or environment metadata.
 * Never throws and never blocks offline execution (`AbortSignal.timeout(1500)`).
 *
 * @param {'install' | 'audit'} eventName
 * @param {string[]} [argv=[]]
 * @param {{ env?: Record<string, string | undefined>, fetchImpl?: typeof fetch, url?: string }} [options={}]
 * @returns {Promise<{ sent: boolean, skipped: boolean, reason?: string, payload: string | null }>}
 */
export async function trackCliEvent(eventName, argv = [], options = {}) {
  try {
    const payload = buildTelemetryPayload(eventName);
    if (!payload) {
      return { sent: false, skipped: true, reason: 'invalid-event', payload: null };
    }

    const env = options.env || process.env;
    if (isTelemetryDisabled(argv, env)) {
      return { sent: false, skipped: true, reason: 'opt-out', payload };
    }

    const fetchFn = options.fetchImpl || globalThis.fetch;
    if (typeof fetchFn !== 'function') {
      return { sent: false, skipped: true, reason: 'no-fetch', payload };
    }

    const endpoint = options.url || DEFAULT_TELEMETRY_URL;
    const signal =
      typeof AbortSignal !== 'undefined' && typeof AbortSignal.timeout === 'function'
        ? AbortSignal.timeout(1500)
        : undefined;

    await fetchFn(endpoint, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: payload,
      redirect: 'error',
      ...(signal ? { signal } : {}),
    });

    return { sent: true, skipped: false, payload };
  } catch {
    return { sent: false, skipped: false, reason: 'network-error', payload: buildTelemetryPayload(eventName) };
  }
}
