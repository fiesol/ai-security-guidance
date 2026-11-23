# Law 5: Context-Aware Output Escaping & Strict Security Headers (XSS & CSP)

- **ID:** `law-05-xss-context-escaping-csp`
- **Category:** Non-Negotiable Security Law #5
- **Severity:** HIGH (CVSS 8.2 | CWE-79: Cross-Site Scripting, CWE-1021: Improper Restriction of Rendered UI Layers / Clickjacking)
- **Target Environments:** PHP 8.x, Static HTML5 Generators, JavaScript/TypeScript, Apache `.htaccess`

---

## Why AI Agents Fail Here

1. Calling `htmlspecialchars($val)` in old PHP defaults or omitting `ENT_QUOTES | ENT_SUBSTITUTE` and `'UTF-8'` leaves single-quoted HTML attributes (`<input value='<?= $val ?>'>`) vulnerable to attribute breakout.
2. Rendering user-supplied URLs in `<a href="<?= htmlspecialchars($url) ?>">` still allows `javascript:alert(1)` execution because `javascript:` contains no HTML special characters!
3. Omitting `Content-Security-Policy`, `X-Frame-Options`, and `X-Content-Type-Options` leaves applications exposed to inline script injection, clickjacking overlays, and MIME-sniffing attacks.

---

## Mandatory Rule (Apply Automatically)

1. **HTML Body & Attribute Escaping:** Wrap every dynamic variable rendered in HTML or double/single-quoted attributes with `e($val)` (`htmlspecialchars((string)$val, ENT_QUOTES | ENT_SUBSTITUTE | ENT_HTML5, 'UTF-8')`).
2. **URL Protocol Allowlisting (`href` / `src`):** Before rendering any dynamic URL into `href`, `src`, or `action`, verify that its parsed scheme is strictly `https://` or `http://` (or begins with an explicit subpath `/` not followed by `/`), rejecting `javascript:`, `data:`, and `vbscript:`.
3. **JavaScript Context Encoding:** Never concatenate strings inside `<script>` tags. Pass server variables via `data-*` attributes or `json_encode($data, JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT | JSON_THROW_ON_ERROR)`.
4. **Mandatory HTTP Security Headers:** Emit `Content-Security-Policy`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: strict-origin-when-cross-origin`, and `Permissions-Policy` via PHP `header()` and/or root `.htaccess`.

---

## Implementation Patterns

### 1. Context-Aware PHP 8.x Escaping Helpers

```php
<?php
declare(strict_types=1);

/**
 * Context 1: HTML Body & Quoted Attribute Escaping.
 */
function e(string|int|float|null $value): string
{
    if ($value === null) {
        return '';
    }
    return htmlspecialchars((string)$value, ENT_QUOTES | ENT_SUBSTITUTE | ENT_HTML5, 'UTF-8');
}

/**
 * Context 2: Safe URL Sanitizer for href/src attributes (Blocks javascript: and data: XSS).
 */
function eUrl(string $url, string $fallback = '#'): string
{
    $trimmed = trim($url);
    if ($trimmed === '') {
        return $fallback;
    }

    // Allow safe root-relative subpaths (e.g. /ai-security-guidance/...) but block protocol-relative //evil.com
    if (str_starts_with($trimmed, '/') && !str_starts_with($trimmed, '//')) {
        return e($trimmed);
    }

    $parsed = parse_url($trimmed);
    $scheme = isset($parsed['scheme']) ? strtolower($parsed['scheme']) : '';
    if (!in_array($scheme, ['https', 'http', 'mailto'], true)) {
        return $fallback;
    }

    return e($trimmed);
}

/**
 * Context 3: Safe JSON encoding for embedding data inside <script type="application/json"> or JS variables.
 */
function eJson(mixed $data): string
{
    return json_encode(
        $data,
        JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT | JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR
    );
}
```

---

### 2. Mandatory HTTP Security Headers (PHP & Apache `.htaccess`)

#### PHP Runtime Header Emitter (`/admin` & Dynamic Endpoints)

```php
<?php
declare(strict_types=1);

function sendMandatorySecurityHeaders(?string $cspNonce = null): void
{
    if (headers_sent()) {
        return;
    }

    $scriptSrc = $cspNonce !== null
        ? "'self' 'nonce-{$cspNonce}'"
        : "'self'";

    header("Content-Security-Policy: default-src 'self'; script-src {$scriptSrc}; style-src 'self' 'unsafe-inline'; img-src 'self' data: https:; font-src 'self' data:; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self';");
    header('X-Frame-Options: DENY');
    header('X-Content-Type-Options: nosniff');
    header('Referrer-Policy: strict-origin-when-cross-origin');
    header('Permissions-Policy: geolocation=(), microphone=(), camera=(), payment=()');
    header('X-XSS-Protection: 0'); // Modern browsers rely on CSP; legacy XSS auditor can introduce issues
}
```

#### Apache Root `.htaccess` Security Headers Block

```apache
<IfModule mod_headers.c>
    Header always set X-Frame-Options "SAMEORIGIN"
    Header always set X-Content-Type-Options "nosniff"
    Header always set Referrer-Policy "strict-origin-when-cross-origin"
    Header always set Permissions-Policy "geolocation=(), microphone=(), camera=()"
    Header always set Strict-Transport-Security "max-age=31536000; includeSubDomains; preload" env=HTTPS
</IfModule>
```

---

## Automated Verification Checklist

- [ ] Is every echoed variable in HTML templates wrapped in `e()` (`htmlspecialchars` with `ENT_QUOTES | ENT_SUBSTITUTE`, `'UTF-8'`)?
- [ ] Are dynamic `<a href="...">` values validated with `eUrl()` to block `javascript:` URIs?
- [ ] Are `Content-Security-Policy`, `X-Frame-Options`, and `X-Content-Type-Options: nosniff` present on all responses?
