# Law 7: Rate Limiting, CSRF Protection, Cookie Hardening & Safe Deserialization

- **ID:** `law-07-brute-force-csrf-deserialization`
- **Category:** Non-Negotiable Security Law #7
- **Severity:** CRITICAL (CVSS 9.4 | CWE-307: Improper Restriction of Excessive Authentication Attempts, CWE-352: CSRF, CWE-502: Deserialization of Untrusted Data, CWE-614: Sensitive Cookie Without `Secure` Attribute)
- **Target Environments:** PHP 8.x, Node.js, Java

---

## Why AI Agents Fail Here

1. **Login Brute-Force:** Agents create `/admin/login.php` with `password_verify()` but no rate-limiting or lockout counter, allowing attackers to test thousands of credentials per minute.
2. **Missing or Weak CSRF:** Agents build state-changing `POST` actions (`/admin/approve-alert.php`) without verifying a cryptographic CSRF token using constant-time `hash_equals()`.
3. **Insecure Session Cookies:** Calling `session_start()` without configuring `cookie_httponly`, `cookie_secure`, `cookie_samesite => 'Strict'`, and `use_strict_mode => 1` allows session fixation and cookie theft.
4. **Unsafe Deserialization:** Passing cookies, request parameters, or cached strings to PHP `unserialize()` or Java `ObjectInputStream.readObject()` enables instant Remote Code Execution via POP gadget chains.

---

## Mandatory Rule (Apply Automatically)

1. **Hardened Session Initialization:** Always start PHP sessions with `cookie_httponly => true`, `cookie_secure => true` (when HTTPS), `cookie_samesite => 'Strict'`, `use_strict_mode => true`, and call `session_regenerate_id(true)` immediately upon privilege elevation (login).
2. **Cryptographic CSRF Protection:** Every state-changing request (`POST`, `PUT`, `DELETE`, `PATCH`) MUST verify a 256-bit `random_bytes(32)` token using `hash_equals($sessionToken, $submittedToken)`.
3. **Brute-Force Lockout & Rate Limiting:** Track failed login attempts by IP and username in PostgreSQL (or atomic storage), enforcing exponential backoff / temporary lockout (e.g., 5 failed attempts within 15 minutes -> 15-minute lockout + audit log entry).
4. **Absolute Ban on Unsafe Deserialization:** Never call `unserialize($userInput)` in PHP (use `json_decode($input, true, 32, JSON_THROW_ON_ERROR)`). If `unserialize()` is unavoidable on legacy internal data, pass `['allowed_classes' => false]`. In Java, always attach an explicit `ObjectInputFilter` allowlist.

---

## Implementation Patterns

### 1. Hardened PHP 8.x Session, CSRF & Password Hashing (`Argon2id` / `Bcrypt`)

```php
<?php
declare(strict_types=1);

/**
 * Starts a hardened session compliant with OWASP Session Management guidelines.
 */
function startHardenedAdminSession(string $sessionName = 'FIESOL_AISEC_ADM_SID', string $basePath = '/ai-security-guidance'): void
{
    if (session_status() === PHP_SESSION_ACTIVE) {
        return;
    }

    $isHttps = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off')
        || (($_SERVER['SERVER_PORT'] ?? '') === '443')
        || (($_SERVER['HTTP_X_FORWARDED_PROTO'] ?? '') === 'https');

    ini_set('session.use_strict_mode', '1');
    ini_set('session.use_only_cookies', '1');

    session_name($sessionName);
    session_set_cookie_params([
        'lifetime' => 0,
        'path'     => rtrim($basePath, '/') . '/admin/',
        'domain'   => '',
        'secure'   => $isHttps,
        'httponly' => true,
        'samesite' => 'Strict',
    ]);

    session_start();
}

/**
 * Generates or retrieves the current session's 256-bit CSRF token.
 */
function getCsrfToken(): string
{
    if (empty($_SESSION['csrf_token']) || !is_string($_SESSION['csrf_token'])) {
        $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
    }
    return $_SESSION['csrf_token'];
}

/**
 * Verifies a submitted CSRF token in constant time (CWE-208 mitigation).
 */
function verifyCsrfToken(?string $submittedToken): void
{
    $sessionToken = $_SESSION['csrf_token'] ?? '';
    if (!is_string($submittedToken) || $submittedToken === '' || !is_string($sessionToken) || $sessionToken === ''
        || !hash_equals($sessionToken, $submittedToken)
    ) {
        http_response_code(403);
        exit('403 Forbidden: Invalid or expired CSRF security token.');
    }
}

/**
 * Hashes passwords using Argon2id (if compiled in PHP) with automatic fallback to high-cost Bcrypt.
 */
function hashAdminPassword(string $plainPassword): string
{
    $algo = defined('PASSWORD_ARGON2ID') ? PASSWORD_ARGON2ID : PASSWORD_BCRYPT;
    $options = $algo === PASSWORD_BCRYPT ? ['cost' => 12] : [];
    return password_hash($plainPassword, $algo, $options);
}
```

---

### 2. Safe Deserialization Enforcement

#### ❌ VULNERABLE (Never Write This)

```php
// CRITICAL RCE VULNERABILITY (CWE-502): POP chain execution via user cookie
$preferences = unserialize(base64_decode($_COOKIE['user_prefs']));
```

#### ✅ SECURE (Mandatory Production Standard — JSON with Depth & Schema Check)

```php
<?php
declare(strict_types=1);

/**
 * Safely parses structured JSON data with strict depth limits (mitigating DoS & CWE-502).
 *
 * @return array<string, mixed>
 */
function safeDecodeJsonPayload(string $rawJson, int $maxBytes = 65536): array
{
    if (strlen($rawJson) > $maxBytes) {
        throw new InvalidArgumentException('JSON payload exceeds maximum allowed size.');
    }

    $decoded = json_decode($rawJson, true, 16, JSON_THROW_ON_ERROR);
    if (!is_array($decoded)) {
        throw new InvalidArgumentException('Expected JSON object or array root.');
    }

    return $decoded;
}
```

---

## Automated Verification Checklist

- [ ] Are session cookies configured with `HttpOnly => true`, `Secure => true` (on HTTPS), `SameSite => 'Strict'`, and `session.use_strict_mode = 1`?
- [ ] Is `session_regenerate_id(true)` called immediately after a successful login?
- [ ] Does every state-changing `POST` endpoint call `verifyCsrfToken($_POST['csrf_token'] ?? null)` using `hash_equals()`?
- [ ] Is login protected by brute-force rate limiting / account lockout?
- [ ] Are `unserialize()` (PHP), `eval()` (JS), and unfiltered `ObjectInputStream` (Java) completely absent from untrusted inputs?
