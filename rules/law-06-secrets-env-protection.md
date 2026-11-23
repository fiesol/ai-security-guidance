# Law 6: Zero Hardcoded Secrets, `.env` Isolation & Hardened `.gitignore`

- **ID:** `law-06-secrets-env-protection`
- **Category:** Non-Negotiable Security Law #6
- **Severity:** CRITICAL (CVSS 9.1 | CWE-798: Use of Hard-coded Credentials, CWE-538: Insertion of Sensitive Information into Externally-Accessible File or Directory)
- **Target Environments:** All Languages (PHP, Node.js, Java, Python) & Shared Hosting (`cPanel` / Apache)

---

## Why AI Agents Fail Here

1. AI agents frequently write database passwords, JWT signing keys, or API keys directly in `config.php` or `db.js` as fallback strings (`$pass = getenv('DB_PASS') ?: 'SuperSecret123!';`).
2. When deploying to shared hosting (`public_html/ai-security-guidance/`), placing `.env`, `.git/`, `composer.json`, or `schema.sql` inside a public folder without explicit `.htaccess` deny rules allows anyone to download `https://example.com/ai-security-guidance/.env` in plain text.

---

## Mandatory Rule (Apply Automatically)

1. **Zero Hardcoded Fallbacks for Secrets:** Never put real credentials as default values in code. Fail fast with an exception if a required secret is missing from the environment.
2. **Isolate `.env` Outside Webroot (Plus `.htaccess` Dotfile Shield):** Store `.env` one directory above `public_html` whenever possible. In addition, ALWAYS place a strict `<FilesMatch>` rule in the root `.htaccess` blocking HTTP access to `.env*`, `.git*`, `composer.*`, `package*.json`, `*.sql`, `*.log`, `*.bak`, and `*.md`.
3. **Hardened `.gitignore`:** Ensure `.env`, `.env.*` (with `!.env.example`), `*.pem`, `*.key`, `*.sql.gz`, `*.dump`, and `*.log` are excluded from Git before the very first commit.

---

## Implementation Patterns

### 1. Apache `.htaccess` Shield Against `.env`, `.git`, & Sensitive File Exposure

Always include this block in the root `.htaccess` of any web portal or subpath deployment:

```apache
# ==============================================================================
# AI SECURITY GUIDANCE - LAW 6: DOTFILE, .ENV, SQL & CONFIG EXPOSURE SHIELD
# Returns 403 Forbidden for any request targeting dotfiles or sensitive configs.
# ==============================================================================
Options -Indexes

# Block all dotfiles (.env, .env.local, .git, .gitignore, .htaccess, .htpasswd)
<FilesMatch "^\.">
    <IfModule mod_authz_core.c>
        Require all denied
    </IfModule>
    <IfModule !mod_authz_core.c>
        Order allow,deny
        Deny from all
    </IfModule>
</FilesMatch>

# Block sensitive configuration, schema, dependency, backup, and log extensions
<FilesMatch "(?i)(\.(env|sql|sqlite|dump|bak|old|orig|swp|log|ini|sh|py|md|yml|yaml|lock|phar)|^(composer\.json|package\.json|package-lock\.json|SECURITY_GUIDANCE_AUDIT_STATE\.md|AGENTS\.md))$">
    <IfModule mod_authz_core.c>
        Require all denied
    </IfModule>
    <IfModule !mod_authz_core.c>
        Order allow,deny
        Deny from all
    </IfModule>
</FilesMatch>
```

---

### 2. Zero-Dependency PHP 8.x `.env` Loader with Outside-Webroot Priority

```php
<?php
declare(strict_types=1);

/**
 * Safely loads environment variables from a .env file outside webroot (preferred)
 * or protected project root, without overwriting existing system environment vars.
 *
 * @param array<int, string> $candidatePaths Ordered from most secure (outside public_html) to local fallback
 */
function loadProtectedEnv(array $candidatePaths): void
{
    foreach ($candidatePaths as $envFile) {
        if (!is_file($envFile) || !is_readable($envFile)) {
            continue;
        }

        $lines = file($envFile, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
        if ($lines === false) {
            continue;
        }

        foreach ($lines as $line) {
            $trimmed = trim($line);
            if ($trimmed === '' || str_starts_with($trimmed, '#') || !str_contains($trimmed, '=')) {
                continue;
            }

            [$key, $val] = explode('=', $trimmed, 2);
            $key = trim($key);
            $val = trim($val);

            // Strip surrounding quotes if present
            if ((str_starts_with($val, '"') && str_ends_with($val, '"')) ||
                (str_starts_with($val, "'") && str_ends_with($val, "'"))
            ) {
                $val = substr($val, 1, -1);
            }

            if ($key !== '' && getenv($key) === false && !isset($_ENV[$key])) {
                putenv("{$key}={$val}");
                $_ENV[$key] = $val;
            }
        }
        break; // Stop after loading the highest-priority .env file
    }
}

/**
 * Retrieves a required secret or throws if unconfigured / left as placeholder.
 */
function requireEnvSecret(string $key): string
{
    $value = $_ENV[$key] ?? getenv($key);
    if (!is_string($value) || trim($value) === '' || str_starts_with($value, 'CHANGE_ME')) {
        throw new RuntimeException("Critical security configuration error: Missing or placeholder secret [{$key}].");
    }
    return $value;
}
```

---

## Supply-Chain Integrity (part of Law 6)

Third-party code is a credential-sized risk: a poisoned dependency reads your `.env`. Apply in every language:

1. **Lock and pin:** commit the lockfile (`composer.lock`, `package-lock.json`/`pnpm-lock.yaml`, `poetry.lock`/hashed `requirements.txt`, `go.sum`, `packages.lock.json`, Gradle/Maven pinned versions) and install with the frozen command in CI/production (`npm ci`, `composer install`, `pip install --require-hashes`, `go build -mod=readonly`, `dotnet restore --locked-mode`).
2. **Scan on every build:** `npm audit`, `composer audit`, `pip-audit`, `govulncheck ./...`, `dotnet list package --vulnerable`, OWASP Dependency-Check (Java). Treat HIGH/CRITICAL as release blockers.
3. **Vet new packages:** check exact name (typosquatting), maintainers, age and install scripts; use `--ignore-scripts` when evaluating unknown packages.
4. **Never pipe the network into a shell** (`curl … | sh`) and never install from unofficial indexes/mirrors without checksums.
5. **Trusted sources only:** restrict registries (`nuget.config` source mapping, `.npmrc`, private index) and verify signatures/provenance where available.
6. **Keep vendor folders private:** `vendor/` and `node_modules/` must not be web-accessible (Law 1 root rule).
7. **Verified CVE data only:** take advisories from NVD, GHSA, CISA KEV or vendor bulletins (`npx ai-security-guidance sync-cves`), never from memory.

---

## Automated Verification Checklist

- [ ] Are there zero real database passwords, API tokens, or peppers committed in source files?
- [ ] Does `.gitignore` exclude `.env`, `.env.*` (keeping `!.env.example`), `*.key`, `*.pem`, `*.log`, and `*.dump`?
- [ ] Does the root `.htaccess` block `^\.` and `\.(env|sql|log|bak|ini|lock|md)$` with `Require all denied`?
