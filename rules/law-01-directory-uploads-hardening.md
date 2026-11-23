# Law 1: Directory & Uploads Hardening (`.htaccess` & `403 Forbidden`)

- **ID:** `law-01-directory-uploads-hardening`
- **Category:** Non-Negotiable Security Law #1
- **Severity:** CRITICAL (CVSS 9.8 | CWE-548: Exposure of Information Through Directory Listing, CWE-434: Unrestricted Upload of File with Dangerous Type)
- **Target Environments:** Apache 2.4+ / cPanel Shared Hosting / PHP 8.x / Static & Hybrid Web Portals

---

## Why AI Agents Fail Here

When asked to build an image gallery, avatar uploader, asset folder, or modular PHP project (`/uploads`, `/images`, `/assets`, `/media`, `/includes`, `/config`), AI coding agents typically create the folder and drop files inside without adding directory-level server restrictions. On default Apache or misconfigured shared hosting:
1. Visiting `https://example.com/uploads/` or `https://example.com/assets/` exposes a full directory index listing every file.
2. If an attacker bypasses a weak upload check and writes `avatar.php` or `image.phtml` into `/uploads/` or `/images/`, visiting `https://example.com/uploads/avatar.php` executes arbitrary PHP code on the server (Remote Code Execution).

---

## Mandatory Rule (Apply Automatically)

Whenever you create or touch **any** folder inside the webroot (`public_html`, `dist-web`, `htdocs`), you **MUST** create **both**:
1. A hardened `.htaccess` file tailored to the folder's purpose (`uploads`, `static`, or `deny-all`).
2. A static `index.html` returning a clean `403 Forbidden` message (ensuring directory contents are never listed even if `.htaccess` overrides are disabled or the site runs behind a static proxy).

---

## Project Root and EVERY Subdirectory (No Exceptions)

The rule is **recursive and starts at the project root**: the root folder itself and every nested folder (`config/`, `database/`, `scripts/`, `src/`, `lib/`, `tests/`, `.agents/`, `dist/`, `public/…`) MUST carry, **from the first commit**:

1. `.htaccess` with `Options -Indexes` (never leave an Apache `Index of /project` page reachable).
2. A `403 Forbidden` `index.html` fallback.
3. `DirectoryIndex disabled` in folders that must never render a page, so Apache answers a **real HTTP 403** (the `index.html` is then only a fallback for servers where overrides are disabled).
4. Internal folders (`config`, `database`, `scripts`, `src`, `vendor`, `logs`, `tests`, tooling, agent folders): `Require all denied`.
5. Upload/image/media folders: script execution disabled (sections below).
6. Project root `.htaccess` additionally denies direct HTTP access to sensitive files (`.env`, `.md`, `.sql`, `.json`, `.mjs`, `.log`, `.lock`, dotfiles) and to hidden/internal directories (`.git`, `.agents`, `node_modules`, `vendor`).

A single public sub-folder that must serve one blocked type (e.g. a JSON feed) re-grants **only that file** in its own `.htaccess` (`<FilesMatch "^latest-cves\.json$"> Require all granted </FilesMatch>`).

```apache
# Project root .htaccess
Options -Indexes -MultiViews -ExecCGI
DirectoryIndex disabled
<FilesMatch "^\.">
    Require all denied
</FilesMatch>
<FilesMatch "(?i)\.(env|md|sql|sqlite|dump|bak|old|orig|swp|log|ini|json|mjs|cjs|lock|sh|py|ya?ml|toml|pem|key|crt)$">
    Require all denied
</FilesMatch>
<IfModule mod_alias.c>
    RedirectMatch 403 (?i)/(\.git|\.agents|node_modules|vendor|config|database|scripts|logs|backups)(/|$)
</IfModule>
```

**Automate and verify (recursive, from the root):**
```sh
npx ai-security-guidance harden-dir . --recursive      # creates missing .htaccess / 403 index.html everywhere (keeps existing files)
npx ai-security-guidance audit                         # fails (exit 2) on any unprotected directory or open upload folder
```
Nginx projects: express the same rules with `autoindex off` + `location` blocks (module `server-nginx-hardening`).

---

## Implementation Patterns

### 1. Upload & User-Media Directories (`/uploads`, `/images`, `/media`)

In any folder where user-uploaded files or media assets live, you MUST disable directory listing **and** completely disable script execution for every server-side interpreter extension (`.php`, `.phtml`, `.phar`, `.py`, `.sh`, `.cgi`, `.pl`, `.asp`, `.aspx`, `.jsp`, `.shtml`, `.htaccess`).

#### `/uploads/.htaccess` (and `/images/.htaccess`)

```apache
# ==============================================================================
# AI SECURITY GUIDANCE - LAW 1: UPLOADS & IMAGES DIRECTORY HARDENING
# Blocks directory browsing AND prevents execution of any uploaded script.
# ==============================================================================

# 1. Prohibit directory indexing and MultiViews content negotiation
Options -Indexes -MultiViews -ExecCGI

# 2. Disable PHP engine if mod_php is active
<IfModule mod_php.c>
    php_flag engine off
</IfModule>
<IfModule mod_php8.c>
    php_flag engine off
</IfModule>

# 3. Remove script handlers so Apache never passes files to FastCGI / PHP-FPM / CGI
RemoveHandler .php .phtml .php3 .php4 .php5 .php7 .php8 .phar .py .sh .cgi .pl .asp .aspx .jsp
RemoveType .php .phtml .php3 .php4 .php5 .php7 .php8 .phar .py .sh .cgi .pl .asp .aspx .jsp

# 4. Hard 403 Deny on any executable, dotfile, or double-extension script payload
<FilesMatch "(?i)(\.(php[0-9s]?|phtml|phar|inc|py|sh|bash|cgi|pl|asp|aspx|jsp|jspx|shtml|fcgi|exe|bat|cmd|com|dll|vbs|js|mjs|cjs|htaccess|htpasswd|ini|log|sql|env|bak|swp)$|^\.)">
    <IfModule mod_authz_core.c>
        Require all denied
    </IfModule>
    <IfModule !mod_authz_core.c>
        Order allow,deny
        Deny from all
    </IfModule>
</FilesMatch>

# 5. Force nosniff and safe Content-Disposition for served media files
<IfModule mod_headers.c>
    Header set X-Content-Type-Options "nosniff"
    Header set Content-Security-Policy "default-src 'none'; style-src 'unsafe-inline'; sandbox"
</IfModule>
```

---

### 2. Static Asset Directories (`/assets`, `/assets/css`, `/assets/js`)

In static asset folders where legitimate `.css` and `.js` files must be served to browsers, prohibit directory indexing, disable server-side script execution (`.php`, `.phtml`, `.phar`, `.py`, `.sh`, `.cgi`), and protect dotfiles:

#### `/assets/.htaccess`

```apache
# ==============================================================================
# AI SECURITY GUIDANCE - LAW 1: STATIC ASSETS DIRECTORY HARDENING
# ==============================================================================
Options -Indexes -MultiViews -ExecCGI

<FilesMatch "(?i)(\.(php[0-9s]?|phtml|phar|inc|py|sh|cgi|pl|asp|aspx|jsp|htaccess|htpasswd|ini|log|sql|env|bak)$|^\.)">
    <IfModule mod_authz_core.c>
        Require all denied
    </IfModule>
    <IfModule !mod_authz_core.c>
        Order allow,deny
        Deny from all
    </IfModule>
</FilesMatch>

<IfModule mod_headers.c>
    Header set X-Content-Type-Options "nosniff"
</IfModule>
```

---

### 3. Internal Application Directories (`/includes`, `/config`, `/src`, `/logs`, `/backups`)

If internal PHP includes, configuration files, or templates must reside inside the document root (common on cPanel shared hosting subpath deployments), block **100% of direct HTTP requests** to the directory:

#### `/includes/.htaccess` (and `/config/.htaccess`)

```apache
# ==============================================================================
# AI SECURITY GUIDANCE - LAW 1: INTERNAL DIRECTORY TOTAL HTTP LOCKDOWN
# Allows PHP require/include from filesystem, denies all direct HTTP requests.
# ==============================================================================
Options -Indexes -MultiViews -ExecCGI

<IfModule mod_authz_core.c>
    Require all denied
</IfModule>
<IfModule !mod_authz_core.c>
    Order allow,deny
    Deny from all
</IfModule>
```

---

### 4. Mandatory `index.html` (`403 Forbidden` Fallback)

Every single directory above (`/uploads`, `/images`, `/assets`, `/includes`, `/config`) **MUST** also contain an `index.html` file so that even if `AllowOverride None` is set or a CDN/static server serves the directory directly, directory contents are never leaked:

#### `index.html` (Place in every resource/upload/internal folder)

```html
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <meta name="robots" content="noindex, nofollow">
  <title>403 Forbidden — Directory Access Denied</title>
  <style>
    body{font-family:system-ui,-apple-system,sans-serif;background:#0b0f19;color:#e2e8f0;display:flex;align-items:center;justify-content:center;height:100vh;margin:0;text-align:center}
    .box{max-width:460px;padding:2rem;border:1px solid #1e293b;border-radius:12px;background:#111827}
    h1{color:#ef4444;font-size:1.5rem;margin:0 0 .75rem}
    p{color:#94a3b8;font-size:.95rem;line-height:1.5;margin:0}
  </style>
</head>
<body>
  <div class="box">
    <h1>403 Forbidden</h1>
    <p>Direct directory access is strictly prohibited by security policy.</p>
  </div>
</body>
</html>
```

---

## Automated Verification Checklist

- [ ] Does every public/resource directory (`/uploads`, `/images`, `/assets`, `/media`) contain both `.htaccess` (`Options -Indexes`) and a `403` `index.html`?
- [ ] Does `/uploads/.htaccess` and `/images/.htaccess` block execution of `.php`, `.phtml`, `.phar`, `.py`, `.sh`, `.cgi`, `.pl` via `<FilesMatch>`?
- [ ] Do `/includes` and `/config` deny all direct HTTP access (`Require all denied`)?
- [ ] Run `npx ai-security-guidance harden-dir <path> --mode <uploads|static|deny-all>` to generate or verify these files automatically.
