# Apache `.htaccess` Hardening Module

- **ID:** `server-apache-htaccess-hardening`
- **Scope:** Server module `apache` — installed when `.htaccess` files are detected.
- Cross-reference: `law-01-directory-uploads-hardening`, `law-05`, `law-06`, `cve-php-rce-argument-injection`.

---

## 1. Rules of the module
1. **Project root and EVERY subdirectory** carries `.htaccess` with `Options -Indexes` plus a 403 `index.html` fallback. Generate/verify with `npx ai-security-guidance harden-dir . --recursive` and `npx ai-security-guidance audit`.
2. Use `DirectoryIndex disabled` in folders that must never render a page: with `-Indexes` Apache then answers a **real HTTP 403** (the `index.html` is only the fallback if overrides are disabled).
3. Internal folders (`config`, `database`, `scripts`, `src`, `vendor`, `logs`, …) get `Require all denied`.
4. Upload/media folders disable script execution (`php_flag engine off`, `RemoveHandler`, `<FilesMatch>` deny).
5. Requires `AllowOverride All` (or at least `Options FileInfo AuthConfig Limit`) for the project directory.

## 2. Project root `.htaccess`

```apache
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
A public sub-folder that must serve one of the blocked types (for example a JSON feed) re-grants **only that file** in its own `.htaccess`:
```apache
<FilesMatch "^latest-cves\.json$">
    Require all granted
</FilesMatch>
```

## 3. Uploads / images
```apache
Options -Indexes -MultiViews -ExecCGI
DirectoryIndex disabled
php_flag engine off
RemoveHandler .php .phtml .php3 .php4 .php5 .php7 .php8 .phar .py .sh .cgi .pl .asp .aspx .jsp
<FilesMatch "(?i)\.(php[0-9s]?|phtml|phar|py|sh|cgi|pl|asp|aspx|jsp|htaccess)$">
    Require all denied
</FilesMatch>
Header set X-Content-Type-Options "nosniff"
```

## 4. Security headers + HTTPS
```apache
<IfModule mod_headers.c>
    Header always set X-Frame-Options "SAMEORIGIN"
    Header always set X-Content-Type-Options "nosniff"
    Header always set Referrer-Policy "strict-origin-when-cross-origin"
    Header always set Content-Security-Policy "default-src 'self'; frame-ancestors 'self'; object-src 'none'; base-uri 'self'"
    Header always set Strict-Transport-Security "max-age=31536000; includeSubDomains" env=HTTPS
</IfModule>
RewriteEngine On
RewriteCond %{HTTPS} off
RewriteRule ^ https://%{HTTP_HOST}%{REQUEST_URI} [L,R=301]
```
Server-level (httpd.conf, not overridable): `ServerTokens Prod`, `ServerSignature Off`, `TraceEnable Off`.

## Verification
```sh
curl -I http://localhost/project/             # expect 403 (no "Index of")
curl -I http://localhost/project/config/      # expect 403
curl -I http://localhost/project/.env         # expect 403
npx ai-security-guidance audit                # expect Exit 0
```
