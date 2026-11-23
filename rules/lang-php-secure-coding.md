# PHP Secure Coding Module (PHP 8.x, Laravel, WordPress)

- **ID:** `lang-php-secure-coding`
- **Scope:** Language module `php` — installed automatically when `composer.json` or `*.php` files are detected.
- **Applies the 7 Universal Laws to PHP.** Cross-reference: `law-01` … `law-07`, `cve-php-rce-argument-injection`.

---

## 1. `php.ini` baseline (production)

```ini
expose_php = Off
display_errors = Off
display_startup_errors = Off
log_errors = On
error_log = /home/USER/logs/php_error.log   ; outside the web root
allow_url_include = Off
allow_url_fopen = Off
open_basedir = /home/USER/app:/tmp
disable_functions = exec,passthru,shell_exec,system,proc_open,popen,pcntl_exec,show_source
session.use_strict_mode = 1
session.use_only_cookies = 1
session.cookie_httponly = 1
session.cookie_secure = 1
session.cookie_samesite = Strict
cgi.fix_pathinfo = 0                         ; Nginx + PHP-FPM
upload_max_filesize = 2M
post_max_size = 4M
```

If the app really needs `proc_open`, remove it from `disable_functions` and call it ONLY with an argument array (see `cve-php-rce-argument-injection`).

## 2. Law → PHP API map

| Law | Use | Never |
| :--- | :--- | :--- |
| 1 Directories | `.htaccess` + `index.html` in every folder (`harden-dir . --recursive`) | Public folders without `Options -Indexes` |
| 2 Uploads | `finfo_file(FILEINFO_MIME_TYPE)`, `getimagesize`, `bin2hex(random_bytes(16))` | `$_FILES['x']['type']`, `$_FILES['x']['name']` as path |
| 3 SQL | `PDO::prepare` + `bindValue`, `ATTR_EMULATE_PREPARES => false` | `"... WHERE id = $id"`, `->query($sql . $x)` |
| 4 AuthZ | `WHERE id = :id AND owner_id = :uid` | Session-only checks |
| 5 XSS/CSP | `htmlspecialchars($v, ENT_QUOTES \| ENT_SUBSTITUTE, 'UTF-8')`, `json_encode(..., JSON_HEX_TAG\|JSON_HEX_AMP\|JSON_HEX_APOS\|JSON_HEX_QUOT)` | `echo $_GET['x']` |
| 6 Secrets | `getenv()` / `.env` outside web root, `composer audit` | Keys in source, `.env` in `public_html` |
| 7 CSRF/Brute force | `hash_equals`, `password_hash(PASSWORD_ARGON2ID)`, `session_regenerate_id(true)` | `unserialize($input)`, `md5($password)` |

## 3. Dangerous constructs to ban in reviews

```text
unserialize(   eval(   assert($str)   create_function(   preg_replace('/.../e'
include/require with $_GET/$_POST/$_REQUEST   extract($_REQUEST)   $$var   parse_str($q)  (without 2nd arg)
shell_exec( system( passthru( exec( popen(  backticks `cmd`
move_uploaded_file($tmp, "uploads/" . $_FILES['f']['name'])
```
Safe replacements: `json_decode($raw, true, 16, JSON_THROW_ON_ERROR)`, allowlisted `match` for dynamic dispatch, `proc_open([...array...])`, generated filenames.

## 4. Supply chain (Composer)

```sh
composer install --no-dev --prefer-dist --no-interaction   # production
composer audit                                             # known advisories (Packagist/GHSA)
composer validate --strict
```
- Commit `composer.lock`; never run `composer update` on the server.
- Restrict plugins: `"config": {"allow-plugins": {"vendor/plugin": true}}`.
- Keep `vendor/` out of the web root or deny it (`deny-all` `.htaccess`).

## 5. Frameworks

- **Laravel:** `APP_DEBUG=false`, `php artisan config:cache`, use `$fillable` (never `$guarded = []`), `@csrf` in every form, `{{ }}` not `{!! !!}`, policies/gates for ownership checks, throttle middleware on login.
- **WordPress:** `$wpdb->prepare()`, `esc_html()/esc_attr()/esc_url()`, `wp_verify_nonce()`, `current_user_can()` before every action, `DISALLOW_FILE_EDIT`, deny `wp-config.php` and `xmlrpc.php` when unused.

## Verification checklist
- [ ] `php -l` + `composer audit` clean
- [ ] `npx ai-security-guidance audit` reports no CRITICAL/HIGH findings
- [ ] No function from section 3 receives untrusted input
