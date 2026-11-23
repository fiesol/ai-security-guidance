# Nginx Hardening Module

- **ID:** `server-nginx-hardening`
- **Scope:** Server module `nginx` — installed when `nginx.conf`, an `nginx/` folder or `conf.d/*.conf` server blocks are detected. Nginx ignores `.htaccess`: the same laws must be expressed in the server config.
- Cross-reference: `law-01-directory-uploads-hardening`, `law-05`, `law-06`.

---

## 1. Equivalent of the Directory Hardening law

```nginx
server {
    listen 443 ssl http2;
    server_name example.com;
    root /var/www/app/public;          # ONLY the public folder is the web root
    index index.html;
    autoindex off;                     # Options -Indexes
    server_tokens off;

    # dotfiles (.env, .git, .htaccess) - allow only ACME challenges
    location ~ /\.(?!well-known) { deny all; return 403; }

    # sensitive extensions anywhere
    location ~* \.(env|md|sql|sqlite|dump|bak|old|orig|swp|log|ini|lock|sh|py|ya?ml|toml|pem|key|crt|mjs|cjs)$ { deny all; return 403; }

    # internal folders if they live under the web root
    location ~* ^/(config|database|scripts|collector-bots|web-portal|cli-package|vendor|node_modules|logs|backups)(/|$) { return 403; }

    # uploads: no script execution, no listing
    location ^~ /uploads/ {
        autoindex off;
        location ~* \.(php[0-9]?|phtml|phar|py|sh|cgi|pl|asp|aspx|jsp)$ { return 403; }
        add_header X-Content-Type-Options "nosniff" always;
        add_header Content-Security-Policy "default-src 'none'; sandbox" always;
    }

    # PHP-FPM: only real files, never PATH_INFO tricks
    location ~ \.php$ {
        try_files $uri =404;
        include fastcgi_params;
        fastcgi_pass unix:/run/php/php-fpm.sock;
    }
}
```
Set `cgi.fix_pathinfo=0` in `php.ini`.

## 2. Headers, limits and rate limiting

```nginx
add_header X-Frame-Options "DENY" always;
add_header X-Content-Type-Options "nosniff" always;
add_header Referrer-Policy "strict-origin-when-cross-origin" always;
add_header Content-Security-Policy "default-src 'self'; object-src 'none'; frame-ancestors 'none'" always;
add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;

client_max_body_size 4m;
limit_req_zone $binary_remote_addr zone=login:10m rate=10r/m;
location = /admin/login.php { limit_req zone=login burst=5 nodelay; include fastcgi_params; fastcgi_pass unix:/run/php/php-fpm.sock; }

ssl_protocols TLSv1.2 TLSv1.3;
```

## Verification
```sh
nginx -t
curl -I https://example.com/.env           # 403
curl -I https://example.com/uploads/        # 403 (no listing)
curl -I https://example.com/config/db.php   # 403
```
