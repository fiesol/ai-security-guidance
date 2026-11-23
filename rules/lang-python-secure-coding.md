# Python Secure Coding Module (Django, Flask, FastAPI)

- **ID:** `lang-python-secure-coding`
- **Scope:** Language module `python` — installed when `requirements.txt`, `pyproject.toml`, `Pipfile`, `setup.py` or `*.py` files are detected.
- Cross-reference: `law-01` … `law-07`.

---

## 1. Law → Python map

| Law | Use | Never |
| :--- | :--- | :--- |
| 1 Directories | Serve static/media via the web server with listing off; `.htaccess`/Nginx rules from the server modules | `autoindex`, `python -m http.server` in production |
| 2 Uploads | Pillow `Image.open().verify()` or `python-magic`, `uuid.uuid4().hex` filenames, size limits | `file.filename` as path, trusting `content_type` |
| 3 SQL | `cursor.execute("... WHERE id = %s", (id,))`, ORM filters | f-strings / `%` / `+` / `.format()` inside SQL |
| 4 AuthZ | `get_object_or_404(Model, pk=pk, owner=request.user)`, DRF object permissions | `Model.objects.get(pk=pk)` on user input |
| 5 XSS/CSP | Jinja2/Django auto-escape, `django-csp`, `secure` headers | `\|safe`, `mark_safe`, `Markup()` on user data |
| 6 Secrets | `os.environ`, `python-dotenv` + `.gitignore`, `secrets` module | Keys in `settings.py`, `random` for tokens |
| 7 CSRF/Brute force | Django CSRF middleware, `SESSION_COOKIE_*`, `django-axes` / `slowapi` | `pickle.loads`, `yaml.load` (unsafe), `eval`, `exec` |

## 2. Django production settings

```python
DEBUG = False
ALLOWED_HOSTS = ["example.com"]
SECRET_KEY = os.environ["DJANGO_SECRET_KEY"]
SECURE_SSL_REDIRECT = True
SESSION_COOKIE_SECURE = True
SESSION_COOKIE_HTTPONLY = True
SESSION_COOKIE_SAMESITE = "Strict"
CSRF_COOKIE_SECURE = True
SECURE_HSTS_SECONDS = 31536000
SECURE_CONTENT_TYPE_NOSNIFF = True
X_FRAME_OPTIONS = "DENY"
```
Flask: `app.config.update(SESSION_COOKIE_SECURE=True, SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Strict", MAX_CONTENT_LENGTH=4*1024*1024)`.

## 3. Dangerous constructs

```text
pickle.loads(   marshal.loads(   yaml.load(x)  (use yaml.safe_load)   eval(   exec(   compile(
os.system(   subprocess.run(cmd, shell=True)   os.popen(
requests.get(user_url)  without allowlist + timeout   tarfile.extractall()/zipfile.extractall() without member checks
open(os.path.join(BASE, user_input))   # use Path(BASE, x).resolve().is_relative_to(BASE)
```
Safe: `subprocess.run([bin, arg], shell=False, timeout=15, check=True)`, `requests.get(url, timeout=10, allow_redirects=False)` after validating host.

## 4. Supply chain

```sh
pip install --require-hashes -r requirements.txt   # hash-pinned installs
pip-audit -r requirements.txt                      # known advisories
```
- Pin exact versions (`pip-compile --generate-hashes`), use a virtualenv, never `curl | sh` or `pip install` from unknown indexes; check names for typosquatting.

## Verification checklist
- [ ] `pip-audit` clean
- [ ] `npx ai-security-guidance audit` shows no CRITICAL/HIGH
- [ ] No `pickle`, `shell=True`, unsafe `yaml.load`, SQL string building
