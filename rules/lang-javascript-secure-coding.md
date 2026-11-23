# JavaScript / TypeScript (Node.js) Secure Coding Module

- **ID:** `lang-javascript-secure-coding`
- **Scope:** Language module `javascript` — installed when `package.json`, `tsconfig.json` or `*.js/*.ts` files are detected.
- Cross-reference: `law-01` … `law-07`, `cve-nodejs-prototype-pollution-ssrf`.

---

## 1. Law → Node.js map

| Law | Use | Never |
| :--- | :--- | :--- |
| 1 Directories | Serve only an explicit `public/` folder; `express.static(dir, { dotfiles: 'deny', index: false })` | `express.static('.')` |
| 2 Uploads | `multer` with `limits`, memory storage + magic-byte check (`file-type`), `crypto.randomUUID()` names | Trusting `file.mimetype` / `originalname` |
| 3 SQL | `pool.query('... WHERE id = $1', [id])`, ORM parameter binding | Template-literal SQL with `${}` |
| 4 AuthZ | Ownership in the query, middleware per route, deny by default | Checking only `req.user` exists |
| 5 XSS/CSP | Framework auto-escaping, `helmet()` + CSP, `DOMPurify.sanitize` for unavoidable HTML | `dangerouslySetInnerHTML`, `innerHTML =`, `document.write` on user data |
| 6 Secrets | `process.env`, `.env` in `.gitignore`, `npm ci`, `npm audit` | Hard-coded keys, committing `.env` |
| 7 CSRF/Brute force | `SameSite=Strict; HttpOnly; Secure` cookies, `express-rate-limit`, argon2/bcrypt | `eval`, `new Function`, `node-serialize`, JWT `alg: none` |

## 2. Hardened Express skeleton

```javascript
import express from 'express';
import helmet from 'helmet';
import rateLimit from 'express-rate-limit';

const app = express();
app.disable('x-powered-by');
app.use(helmet({ contentSecurityPolicy: { directives: { defaultSrc: ["'self'"], objectSrc: ["'none'"], frameAncestors: ["'none'"] } } }));
app.use(express.json({ limit: '100kb' }));
app.use('/login', rateLimit({ windowMs: 15 * 60 * 1000, limit: 10, standardHeaders: true }));
app.use(express.static('public', { dotfiles: 'deny', index: false }));
```

## 3. Dangerous constructs

```text
eval(  new Function(  vm.runInNewContext(  child_process.exec(  execSync(
innerHTML =  document.write(  dangerouslySetInnerHTML  Object.assign(target, userInput) (prototype pollution)
fs.readFile(path.join(base, req.query.f))   // path traversal: resolve + startsWith(base) first
fetch(req.query.url)                         // SSRF: allowlist hosts, block private IPs, redirect: 'error'
```
Safe: `execFile(bin, [args], { shell: false })`, `path.resolve` + prefix check, schema validation (`zod`, `ajv`) at every boundary, `Object.create(null)` dictionaries.

## 4. TypeScript tips
`"strict": true`; treat `unknown` from `req.body`/`JSON.parse` as untrusted until parsed by a schema; never cast with `as` to skip validation.

## 5. Supply chain (npm / pnpm / yarn)

```sh
npm ci                      # exact lockfile install in CI/production
npm audit --omit=dev        # known advisories
npm ci --ignore-scripts     # when installing untrusted code
```
- Commit the lockfile; pin direct dependencies; review new packages for typosquats; use `overrides` for patched transitive versions.
- Enable 2FA + provenance for packages you publish (`npm publish --provenance`).

## Verification checklist
- [ ] `npm audit` clean (or documented exceptions)
- [ ] `npx ai-security-guidance audit` shows no CRITICAL/HIGH
- [ ] No `eval`, `exec(`, `innerHTML =` on untrusted data
