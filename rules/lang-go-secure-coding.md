# Go Secure Coding Module

- **ID:** `lang-go-secure-coding`
- **Scope:** Language module `go` — installed when `go.mod` or `*.go` files are detected.
- Cross-reference: `law-01` … `law-07`.

---

## 1. Law → Go map

| Law | Use | Never |
| :--- | :--- | :--- |
| 1 Directories | `http.FileServer` over a dedicated dir wrapped in a handler that rejects directory listings and dotfiles | `http.FileServer(http.Dir("."))` |
| 2 Uploads | `http.MaxBytesReader`, `http.DetectContentType` (first 512 bytes), `uuid`/`crypto/rand` names | `header.Filename` as path |
| 3 SQL | `db.QueryContext(ctx, "... WHERE id = $1", id)` | `fmt.Sprintf` into SQL |
| 4 AuthZ | Ownership in the query, middleware per route group | Auth only at the router root |
| 5 XSS/CSP | `html/template` (contextual escaping), security-header middleware | `text/template` for HTML, `template.HTML(userInput)` |
| 6 Secrets | `os.Getenv`, secret manager, `.env` in `.gitignore` | Keys in source, `InsecureSkipVerify: true` |
| 7 CSRF/Brute force | `gorilla/csrf`, `SameSite=Strict` cookies, `golang.org/x/time/rate`, `bcrypt`/`argon2` | `math/rand` for tokens, `encoding/gob` on untrusted data |

## 2. Hardened server

```go
srv := &http.Server{
    Addr:              ":8080",
    Handler:           mux,
    ReadHeaderTimeout: 5 * time.Second,
    ReadTimeout:       15 * time.Second,
    WriteTimeout:      30 * time.Second,
    IdleTimeout:       60 * time.Second,
    MaxHeaderBytes:    1 << 16,
}
r.Body = http.MaxBytesReader(w, r.Body, 2<<20) // per handler
```

## 3. Dangerous constructs

```text
exec.Command("sh", "-c", userInput)     exec.Command(bin, userArgs...) without allowlist
filepath.Join(base, userInput)          -> then verify: rel, err := filepath.Rel(base, p); reject if strings.HasPrefix(rel, "..")
http.Get(userURL)                       -> validate scheme/host, custom Transport with timeouts, block private IPs
template.HTML(x) / template.JS(x)       with untrusted x
```

## 4. Supply chain

```sh
go mod verify
govulncheck ./...             # official vulnerability scanner
go build -mod=readonly ./...
```
- Commit `go.sum`; do not disable the checksum DB (`GONOSUMDB`/`GOFLAGS=-insecure`); review `replace` directives; build with `-trimpath` in CI.

## Verification checklist
- [ ] `govulncheck ./...` clean
- [ ] `npx ai-security-guidance audit` shows no CRITICAL/HIGH
- [ ] Every `http.Server` sets timeouts; every upload handler uses `MaxBytesReader`
