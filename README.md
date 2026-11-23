# AI Security Guidance (`ai-security-guidance`)

> **Universal Security Laws, Multi-Language Security Modules, Recursive Directory Hardening (`.htaccess` / `403`), Local Project Audit Scanner & Verified CVE Feed for AI Coding Agents.**  
> Developed by **Fiesol** — [https://fiesol.cl/ai-security-guidance/](https://fiesol.cl/ai-security-guidance/)

`ai-security-guidance` is a **100% English, zero-dependency, token-optimized CLI and Agent Skill package** that installs the **7 Universal Security Laws** plus **only the language/server modules your project actually uses**, keeping your AI agent's context window lean.

---

## Quick Start

### 1. Smart Multi-Language Install (`Antigravity`, `Cursor`, `Claude Code`, `VS Code`, `Gemini CLI`)

```sh
# Auto-detect project languages (composer.json, package.json, requirements.txt, pom.xml, go.mod, *.csproj, .htaccess, nginx.conf)
npx ai-security-guidance install

# Explicit language/server modules (Core 7 Laws + selected modules only)
npx ai-security-guidance install --lang=php,python
npx ai-security-guidance install --lang=javascript,go,nginx --agent cursor

# Full multi-language catalog
npx ai-security-guidance install --full --agent all
```

Supported modules: `php`, `javascript` (`js`, `ts`, `node`), `python` (`py`), `java` (`spring`), `go` (`golang`), `csharp` (`cs`, `dotnet`), `apache`, `nginx`.

### 2. Local Security Audit Scanner (`audit`)

Recursively scans your project from the root for:
- Any directory (starting at the project root) missing `Options -Indexes` / `403` `index.html` protection.
- Upload/image/asset directories without script-execution blocking.
- Exposed `.env` / secret files missing from `.gitignore` or unblocked by `.htaccess`.
- Dangerous code patterns (`unserialize(`, `eval(`, `exec(`, `shell_exec(`, `pickle.loads(`, `BinaryFormatter`, SQL concatenation, `dangerouslySetInnerHTML`, `innerHTML =`, etc.).

```sh
npx ai-security-guidance audit
npx ai-security-guidance audit --fail-on=high --json
```

Exits with code `2` when findings meet or exceed `--fail-on` (`critical` by default).

### 3. Recursive Directory Hardening (`harden-dir`)

```sh
npx ai-security-guidance harden-dir . --recursive
npx ai-security-guidance harden-dir ./uploads ./images --mode uploads
npx ai-security-guidance harden-dir ./config ./database --mode deny-all
```

### 4. Sync Latest Human-Verified CVEs (`sync-cves`)

Downloads the static JSON feed of human-verified advisories from `https://fiesol.cl/ai-security-guidance/feed/latest-cves.json` into `.agents/skills/security-shield/cve-feed/`:

```sh
npx ai-security-guidance sync-cves
npx ai-security-guidance sync-cves --ecosystem=php,javascript
```

### 5. Search & Retrieve Guides On-Demand

```sh
npx ai-security-guidance search "uploads htaccess 403" --json
npx ai-security-guidance retrieve "law-01-directory-uploads-hardening,lang-php-secure-coding"
npx ai-security-guidance list --module php
```

---

## License

MIT © [Fiesol](https://fiesol.cl/ai-security-guidance/)
