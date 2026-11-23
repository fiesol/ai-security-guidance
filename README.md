# AI Security Guidance (`ai-security-guidance`)

> **Universal Security Laws, Multi-Language Security Modules, Recursive Directory Hardening (`.htaccess` / Nginx / `403`), Local Project Audit Scanner & Verified CVE Feed for Any AI Coding Agent.**  
> Developed by **Fiesol SpA** — [https://fiesol.cl/ai-security-guidance/](https://fiesol.cl/ai-security-guidance/)

`ai-security-guidance` is a **100% English, zero-dependency, local-first, token-optimized CLI and Agent Skill package** that installs the **7 Universal Security Laws** (applicable to **any programming language or framework**, including Rust, Ruby, C/C++, Swift, Kotlin, Dart, PHP, JavaScript/TypeScript, Python, Java, Go, and C#/.NET) plus **only the specialized language/server modules your project actually uses**, keeping your AI agent's context window lean.

---

## Quick Start

### 1. Smart Multi-Language Install (Universal AI Agents, CLIs & IDEs)

Compatible with **any AI coding agent, CLI, or code editor capable of reading Markdown files (`AGENTS.md` / `SKILL.md`)** — whether listed here or not — including **Antigravity, Cursor, Claude Code, GitHub Copilot (VS Code), Windsurf, Gemini CLI, Cline, OpenCode**, and future tools.

```sh
# Install directly from GitHub (auto-detects your project stack from manifests & config files)
npx github:fiesol/ai-security-guidance install

# Pick explicit language/server modules (7 Universal Laws + selected modules only)
npx github:fiesol/ai-security-guidance install --lang=javascript,python
npx github:fiesol/ai-security-guidance install --lang=go,java,nginx --agent cursor

# Install the complete multi-language & web-server catalog
npx github:fiesol/ai-security-guidance install --full --agent all
```

- **Universal Core (Always Installed):** The **7 Universal Security Laws** apply to **any language or framework** (including Rust, Ruby, C/C++, Swift, Kotlin, Dart, etc.).
- **Specialized Modules (On-Demand / Auto-Detected):** Deep stack-specific rules for `javascript` (`js`, `ts`, `node`), `python` (`py`), `go` (`golang`), `java` (`spring`), `csharp` (`cs`, `dotnet`), `php`, `apache`, and `nginx`.

---

### 2. Local Security Audit Scanner (`audit`)

Recursively scans your project from the root for:
- Any directory (starting at the project root) missing `Options -Indexes` / `403` `index.html` protection.
- Upload/image/asset directories without script-execution blocking (`.php`, `.py`, `.jsp`, `.aspx`, `.sh`, etc.).
- Exposed `.env` / secret files missing from `.gitignore` or unblocked by `.htaccess`.
- Dangerous code patterns across stacks (`eval(`, unsafe deserialization such as `unserialize(` / `pickle.loads(` / `BinaryFormatter`, shell execution, SQL string concatenation, `dangerouslySetInnerHTML`, `innerHTML =`, etc.).

```sh
npx github:fiesol/ai-security-guidance audit
npx github:fiesol/ai-security-guidance audit --fail-on=high --json
npx github:fiesol/ai-security-guidance audit --prompt
```

- Automatically writes an actionable Markdown report to `.agents/skills/security-shield/AUDIT-REPORT.md` (or `./SECURITY-AUDIT-REPORT.md` if `install` has not been run yet), grouped by `CRITICAL`, `HIGH`, and `MEDIUM` with concrete remediation steps (skip with `--no-report` or `--json`).
- Prints a ready-to-paste **IDE Agent remediation prompt** at the end of the audit summary (or outputs **only** the prompt with `--prompt` for direct piping/copying to your AI coding agent).
- Exits with code `2` when findings meet or exceed `--fail-on` (`critical` by default).

---

### 3. Recursive Directory Hardening (`harden-dir`)

```sh
npx github:fiesol/ai-security-guidance harden-dir . --recursive
npx github:fiesol/ai-security-guidance harden-dir ./uploads ./images --mode uploads
npx github:fiesol/ai-security-guidance harden-dir ./config ./database --mode deny-all
```

---

### 4. Sync Latest Human-Verified CVEs (`sync-cves`)

Downloads the static JSON feed of human-verified advisories (sourced strictly from **NIST NVD**, **CISA KEV**, and reviewed **GitHub Security Advisories**) from `https://fiesol.cl/ai-security-guidance/feed/latest-cves.json` into `.agents/skills/security-shield/cve-feed/`:

```sh
npx github:fiesol/ai-security-guidance sync-cves
npx github:fiesol/ai-security-guidance sync-cves --ecosystem=javascript,java
```

---

### 5. Search & Retrieve Guides On-Demand

```sh
npx github:fiesol/ai-security-guidance search "uploads htaccess 403" --json
npx github:fiesol/ai-security-guidance retrieve "law-01-directory-uploads-hardening,lang-python-secure-coding"
npx github:fiesol/ai-security-guidance list --module javascript
```

---

## License

MIT © [Fiesol SpA](https://fiesol.cl/ai-security-guidance/)
