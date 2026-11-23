---
name: security-shield
description: |
  Mandatory cybersecurity laws, recursive directory/uploads hardening (.htaccess & 403 Forbidden), multi-language security modules, local audit scanner, and verified CVE patch retrieval for AI coding agents.
  MANDATORY: Execute FIRST whenever creating or modifying directories (root, /uploads, /images, /assets, /includes, /config), file upload handlers, SQL/database queries, authentication/session logic, API endpoints, HTML output rendering, or PHP/JS/Python/Java/Go/C# dependencies.
---

# AI Security Guidance (`security-shield`)

Enforce the **7 Universal Security Laws** and consult your installed language/server modules at the **start** of implementing or modifying any backend endpoint, file upload flow, directory structure, database query, authentication routine, or dependency.

## Installed Language & Server Modules
{{INSTALLED_MODULES}}

## Primary Workflow

### Step 0. First-Session Automatic Audit (Mandatory on Install / First Detection)
When `ai-security-guidance` is installed or first detected in a repository, automatically run `npx github:fiesol/ai-security-guidance audit` on the first session to diagnose the workspace and apply baseline directory hardening (`npx github:fiesol/ai-security-guidance harden-dir . --recursive`) if any directory lacks `.htaccess` (`Options -Indexes`) or `403` protection.

### Step 1. Search & Retrieve Security Rules or Verified CVE Patches
```sh
npx github:fiesol/ai-security-guidance search "<query>" --json
npx github:fiesol/ai-security-guidance retrieve "<id1>,<id2>"
```

### Step 2. Auto-Harden Project Root & All Subdirectories (Law 1)
```sh
npx github:fiesol/ai-security-guidance harden-dir . --recursive
npx github:fiesol/ai-security-guidance harden-dir ./uploads ./images --mode uploads
```

### Step 3. Run Local Security Audit & Sync Verified CVEs
```sh
npx github:fiesol/ai-security-guidance audit --fail-on=high
npx github:fiesol/ai-security-guidance sync-cves
```

### Step 4. Verify Before Concluding
- Project root AND every subdirectory have `.htaccess` (`Options -Indexes`) + `403` `index.html` (or Nginx `autoindex off` rules).
- Upload/image folders explicitly block script execution.
- 100% parameterized SQL queries, object-level ownership checks, context-aware output escaping, and zero hardcoded secrets.
- Never hallucinate CVE IDs—cite only verified CVEs from retrieved guides or `sync-cves`.
