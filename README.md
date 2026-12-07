# Vulna (`skill-vulna`)

**Vulna** is a portable [Open Agent Skill](https://agentskills.io) that turns AI coding agents into a disciplined, **read-only security auditor and functional QA reviewer**.

Works across **Antigravity (AGY), Claude Code, OpenCode, Codex CLI / ChatGPT, Cursor, Gemini CLI, GitHub Copilot**, and any other Agent Skills-compatible runtime.

---

## What Vulna Can Do

Vulna runs a structured **4-phase read-only workflow**—never modifying files, mutating lockfiles, or executing live exploits without your explicit approval:

1. **Secret & Misconfiguration Discovery (`scripts/scan_secrets.py`)**
   - Detects git-tracked and unignored `.env` files (while respecting `.gitignore`d local `.env` files).
   - Flags hardcoded API keys, tokens, private keys, database connection URIs, PHP array passwords, CodeIgniter 4 dotted `.env` secrets, client-exposed `NEXT_PUBLIC_*`/`VITE_*`/`REACT_APP_*` secrets, and enabled debug flags (`DEBUG=True`, `APP_DEBUG=true`, `CI_ENVIRONMENT=development`, `db_debug`/`DBDebug`, PHP `display_errors`).
   - Redacts matched secrets in structured JSON output and maps entry points, routes, and auth middleware.

2. **Dependency Audits & OWASP Top 10 Code Review**
   - Runs read-only stack dependency audits (`composer audit`, `npm audit` / `pnpm audit` / `yarn audit`, `pip-audit` when available) and separates production vs. dev-only advisories.
   - Audits source code against [`references/owasp-checklist.md`](references/owasp-checklist.md) with false-positive guardrails (verifying route groups, middleware, auto-escaping, and parameterized bindings before reporting).
   - **First-class stack coverage:** **PHP (Laravel & CodeIgniter 3/4)**, **MySQL**, **Python / Flask**, and **JavaScript / TypeScript / Node.js**, plus language-agnostic secret scanning and code review for any text-based repository.

3. **Functional QA, Tests & Code Quality**
   - Runs existing test suites and linters/type checkers in read-only mode (no `--fix`).
   - Reviews critical user flows for logic bugs, TOCTOU race conditions, missing validation, N+1 queries, MySQL schema/transaction flaws, and unhandled errors.

4. **Prioritized Audit Report & Copy-Pasteable Patches**
   - Ranks all verified findings **Critical → Low** in a master table (`ID | Type | Severity | Location (file:line) | Issue Summary`).
   - Provides **Impact**, **Evidence** (redacted), copy-pasteable remediation patches, and **Residual Risks & Coverage Gaps**—then waits for your approval before editing a single file.

---

## How to Install

### Project-Local Install (Recommended)

```bash
npx skills add ryansalon/skill-vulna
```

### Global Install (Available Across All Projects)

```bash
npx skills add ryansalon/skill-vulna -g
```

### Manual Install (Any Agent Runtime)

Clone or copy this repository into your project's `.agents/skills/vulna` directory, or your agent's global skills folder (`~/.agents/skills/vulna`, `~/.claude/skills/vulna`, or `~/.gemini/config/skills/vulna`).

---

## How to Use

Invoke Vulna directly or describe the audit you need:

| Agent / Runtime | How to Invoke |
| --- | --- |
| **Antigravity (AGY)** | `/vulna` or *"Run a security audit and QA review on this repo"* |
| **Claude Code** | `/vulna` or *"Use vulna to run a security and QA audit"* |
| **OpenCode** | `/vulna` or *"Audit this codebase with vulna"* |
| **Codex CLI / ChatGPT** | `$vulna` in Codex CLI, or upload `SKILL.md` + `references/owasp-checklist.md` to a ChatGPT Project / Custom GPT |
| **Cursor / Gemini CLI / Others** | *"Use the vulna skill to audit auth, dependencies, and critical flows"* |

### Example Prompts

```text
/vulna
```

```text
/vulna run a pre-release security audit and functional QA review on this repo
```

```text
Use the vulna skill to audit the authentication middleware, MySQL queries, and checkout flow.
```

### Scaling to Large Monorepos with `/swarm` (Antigravity)

On large monorepos, combine `/swarm` with `vulna` so parallel workers audit each package concurrently in read-only mode:

```text
/swarm Use the vulna skill to audit this monorepo in parallel: assign one worker per package (apps/api, apps/web, services/billing) to run Phases 1–3 read-only, then merge all findings into a single Phase 4 master table ranked Critical to Low.
```

### Standalone Secret Scanner CLI

Run the zero-dependency Python scanner directly on Windows, macOS, or Linux (or in CI):

```bash
python3 scripts/scan_secrets.py .
# On Windows if python3 is not aliased:
python scripts/scan_secrets.py .
```

Optional flags: `--compact` (single-line JSON), `--include-examples` (scan `.example`/`.sample` files), `--fail-on-findings` (exit code `1` when findings exist). Use `# vulna:ignore` or `// vulna:ignore` for transparent inline suppressions.

---

## Sample Output

When you run `/vulna`, the agent audits read-only and delivers a ranked Phase 4 report before touching any code:

> ### Master Findings Table
>
> | ID | Type | Severity | Location (file:line) | Issue Summary |
> | --- | --- | --- | --- | --- |
> | VULN-001 | Secret | Critical | `.env:1` | Tracked `.env` file committed to git with MySQL credentials |
> | VULN-002 | OWASP-A03 | Critical | `app/Models/OrderModel.php:47` | Raw SQL interpolation in `where()` allows SQL injection |
> | VULN-003 | OWASP-A01 | High | `app/Controllers/InvoiceController.php:63` | Missing ownership check allows IDOR on other users' invoices |
> | VULN-004 | Config | Medium | `app/Config/Database.php:34` | `DBDebug` hardcoded to `true` exposes SQL errors in responses |
> | VULN-005 | QA-Perf | Medium | `routes/orders.js:88` | N+1 query inside order line-item loop |
>
> #### VULN-002 — SQL Injection in `OrderModel::findByStatus` (Critical)
> - **Impact:** An attacker can inject arbitrary SQL via the `status` query parameter to read or dump database tables.
> - **Evidence:** `app/Models/OrderModel.php:47` — `$this->db->query("SELECT * FROM orders WHERE status = '$status'");`
> - **Remediation Patch:**
>   ```diff
>   - return $this->db->query("SELECT * FROM orders WHERE status = '$status'")->getResultArray();
>   + return $this->db->query("SELECT * FROM orders WHERE status = ?", [$status])->getResultArray();
>   ```
>
> *Approval Gate: Which finding IDs (e.g., `VULN-002`, `VULN-003`) would you like me to patch? No files have been modified.*

---

## Repository Structure

```text
skill-vulna/
├── SKILL.md                      # Portable skill spec, read-only rules, and 4-phase workflow
├── scripts/
│   └── scan_secrets.py           # Cross-platform stdlib secret & debug-flag scanner (JSON output)
├── references/
│   └── owasp-checklist.md        # OWASP Top 10, MySQL & QA patterns (Laravel, CodeIgniter, Flask, Node.js)
├── README.md
├── LICENSE
└── .gitignore
```

---

## License

MIT © 2026 Ryan Marc L. Salon — see [LICENSE](LICENSE).
