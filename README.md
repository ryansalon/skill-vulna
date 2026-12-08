<p align="center">
  <img src="assets/vulna-banner.png" alt="VULNA" width="640" />
</p>

<h1 align="center">Vulna (<code>skill-vulna</code>)</h1>

<p align="center">
  <strong>Portable <a href="https://agentskills.io">Open Agent Skills</a> for read-only security auditing (<code>/vulna</code>) and guided remediation (<code>/vulna-fix</code>).</strong>
</p>

<p align="center">
  <a href="https://github.com/ryansalon/skill-vulna/releases"><img src="https://img.shields.io/github/v/release/ryansalon/skill-vulna?style=flat-square&color=111111" alt="Release" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue?style=flat-square" alt="MIT License" /></a>
  <img src="https://img.shields.io/badge/node-%3E%3D18-339933?style=flat-square" alt="Node >= 18" />
  <img src="https://img.shields.io/badge/scanner-Python%203%20stdlib-3776AB?style=flat-square" alt="Python 3 stdlib" />
  <a href="https://agentskills.io"><img src="https://img.shields.io/badge/spec-Open%20Agent%20Skills-6e40c9?style=flat-square" alt="Open Agent Skills" /></a>
</p>

<p align="center">
  <a href="#quick-start">Quick Start</a> ·
  <a href="#why-vulna">Why Vulna</a> ·
  <a href="#included-skills">Included Skills</a> ·
  <a href="#supported-runtimes">Runtimes</a> ·
  <a href="#cli--scanner-reference">CLI &amp; Scanner</a> ·
  <a href="#sample-output">Sample Output</a>
</p>

---

**Vulna** gives coding agents a disciplined, zero-dependency AppSec and functional QA workflow. Discovery stays strictly read-only, every finding is backed by direct code or scanner evidence, and fixes are applied only after explicit user approval.

Works across **Antigravity (AGY)**, **Claude Code**, **OpenCode**, **Codex CLI / ChatGPT**, **Cursor**, **Gemini CLI**, **GitHub Copilot**, and any other Agent Skills-compatible runtime.

---

## Quick Start

### 1. Install

Run the zero-dependency CLI directly from GitHub:

```bash
# Install into the current project (.agents/skills)
npx github:ryansalon/skill-vulna

# Install globally for detected agent runtimes (Antigravity, Claude Code, OpenCode, Codex)
npx github:ryansalon/skill-vulna -g
```

<details>
<summary>Alternative installation methods (Open <code>skills</code> CLI &amp; manual copy)</summary>

**Using the Open `skills` CLI:**

```bash
npx skills add ryansalon/skill-vulna          # Project-local (vulna + vulna-fix)
npx skills add ryansalon/skill-vulna -g       # Global install
npx skills add ryansalon/skill-vulna --list   # List bundled skills
npx skills add ryansalon/skill-vulna --skill vulna
npx skills add ryansalon/skill-vulna --skill vulna-fix
```

**Manual install:**

Copy `skills/vulna` and `skills/vulna-fix` into your project's `.agents/skills/` directory, or your runtime's global skills folder (`~/.agents/skills/`, `~/.claude/skills/`, `~/.gemini/config/skills/`, `~/.config/opencode/skills/`, or `~/.codex/skills/`).

</details>

### 2. Run the Two-Step Workflow

```text
# Step 1: Audit your codebase (strictly read-only — zero file edits)
/vulna

# Step 2A: Patch and verify only the findings you approve
/vulna-fix VULN-001 VULN-002
/vulna-fix critical

# Step 2B: Or generate a read-only, step-by-step fix playbook
/vulna-fix guide VULN-001 VULN-002
```

---

## Why Vulna

| Principle | How Vulna Enforces It |
| --- | --- |
| **Strict Read-Only Discovery** | During Phases 1–4, `/vulna` never edits files, never runs `--fix`, never executes live exploits, and never installs missing packages. |
| **No Silent Fallbacks** | Missing scanners or package auditors are explicitly logged as `SKIPPED (tool unavailable)`—never substituted with guesswork. |
| **One Root Cause = One `VULN-ID`** | Every independent vulnerability or affected endpoint receives its own ID so `/vulna-fix <ID>` stays surgical and reviewable. |
| **Low-Noise Secret Scanning** | Filters framework casts (e.g., Laravel `'password' => 'hashed'`) and validation rules, excludes `tests/`, `database/factories/`, and `*.example` files by default, while keeping tracked `.env*` files active. |
| **Real-World Remediation Gates** | Requires live browser DevTools Console + Network smoke checks (and `Vite::isRunningHot()` checks for Laravel/Vite) after CSP/CORS/cookie changes, verifies true concurrency protection (`lockForUpdate()` / `UNIQUE` constraints), and checks `remember_token`/session revocation on account suspension. |

---

## Included Skills

| Skill | Mode | Purpose |
| --- | --- | --- |
| **`/vulna`** | Strictly read-only | Executes a 4-phase security & functional QA audit and outputs a severity-ranked report with copy-pasteable patches. |
| **`/vulna-fix`** | Apply or Read-only Guide | Applies minimal, idiomatic patches for approved finding IDs with re-verification, **or** outputs a read-only remediation playbook (`/vulna-fix guide`). |

### `/vulna` — 4-Phase Audit Workflow

1. **Secret Discovery & Attack Surface Mapping**
   - Runs [`skills/vulna/scripts/scan_secrets.py`](skills/vulna/scripts/scan_secrets.py) (zero-dependency Python 3 stdlib) to detect tracked/unignored `.env*` files, provider API keys, private keys, database connection URIs, PHP array passwords, CodeIgniter 4 dotted `.env` secrets, client-exposed `NEXT_PUBLIC_*` / `VITE_*` / `REACT_APP_*` secrets, and enabled debug flags (`APP_DEBUG`, `DEBUG=True`, `CI_ENVIRONMENT=development`, `db_debug`/`DBDebug`, PHP `display_errors`).
   - Auto-detects and runs optional `gitleaks`, `semgrep`, and `trivy` *only when already installed on `PATH`*.
   - Maps HTTP entry points, auth/RBAC middleware, trust boundaries, and sensitive data sinks.
2. **Dependency Audits & OWASP Top 10 Review**
   - Runs read-only stack audits (`composer audit`, `npm audit` / `pnpm audit` / `yarn audit`, `pip-audit`) and separates production vs. dev-only advisories.
   - Audits source code against [`skills/vulna/references/owasp-checklist.md`](skills/vulna/references/owasp-checklist.md) with false-positive guardrails.
   - **First-class stack coverage:** **PHP (Laravel & CodeIgniter 3/4)**, **MySQL**, **Python / Flask**, and **JavaScript / TypeScript / Node.js**, plus language-agnostic scanning for any text-based repository.
3. **Functional QA, Tests & Code Quality**
   - Runs existing test suites and linters/type checkers in read-only mode (never `--fix`).
   - Reviews critical user flows for logic bugs, TOCTOU race conditions, incomplete account suspension, missing input validation, N+1 queries, MySQL schema/transaction issues, and swallowed errors.
4. **Prioritized Audit Report**
   - Ranks verified findings **Critical → Low** in a Master Findings Table (`ID | Type | Severity | Location (file:line) | Issue Summary`) with **Impact**, redacted **Evidence**, minimal **Remediation Patches**, and **Residual Risks & Coverage Gaps**.

### `/vulna-fix` — Guided Remediation & Fix Playbook

- **Apply Mode (`/vulna-fix VULN-001`, `/vulna-fix critical`, `/vulna-fix all`):** Requires explicit user scope, applies minimal framework-idiomatic patches, verifies concurrency guards and live browser behavior for security header/cookie changes, re-runs scanners/audits/tests, and reports required manual follow-ups (key rotation, git history scrubbing, migrations).
- **Guide Mode (`/vulna-fix guide`, `/vulna-fix guide VULN-002`):** Strictly read-only playbook detailing **Root Cause**, **Before → After** diff, **Operational/Config Steps**, and **How to Verify Locally**.

---

## Supported Runtimes

| Agent / Runtime | Read-Only Audit | Apply Fixes or Fix Guide |
| --- | --- | --- |
| **Antigravity (AGY)** | `/vulna` | `/vulna-fix VULN-001` or `/vulna-fix guide` |
| **Claude Code** | `/vulna` | `/vulna-fix critical` or `/vulna-fix guide` |
| **OpenCode** | `/vulna` | `/vulna-fix VULN-002` or `/vulna-fix guide` |
| **Codex CLI / ChatGPT** | `$vulna` | `$vulna-fix VULN-001` or *"Use vulna-fix guide"* |
| **Cursor / Gemini CLI / Copilot** | *"Run a vulna security audit on this repo"* | *"Use vulna-fix to patch VULN-001 and VULN-002"* |

<details>
<summary>Scaling to large monorepos with <code>/swarm</code> (Antigravity)</summary>

Run parallel read-only workers per package and merge results into a single Phase 4 report:

```text
/swarm Use the vulna skill to audit this monorepo in parallel: assign one worker per package (apps/api, apps/web, services/billing) to run Phases 1–3 read-only, then merge all findings into a single Phase 4 master table ranked Critical to Low.
```

</details>

---

## CLI & Scanner Reference

### Installer & Runner CLI (`bin/vulna.js`)

```bash
npx github:ryansalon/skill-vulna --list                 # List bundled skills
npx github:ryansalon/skill-vulna -g -y                  # Non-interactive global install
npx github:ryansalon/skill-vulna --skill vulna          # Install vulna only
npx github:ryansalon/skill-vulna --agent claude -g      # Target a specific agent runtime
npx github:ryansalon/skill-vulna scan .                 # Run scan_secrets.py directly
```

### Standalone Secret Scanner (`scan_secrets.py`)

Run directly on Windows, macOS, Linux, or in CI pipelines (zero external dependencies):

```bash
python3 skills/vulna/scripts/scan_secrets.py .
# On Windows where python3 is not aliased:
python skills/vulna/scripts/scan_secrets.py .
```

| Flag | Description |
| --- | --- |
| `--include-tests` | Include `tests/`, `__tests__/`, `database/factories/`, and test files (excluded by default). |
| `--include-examples` | Include `.example`, `.sample`, `.template`, `.tmpl`, `.dist`, and `.schema` files. |
| `--compact` | Emit single-line JSON output (useful for logs and CI pipelines). |
| `--fail-on-findings` | Exit with code `1` when one or more findings are detected. |

- **Inline suppression:** Add `# vulna:ignore` or `// vulna:ignore` on a line for transparent, counted suppressions.
- **JSON metadata:** Reports `scanned_files`, `skipped_test_files`, `available_scanners` (`gitleaks`, `semgrep`, `trivy`), `summary`, and redacted `findings`.

---

## Sample Output

Running `/vulna` delivers a ranked Phase 4 report before touching any file:

> ### Master Findings Table
>
> | ID | Type | Severity | Location (file:line) | Issue Summary |
> | --- | --- | --- | --- | --- |
> | `VULN-001` | Secret | Critical | `.env:1` | Tracked `.env` file committed to git with MySQL credentials |
> | `VULN-002` | OWASP-A03 | Critical | `app/Models/OrderModel.php:47` | Raw SQL interpolation in `where()` allows SQL injection |
> | `VULN-003` | OWASP-A01 | High | `app/Controllers/InvoiceController.php:63` | Missing ownership check allows IDOR on other users' invoices |
> | `VULN-004` | Config | Medium | `app/Config/Database.php:34` | `DBDebug` hardcoded to `true` exposes SQL errors in responses |
> | `VULN-005` | QA-Perf | Medium | `routes/orders.js:88` | N+1 query inside order line-item loop |
>
> #### `VULN-002` — SQL Injection in `OrderModel::findByStatus` (Critical)
> - **Impact:** An attacker can inject arbitrary SQL via the `status` query parameter to read or dump database tables.
> - **Evidence:** `app/Models/OrderModel.php:47` — `$this->db->query("SELECT * FROM orders WHERE status = '$status'");`
> - **Remediation Patch:**
>   ```diff
>   - return $this->db->query("SELECT * FROM orders WHERE status = '$status'")->getResultArray();
>   + return $this->db->query("SELECT * FROM orders WHERE status = ?", [$status])->getResultArray();
>   ```
>
> *Next step: Run `/vulna-fix VULN-002 VULN-003` to apply and verify these patches, or `/vulna-fix guide` for step-by-step manual instructions. No files have been modified.*

---

## License

MIT © 2026 Ryan Marc L. Salon — see [LICENSE](LICENSE).
