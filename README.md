<p align="center">
  <img src="assets/vulna-banner.png" alt="VULNA" width="640" />
</p>

# Vulna (`skill-vulna`)

**Vulna** is a portable [Open Agent Skills](https://agentskills.io) suite that pairs a **read-only security & functional QA auditor** (`/vulna`) with a **guided remediation & fix playbook command** (`/vulna-fix`).

Works across **Antigravity (AGY), Claude Code, OpenCode, Codex CLI / ChatGPT, Cursor, Gemini CLI, GitHub Copilot**, and any other Agent Skills-compatible runtime.

---

## Included Skills

| Command / Skill | Mode | Purpose |
| --- | --- | --- |
| **`/vulna`** | Strictly read-only | Runs a 4-phase security audit (secrets, dependencies, OWASP Top 10, MySQL, functional QA) and produces a severity-ranked report with copy-pasteable patches. |
| **`/vulna-fix`** | Apply or Read-only Guide | Safely patches approved finding IDs and re-verifies with scanners/tests (`/vulna-fix VULN-001`), **or** explains step-by-step how to fix them manually without editing files (`/vulna-fix guide`). |

---

## What Vulna Can Do

### 1. Audit & Discovery (`/vulna` — Read-Only)
1. **Secret & Misconfiguration Discovery (`scripts/scan_secrets.py` + optional `PATH` scanners)**
   - Uses `scripts/scan_secrets.py` (zero-dependency Python stdlib default) to detect git-tracked and unignored `.env` files, hardcoded API keys/tokens/private keys, database connection URIs, PHP array passwords, CodeIgniter 4 dotted `.env` secrets, client-exposed `NEXT_PUBLIC_*`/`VITE_*`/`REACT_APP_*` secrets, and enabled debug flags (`DEBUG=True`, `APP_DEBUG=true`, `CI_ENVIRONMENT=development`, `db_debug`/`DBDebug`, PHP `display_errors`).
   - Auto-detects optional external scanners (**`gitleaks`**, **`semgrep`**, **`trivy`**) *only if already installed on `PATH`* and runs them read-only without installing packages.
   - Redacts matched secrets in structured JSON output and maps entry points, routes, and auth middleware.
2. **Dependency Audits & OWASP Top 10 Code Review**
   - Runs read-only stack dependency audits (`composer audit`, `npm audit` / `pnpm audit` / `yarn audit`, `pip-audit`) and separates production vs. dev-only advisories.
   - **No silent fallbacks:** If a required scanner or package auditor cannot run, Vulna explicitly marks that check as **`SKIPPED (tool unavailable)`** in the report rather than faking a manual scan.
   - Audits source code against [`skills/vulna/references/owasp-checklist.md`](skills/vulna/references/owasp-checklist.md) with false-positive guardrails.
   - **First-class stack coverage:** **PHP (Laravel & CodeIgniter 3/4)**, **MySQL**, **Python / Flask**, and **JavaScript / TypeScript / Node.js**, plus language-agnostic secret scanning and code review for any text-based repository.
3. **Functional QA, Tests & Code Quality**
   - Runs existing test suites and linters/type checkers in read-only mode (no `--fix`).
   - Reviews critical user flows for logic bugs, TOCTOU race conditions, missing validation, N+1 queries, MySQL schema/transaction flaws, and unhandled errors.
4. **Prioritized Audit Report**
   - Ranks all verified findings **Critical → Low** in a master table (`ID | Type | Severity | Location (file:line) | Issue Summary`) with **Impact**, redacted **Evidence**, copy-pasteable patches, and **Residual Risks & Coverage Gaps**.

### 2. Guided Remediation & Fix Playbook (`/vulna-fix`)
- **Apply Mode (`/vulna-fix VULN-001 VULN-002`, `/vulna-fix critical`, `/vulna-fix all`):** Applies minimal, framework-idiomatic patches strictly for your approved scope, re-runs `scan_secrets.py` / dependency audits / tests / linters to prove the fix works, and lists any required manual operational follow-ups (like rotating leaked keys or purging `.env` from git history).
- **Guide / How-To Mode (`/vulna-fix guide`, `/vulna-fix guide VULN-002`):** Stays **read-only** and gives a step-by-step playbook for each finding: **Root Cause**, **Before → After code**, **Operational/Config steps**, and **How to Verify Locally**.

---

## How to Install

### Option 1: Using the Vulna CLI (Recommended)

Run directly from GitHub (works immediately, zero dependencies):

```bash
# Project-local install (vulna + vulna-fix)
npx github:ryansalon/skill-vulna

# Global install (auto-detects Antigravity, Claude Code, OpenCode, Codex, ~/.agents)
npx github:ryansalon/skill-vulna -g
```

*(Once published to npm, you can also run `npx skill-vulna` and `npx skill-vulna -g`.)*

Useful CLI flags:

```bash
npx github:ryansalon/skill-vulna --list                 # List bundled skills
npx github:ryansalon/skill-vulna -g -y                  # Non-interactive global install
npx github:ryansalon/skill-vulna --skill vulna          # Install vulna only
npx github:ryansalon/skill-vulna --agent claude -g      # Target a specific agent runtime
npx github:ryansalon/skill-vulna scan .                 # Run the secret & debug scanner directly
```

### Option 2: Using the Open `skills` CLI

```bash
# Install both skills into your project
npx skills add ryansalon/skill-vulna

# Install globally
npx skills add ryansalon/skill-vulna -g

# List or install a single skill
npx skills add ryansalon/skill-vulna --list
npx skills add ryansalon/skill-vulna --skill vulna
npx skills add ryansalon/skill-vulna --skill vulna-fix
```

### Option 3: Manual Install (Any Agent Runtime)

Copy `skills/vulna` and `skills/vulna-fix` into your project's `.agents/skills/` directory, or your agent's global skills folder (`~/.agents/skills/`, `~/.claude/skills/`, or `~/.gemini/config/skills/`).

---

## How to Use

| Agent / Runtime | Audit (Read-Only) | Fix or How-To Guide |
| --- | --- | --- |
| **Antigravity (AGY)** | `/vulna` | `/vulna-fix VULN-001` or `/vulna-fix guide` |
| **Claude Code** | `/vulna` | `/vulna-fix critical` or `/vulna-fix guide` |
| **OpenCode** | `/vulna` | `/vulna-fix VULN-002` or `/vulna-fix guide` |
| **Codex CLI / ChatGPT** | `$vulna` (or attach `skills/vulna/SKILL.md` + checklist) | `$vulna-fix VULN-001` or *"Use vulna-fix guide"* |
| **Cursor / Gemini CLI / Others** | *"Run a vulna security audit on this repo"* | *"Use vulna-fix to patch VULN-001 and VULN-002"* |

### Typical Two-Step Workflow

```text
# Step 1: Discover and prioritize issues (strictly read-only)
/vulna

# Step 2A: Apply and verify selected fixes safely
/vulna-fix VULN-001 VULN-002
# or patch by severity:
/vulna-fix critical

# Step 2B: Or get a read-only step-by-step guide without editing any files
/vulna-fix guide VULN-001 VULN-002
```

### Scaling to Large Monorepos with `/swarm` (Antigravity)

On large monorepos, combine `/swarm` with `vulna` so parallel workers audit each package concurrently in read-only mode:

```text
/swarm Use the vulna skill to audit this monorepo in parallel: assign one worker per package (apps/api, apps/web, services/billing) to run Phases 1–3 read-only, then merge all findings into a single Phase 4 master table ranked Critical to Low.
```

### Standalone Secret Scanner CLI

Run the zero-dependency Python scanner directly on Windows, macOS, or Linux (or in CI):

```bash
python3 skills/vulna/scripts/scan_secrets.py .
# On Windows if python3 is not aliased:
python skills/vulna/scripts/scan_secrets.py .
```

Optional flags: `--compact` (single-line JSON), `--include-examples` (scan `.example`/`.sample` files), `--fail-on-findings` (exit code `1` when findings exist). Output also includes `available_scanners` (`gitleaks`, `semgrep`, `trivy` detected on `PATH`). Use `# vulna:ignore` or `// vulna:ignore` for transparent inline suppressions.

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
> *Next step: Run `/vulna-fix VULN-002 VULN-003` to apply and verify these patches, or `/vulna-fix guide` for step-by-step manual instructions. No files have been modified.*

---

## Repository Structure

```text
skill-vulna/
├── assets/
│   └── vulna-banner.png                  # Project README banner
├── bin/
│   └── vulna.js                          # Zero-dependency CLI installer & scanner wrapper
├── skills/
│   ├── vulna/
│   │   ├── SKILL.md                      # Read-only 4-phase security audit & QA skill (/vulna)
│   │   ├── scripts/
│   │   │   └── scan_secrets.py           # Cross-platform stdlib secret & debug-flag scanner (JSON)
│   │   └── references/
│   │       └── owasp-checklist.md        # OWASP Top 10, MySQL & QA patterns (Laravel, CodeIgniter, Flask, Node)
│   └── vulna-fix/
│       └── SKILL.md                      # Guided remediation & read-only fix playbook skill (/vulna-fix)
├── package.json
├── README.md
├── LICENSE
└── .gitignore
```

---

## License

MIT © 2026 Ryan Marc L. Salon — see [LICENSE](LICENSE).
