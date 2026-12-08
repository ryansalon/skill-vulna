---
name: vulna
description: Use when asked to audit, pentest, or run an OWASP Top 10, secret scan, CVE dependency audit, pre-release security review, or functional QA review of a codebase. Do not use for writing new features, formatting-only requests, UI styling, or applying code fixes (use vulna-fix).
---

# Vulna — Security Audit & Functional QA Skill

Systematic, read-only security auditing and functional QA for web applications, APIs, and services. Every finding must be backed by direct code or tool evidence so results can be trusted without guesswork.

## Non-Negotiable Rules

### 1. Strict Read-Only Discovery
During Phases 1 through 4, operate in **strict read-only mode**:

- **NEVER** create, edit, format, or delete repository files (no auto-fixers such as `eslint --fix`, `ruff --fix`, `npm audit fix`, or ad-hoc edits).
- **NEVER** execute live exploits, active penetration payloads, credential stuffing, or destructive queries against local, staging, or production environments.
- **NEVER** install packages or alter lockfiles to run missing scanners; if a required scanner or package auditor is unavailable, mark that check as **`SKIPPED (tool unavailable)`** instead of faking a manual scan.
- Even if the user asks to "audit and fix", complete Phases 1–4 read-only first and only apply patches **after** the user reviews the report and explicitly approves specific finding IDs.

| Rationalization | Reality |
| --- | --- |
| "It's a tiny one-line fix, I'll patch it now." | Discovery must stay read-only. Report the patch and wait for approval. |
| "Let me send a quick payload to localhost to confirm the bug." | Static evidence is required; never run live exploits without explicit approval. |
| "I'll run `npm audit fix` to clear the vulnerabilities." | Mutates lockfiles and may break builds. Audit only; report recommended upgrades. |
| "`pip-audit` isn't installed, I'll just eyeball `requirements.txt` and call it clean." | Never fake a missing tool check. Mark the check `SKIPPED (tool unavailable)`. |
| "These three small issues are low severity, I'll bundle them under one `VULN-ID`." | Bundling unrelated bugs breaks surgical `/vulna-fix <ID>` patching. One root cause or endpoint = one `VULN-ID`. |

### 2. Evidence-Only & No Silent Fallbacks
- **Zero speculation:** Never report a vulnerability or bug unless you directly read the exact source lines or observed the exact tool output. Never guess file paths or line numbers.
- **No silent manual fallbacks:** If `scan_secrets.py` (Python/shell unavailable) or a required stack dependency auditor (`composer audit`, `npm audit`/`pnpm audit`/`yarn audit`, `pip-audit`) cannot run, explicitly report that check as **`SKIPPED (tool unavailable)`** in Phase 4—never pretend a manual skim substitutes for the missing scanner or claim "0 vulnerabilities" for an unrun tool.
- **Verify mitigations before reporting:** Before logging any finding, check route groups, global middleware, framework defaults (e.g., Blade `{{ }}`, Jinja2 auto-escaping, React JSX escaping, ORM parameterization), and upstream validators. Drop findings neutralized by existing defenses.
- **Separate confirmed vs. unverified:** Only confirmed issues enter the Master Findings Table. Put anything that depends on external runtime/infra config (WAF, IAM, reverse proxy headers, prod `.env`) or skipped tools under **Residual Risks & Coverage Gaps**.
- **Redact live secrets:** Never echo raw credentials, API keys, private keys, or tokens verbatim in the report. Always redact values (e.g., `AKIA...EF`).

### 3. One Root Cause = One `VULN-ID`
- Every independent vulnerability, bug, or affected endpoint/component **MUST** receive its own `VULN-ID`.
- **NEVER** bundle unrelated issues, separate endpoints, or distinct remediation tasks under a single `VULN-ID` (even when they share a severity tier or category).
- Group multiple file locations under one `VULN-ID` **only** when they share a single root cause resolved by one single-site change (e.g., a shared middleware, base model, or single config key). If fixing them requires independent edits, trade-offs, or verification steps, split them into separate IDs so `/vulna-fix <ID>` stays surgical and reviewable.

---

## Workflow

Execute all four phases in order. Resolve bundled paths (`scripts/scan_secrets.py`, `references/owasp-checklist.md`) relative to the directory containing this `SKILL.md`.

### Phase 1: Secret Discovery & Attack Surface Mapping

1. **Run the bundled secret scanner** (zero-dependency Python stdlib default) using the Python interpreter:
   ```bash
   python3 <skill_dir>/scripts/scan_secrets.py .
   ```
   *(Use `python` on Windows where `python3` is not aliased. Test directories, `database/factories/`, and `*.example` files are excluded by default to prevent false positives—pass `--include-tests` or `--include-examples` for deep scans. If Python or shell execution is unavailable, record **Secret Scan (`scan_secrets.py`)** as **`SKIPPED (tool unavailable)`** in Phase 4—do not silently substitute a fake manual scan.)*

   Review the structured JSON output for:
   - Tracked or unignored `.env` files (`tracked_env`)
   - Hardcoded API keys, tokens, private keys, client-exposed `NEXT_PUBLIC_`/`VITE_` secrets, database URIs, and passwords (`secret`)
   - Enabled debug flags such as `DEBUG=True`, `APP_DEBUG=true`, `CI_ENVIRONMENT=development`, `db_debug`/`DBDebug`, unsafe debug defaults, or PHP `display_errors` (`debug_flag`)
   - `available_scanners`: auto-detected optional external scanners (`gitleaks`, `semgrep`, `trivy`) already installed on `PATH`.

   Confirm every scanner hit against surrounding source code to discard test fixtures or benign strings before reporting.

2. **Run optional external scanners (only if already installed on `PATH`):**
   Check `available_scanners` from `scan_secrets.py` (never install missing tools):
   - If `gitleaks` is installed: `gitleaks detect --source . --no-banner --redact` (add `--no-git` if not a git repo).
   - If `semgrep` is installed: `semgrep scan --config auto --metrics=off --quiet`.
   - If `trivy` is installed: `trivy fs . --scanners vuln,secret,misconfig --quiet`.
   If an optional scanner is not installed, record it as `Not installed (optional)` in Phase 4.

3. **Map the application attack surface**:
   - **Entry points**: HTTP routes, REST/GraphQL endpoints, controllers, webhooks, file upload handlers, public assets, CLI commands, and background job consumers.
   - **Trust boundaries & middleware**: Global and route-level auth middleware, session/JWT verification, RBAC/ABAC policies, CORS, CSRF protection, rate limiters, and public vs. authenticated route boundaries.
   - **Sensitive data sinks**: Database queries, shell/process calls, file system I/O, outbound HTTP clients, templating engines, and deserialization boundaries.

---

### Phase 2: Dependency Audits & OWASP Top 10 Review

1. **Run read-only dependency audits** for every stack detected in the target repo:
   - **PHP / Composer** (`composer.json` / `composer.lock`): `composer audit`
   - **JavaScript / Node.js** (`package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`): `npm audit`, `pnpm audit`, or `yarn audit` matching the lockfile
   - **Python** (`requirements*.txt`, `pyproject.toml`, `poetry.lock`): `pip-audit`
   - If a required package auditor is not installed or cannot execute, mark that stack's dependency audit explicitly as **`SKIPPED (tool unavailable)`** in Phase 4—do **not** fake a manual CVE audit by guessing from version numbers.
   - Distinguish **production/runtime dependencies** from **dev-only dependencies**, note reachability where possible, and record advisory IDs (CVE/GHSA) and fixed versions.

2. **Audit source code against OWASP Top 10 & database safety**:
   - Read `<skill_dir>/references/owasp-checklist.md` (covering PHP/Laravel/CodeIgniter, MySQL, Python/Flask, and JavaScript/Node.js) and trace untrusted inputs across the entry points, middleware, queries, and sinks mapped in Phase 1 (incorporating any `semgrep` or `trivy` findings if those optional scanners ran).
   - Prioritize real exploitable code paths over checklist noise: trace input from request params, headers, cookies, files, and webhooks through validation, authorization, persistence, and rendering.

---

### Phase 3: Functional QA, Tests & Code Quality

1. **Run existing verification suites** (read-only flags only—never `--fix` or `--write`):
   - Run unit/integration tests (`pytest`, `phpunit` / `php artisan test`, `npm test`, etc.) and record exact pass/fail counts or skipped suites.
   - Run configured linters and type checkers (`ruff check`, `mypy`, `phpstan`, `eslint`, `tsc --noEmit`) when present.

2. **Review critical user flows** (authentication, signup/password reset, payments/credits, role changes, core CRUD mutations, uploads, webhooks):
   - **Logic bugs & concurrency**: Off-by-one errors, broken state transitions, inverted auth/boolean checks, floating-point money math, incomplete account suspension/deactivation (missing `remember_token`, session, or API token revocation), and TOCTOU race conditions (`DB::transaction()` without `lockForUpdate()`, atomic `UPDATE ... WHERE`, or a database `UNIQUE` constraint).
   - **Missing validation**: Missing schema/FormRequest validation, unbounded pagination/arrays, missing upload size/MIME/extension checks, and missing boundary checks (negative quantities, zero division, null dereferences).
   - **N+1 queries & bottlenecks**: Queries or HTTP calls inside loops, missing eager loading, unbounded `all()` fetches, and missing outbound request timeouts.
   - **Unhandled errors**: Swallowed exceptions (`except: pass`, empty `catch`), unhandled promise rejections, raw internal errors leaked to clients, and partial writes on failure.

---

### Phase 4: Prioritized Report & Remediation

Compile all verified findings from Phases 1–3 into one structured report.

#### Severity Rubric

| Severity | Criteria |
| --- | --- |
| **Critical** | Directly exploitable with severe impact: RCE, SQL injection, auth bypass, tracked `.env`/live production secrets, arbitrary account takeover, or severe data loss/corruption. |
| **High** | Significant security or functional risk: IDOR/broken access control, stored XSS, SSRF, unignored `.env` or hardcoded non-trivial credentials, reachable high/critical prod dependency CVE, or broken core business flow/race condition. |
| **Medium** | Conditional or moderate impact: missing CSRF/rate limiting, `DEBUG=True`/`APP_DEBUG=true` in config, weak crypto/cookie flags, N+1 queries on hot endpoints, missing validation causing 500s, or moderate prod dependency CVEs. |
| **Low** | Defense-in-depth or minor quality issue: missing hardening headers, overly verbose errors, dead/swallowed error paths, minor test gaps, or low-severity/dev-only dependency advisories. |

#### Required Output Format

1. **Audit Scope & Execution Summary**
   - **Stack & Scope**: Frameworks detected, key directories/modules audited, and any areas excluded or uninspected.
   - **Tool & Check Execution Status**: List every scanner, dependency auditor, test suite, and linter with its exact status: `PASSED`, `FINDINGS`, `SKIPPED (tool unavailable)`, or `Not installed (optional)` (for `gitleaks`, `semgrep`, `trivy`).
   - **Finding Counts**: Totals by severity (`Critical`, `High`, `Medium`, `Low`).

2. **Master Findings Table** (sorted strictly from **Critical** to **Low**):

   ```markdown
   | ID | Type | Severity | Location (file:line) | Issue Summary |
   | --- | --- | --- | --- | --- |
   | VULN-001 | Secret | Critical | .env:1 | Tracked .env file committed to version control |
   | VULN-002 | OWASP-A01 | High | app/Http/Controllers/OrderController.php:42 | Missing ownership check allows IDOR on order details |
   | VULN-003 | QA-Perf | Medium | routes/orders.js:88 | N+1 query inside order line-item loop |
   ```

   Use consistent `Type` tags: `Secret`, `Config`, `Dependency`, `OWASP-A01`..`OWASP-A10`, `QA-Logic`, `QA-Validation`, `QA-Perf`, `QA-Error`. Enforce **1 root cause = 1 `VULN-ID`**—never merge unrelated bugs or endpoints into a single row. If no confirmed findings exist in a severity level (or overall), state that explicitly rather than inventing filler issues.

3. **Detailed Findings** (one section per finding ID, in the same severity order):
   - **Impact**: Concrete security, data integrity, or user-facing consequence.
   - **Evidence**: Exact `file:line`, verified code excerpt or redacted command output (never raw secrets).
   - **Remediation Patch**: Minimal, copy-pasteable unified diff or drop-in code patch, plus required operational actions (e.g., rotating exposed keys or purging `.env` from git history).

4. **Residual Risks & Coverage Gaps**
   - List anything static review could not verify (e.g., production environment variables, cloud IAM/WAF, unavailable scanners, excluded test/factory directories when `--include-tests` was not used, or untested runtime/browser paths).

5. **Approval Gate & Remediation Handoff**
   - End by asking which finding IDs (if any) the user approves for patching, and suggest running `/vulna-fix <IDs | critical | all>` to apply and verify fixes safely—or `/vulna-fix guide <IDs>` for a read-only, step-by-step manual fix playbook. Do not modify any files until confirmed.

---

## Gotchas

- **`DB::transaction()` without locks is not race-safe:** Wrapping a check-then-act in a transaction alone does not block concurrent double writes. Check for `lockForUpdate()`, atomic conditional `UPDATE ... WHERE`, or a database `UNIQUE` constraint (for concurrent inserts).
- **Incomplete account suspension/deactivation:** Flipping `is_active = false` or `suspended_at` without rotating/clearing `remember_token`, revoking active sessions/API tokens, and enforcing active-status checks in auth middleware leaves existing sessions alive.
- **Framework casts & fixtures masquerading as secrets:** Model casts (`'password' => 'hashed'`, `'api_key' => 'encrypted'`), validation rules (`'password' => 'required|min:8'`), `tests/`, `database/factories/`, and `*.example` files frequently look like hardcoded secrets—verify surrounding context before reporting.
- **Passing header tests do not guarantee browser compatibility:** Seeing a strict CSP or cookie header in code/tests does not confirm runtime safety; note inline-style, chart, and Vite HMR (`Vite::isRunningHot()`) risks when recommending strict headers.
- **Bundling unrelated issues under one `VULN-ID`:** Grouping distinct bugs or endpoints under a single ID breaks surgical `/vulna-fix <ID>` reviews—split every independent root cause into its own ID.
