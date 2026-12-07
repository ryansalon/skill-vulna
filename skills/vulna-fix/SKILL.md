---
name: vulna-fix
description: Use when asked to fix, patch, remediate, or explain step-by-step how to fix vulnerabilities, leaked secrets, dependency CVEs, or functional QA issues found by a vulna security audit.
---

# Vulna Fix — Guided Remediation & Fix Playbook

Safely patches approved findings from a `vulna` audit—or provides a read-only, step-by-step developer guide explaining how to fix them—followed by concrete verification.

## Operating Modes

Choose the mode from the user's request:

1. **Apply Mode** (edits files — requires explicit user scope):
   - Triggered by commands such as `/vulna-fix VULN-001 VULN-002`, `/vulna-fix critical`, `/vulna-fix high`, or `/vulna-fix all`.
2. **Guide / How-To Mode** (strictly read-only — no file edits):
   - Triggered by `/vulna-fix guide`, `/vulna-fix howto`, `/vulna-fix guide VULN-002`, or questions like *"how do I fix these?"*.

---

## Non-Negotiable Safety Rules

- **Require explicit scope before editing:** Never guess which findings to patch. If no prior `vulna` report exists in the conversation and the user did not specify concrete findings/files, tell them to run `/vulna` first.
- **Minimal surgical diffs:** Patch only the targeted findings. Do not refactor unrelated code, silence linters, or weaken/skip tests to make them pass.
- **No destructive git or breaking upgrades without confirmation:**
  - Never run `git filter-repo`, `git push --force`, or `git reset --hard` automatically.
  - Never run `npm audit fix --force` or major-version upgrades without warning the user about breaking changes and getting confirmation.
- **Never hardcode replacement secrets:** Replace leaked secrets with environment variable lookups (`env()`, `os.getenv()`, `process.env`) and document safe placeholders in `.env.example`.
- **Evidence before claiming fixed:** Never mark a finding as verified unless you directly re-ran the relevant scanner, audit CLI, test suite, or linter and observed passing output.

---

## Apply Mode Workflow

Execute all four steps in order when patching approved findings.

### Step 1: Pre-Flight & Scope Check
1. Map the user's selection (`VULN-xxx` IDs, severity tier like `critical`/`high`, or `all`) to exact findings from the audit report.
2. Check working-tree cleanliness (`git status -s` if git is available). If unrelated uncommitted edits exist in target files, warn the user before touching those files.
3. Re-read the exact lines around every target location before making any edit.

### Step 2: Apply Minimal, Idiomatic Patches (Critical → Low)
Apply fixes in severity order, following stack best practices (consult `../vulna/references/owasp-checklist.md` if present):

- **Tracked / unignored `.env` files:** Add `.env` to `.gitignore` and remove from git tracking with `git rm --cached .env` (leaving the local file intact). Do **not** rewrite git history automatically; flag key rotation and history cleanup under Follow-up Required.
- **Hardcoded secrets / DB credentials:** Move values to environment variables (`env()`, `os.getenv()`, `process.env`) and add safe placeholder entries to `.env.example`.
- **Debug flags (`DEBUG=True`, `APP_DEBUG=true`, `CI_ENVIRONMENT=development`, `DBDebug`/`db_debug`):** Switch production/default configs to `false` / `production` while keeping env-var overrides safe (`false` default).
- **Injection (SQLi, XSS, Command, SSTI):** Convert string interpolation to parameterized bindings (`?`, `$1`, ORM filters), add strict allowlists for dynamic `ORDER BY`/column identifiers, escape template output (`{{ }}`, `esc()`, `html_escape()`), and pass command arguments as arrays.
- **Access control / Auth / CSRF:** Add missing auth middleware / Laravel Policies / CI4 `Filters`, enforce owner/tenant query scoping, enable CSRF checks, enforce timing-safe comparisons (`hash_equals`, `hmac.compare_digest`, `timingSafeEqual`), and regenerate sessions on login.
- **MySQL & QA issues:** Wrap multi-step writes in transactions with row locks (`FOR UPDATE`) or atomic conditional updates, eliminate N+1 queries with eager loading / `JOIN` / `IN (...)` batching, add input validation schemas, and replace empty `catch`/`except: pass` blocks with proper error handling.
- **Dependency CVEs:** Update only to the minimal non-breaking fixed version in manifests/lockfiles unless the user approves major upgrades.

### Step 3: Re-Verify Every Fix
Run read-only verification after applying patches (never fabricate verification when a tool cannot run—record `SKIPPED (tool unavailable)` instead):

1. **Secret & debug re-scan** (if secrets, `.env`, or debug configs were touched):
   ```bash
   python3 <skill_dir>/../vulna/scripts/scan_secrets.py .
   ```
   *(Use `python` on Windows. If `scan_secrets.py` or Python cannot run, mark the secret re-scan as `SKIPPED (tool unavailable)`.)*
2. **Optional external scanners:** If `gitleaks`, `semgrep`, or `trivy` surfaced an original finding and is installed on `PATH`, re-run it read-only to confirm the finding is resolved.
3. **Dependency re-audit** (if packages were updated): re-run `composer audit`, `npm audit` / `pnpm audit` / `yarn audit`, or `pip-audit` (mark `SKIPPED (tool unavailable)` if unavailable).
4. **Test & lint verification:** Run existing test suites (`pytest`, `phpunit` / `php artisan test`, `npm test`) and linters/type checkers (`ruff check`, `phpstan`, `eslint`, `tsc --noEmit`) to confirm zero regressions (mark `SKIPPED (tool unavailable)` if unavailable).

### Step 4: Remediation Summary Report
Present a concise summary of what changed and what still needs human action:

```markdown
| ID | Severity | File(s) Changed | Verification | Follow-up Required |
| --- | --- | --- | --- | --- |
| VULN-001 | Critical | `.gitignore` (untracked `.env`) | `scan_secrets.py`: 0 tracked `.env` | Rotate exposed DB/API keys & purge `.env` from git history |
| VULN-002 | Critical | `app/Models/OrderModel.php:47` | `phpunit`: 42 passed, 0 failed | None |
```

Always call out **Manual Operational Follow-Ups** clearly (credential rotation, session revocation, git history scrubbing, production env var updates, or MySQL schema migrations).

---

## Guide / How-To Mode Workflow (Read-Only)

When the user asks how to fix findings (`/vulna-fix guide ...` or *"how do I fix these?"*), **do not edit any files**. For each requested finding (ordered **Critical → Low**), output:

1. **Root Cause (Why It's Vulnerable):** Plain-English explanation of the bug and what goes wrong if left unpatched.
2. **Exact Code Change (Before → After):** File path, line numbers, and copy-pasteable diff or drop-in replacement.
3. **Operational / Config Steps:** Non-code actions required (e.g., `git rm --cached .env`, rotating leaked keys, setting `APP_DEBUG=false` in prod, tightening MySQL user `GRANT`s, running migrations).
4. **How to Verify Locally:** Exact command, unit test, or safe check the developer can run to confirm the fix works without regressions.
