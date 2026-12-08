# OWASP Top 10 & Functional QA Audit Checklist

Concise audit reference for **PHP (Laravel & CodeIgniter 3/4)**, **MySQL**, **Python/Flask**, and **JavaScript/Node.js**. Use during Phase 2 (Security) and Phase 3 (Functional QA) to identify vulnerable patterns and verify remediations.

---

## 1. OWASP Top 10 Vulnerability Patterns

### A01 — Broken Access Control
- **PHP (Laravel & CodeIgniter 3/4)**
  - *Look for:* Laravel routes missing `auth` middleware or `$this->authorize('view', $order)` Policy checks; CodeIgniter 4 routes missing auth/role `Filters` (`app/Config/Filters.php`) or CI3 controllers missing session/role guards in `__construct()` / hooks; fetching records by ID (`Order::findOrFail($id)`, `$model->find($id)`) without ownership/tenant verification; trusting user-supplied `user_id`/`role` in payloads; path traversal in `Storage::download()`, CI3 `force_download()`, or CI4 `$this->response->download()`; open redirects (`redirect($request->input('next'))`, `redirect()->to($this->request->getGet('next'))`).
  - *Fix:* Enforce route middleware / CI4 Filters / CI3 auth hooks, Policies, owner-scoped queries, canonicalized file paths, and relative-path / allowlist validation on redirects.
- **Python / Flask**
  - *Look for:* View functions missing `@login_required` or role decorators; querying `Model.query.get(id)` without checking `obj.user_id == current_user.id`; `send_file(os.path.join(base, user_input))` allowing `../` traversal; `CORS(app, supports_credentials=True, origins="*")`; open redirects (`redirect(request.args.get('next'))`).
  - *Fix:* Enforce ownership filters in queries, use `werkzeug.utils.safe_join` / `send_from_directory`, allowlist CORS origins, and validate redirect targets (`urlparse(next).netloc == ""`).
- **JavaScript / Node.js**
  - *Look for:* Express/Fastify routes missing auth or RBAC middleware; `db.findById(req.params.id)` without tenant/owner check; `path.join(BASE_DIR, req.query.file)` without verifying resolved path starts with `BASE_DIR + path.sep`; `cors({ origin: true, credentials: true })`; open redirects (`res.redirect(req.query.returnUrl)`).
  - *Fix:* Centralize auth/RBAC middleware, scope lookups by `req.user.id` / `req.user.tenantId`, validate canonicalized paths with `path.resolve`, allowlist CORS origins, and restrict redirects to relative paths starting with `/` (not `//`).

### A02 — Cryptographic Failures
- **PHP (Laravel & CodeIgniter 3/4)**
  - *Look for:* `md5()` / `sha1()` for passwords or tokens; `rand()` / `mt_rand()` for security tokens; `Http::withoutVerifying()` or `CURLOPT_SSL_VERIFYPEER => false`; hardcoded `$config['encryption_key']` / `encryption.key`; cookies missing `http_only`, `secure`, or `same_site` in Laravel `config/session.php` or CodeIgniter `config.php` / `app/Config/Cookie.php`.
  - *Fix:* Use `Hash::make()` or PHP `password_hash()`/`password_verify()`, `Str::random()`/`random_bytes()`, TLS verification enabled, env-loaded encryption keys, and hardened cookie flags.
- **Python / Flask**
  - *Look for:* `hashlib.md5` / `sha1` for passwords; `random.choice` for reset tokens; `requests.get(..., verify=False)`; missing `SESSION_COOKIE_HTTPONLY`, `SESSION_COOKIE_SECURE`, `SESSION_COOKIE_SAMESITE`.
  - *Fix:* Use `werkzeug.security.generate_password_hash` / `argon2` / `bcrypt`, `secrets.token_urlsafe(32)`, TLS verification on, and strict Flask session cookie flags.
- **JavaScript / Node.js**
  - *Look for:* `Math.random()` for tokens/IDs; `crypto.createHash('md5'|'sha1')` for passwords; `NODE_TLS_REJECT_UNAUTHORIZED=0`; cookies set without `httpOnly: true, secure: true, sameSite: 'lax'`.
  - *Fix:* Use `argon2` or `bcrypt` for passwords, `crypto.randomBytes(32)` for tokens, and hardened cookie flags.

### A03 — Injection (SQLi, Command, XSS, SSTI, NoSQL)
- **PHP (Laravel & CodeIgniter 3/4)**
  - *Look for:* Laravel `DB::raw()`, `whereRaw()`, `orderByRaw()` with string interpolation; CodeIgniter `$this->db->query("SELECT ... $var")` without `?` bindings, `$this->db->where("...", NULL, FALSE)` / `$builder->where("...", null, false)` disabling escaping, or raw `orderBy($userCol)` without an allowlist; raw `mysqli_query()`/`PDO::query()` concatenation; unescaped Blade `{!! $var !!}` or CodeIgniter view `echo $var` / `<?= $var ?>` without `esc($var)` (CI4) or `html_escape($var)` (CI3); `exec()`, `shell_exec()`, `system()`, `proc_open()` with user input.
  - *Fix:* Use parameterized bindings (`?` / named bindings / ORM filters), allowlist dynamic `ORDER BY`/column names, escape view output (`{{ $var }}`, `esc()`, `html_escape()`), and pass command arguments as arrays (`Process::run(['cmd', $arg])` or `escapeshellarg()`).
- **Python / Flask**
  - *Look for:* `cursor.execute(f"SELECT ... {user}")` or SQLAlchemy `text(f"...")`; `render_template_string(user_input)` (SSTI); Jinja `|safe` or `Markup(user_input)`; `subprocess.run(cmd, shell=True)` or `os.system()`.
  - *Fix:* Use parameterized queries / ORM filters, `render_template()` with auto-escaping enabled, and `subprocess.run(['cmd', arg], shell=False)`.
- **JavaScript / Node.js**
  - *Look for:* SQL template literals (`` `SELECT * FROM users WHERE id = ${id}` ``); `child_process.exec()` with user input; `eval()`, `new Function()`; `innerHTML` / `dangerouslySetInnerHTML`; passing raw `req.body` into MongoDB queries (`User.findOne(req.body)` enabling operator injection like `{"$ne": ""}`).
  - *Fix:* Use parameterized queries (`$1`, `?`) or ORM bindings, `execFile()` with arg arrays, sanitized/text rendering, and strict schema validation (e.g., Zod) ensuring primitive types before DB queries.

### A04 — Insecure Design
- **All Stacks**
  - *Look for:* Mass assignment (`$guarded = []` + `Model::create($request->all())` in Laravel; overly broad CI4 `$allowedFields` with `$model->save($this->request->getPost())`; CI3 `$this->db->insert('t', $this->input->post())`; `Model(**request.json)` in Flask; `Model.create(req.body)` in Node); missing rate limiting on login, registration, OTP, password reset, and expensive endpoints; trusting client-supplied prices, discounts, or roles; missing idempotency keys on payment/transfer actions.
  - *Fix:* Explicitly allowlist permitted fields (`$request->validated()`, tight CI4 `$allowedFields` + Validation rules, Pydantic/Marshmallow, Zod), apply rate limiters (`throttle`, CI4 `Throttler`, `Flask-Limiter`, `express-rate-limit`), and recompute prices/permissions server-side.

### A05 — Security Misconfiguration
- **PHP (Laravel & CodeIgniter 3/4)**
  - *Look for:* `APP_DEBUG=true`, CI4 `CI_ENVIRONMENT = development`, CI3 `define('ENVIRONMENT', 'development')`, `'db_debug' => TRUE` / `'DBDebug' => true` (leaks raw MySQL queries and schema), `display_errors = On`, exposed `.env` or `app/`/`application/` when webroot isn't pointed to `public/`, exposed `/phpinfo`, Telescope/Horizon/Ignition/CI Debug Toolbar in production, or `0777` file permissions.
- **Python / Flask**
  - *Look for:* `DEBUG=True`, `FLASK_DEBUG=1`, or `app.run(debug=True)` (exposes Werkzeug interactive debugger); hardcoded weak `SECRET_KEY`; raw exception stack traces returned in JSON/HTML.
- **JavaScript / Node.js**
  - *Look for:* Missing `helmet()` security headers; Express `x-powered-by` enabled; stack traces returned when `NODE_ENV !== 'production'`; exposed Swagger/GraphiQL/debug routes in production; default credentials; server secrets placed in `NEXT_PUBLIC_*`, `VITE_*`, or `REACT_APP_*` env vars (bundled into client JS).
- **Fix:** Disable debug flags in non-local configs, enforce security headers (`CSP`, `HSTS`, `X-Content-Type-Options`, `X-Frame-Options`), lock down admin/diagnostic routes, keep secrets server-only, and return generic error payloads in production.

### A06 — Vulnerable & Outdated Components
- **PHP (Laravel & CodeIgniter):** Run `composer audit`; check EOL PHP/Laravel/CodeIgniter 3 versions (CI3 is EOL and requires strict manual hardening) and unmaintained packages.
- **Python / Flask:** Run `pip-audit`; verify dependencies are pinned (`==`) and free of known CVEs.
- **JavaScript / Node.js:** Run `npm audit` / `pnpm audit` / `yarn audit`; verify lockfile integrity and reachable production vs. dev-only advisories.

### A07 — Identification & Authentication Failures
- **PHP (Laravel & CodeIgniter 3/4)**
  - *Look for:* Missing Laravel `@csrf` or broad `$except` in `VerifyCsrfToken`; CI3 `$config['csrf_protection'] = FALSE` or CI4 `'csrf'` filter disabled / missing `csrf_field()`; comparing tokens/signatures with `==` instead of `hash_equals()`; missing session regeneration on login (`$request->session()->regenerate()`, CI4 `session()->regenerate()`, CI3 `$this->session->sess_regenerate(TRUE)`); verbose login errors revealing whether an email exists.
- **Python / Flask**
  - *Look for:* Missing CSRF protection on cookie-authenticated forms (`Flask-WTF` CSRFProtect); PyJWT decoding without explicit `algorithms=["HS256"]` or with `verify_signature=False`; using `==` instead of `hmac.compare_digest()`; weak/missing token expiration.
- **JavaScript / Node.js**
  - *Look for:* `jwt.decode()` used instead of `jwt.verify()`; `jwt.verify()` without explicit `algorithms` option; comparing secrets with `===` instead of `crypto.timingSafeEqual()`; missing session invalidation on logout/password reset; missing MFA/lockout or weak password policy.

### A08 — Software & Data Integrity Failures
- **PHP (Laravel & CodeIgniter):** Unsafe `unserialize($input)` (use `json_decode()` or `['allowed_classes' => false]`); CI3 `$config['sess_encrypt_cookie'] = FALSE` with cookie sessions; unsigned webhooks or unverified signed URLs (`$request->hasValidSignature()`).
- **Python / Flask:** `pickle.loads()` or `yaml.load()` without `yaml.SafeLoader` on untrusted data; missing HMAC verification on inbound webhooks.
- **JavaScript / Node.js:** Prototype pollution via recursive merge/assign (`__proto__`, `constructor`, `prototype`); `node-serialize` / `js-yaml` unsafe load; missing webhook signature validation using raw request body.

### A09 — Security Logging & Monitoring Failures
- **All Stacks**
  - *Look for:* Logging passwords, bearer tokens, API keys, session IDs, or PII (`Log::info($request->all())`, `logger.info(request.headers)`, `console.log(req.body)`); silently catching auth/permission errors without logging; missing audit logs for login failures, privilege escalations, and destructive admin actions; unsanitized log injection (newlines in user input).
  - *Fix:* Redact sensitive fields via log scrubbers, emit structured logs for security events (who, what, when, resource ID), and avoid logging raw secrets.

### A10 — Server-Side Request Forgery (SSRF)
- **All Stacks**
  - *Look for:* Passing user-controlled URLs or hostnames to `Http::get()` / `file_get_contents()` / `curl_exec()` (PHP), `requests.get()` / `urllib` (Python), or `fetch()` / `axios.get()` (Node) — especially in webhooks, URL previews, PDF generators, and avatar importers.
  - *Fix:* Enforce an explicit scheme (`https`) and domain allowlist; if arbitrary URLs are required, resolve DNS and block loopback (`127.0.0.0/8`, `::1`), link-local/cloud metadata (`169.254.169.254`), and RFC1918 private ranges, and validate redirects or disable auto-redirects.

---

## 2. MySQL Security & QA Patterns

### SQL Injection, Identifiers & Driver Hardening
- **Dynamic identifiers:** Bound `?` parameters cannot bind column names, table names, or `ASC`/`DESC`—verify every dynamic `ORDER BY`, `GROUP BY`, or table/column parameter is validated against a strict allowlist.
- **PDO / mysqli safety:** Verify PDO uses `PDO::ATTR_EMULATE_PREPARES => false` and `PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION`; avoid `mysqli_multi_query()` with untrusted input and disable `MYSQLI_OPT_LOCAL_INFILE` / `local_infile` unless strictly required.
- **Privilege hygiene:** Flag configs connecting as `root` or using accounts with `GRANT ALL` / `FILE` / `SUPER` instead of least-privilege database users.

### Data Integrity, Transactions & Concurrency
- **Storage engine & strict mode:** Flag `MyISAM` tables on transactional data (no ACID transactions or foreign keys—use `InnoDB`); check for disabled strict mode (`STRICT_TRANS_TABLES`) that silently truncates strings or stores `0000-00-00` dates.
- **Transactions & locking:** Multi-step writes (orders, balances, inventory, coupons, appointments) must run inside explicit transactions (`transStart()`/`transComplete()` in CodeIgniter, `DB::transaction()` in Laravel, `START TRANSACTION`/`COMMIT`/`ROLLBACK`) paired with `SELECT ... FOR UPDATE` (`lockForUpdate()`), atomic conditional updates (`UPDATE items SET stock = stock - ? WHERE id = ? AND stock >= ?`), or a database `UNIQUE` constraint for concurrent inserts (`DB::transaction()` alone does not prevent double writes).
- **Types & charset:** Flag `FLOAT`/`DOUBLE` used for money (use `DECIMAL(12,2)` or integer minor units) and legacy 3-byte `utf8`/`utf8mb3` charsets (use `utf8mb4` to prevent truncation/emoji corruption).

### Query Performance & Schema QA
- Flag queries inside loops (N+1), unbounded `SELECT` without `LIMIT`/pagination, `SELECT *` on large tables, missing indexes on foreign keys / frequent `WHERE` / `JOIN` / `ORDER BY` columns, and leading-wildcard `LIKE '%term%'` scans on large datasets.

---

## 3. Functional QA & Reliability Checklist

### N+1 Queries & Database Bottlenecks
- **PHP (Laravel & CodeIgniter):** Accessing Eloquent relations inside `foreach` loops without `->with([...])`; CodeIgniter models/Query Builder queries executed inside `foreach` loops instead of `JOIN` or `whereIn()`/`where_in()` batching; missing `chunk()`/`cursor()` or pagination on large exports.
- **Python / Flask:** Iterating SQLAlchemy lazy-loaded relationships in loops or serializers without `joinedload()` / `selectinload()`; calling `.all()` without `LIMIT`/pagination.
- **JavaScript / Node.js:** `await` DB calls inside `for` loops or `Promise.all(items.map(...))` issuing per-row queries instead of `IN (...)` batch queries or Prisma `include`; missing pagination caps (`limit`/`take`).

### Input & Boundary Validation
- Check missing validation schemas (Laravel `FormRequest`, CodeIgniter `$this->validate()` / `form_validation` rules, Flask Pydantic/Marshmallow, Node Zod/Joi/Valibot).
- Check numeric edge cases: negative prices/quantities, zero division, float precision errors in money math (prefer integer minor units or decimal types).
- Check payload limits: file upload MIME/extension/size limits, max array length, max page size, and string length bounds.

### Logic Bugs, Concurrency & State Safety
- **TOCTOU / Race conditions:** Check-then-act on balances, coupon redemptions, inventory stock, or seat/slot reservations using `DB::transaction` / `session.begin()` / `prisma.$transaction` alone without row locking (`lockForUpdate()`, `with_for_update()`), an atomic conditional `UPDATE ... WHERE stock >= ?`, or a database `UNIQUE` constraint (for concurrent inserts).
- **State machine gaps:** Confirm status transitions (e.g., `pending -> paid -> refunded`) validate the current state before updating.
- **Auth/Role transitions:** Verify revoking a role or suspending/deactivating a user immediately invalidates access on subsequent requests—including clearing/rotating `remember_token`, revoking active sessions/API tokens, and enforcing active-status checks in auth middleware.

### File Uploads & Archive Extraction
- **Look for:** Trusting client-supplied `Content-Type` or original filename; saving uploads inside the public webroot with executable extensions (`.php`, `.html`, `.svg`); missing max file size limits; extracting `.zip`/`.tar` archives without checking each entry's resolved path (zip-slip).
- **Fix:** Generate random server-side filenames, verify magic bytes/MIME server-side, store outside webroot (or serve with `Content-Disposition: attachment` and `X-Content-Type-Options: nosniff`), reject or sanitize SVGs, and validate archive member paths stay within the extraction directory.

### Error Handling & Resilience
- **Swallowed errors:** Empty `catch (\Throwable $e) {}`, `except Exception: pass`, or `.catch(() => {})` hiding failures and leaving partial state.
- **Unhandled async failures:** Missing `try/catch` or Express async error wrapper causing unhandled promise rejections or hanging requests.
- **External calls:** Outbound HTTP/RPC calls missing explicit connect/read timeouts and retry/circuit-breaker bounds.
- **Resource leaks:** Unclosed file handles, DB cursors, or streams on exception paths.

---

## 4. False-Positive Guardrails (Verify Before Reporting)

Check these common mitigations before logging a finding:
- **Route/Global Middleware:** Confirm auth, CSRF, rate limiting, or RBAC is not already enforced in a parent route group, controller constructor, CI4 `app/Config/Filters.php`, CI3 hooks, Blueprint `before_request`, or global Express middleware.
- **Framework Auto-Escaping & Parameterization:** Blade `{{ $val }}`, CodeIgniter `esc($val)` / `html_escape($val)`, Jinja2 `.html` templates (without `|safe`), React JSX `{val}`, and bound Query Builder / Eloquent / SQLAlchemy / Prisma parameters are safe by default—do not flag unless bypassed (e.g., third argument `FALSE` in CI `where()`).
- **Dev/Test Fixtures & Framework Casts:** Ignore model casts (`'password' => 'hashed'`, `'api_key' => 'encrypted'`), validation rules (`'password' => 'required|min:8'`), and clearly synthetic credentials inside `tests/`, `__tests__/`, `database/factories/`, or `*.example` files unless they are real live keys or wired into production code paths.
- **Dev-Only Dependency Advisories:** Downgrade or label `devDependencies` / build-time advisories accurately instead of reporting them as Critical production risks.

