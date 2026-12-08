#!/usr/bin/env python3
"""Cross-platform static scanner for tracked .env files, hardcoded secrets, and debug flags.

Uses only the Python standard library and outputs structured JSON to stdout.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Iterable

MAX_FILE_BYTES = 2 * 1024 * 1024  # 2 MiB
IGNORE_MARKER = "vulna:ignore"
EXTERNAL_SCANNERS = ("gitleaks", "semgrep", "trivy")

SKIP_DIRS = {
    ".git",
    ".hg",
    ".svn",
    ".agents",
    "__pycache__",
    "node_modules",
    "vendor",
    "venv",
    ".venv",
    "dist",
    "build",
    "coverage",
    "target",
    ".next",
    ".nuxt",
    ".cache",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    ".idea",
    ".vscode",
}

SKIP_EXTENSIONS = {
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".webp",
    ".ico",
    ".svg",
    ".bmp",
    ".pdf",
    ".zip",
    ".tar",
    ".gz",
    ".bz2",
    ".xz",
    ".7z",
    ".rar",
    ".jar",
    ".war",
    ".woff",
    ".woff2",
    ".ttf",
    ".otf",
    ".eot",
    ".mp3",
    ".mp4",
    ".mov",
    ".avi",
    ".wav",
    ".exe",
    ".dll",
    ".so",
    ".dylib",
    ".pyc",
    ".pyo",
    ".class",
    ".o",
    ".a",
    ".sqlite",
    ".sqlite3",
    ".db",
    ".lock",
}

SKIP_FILENAMES = {
    "package-lock.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "composer.lock",
    "poetry.lock",
    "Cargo.lock",
    "Gemfile.lock",
}

DOC_EXTENSIONS = {".md", ".markdown", ".rst", ".txt", ".adoc"}

EXAMPLE_SUFFIXES = (
    ".example",
    ".sample",
    ".template",
    ".tmpl",
    ".dist",
    ".schema",
)

TEST_DIR_NAMES = {
    "tests",
    "test",
    "__tests__",
    "__mocks__",
    "spec",
    "specs",
    "cypress",
    "playwright",
}

TEST_PATH_PAIRS = (
    ("database", "factories"),
    ("db", "factories"),
)

TEST_FILENAME_RE = re.compile(
    r"(?:\.(?:test|spec)\.[^.]+$|(?:Test|Tests)\.php$|_test\.php$|^test_.*\.py$|_test\.(?:py|go|rb|rs)$)"
)

PLACEHOLDER_SUBSTRINGS = (
    "changeme",
    "change_me",
    "change-me",
    "replace_me",
    "replace-me",
    "replaceme",
    "your_",
    "your-",
    "<your",
    "example",
    "sample",
    "placeholder",
    "dummy",
    "fake",
    "not-a-real",
    "redacted",
    "xxxx",
    "****",
    "todo",
    "fixme",
    "test_key",
    "test-key",
    "test_secret",
    "test-secret",
    "test_password",
    "testpassword",
    "secret_here",
    "password_here",
    "token_here",
    "key_here",
)

PLACEHOLDER_EXACT = {
    "",
    "none",
    "null",
    "nil",
    "true",
    "false",
    "secret",
    "password",
    "passwd",
    "pass",
    "token",
    "apikey",
    "api_key",
    "api-key",
    "authorization",
    "bearer",
    "cookie",
    "header",
    "string",
    "required",
    "root",
    "admin",
    "localhost",
    "127.0.0.1",
}

# Common framework model casts, hashing schemes, validation keywords, and schema types
# that frequently appear on the RHS of generic password/secret/token assignments.
FRAMEWORK_NON_SECRET_EXACT = {
    "hashed",
    "encrypted",
    "encrypted:array",
    "encrypted:collection",
    "encrypted:object",
    "encrypted:json",
    "decrypted",
    "bcrypt",
    "argon",
    "argon2",
    "argon2i",
    "argon2id",
    "pbkdf2",
    "scrypt",
    "nullable",
    "confirmed",
    "sometimes",
    "present",
    "prohibited",
    "filled",
    "excluded",
    "current_password",
    "password_confirmation",
    "varchar",
    "nvarchar",
    "text",
    "mediumtext",
    "longtext",
    "binary",
    "varbinary",
    "boolean",
    "integer",
    "bigint",
    "decimal",
    "float",
    "double",
    "datetime",
    "immutable_datetime",
    "timestamp",
    "array",
    "object",
    "collection",
    "json",
    "hidden",
    "masked",
    "readonly",
    "writeonly",
}

VALIDATION_RULE_KEYWORDS = {
    "required",
    "nullable",
    "sometimes",
    "string",
    "min",
    "max",
    "confirmed",
    "current_password",
    "regex",
    "alpha",
    "alpha_num",
    "alpha_dash",
    "between",
    "different",
    "same",
    "bail",
    "filled",
    "present",
    "prohibited",
    "unique",
    "exists",
    "ascii",
    "lowercase",
    "uppercase",
}

VALIDATION_SEGMENT_RE = re.compile(r"^[a-z][a-z0-9_]*(?::[^|\s]+)?$", re.IGNORECASE)

UPPER_SNAKE_RE = re.compile(r"^[A-Z][A-Z0-9_]{2,}$")
DOTTED_KEY_RE = re.compile(r"^[a-z][a-z0-9_-]*(\.[a-z0-9_-]+)+$")
HEADER_OR_SLUG_RE = re.compile(r"^(?:x-[a-z0-9-]+|[a-z]+(?:-[a-z]+){1,4})$", re.IGNORECASE)
URL_WITHOUT_CREDS_RE = re.compile(r"^https?://[^@\s]+$", re.IGNORECASE)


@dataclass(frozen=True)
class PatternRule:
    rule_id: str
    category: str  # tracked_env | secret | debug_flag
    severity: str  # critical | high | medium | low
    regex: re.Pattern[str]
    message: str
    secret_group: int | None = None
    generic: bool = False
    skip_docs: bool = False
    env_only: bool = False
    extensions: tuple[str, ...] = ()


@dataclass
class Finding:
    rule_id: str
    category: str
    severity: str
    file: str
    line: int
    match: str
    message: str


RULES: tuple[PatternRule, ...] = (
    # High-confidence provider / cryptographic secrets (evaluated before generic rules)
    PatternRule(
        rule_id="PRIVATE_KEY_BLOCK",
        category="secret",
        severity="critical",
        regex=re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----"),
        message="Hardcoded private key block detected.",
    ),
    PatternRule(
        rule_id="AWS_ACCESS_KEY_ID",
        category="secret",
        severity="critical",
        regex=re.compile(r"\b((?:AKIA|ASIA)[0-9A-Z]{16})\b"),
        message="Hardcoded AWS Access Key ID detected.",
        secret_group=1,
    ),
    PatternRule(
        rule_id="AWS_SECRET_ACCESS_KEY",
        category="secret",
        severity="critical",
        regex=re.compile(
            r"(?i)\baws_secret_access_key\b\s*[:=]\s*['\"]?([A-Za-z0-9/+=]{40})['\"]?"
        ),
        message="Hardcoded AWS Secret Access Key detected.",
        secret_group=1,
    ),
    PatternRule(
        rule_id="GITHUB_TOKEN",
        category="secret",
        severity="critical",
        regex=re.compile(
            r"\b((?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{22,82})\b"
        ),
        message="Hardcoded GitHub personal access or OAuth token detected.",
        secret_group=1,
    ),
    PatternRule(
        rule_id="GITLAB_TOKEN",
        category="secret",
        severity="critical",
        regex=re.compile(r"\b(glpat-[A-Za-z0-9\-_]{20,})\b"),
        message="Hardcoded GitLab personal access token detected.",
        secret_group=1,
    ),
    PatternRule(
        rule_id="STRIPE_LIVE_KEY",
        category="secret",
        severity="critical",
        regex=re.compile(r"\b((?:sk|rk)_live_[0-9A-Za-z]{24,})\b"),
        message="Hardcoded Stripe live API key detected.",
        secret_group=1,
    ),
    PatternRule(
        rule_id="STRIPE_WEBHOOK_SECRET",
        category="secret",
        severity="high",
        regex=re.compile(r"\b(whsec_[0-9A-Za-z]{24,})\b"),
        message="Hardcoded Stripe webhook signing secret detected.",
        secret_group=1,
    ),
    PatternRule(
        rule_id="OPENAI_API_KEY",
        category="secret",
        severity="critical",
        regex=re.compile(r"\b(sk-(?:proj|svcacct)-[A-Za-z0-9\-_]{20,})\b"),
        message="Hardcoded OpenAI API key detected.",
        secret_group=1,
    ),
    PatternRule(
        rule_id="ANTHROPIC_API_KEY",
        category="secret",
        severity="critical",
        regex=re.compile(r"\b(sk-ant-api03-[A-Za-z0-9\-_]{20,})\b"),
        message="Hardcoded Anthropic API key detected.",
        secret_group=1,
    ),
    PatternRule(
        rule_id="GOOGLE_API_KEY",
        category="secret",
        severity="high",
        regex=re.compile(r"\b(AIza[0-9A-Za-z\-_]{35})\b"),
        message="Hardcoded Google API key detected.",
        secret_group=1,
    ),
    PatternRule(
        rule_id="SLACK_TOKEN",
        category="secret",
        severity="high",
        regex=re.compile(r"\b(xox[baprs]-[0-9A-Za-z\-]{10,})\b"),
        message="Hardcoded Slack token detected.",
        secret_group=1,
    ),
    PatternRule(
        rule_id="SLACK_WEBHOOK_URL",
        category="secret",
        severity="high",
        regex=re.compile(
            r"(https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]+)"
        ),
        message="Hardcoded Slack webhook URL detected.",
        secret_group=1,
    ),
    PatternRule(
        rule_id="SENDGRID_API_KEY",
        category="secret",
        severity="high",
        regex=re.compile(r"\b(SG\.[A-Za-z0-9\-_]{16,}\.[A-Za-z0-9\-_]{16,})\b"),
        message="Hardcoded SendGrid API key detected.",
        secret_group=1,
    ),
    PatternRule(
        rule_id="NPM_TOKEN",
        category="secret",
        severity="high",
        regex=re.compile(r"\b(npm_[A-Za-z0-9]{36})\b"),
        message="Hardcoded npm access token detected.",
        secret_group=1,
    ),
    PatternRule(
        rule_id="PYPI_TOKEN",
        category="secret",
        severity="high",
        regex=re.compile(r"\b(pypi-AgEIcHlwaS5vcmc[A-Za-z0-9\-_]{50,})\b"),
        message="Hardcoded PyPI API token detected.",
        secret_group=1,
    ),
    PatternRule(
        rule_id="HUGGINGFACE_TOKEN",
        category="secret",
        severity="high",
        regex=re.compile(r"\b(hf_[A-Za-z0-9]{20,})\b"),
        message="Hardcoded Hugging Face token detected.",
        secret_group=1,
    ),
    PatternRule(
        rule_id="DIGITALOCEAN_TOKEN",
        category="secret",
        severity="critical",
        regex=re.compile(r"\b(dop_v1_[a-f0-9]{64})\b"),
        message="Hardcoded DigitalOcean personal access token detected.",
        secret_group=1,
    ),
    PatternRule(
        rule_id="DATABASE_URL_CREDENTIALS",
        category="secret",
        severity="critical",
        regex=re.compile(
            r"\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqp|amqps|mssql)://"
            r"[^:\s'\"/]+:([^@\s'\"`]+)@[^\s'\"`]+"
        ),
        message="Connection URI with embedded credentials detected.",
        secret_group=1,
        skip_docs=True,
    ),
    PatternRule(
        rule_id="HARDCODED_JWT",
        category="secret",
        severity="high",
        regex=re.compile(
            r"\b(eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})\b"
        ),
        message="Hardcoded JWT detected.",
        secret_group=1,
        skip_docs=True,
    ),
    PatternRule(
        rule_id="HARDCODED_AUTH_HEADER",
        category="secret",
        severity="high",
        regex=re.compile(
            r"(?i)['\"]?authorization['\"]?\s*(?:[:=]|=>)\s*['\"](?:Bearer|Basic)\s+([A-Za-z0-9\-._~+/=]{16,})['\"]"
        ),
        message="Hardcoded Authorization Bearer/Basic credential detected.",
        secret_group=1,
        skip_docs=True,
    ),
    PatternRule(
        rule_id="CLIENT_EXPOSED_SECRET_VAR",
        category="secret",
        severity="high",
        regex=re.compile(
            r"\b((?:NEXT_PUBLIC|VITE|REACT_APP|NUXT_PUBLIC)_[A-Z0-9_]*"
            r"(?:SECRET|PRIVATE_KEY|PASSWORD|SERVICE_ROLE|DB_PASS)[A-Z0-9_]*)\b"
        ),
        message="Sensitive variable uses a client-exposed frontend prefix (NEXT_PUBLIC_/VITE_/REACT_APP_).",
        skip_docs=True,
    ),
    # Quoted or unquoted KEY=VALUE secrets inside .env files (supports dotted CI4 keys like database.default.password)
    PatternRule(
        rule_id="ENV_FILE_SECRET",
        category="secret",
        severity="high",
        regex=re.compile(
            r"(?i)^\s*(?:export\s+)?[A-Z0-9_.]*(?:SECRET|TOKEN|API_KEY|PRIVATE_KEY|PASSWORD|PASSWD|APP_KEY|ENCRYPTION\.KEY)"
            r"[A-Z0-9_.]*\s*=\s*['\"]?([^'\"\r\n#]{6,}?)['\"]?(?:\s+#.*)?\s*$"
        ),
        message="Secret or password value found inside an environment file.",
        secret_group=1,
        generic=True,
        env_only=True,
    ),
    # Generic secret & password assignments (supports PHP arrays like ['password'] = '...' and 'password' => '...')
    PatternRule(
        rule_id="HARDCODED_SECRET_OR_TOKEN",
        category="secret",
        severity="high",
        regex=re.compile(
            r"(?i)\b(?:api[_-]?key|api[_-]?secret|access[_-]?token|auth[_-]?token|bearer[_-]?token|"
            r"secret[_-]?key|client[_-]?secret|private[_-]?key|jwt[_-]?secret|app[_-]?key|"
            r"encryption[_-]?key|signing[_-]?secret|webhook[_-]?secret)\b['\"]?\]?\s*(?:[:=]|=>)\s*"
            r"['\"]([^'\"\r\n]{8,})['\"]"
        ),
        message="Potential hardcoded API key, token, or secret assignment detected.",
        secret_group=1,
        generic=True,
        skip_docs=True,
    ),
    PatternRule(
        rule_id="HARDCODED_PASSWORD",
        category="secret",
        severity="high",
        regex=re.compile(
            r"(?i)\b(?:password|passwd|db_password|db_pass|admin_password|root_password|"
            r"smtp_password|mail_password|redis_password)\b['\"]?\]?\s*(?:[:=]|=>)\s*"
            r"['\"]([^'\"\r\n]{6,})['\"]"
        ),
        message="Potential hardcoded password assignment detected.",
        secret_group=1,
        generic=True,
        skip_docs=True,
    ),
    # Debug flags & unsafe error display
    PatternRule(
        rule_id="APP_DEBUG_ENABLED",
        category="debug_flag",
        severity="medium",
        regex=re.compile(r"(?i)\bAPP_DEBUG\s*[:=]\s*['\"]?(?:true|1|yes|on)['\"]?(?:\s|$|#|;|,)"),
        message="APP_DEBUG is explicitly enabled.",
        skip_docs=True,
    ),
    PatternRule(
        rule_id="DEBUG_FLAG_TRUE",
        category="debug_flag",
        severity="medium",
        regex=re.compile(
            r"(?:\bDEBUG\s*=\s*True\b|\bFLASK_DEBUG\s*[:=]\s*['\"]?(?:1|true|True)['\"]?"
            r"|\.run\([^)]*\bdebug\s*=\s*True\b)"
        ),
        message="Debug mode is explicitly enabled (DEBUG=True / FLASK_DEBUG).",
        skip_docs=True,
    ),
    PatternRule(
        rule_id="DEBUG_DEFAULT_TRUE",
        category="debug_flag",
        severity="medium",
        regex=re.compile(
            r"(?:\benv\(\s*['\"]APP_DEBUG['\"]\s*,\s*true\s*\)|"
            r"\bos\.(?:getenv|environ\.get)\(\s*['\"](?:DEBUG|FLASK_DEBUG)['\"]\s*,\s*['\"]?[Tt]rue['\"]?\s*\))"
        ),
        message="Debug flag defaults to true when environment variable is unset.",
        skip_docs=True,
    ),
    PatternRule(
        rule_id="CONFIG_DEBUG_TRUE",
        category="debug_flag",
        severity="medium",
        regex=re.compile(r"(?i)['\"]debug['\"]\s*(?:=>|:)\s*true\b"),
        message="Debug configuration flag is hardcoded to true.",
        skip_docs=True,
    ),
    PatternRule(
        rule_id="PHP_DISPLAY_ERRORS_ON",
        category="debug_flag",
        severity="medium",
        regex=re.compile(
            r"(?i)(?:ini_set\(\s*['\"]display_errors['\"]\s*,\s*['\"]?(?:1|on|true)['\"]?\s*\)|"
            r"^\s*display_errors\s*=\s*(?:On|1|true)\b)"
        ),
        message="PHP display_errors is enabled and may expose stack traces or paths.",
        skip_docs=True,
        extensions=(".php", ".ini"),
    ),
    PatternRule(
        rule_id="CODEIGNITER_DEV_ENV",
        category="debug_flag",
        severity="medium",
        regex=re.compile(
            r"(?i)(?:\bCI_ENVIRONMENT\s*=\s*['\"]?development['\"]?\b|"
            r"\bdefine\(\s*['\"]ENVIRONMENT['\"]\s*,\s*['\"]development['\"]\s*\))"
        ),
        message="CodeIgniter development environment is enabled and exposes verbose error/debug details.",
        skip_docs=True,
    ),
    PatternRule(
        rule_id="CODEIGNITER_DB_DEBUG_ON",
        category="debug_flag",
        severity="medium",
        regex=re.compile(r"(?i)['\"](?:db_debug|DBDebug)['\"]\s*=>\s*true\b"),
        message="CodeIgniter database debug mode (db_debug/DBDebug) is hardcoded to true and may leak SQL errors.",
        skip_docs=True,
        extensions=(".php",),
    ),
)

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}


def is_env_filename(name: str) -> bool:
    lower = name.lower()
    return lower == ".env" or lower.startswith(".env.")


def is_example_file(name: str) -> bool:
    lower = name.lower()
    if any(lower.endswith(suffix) for suffix in EXAMPLE_SUFFIXES):
        return True
    return any(suffix in EXAMPLE_SUFFIXES for suffix in Path(lower).suffixes)


def is_test_or_factory_path(rel_parts: tuple[str, ...], filename: str) -> bool:
    if is_env_filename(filename):
        return False
    dir_parts = tuple(part.lower() for part in rel_parts[:-1])
    if any(part in TEST_DIR_NAMES for part in dir_parts):
        return True
    for idx in range(len(dir_parts) - 1):
        if (dir_parts[idx], dir_parts[idx + 1]) in TEST_PATH_PAIRS:
            return True
    return bool(TEST_FILENAME_RE.search(filename))


def is_validation_rule_string(value: str) -> bool:
    if "|" not in value:
        return False
    parts = [part.strip() for part in value.split("|")]
    if len(parts) < 2 or any(not VALIDATION_SEGMENT_RE.match(p) for p in parts):
        return False
    rule_names = {p.split(":", 1)[0].lower() for p in parts}
    return bool(rule_names & VALIDATION_RULE_KEYWORDS)


def is_placeholder(value: str, *, generic: bool) -> bool:
    stripped = value.strip()
    lower = stripped.lower()

    if lower in PLACEHOLDER_EXACT:
        return True
    if any(token in lower for token in PLACEHOLDER_SUBSTRINGS):
        return True
    if (
        stripped.startswith(("${", "{{", "<", "$"))
        or stripped.endswith(("}", ">"))
        or "%(" in stripped
        or "%s" in stripped
    ):
        return True
    if len(set(stripped)) <= 2:
        return True

    if generic:
        if lower in FRAMEWORK_NON_SECRET_EXACT:
            return True
        if is_validation_rule_string(stripped):
            return True
        # Filter common non-secret UI copy, i18n keys, env-var references, and paths
        if " " in stripped:
            return True
        if stripped.startswith(("/", "./", "../")):
            return True
        if URL_WITHOUT_CREDS_RE.match(stripped):
            return True
        if DOTTED_KEY_RE.match(stripped):
            return True
        if UPPER_SNAKE_RE.match(stripped):
            return True
        if HEADER_OR_SLUG_RE.match(stripped):
            return True

    return False


def redact_value(raw: str) -> str:
    value = raw.strip()
    if len(value) <= 8:
        return "***"
    return f"{value[:4]}...{value[-2:]}"


def format_match_preview(match: re.Match[str], secret_group: int | None) -> str:
    snippet = match.group(0).strip()
    if secret_group is not None:
        secret = match.group(secret_group)
        if secret:
            snippet = snippet.replace(secret, redact_value(secret), 1)
    if len(snippet) > 120:
        snippet = snippet[:117] + "..."
    return snippet


def run_git(root: Path, args: list[str]) -> tuple[bool, bytes]:
    try:
        proc = subprocess.run(
            ["git", "-C", str(root), *args],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )
        return proc.returncode == 0, proc.stdout
    except OSError:
        return False, b""


def is_git_repo(root: Path) -> bool:
    ok, out = run_git(root, ["rev-parse", "--is-inside-work-tree"])
    return ok and out.strip() == b"true"


def get_git_files(root: Path, args: list[str]) -> list[Path]:
    ok, out = run_git(root, args)
    if not ok or not out:
        return []
    paths: list[Path] = []
    for raw in out.split(b"\x00"):
        if not raw:
            continue
        rel = raw.decode("utf-8", errors="surrogateescape")
        full = root / rel
        if full.is_file():
            paths.append(full)
    return paths


def walk_files(root: Path) -> Iterable[Path]:
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for fname in filenames:
            yield Path(dirpath) / fname


def should_skip_file(
    path: Path,
    root: Path,
    self_path: Path,
    include_examples: bool,
    include_tests: bool = False,
) -> tuple[bool, bool]:
    """Return (should_skip, skipped_as_test_or_factory)."""
    try:
        if path.resolve() == self_path:
            return True, False
    except OSError:
        pass

    try:
        rel_parts = path.relative_to(root).parts
    except ValueError:
        rel_parts = path.parts

    if any(part in SKIP_DIRS for part in rel_parts[:-1]):
        return True, False

    name = path.name
    if name in SKIP_FILENAMES:
        return True, False
    if not include_examples and is_example_file(name):
        return True, False
    if path.suffix.lower() in SKIP_EXTENSIONS:
        return True, False
    if name.endswith(".min.js") or name.endswith(".min.css"):
        return True, False
    if not include_tests and not is_env_filename(name) and is_test_or_factory_path(rel_parts, name):
        return True, True

    try:
        stat = path.stat()
    except OSError:
        return True, False

    if stat.st_size == 0 or stat.st_size > MAX_FILE_BYTES:
        return True, False

    return False, False


def is_binary_file(path: Path) -> bool:
    try:
        with path.open("rb") as fh:
            chunk = fh.read(4096)
        return b"\x00" in chunk
    except OSError:
        return True


def to_posix_rel(path: Path, root: Path) -> str:
    try:
        return path.relative_to(root).as_posix()
    except ValueError:
        return path.as_posix()


def scan_file(path: Path, root: Path) -> tuple[list[Finding], int]:
    findings: list[Finding] = []
    suppressed = 0
    rel_path = to_posix_rel(path, root)
    suffix = path.suffix.lower()
    is_doc = suffix in DOC_EXTENSIONS
    is_env = is_env_filename(path.name)

    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return findings, suppressed

    for lineno, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if not stripped:
            continue
        if IGNORE_MARKER in line:
            suppressed += 1
            continue

        is_comment = stripped.startswith(("#", "//", "/*", "*", "--"))
        matched_specific_secret = False
        matched_generic_secret = False
        matched_debug = False

        for rule in RULES:
            if rule.skip_docs and is_doc:
                continue
            if rule.env_only and not is_env:
                continue
            if rule.extensions and suffix not in rule.extensions:
                continue
            if rule.category == "debug_flag" and (is_comment or matched_debug):
                continue
            if rule.generic and (matched_specific_secret or matched_generic_secret):
                continue

            match = rule.regex.search(line)
            if not match:
                continue

            if rule.secret_group is not None:
                candidate = match.group(rule.secret_group)
                if is_placeholder(candidate, generic=rule.generic):
                    continue

            if rule.category == "secret":
                if rule.generic:
                    matched_generic_secret = True
                else:
                    matched_specific_secret = True
            elif rule.category == "debug_flag":
                matched_debug = True

            findings.append(
                Finding(
                    rule_id=rule.rule_id,
                    category=rule.category,
                    severity=rule.severity,
                    file=rel_path,
                    line=lineno,
                    match=format_match_preview(match, rule.secret_group),
                    message=rule.message,
                )
            )

    return findings, suppressed


def detect_external_scanners() -> dict[str, bool]:
    """Check whether optional external scanners are already installed on PATH."""
    return {tool: shutil.which(tool) is not None for tool in EXTERNAL_SCANNERS}


def scan_repository(
    root: Path,
    include_examples: bool = False,
    include_tests: bool = False,
) -> dict[str, object]:
    root = root.resolve()
    self_path = Path(__file__).resolve()
    git_detected = is_git_repo(root)
    findings: list[Finding] = []
    suppressed_total = 0

    if git_detected:
        tracked_files = get_git_files(root, ["ls-files", "-z"])
        untracked_unignored = get_git_files(
            root, ["ls-files", "-z", "--others", "--exclude-standard"]
        )
        for path in tracked_files:
            if is_env_filename(path.name) and (include_examples or not is_example_file(path.name)):
                findings.append(
                    Finding(
                        rule_id="TRACKED_ENV_FILE",
                        category="tracked_env",
                        severity="critical",
                        file=to_posix_rel(path, root),
                        line=1,
                        match=path.name,
                        message="Environment file is tracked by git and may expose secrets in history.",
                    )
                )
        for path in untracked_unignored:
            if is_env_filename(path.name) and (include_examples or not is_example_file(path.name)):
                findings.append(
                    Finding(
                        rule_id="UNIGNORED_ENV_FILE",
                        category="tracked_env",
                        severity="high",
                        file=to_posix_rel(path, root),
                        line=1,
                        match=path.name,
                        message="Environment file is not ignored by .gitignore and risks being committed.",
                    )
                )
        candidate_files = list(dict.fromkeys([*tracked_files, *untracked_unignored]))
    else:
        candidate_files = list(walk_files(root))

    scanned_count = 0
    skipped_test_count = 0
    for path in candidate_files:
        skip, is_test_skip = should_skip_file(
            path, root, self_path, include_examples, include_tests
        )
        if skip:
            if is_test_skip:
                skipped_test_count += 1
            continue
        if is_binary_file(path):
            continue
        scanned_count += 1
        file_findings, file_suppressed = scan_file(path, root)
        findings.extend(file_findings)
        suppressed_total += file_suppressed

    findings.sort(
        key=lambda f: (
            SEVERITY_ORDER.get(f.severity, 99),
            f.file,
            f.line,
            f.rule_id,
        )
    )

    by_severity = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    by_category = {"tracked_env": 0, "secret": 0, "debug_flag": 0}
    for finding in findings:
        if finding.severity in by_severity:
            by_severity[finding.severity] += 1
        if finding.category in by_category:
            by_category[finding.category] += 1

    return {
        "scanned_root": root.as_posix(),
        "is_git_repo": git_detected,
        "scanned_files": scanned_count,
        "skipped_test_files": skipped_test_count,
        "include_examples": include_examples,
        "include_tests": include_tests,
        "available_scanners": detect_external_scanners(),
        "summary": {
            "total": len(findings),
            "suppressed": suppressed_total,
            "by_severity": by_severity,
            "by_category": by_category,
        },
        "findings": [asdict(f) for f in findings],
    }


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "Scan a repository for tracked/unignored .env files, hardcoded secrets, "
            "and enabled debug flags, outputting structured JSON."
        )
    )
    parser.add_argument(
        "path",
        nargs="?",
        default=".",
        help="Target directory to scan (default: current directory).",
    )
    parser.add_argument(
        "--include-examples",
        action="store_true",
        help="Also scan .example/.sample/.template files.",
    )
    parser.add_argument(
        "--include-tests",
        action="store_true",
        help="Also scan test directories (tests/, __tests__/), database/factories/, and test files.",
    )
    parser.add_argument(
        "--compact",
        action="store_true",
        help="Emit compact single-line JSON instead of indented JSON.",
    )
    parser.add_argument(
        "--fail-on-findings",
        action="store_true",
        help="Exit with code 1 when one or more findings are detected.",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(sys.argv[1:] if argv is None else argv)
    target = Path(args.path)

    if not target.exists() or not target.is_dir():
        error_payload = {
            "error": f"Target path is not an accessible directory: {args.path}"
        }
        print(json.dumps(error_payload, indent=None if args.compact else 2))
        return 2

    report = scan_repository(
        target,
        include_examples=args.include_examples,
        include_tests=args.include_tests,
    )
    print(json.dumps(report, indent=None if args.compact else 2))

    if args.fail_on_findings and report["summary"]["total"] > 0:  # type: ignore[index]
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
