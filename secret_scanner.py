#!/usr/bin/env python3
"""SecretScanner — поиск случайно закоммиченных секретов в коде и git-истории.

Только стандартная библиотека Python 3.10+.
"""

from __future__ import annotations

import argparse
import json
import math
import re
import subprocess
import sys
from dataclasses import asdict, dataclass
from pathlib import Path

SKIP_DIRS = {".git", "__pycache__", "node_modules", ".venv", "venv", "dist", "build", ".idea"}
PLACEHOLDERS = ("example", "changeme", "your-", "your_", "xxx", "placeholder", "test123", "123456", "<", "todo", "dummy", "fake")
MAX_BYTES = 2 * 1024 * 1024


@dataclass(frozen=True)
class Rule:
    id: str
    name: str
    severity: str
    pattern: re.Pattern
    recommendation: str


RULES: list[Rule] = [
    Rule("aws-access-key", "AWS Access Key ID", "high",
         re.compile(r"\b(AKIA[0-9A-Z]{16})\b"),
         "Отзовите ключ в AWS IAM и перевыпустите; храните ключи в секретах CI/менеджере."),
    Rule("github-token", "GitHub Token", "high",
         re.compile(r"\b((?:ghp|gho|ghu|ghs|gxr)_[A-Za-z0-9]{30,255}|github_pat_[A-Za-z0-9_]{20,255})\b"),
         "Отзовите токен в настройках GitHub и используйте scoped tokens/секреты."),
    Rule("gitlab-token", "GitLab Personal Access Token", "high",
         re.compile(r"\b(glpat-[0-9A-Za-z_\-]{20,})\b"),
         "Отзовите токен GitLab и перевыпустите с минимальными правами."),
    Rule("slack-token", "Slack Token", "high",
         re.compile(r"\b(xox[baprs]-[0-9A-Za-z\-]{10,})\b"),
         "Отзовите токен Slack и перевыпустите приложение."),
    Rule("google-api-key", "Google API Key", "high",
         re.compile(r"\b(AIza[0-9A-Za-z_\-]{35})\b"),
         "Ограничьте/пересоздайте ключ в Google Cloud Console."),
    Rule("stripe-key", "Stripe Secret Key", "high",
         re.compile(r"\b((?:sk|rk)_(?:live|test)_[0-9A-Za-z]{16,})\b"),
         "Отзовите ключ в Stripe Dashboard (раздел Developers → API keys)."),
    Rule("sendgrid-key", "SendGrid API Key", "high",
         re.compile(r"\b(SG\.[0-9A-Za-z_\-]{20,}\.[0-9A-Za-z_\-]{20,})\b"),
         "Отзовите ключ SendGrid и ограничьте его права (Mail Send)."),
    Rule("telegram-bot-token", "Telegram Bot Token", "high",
         re.compile(r"\b(\d{8,10}:[A-Za-z0-9_\-]{35})\b"),
         "Перевыпустите токен бота через @BotFather (/revoke)."),
    Rule("private-key", "Private Key Block", "high",
         re.compile(r"(-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----)"),
         "Никогда не коммитьте приватные ключи: перевыпустите и удалите из истории."),
    Rule("jwt", "JWT (possible)", "medium",
         re.compile(r"\b(eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{8,})\b"),
         "Проверьте, не является ли JWT долгоживущим секретом; используйте короткие TTL."),
    Rule("url-password", "Пароль в URL", "medium",
         re.compile(r"[a-zA-Z][a-zA-Z0-9+.-]*://[^/\s:'\"]+:(?P<secret>[^/\s'\"]+)@"),
         "Не передавайте пароли в URL: используйте заголовки/секреты и ротируйте пароль."),
]
GENERIC_RE = re.compile(
    r"(?i)\b(api[_-]?key|apikey|secret[_-]?key|client[_-]?secret|access[_-]?token|"
    r"auth[_-]?token|password|passwd|pwd|token)\b\s*[:=]\s*['\"](?P<secret>[^'\"]{8,})['\"]")
GENERIC_RE_BARE = re.compile(
    r"(?i)\b(api[_-]?key|secret|password|token)\b\s*[:=]\s*(?P<secret>[^\s'\",;]{8,})")


@dataclass
class Finding:
    rule_id: str
    name: str
    severity: str
    path: str
    line: int
    match_redacted: str
    recommendation: str


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = {c: s.count(c) for c in set(s)}
    return -sum((n / len(s)) * math.log2(n / len(s)) for n in counts.values())


def redact(secret: str) -> str:
    if len(secret) <= 8:
        return "****"
    return f"{secret[:4]}…{secret[-2:]} (len={len(secret)})"


def _is_placeholder(secret: str) -> bool:
    low = secret.lower()
    return any(p in low for p in PLACEHOLDERS)


def scan_line(line: str, path: str, line_no: int, allowlist: list[str]) -> list[Finding]:
    if "pragma: allowlist secret" in line:
        return []
    if any(p and p in line for p in allowlist):
        return []
    findings: list[Finding] = []
    seen: set[str] = set()
    for rule in RULES:
        for m in rule.pattern.finditer(line):
            secret = m.group("secret") if "secret" in rule.pattern.groupindex else m.group(1)
            if _is_placeholder(secret):
                continue
            key = (rule.id, secret)
            if key in seen:
                continue
            seen.add(key)
            findings.append(Finding(rule.id, rule.name, rule.severity, path, line_no,
                                    redact(secret), rule.recommendation))
    matched_spans = [m.span() for r in RULES for m in r.pattern.finditer(line)]
    for pattern in (GENERIC_RE, GENERIC_RE_BARE):
        for m in pattern.finditer(line):
            if any(m.start() <= s < m.end() for s, _ in matched_spans):
                continue
            secret = m.group("secret")
            if _is_placeholder(secret):
                continue
            # голые токены без кавычек — только при высокой энтропии, чтобы не шуметь
            if pattern is GENERIC_RE_BARE and shannon_entropy(secret) < 3.8:
                continue
            key = ("generic-assignment", secret)
            if key in seen:
                continue
            seen.add(key)
            sev = "high" if shannon_entropy(secret) >= 4.2 else "medium"
            findings.append(Finding("generic-assignment", "Секрет в присваивании (generic)", sev,
                                    path, line_no, redact(secret),
                                    "Вынесите секрет в переменные окружения/менеджер секретов и ротируйте его."))
    return findings


def scan_text(text: str, path: str, allowlist: list[str]) -> list[Finding]:
    out: list[Finding] = []
    for i, line in enumerate(text.splitlines(), 1):
        out.extend(scan_line(line, path, i, allowlist))
    return out


def scan_path(root: Path, allowlist: list[str]) -> list[Finding]:
    findings: list[Finding] = []
    if root.is_file():
        files = [root]
    else:
        files = sorted(p for p in root.rglob("*") if p.is_file()
                       and not any(part in SKIP_DIRS for part in p.parts))
    for f in files:
        try:
            data = f.read_bytes()
        except OSError:
            continue
        if len(data) > MAX_BYTES or b"\x00" in data[:8192]:
            continue
        rel = str(f.relative_to(root)) if root.is_dir() else f.name
        findings.extend(scan_text(data.decode("utf-8", errors="ignore"), rel, allowlist))
    return findings


def scan_git_history(repo: Path, allowlist: list[str]) -> list[Finding]:
    proc = subprocess.run(
        ["git", "-C", str(repo), "log", "--all", "-p", "-U0", "--no-color",
         "--pretty=format:@@@COMMIT %H"],
        capture_output=True, text=True, timeout=120)
    if proc.returncode != 0:
        raise RuntimeError(f"git log failed: {proc.stderr.strip()[:300]}")
    findings: list[Finding] = []
    current_file, line_no = "?", 0
    for raw in proc.stdout.splitlines():
        if raw.startswith("+++ b/"):
            current_file = raw[6:]
        elif raw.startswith("@@ "):
            m = re.search(r"\+(\d+)", raw)
            line_no = int(m.group(1)) if m else 0
        elif raw.startswith("+") and not raw.startswith("+++"):
            findings.extend(scan_line(raw[1:], current_file, line_no, allowlist))
            line_no += 1
        elif raw.startswith("@@@COMMIT"):
            current_file, line_no = "?", 0
        elif line_no and not raw.startswith("-"):
            # контекст в -U0 почти отсутствует; счётчик ведём для добавленных строк
            pass
    return findings


def load_allowlist(path: str | None) -> list[str]:
    if not path:
        return []
    return [ln.strip() for ln in Path(path).read_text(encoding="utf-8").splitlines()
            if ln.strip() and not ln.strip().startswith("#")]


def print_result(findings: list[Finding]) -> None:
    if not findings:
        print("Секретов не найдено.")
    for f in findings:
        print(f"[{f.severity.upper():6}] {f.path}:{f.line}  {f.name}  →  {f.match_redacted}")
        print(f"         {f.recommendation}")
    hi = sum(1 for f in findings if f.severity == "high")
    print(f"\nИтого: {len(findings)} (high: {hi}, medium: {len(findings) - hi})")


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description="SecretScanner — поиск секретов в коде и git-истории. ")
    p.add_argument("path", nargs="?", default=".", help="Файл, каталог или git-репозиторий (по умолчанию .)")
    p.add_argument("--git-history", action="store_true", help="Сканировать историю коммитов (git log -p)")
    p.add_argument("--allowlist", help="Файл со строками-исключениями (подстроки), по одной на строку")
    p.add_argument("--json", dest="json_path", help="Сохранить JSON-отчёт")
    p.add_argument("--soft", action="store_true", help="Всегда exit 0 (не для CI)")
    args = p.parse_args(argv)
    root = Path(args.path)
    if not root.exists():
        print(f"Ошибка: путь не найден: {root}", file=sys.stderr)
        return 2
    try:
        allow = load_allowlist(args.allowlist)
        findings = scan_git_history(root, allow) if args.git_history else scan_path(root, allow)
    except (OSError, RuntimeError, subprocess.SubprocessError) as exc:
        print(f"Ошибка: {exc}", file=sys.stderr)
        return 2
    findings.sort(key=lambda f: (f.path, f.line))
    print_result(findings)
    if args.json_path:
        payload = {"target": str(root), "total": len(findings),
                   "findings": [asdict(f) for f in findings]}
        Path(args.json_path).write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    return 0 if args.soft or not findings else 1


if __name__ == "__main__":
    raise SystemExit(main())
