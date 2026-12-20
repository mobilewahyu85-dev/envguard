#!/usr/bin/env python3
"""EnvGuard - Lightweight CLI auditor for .env safety and leaked secrets."""

import argparse
import os
import re
import sys
from pathlib import Path

IGNORE_DIRS = {".git", "__pycache__", "node_modules", ".venv", "venv", "dist", "build"}
SCAN_EXTENSIONS = {
    ".py", ".js", ".ts", ".jsx", ".tsx", ".json", ".yaml", ".yml",
    ".sh", ".zsh", ".env", ".txt", ".md", ".toml", ".ini", ".cfg",
}

SECRET_PATTERNS = {
    "Telegram Bot Token": re.compile(r"\b\d{8,11}:[A-Za-z0-9_-]{30,40}\b"),
    "OpenRouter API Key": re.compile(r"\bsk-or-v1-[A-Za-z0-9]{20,}\b"),
    "OpenAI / Generic sk- Key": re.compile(r"\bsk-[A-Za-z0-9]{20,}\b"),
    "GitHub Token": re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}\b"),
    "Google API Key": re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b"),
    "AWS Access Key": re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    "Private Key Header": re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
}

GENERIC_ASSIGN = re.compile(
    r"""(?i)\b(api[_-]?key|secret|token|password|passwd|bot[_-]?token)\b\s*[:=]\s*["']([^"'\s]{8,})["']"""
)


def mask_secret(value: str) -> str:
    if len(value) <= 8:
        return "*" * len(value)
    return f"{value[:4]}...{value[-4:]}"


def parse_env_keys(path: Path) -> set[str]:
    keys = set()
    if not path.is_file():
        return keys
    for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key = line.split("=", 1)[0].strip()
        if key:
            keys.add(key)
    return keys


def check_gitignore(target: Path) -> list[str]:
    issues = []
    gi = target / ".gitignore"
    if not gi.is_file():
        issues.append("[WARN] File .gitignore tidak ditemukan.")
        return issues
    content = gi.read_text(encoding="utf-8", errors="ignore").splitlines()
    entries = {line.strip() for line in content if line.strip() and not line.startswith("#")}
    if ".env" not in entries and "*.env" not in entries:
        issues.append("[HIGH] .env belum tercantum di .gitignore!")
    return issues


def check_env_sync(target: Path) -> list[str]:
    issues = []
    env_file = target / ".env"
    example_file = target / ".env.example"
    if not env_file.is_file() or not example_file.is_file():
        return issues

    env_keys = parse_env_keys(env_file)
    example_keys = parse_env_keys(example_file)

    missing_in_example = sorted(env_keys - example_keys)
    missing_in_env = sorted(example_keys - env_keys)

    if missing_in_example:
        issues.append(f"[INFO] Key ada di .env tapi belum ada di .env.example: {', '.join(missing_in_example)}")
    if missing_in_env:
        issues.append(f"[WARN] Key ada di .env.example tapi kosong/hilang di .env: {', '.join(missing_in_env)}")
    return issues


def scan_files(target: Path, include_env: bool = False) -> list[str]:
    findings = []
    for root, dirs, files in os.walk(target):
        dirs[:] = [d for d in dirs if d not in IGNORE_DIRS]
        for name in files:
            if name == ".env" and not include_env:
                continue
            path = Path(root) / name
            if path.suffix.lower() not in SCAN_EXTENSIONS and name not in {".env", ".env.example"}:
                continue
            rel = path.relative_to(target)
            try:
                lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
            except OSError:
                continue

            for lineno, line in enumerate(lines, start=1):
                matched = False
                for label, pattern in SECRET_PATTERNS.items():
                    for match in pattern.finditer(line):
                        findings.append(
                            f"[CRITICAL] {rel}:{lineno} -> {label} ({mask_secret(match.group(0))})"
                        )
                        matched = True
                if not matched:
                    for match in GENERIC_ASSIGN.finditer(line):
                        val = match.group(2)
                        if any(p in val.lower() for p in ("your_", "example", "changeme", "placeholder", "xxxx")):
                            continue
                        findings.append(
                            f"[MEDIUM] {rel}:{lineno} -> Hardcoded {match.group(1)} ({mask_secret(val)})"
                        )
    return findings


def main() -> int:
    parser = argparse.ArgumentParser(description="EnvGuard: audit .env & deteksi kebocoran secret.")
    parser.add_argument("path", nargs="?", default=".", help="Folder proyek yang mau di-scan")
    parser.add_argument("--include-env", action="store_true", help="Ikut scan isi file .env")
    args = parser.parse_args()

    target = Path(args.path).expanduser().resolve()
    if not target.is_dir():
        print(f"[ERROR] Folder tidak ditemukan: {target}")
        return 1

    print(f"\n=== EnvGuard Scan: {target} ===\n")
    gi_issues = check_gitignore(target)
    sync_issues = check_env_sync(target)
    secret_findings = scan_files(target, include_env=args.include_env)

    all_issues = gi_issues + sync_issues + secret_findings
    if not all_issues:
        print("[OK] Aman! Tidak ditemukan kebocoran secret maupun masalah .gitignore.")
        return 0

    for item in all_issues:
        print(item)

    print(f"\nRingkasan: {len(secret_findings)} temuan secret, {len(gi_issues)} masalah .gitignore, {len(sync_issues)} catatan sinkronisasi.")
    return 1 if any(i.startswith("[CRITICAL]") or i.startswith("[HIGH]") for i in all_issues) else 0


if __name__ == "__main__":
    sys.exit(main())
