#!/usr/bin/env python3
"""Structural red-flag scanner for untrusted repos.

Looks for things that run code on install/open, hide code, or pull
code from unexpected places. Usage: redflags.py <repo-dir>
"""
import ipaddress
import json
import os
import re
import sys

SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv"}
SOURCE_EXT = {".js", ".mjs", ".cjs", ".ts", ".jsx", ".tsx", ".py", ".sh", ".bash",
              ".ps1", ".rb", ".php", ".go", ".rs", ".java", ".cs", ".lua", ".pl",
              ".json", ".toml", ".yml", ".yaml", ".cfg", ".bat", ".cmd", ".vbs"}
RISKY_EXT = {".exe", ".dll", ".scr", ".msi", ".bat", ".cmd", ".ps1", ".vbs", ".jar",
             ".pyc", ".node", ".so", ".dylib", ".lnk", ".hta", ".apk"}
MAGIC = {b"\x7fELF": "ELF", b"MZ": "PE/Windows", b"\xcf\xfa\xed\xfe": "Mach-O",
         b"\xca\xfe\xba\xbe": "Mach-O/Java class"}
INSTALL_HOOKS = ("preinstall", "install", "postinstall", "prepare", "prepublish")
BIDI = re.compile("[‪-‮⁦-⁩​-‏⁠﻿]")
HIDDEN = re.compile(r"\S[ \t]{150,}\S")
IP_URL = re.compile(r"(?:https?|wss?|tcp)://(\d{1,3}(?:\.\d{1,3}){3})")
BLOB = re.compile(r"[A-Za-z0-9+/=]{600,}|(?:\\x[0-9a-fA-F]{2}){150,}|[0-9a-fA-F]{800,}")

findings = []


def add(sev, path, line, msg, snippet=""):
    findings.append((sev, path, line, msg, snippet.strip()[:160]))


def read_text(path, limit=5_000_000):
    try:
        if os.path.getsize(path) > limit:
            return None
        with open(path, "rb") as f:
            data = f.read()
        if b"\0" in data[:8192]:
            return None
        return data.decode("utf-8", "replace")
    except OSError:
        return None


def check_package_json(path, rel):
    try:
        pkg = json.loads(read_text(path) or "{}")
    except ValueError:
        return
    if not isinstance(pkg, dict):
        return
    for hook in INSTALL_HOOKS:
        cmd = (pkg.get("scripts") or {}).get(hook)
        if cmd:
            add("HIGH", rel, 0, f"npm '{hook}' script runs automatically on install", cmd)
    for section in ("dependencies", "devDependencies", "optionalDependencies"):
        for name, spec in (pkg.get(section) or {}).items():
            if isinstance(spec, str) and re.match(r"(git\+|git:|https?:|github:|file:|[\w-]+/[\w.-]+$)", spec):
                add("MEDIUM", rel, 0, f"dependency '{name}' not from npm registry", spec)


def check_lockfile(path, rel):
    text = read_text(path) or ""
    for i, line in enumerate(text.splitlines(), 1):
        m = re.search(r'"resolved":\s*"([^"]+)"', line)
        if m and not m.group(1).startswith("https://registry.npmjs.org/"):
            add("MEDIUM", rel, i, "package resolved from non-npm registry URL", m.group(1))


def check_requirements(path, rel):
    for i, line in enumerate((read_text(path) or "").splitlines(), 1):
        if re.search(r"(git\+|https?://|--index-url|--extra-index-url|--trusted-host)", line):
            add("MEDIUM", rel, i, "Python dependency from non-PyPI source", line)


def check_setup_py(text, rel):
    if re.search(r"(urllib|requests|socket|subprocess|os\.system|exec\(|eval\(|base64)", text):
        add("HIGH", rel, 0, "setup.py does network/exec/decoding at install time")
    if re.search(r"cmdclass\s*=", text):
        add("MEDIUM", rel, 0, "setup.py overrides install commands (cmdclass)")


def check_vscode(path, rel):
    text = read_text(path) or ""
    if re.search(r'"runOn"\s*:\s*"folderOpen"', text):
        add("HIGH", rel, 0, "VS Code task runs automatically when folder is opened")
    if rel.endswith("settings.json") and re.search(r'"(terminal\.integrated\.\w+|python\.\w*Path|.*\.executablePath)"', text):
        add("MEDIUM", rel, 0, "VS Code settings point to executables/shell overrides")


def scan_source(text, rel, ext):
    lines = text.splitlines()
    for i, line in enumerate(lines, 1):
        if HIDDEN.search(line):
            add("HIGH", rel, i, "code hidden after long whitespace run (off-screen)",
                line.strip()[-160:])
        if BIDI.search(line):
            add("HIGH", rel, i, "invisible / bidi unicode control characters (trojan source)")
        for ip in IP_URL.findall(line):
            try:
                if ipaddress.ip_address(ip).is_global:
                    add("MEDIUM", rel, i, f"URL to raw public IP {ip} (possible C2/payload host)", line)
            except ValueError:
                pass
        if BLOB.search(line):
            add("MEDIUM", rel, i, "large encoded blob (base64/hex)", line[:80] + "…")
        if len(line) > 2000 and not rel.endswith((".min.js", ".map", ".lock", "lock.json")) and ext != ".json":
            add("MEDIUM", rel, i, f"very long line ({len(line)} chars) — possible obfuscation/minified payload")


def main(root):
    root = os.path.abspath(root)
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for fn in filenames:
            path = os.path.join(dirpath, fn)
            rel = os.path.relpath(path, root)
            ext = os.path.splitext(fn)[1].lower()
            if os.path.islink(path):
                target = os.readlink(path)
                if os.path.isabs(target) or ".." in target.split("/"):
                    add("MEDIUM", rel, 0, "symlink points outside repo", target)
                continue
            try:
                with open(path, "rb") as f:
                    head = f.read(4)
            except OSError:
                continue
            for magic, kind in MAGIC.items():
                if head.startswith(magic):
                    add("HIGH", rel, 0, f"committed {kind} binary")
                    break
            else:
                if ext in RISKY_EXT:
                    add("MEDIUM", rel, 0, f"risky file type {ext}")

            if fn == "package.json":
                check_package_json(path, rel)
            elif fn in ("package-lock.json", "npm-shrinkwrap.json"):
                check_lockfile(path, rel)
            elif fn.startswith("requirements") and fn.endswith(".txt"):
                check_requirements(path, rel)
            elif rel.startswith(".vscode/") or "/.vscode/" in rel:
                check_vscode(path, rel)
            elif fn in (".envrc", ".npmrc", ".pypirc") or rel.startswith(".devcontainer/"):
                add("MEDIUM", rel, 0, "config file that can run code or redirect installs")

            if ext in SOURCE_EXT or fn in ("setup.py", "Makefile", "Dockerfile"):
                text = read_text(path)
                if text is None:
                    continue
                if fn == "setup.py":
                    check_setup_py(text, rel)
                scan_source(text, rel, ext)

    order = {"HIGH": 0, "MEDIUM": 1}
    findings.sort(key=lambda f: (order[f[0]], f[1], f[2]))
    for sev, rel, line, msg, snip in findings:
        loc = f"{rel}:{line}" if line else rel
        print(f"[{sev:<6}] {loc}: {msg}")
        if snip:
            print(f"           > {snip}")
    high = sum(1 for f in findings if f[0] == "HIGH")
    print(f"\nredflags: {high} HIGH, {len(findings) - high} MEDIUM")
    return 1 if high else 0


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: redflags.py <repo-dir>")
    sys.exit(main(sys.argv[1]))
