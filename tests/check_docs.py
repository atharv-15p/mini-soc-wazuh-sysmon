"""Check local links against Git's case-sensitive index, including on Windows."""
import ast
import posixpath
import re
import subprocess
from pathlib import Path

root = Path(__file__).resolve().parents[1]
ast.parse((root / "scripts/Screenshots.py").read_text(encoding="utf-8"))
ast.parse((root / "config/network/sensor.py").read_text(encoding="utf-8"))
files = set(subprocess.check_output(["git", "ls-files"], cwd=root, text=True).splitlines())
errors = []
for name in sorted(files):
    if not name.endswith(".md"):
        continue
    text = (root / name).read_text(encoding="utf-8")
    for link in re.findall(r"\]\(([^)]+)\)", text):
        if "://" in link:
            continue
        path, _, anchor = link.partition("#")
        target = posixpath.normpath(posixpath.join(posixpath.dirname(name), path)) if path else name
        if target not in files:
            errors.append(f"{name} -> {link}")
        elif anchor:
            content = (root / target).read_text(encoding="utf-8")
            headings = re.findall(r"^#+ (.+)$", content, re.M)
            if anchor not in {re.sub(r"[^\w -]", "", h.lower()).replace(" ", "-") for h in headings}:
                errors.append(f"{name} -> {link}")
if errors:
    raise SystemExit("\n".join(errors))
print("Local Markdown links and Python syntax passed.")
