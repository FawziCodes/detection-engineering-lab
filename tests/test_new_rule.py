"""The command the README gives for a new rule has to work as written."""

import re
import shlex
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def test_readme_command_creates_a_rule(tmp_path):
    for folder in ("scripts", "data"):
        shutil.copytree(ROOT / folder, tmp_path / folder)
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    command = shlex.split(re.search(r"^python (scripts/new_rule\.py .*)$", readme, re.M).group(1))
    result = subprocess.run([sys.executable, *command], cwd=tmp_path, capture_output=True, text=True)
    assert result.returncode == 0, result.stderr
    made = [p for p in tmp_path.rglob("*") if p.is_file() and command[2] in p.as_posix()]
    assert len(made) == 6
