"""Tests for the browser demo, the page where readers switch PyOS on.

The demo's buttons type real commands.  These tests run the same commands, so
a change to the shell can't quietly break the page.
"""

import importlib
import json
import re
import runpy
import sys
import types
import zipfile
from pathlib import Path

import pytest

from py_os.bootloader import Bootloader
from py_os.shell import Shell

ROOT = Path(__file__).resolve().parent.parent
PAGE = (ROOT / "docs" / "try" / "index.html").read_text(encoding="utf-8")
HOOK = runpy.run_path(str(ROOT / "scripts" / "docs_demo.py"))
STEP_COUNT = 6


def _steps() -> list[list[str]]:
    """Return the commands each of the page's buttons types."""
    return [json.loads(found) for found in re.findall(r"c:(\[.*?\]),\n", PAGE)]


@pytest.fixture
def site(tmp_path: Path) -> Path:
    """Return a site folder after the build hook has run on it."""
    HOOK["on_post_build"]({"site_dir": str(tmp_path)})
    return tmp_path


class TestPackedSource:
    """Check the zip file the page downloads."""

    def test_leaves_out_the_front_ends(self, site: Path) -> None:
        """Pack the kernel, but not the parts that need Flask or Textual."""
        names = zipfile.ZipFile(site / "try" / "pyos.zip").namelist()
        assert "py_os/kernel.py" in names
        assert not [name for name in names if "/web/" in name or "/tui/" in name]

    def test_boots_from_the_zip(self, site: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        """Boot and complete a word using only the zip and the page's stand-in readline."""
        for name in [n for n in sys.modules if n == "py_os" or n.startswith("py_os.")]:
            monkeypatch.delitem(sys.modules, name)
        monkeypatch.setattr(sys, "path", [str(site / "try" / "pyos.zip"), *sys.path])
        monkeypatch.setitem(sys.modules, "readline", types.ModuleType("readline"))
        shell_module = importlib.import_module("py_os.shell")
        assert "pyos.zip" in str(shell_module.__file__)
        kernel = importlib.import_module("py_os.bootloader").Bootloader().boot()
        shell = shell_module.Shell(kernel=kernel)
        assert importlib.import_module("py_os.repl").build_prompt(kernel) == "root@pyos $ "
        assert "Hello from PyOS!" in shell.execute("run hello")
        completer = importlib.import_module("py_os.completer").Completer(shell)
        assert completer.completions("jour", "jour") == ["journal"]


class TestTour:
    """Run the page's six steps in order on one PyOS."""

    def test_every_step_does_what_the_page_says(self) -> None:
        """Deny Sam, lose the diary in the crash, then get it back."""
        shell = Shell(kernel=Bootloader().boot())
        steps = _steps()
        assert len(steps) == STEP_COUNT
        ran = [[shell.execute(c.replace("{uid}", "1")) for c in step] for step in steps]
        program, secret, thief, crash, recover, spy = ran
        assert "terminated  hello" in program[-1]
        assert "oak tree" in secret[-1]
        assert "permission denied" in thief[-1].lower()
        assert "diary" not in crash[-1]
        assert "Dear diary" in recover[-1]
        assert "SYS_READ_FILE" in spy[1]
        failed = [out for step in ran for out in step if out.startswith(("Error:", "Unknown"))]
        assert failed == [thief[-1]]
