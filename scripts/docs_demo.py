"""Pack PyOS for the browser demo, like boxing up a toy so it can be posted.

The page at ``docs/try/index.html`` runs PyOS inside the reader's browser.  It
downloads one zip file holding the ``py_os`` package.  MkDocs calls
``on_post_build`` after every build, so the demo always runs today's source.
"""

import zipfile
from pathlib import Path

SOURCE = Path(__file__).resolve().parent.parent / "src" / "py_os"
ARCHIVE = Path("try") / "pyos.zip"
# These front-ends need Flask and Textual, which the demo doesn't load.
SKIPPED = frozenset({"web", "tui", "__pycache__"})


def pack(target: Path) -> None:
    """Write the ``py_os`` package to a zip file at *target*."""
    target.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(target, "w", zipfile.ZIP_DEFLATED) as archive:
        for path in sorted(SOURCE.rglob("*.py")):
            inside = path.relative_to(SOURCE)
            if SKIPPED.isdisjoint(inside.parts):
                archive.write(path, Path("py_os") / inside)


def on_post_build(config: dict[str, str]) -> None:
    """Add the packed source to the site that MkDocs has just built."""
    pack(Path(config["site_dir"]) / ARCHIVE)
