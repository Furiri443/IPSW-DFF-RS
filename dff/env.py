"""Locate the Cyanide-terminus analysis tools this package builds on.

The firmware decoders (IM4P, LZFSE, Mach-O, SPTM model, ADT) live in
`Cyanide-terminus/tools/{sptm,adt}` and are maintained there; this repo is the
CI-side driver that runs them on Apple firmware and publishes what comes out.
Vendoring them here would mean two copies that drift, so they are imported from
a checkout instead:

    CYANIDE_TOOLS=/path/to/Cyanide-terminus/tools  dff dt map ...
    # or, by default, a sibling checkout: ../Cyanide-terminus/tools
"""

import os
import pathlib
import sys

REPO = pathlib.Path(__file__).resolve().parent.parent

CANDIDATES = (
    REPO.parent / "Cyanide-terminus" / "tools",
    REPO.parent.parent / "Cyanide-terminus" / "tools",
)


class ToolsNotFound(RuntimeError):
    pass


def tools_dir(explicit=None):
    """Absolute path to a Cyanide-terminus `tools` directory."""
    for candidate in (explicit, os.environ.get("CYANIDE_TOOLS")):
        if candidate:
            path = pathlib.Path(candidate)
            if (path / "sptm" / "analyze.py").is_file():
                return path
            raise ToolsNotFound(f"{path} has no sptm/analyze.py")
    for path in CANDIDATES:
        if (path / "sptm" / "analyze.py").is_file():
            return path
    raise ToolsNotFound(
        "no Cyanide-terminus checkout found; clone it next to this repo or set "
        "CYANIDE_TOOLS to its tools/ directory")


def add_tools(explicit=None):
    """Put the tool directories on sys.path and return `tools/`."""
    path = tools_dir(explicit)
    for sub in ("sptm", "adt"):
        entry = str(path / sub)
        if entry not in sys.path:
            sys.path.insert(0, entry)
    return path
