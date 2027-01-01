"""Decompile the monitor where an engine can actually open it.

The A14 monitor is an arm64 Mach-O and this workspace's host is Windows, where
none of the available engines will open it (see `.github/workflows/rea.yml` for
what each host was checked to support). Linux runners have a working Ghidra
native decompiler, so this module runs there.

Two things it deliberately does not ask the analyser for.

**Where a string is referenced.** The first version asked REA for xrefs and got
the string's own address back on every needle, because on a stripped monitor the
reference is an `adrp`/`add` pair that was never turned into a reference: the
import has no symbols and no relocation for it. Resolving the pair here is
deterministic, takes one pass over `__text`, and is the same arithmetic
`tools/sptm/analyze.py xref` already uses on these builds.

**Which function that reference is in.** The import carries no `LC_SYMTAB` and
no `LC_FUNCTION_STARTS`, so a procedure inventory is only as good as the
analysis behind it. Every non-leaf body opens with `pacibsp`, which is enough to
attribute a site to a function, and it is the function address that gets
decompiled.

REA's JSON shape is not part of its promise, so nothing here assumes a schema:
addresses come from any hex-shaped string, and a command that fails is recorded
in the report instead of aborting the run.
"""

from __future__ import annotations

import argparse
import bisect
import json
import os
import re
import shlex
import subprocess
import sys

from . import env

env.add_tools()

import analyze  # noqa: E402  (tools/sptm/analyze.py)
import capstone  # noqa: E402

DEFAULT_COMMAND = "npx -y rea-agents@6.7.0"

# The strings the monitor uses to name its own lock machinery. Each one is a
# question: who reads it, and what do they do with the answer. `analysis.py`
# found these; `docs/SPTM-BYPASS.md` §2 is the answer they gave.
DEFAULT_NEEDLES = (
    "ctrr_map_lock_group",
    "ctrr_dt_get_lock_group",
    "amcc-ctrr-a",
    "aperture-count",
    "kernel-ctrr-to-be-enabled",
    "lock-regs",
)

HEX = re.compile(r"^0x[0-9a-fA-F]{4,16}$")


def command():
    return shlex.split(os.environ.get("REA_COMMAND", DEFAULT_COMMAND))


def rea(*args):
    """Run one REA command. Returns parsed JSON, or {'error': {...}}."""
    argv = command() + list(args)
    print(f"+ {' '.join(argv)}", file=sys.stderr)
    done = subprocess.run(argv, capture_output=True, text=True,
                          encoding="utf-8", errors="replace")
    if not done.stdout.strip():
        return {"error": {"message": (done.stderr.strip() or "no output")[-1500:],
                          "exit": done.returncode}}
    try:
        return json.loads(done.stdout)
    except json.JSONDecodeError:
        return {"error": {"message": "output was not JSON",
                          "raw": done.stdout[:1500]}}


def error_of(result):
    if isinstance(result, dict):
        problem = result.get("error")
        if isinstance(problem, dict):
            return problem.get("message") or json.dumps(problem)[:400]
        if isinstance(problem, str):
            return problem
    return None


def hexes(node):
    """Every hex-shaped string in a decoded result, in first-seen order."""
    found = []

    def visit(value):
        if isinstance(value, dict):
            for child in value.values():
                visit(child)
        elif isinstance(value, list):
            for child in value:
                visit(child)
        elif isinstance(value, str) and HEX.match(value.strip()):
            found.append(int(value.strip(), 16))

    visit(node)
    return list(dict.fromkeys(found))


def decompiled_text(body):
    """The longest string in the result: that is the source listing."""
    best = ""

    def visit(value):
        nonlocal best
        if isinstance(value, dict):
            for child in value.values():
                visit(child)
        elif isinstance(value, list):
            for child in value:
                visit(child)
        elif isinstance(value, str) and len(value) > len(best):
            best = value

    visit(body)
    return best


class Monitor:
    """`__text` decoded once, with the prologue table that owns each address."""

    def __init__(self, macho):
        self.macho = macho
        self.text = macho.text
        self.starts = []
        self.sites = {}      # string va -> [code va]
        self._scan()

    def _scan(self):
        section = self.text
        blob = self.macho.read(section.addr, section.size)
        md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN)
        # Without skipdata the decoder stops at the first word it will not
        # decode - 2048 instructions in, on 24A446 - and everything after is
        # invisible, including every address this module exists to find.
        md.skipdata = True
        md.detail = False
        pages = {}
        pending = []         # (va, registered base, offset) awaiting the address
        for insn in md.disasm(blob, section.addr):
            if insn.mnemonic == "pacibsp":
                self.starts.append(insn.address)
                pages.clear()
                continue
            if insn.mnemonic == "adrp":
                try:
                    register, page = insn.op_str.split(",")
                    pages[register.strip()] = int(page.split("#")[1], 0)
                except (ValueError, IndexError):
                    pass
                continue
            if not insn.op_str:
                continue
            try:
                if insn.mnemonic == "add":
                    head, tail = insn.op_str.split(",", 1)
                    destination, rest = head.strip(), tail.split(",")
                    base = rest[0].strip()
                    offset = int(rest[1].strip().lstrip("#"), 0)
                elif insn.mnemonic in ("ldr", "ldrb", "ldrh", "str", "strb"):
                    _before, after = insn.op_str.split("[", 1)
                    operands = after.rstrip("]").split(",")
                    base = operands[0].strip()
                    offset = (int(operands[1].strip().lstrip("#"), 0)
                              if len(operands) > 1 else 0)
                    destination = insn.op_str.split(",")[0].strip()
                else:
                    continue
            except (ValueError, IndexError):
                continue
            page = pages.get(base)
            if page is None:
                continue
            if insn.mnemonic in ("ldr", "ldrb", "ldrh"):
                offset *= 8 if insn.mnemonic == "ldr" else 1
            pending.append((page + offset, insn.address))
        self.references = pending

    def owner(self, address):
        index = bisect.bisect_right(self.starts, address) - 1
        return self.starts[index] if index >= 0 else None

    def strings(self, needle):
        """Every `__cstring` string that *contains* `needle`, as (va, length).

        The needle is often a fragment: code referencing `/chosen/lock-regs`
        computes the address of the string's first byte, not of the word inside
        it, so a matcher keyed on the occurrence address alone misses the path
        that matters most. The unit to match is the enclosing NUL-terminated
        string, found by walking back to the previous NUL.
        """
        section = self.macho.section("__cstring")
        blob = self.macho.read(section.addr, section.size)
        raw = needle.encode()
        found = []
        at = 0
        while True:
            hit = blob.find(raw, at)
            if hit < 0:
                return list(dict.fromkeys(found))
            begin = blob.rfind(b"\x00", max(0, hit - 256), hit)
            begin = begin + 1 if begin >= 0 else max(0, hit - 256)
            end = blob.find(b"\x00", hit)
            if end < 0:
                end = len(blob)
            found.append((section.addr + begin, end - begin))
            at = hit + 1

    def sites_for(self, needled):
        """Code addresses that compute an address inside one of these strings."""
        hits = []
        for value, site in self.references:
            for va, length in needled:
                if va <= value <= va + length:
                    hits.append(site)
                    break
        return hits


def analyse(monitor, needle):
    section = {"needle": needle, "strings": [], "sites": [], "functions": [],
               "errors": []}
    found = monitor.strings(needle)
    if not found:
        section["errors"].append("the string is not in __cstring")
        return section
    section["strings"] = found
    sites = monitor.sites_for(found)
    if not sites:
        section["errors"].append("no code computes an address into this string")
        return section
    section["sites"] = sites

    seen = set()
    for site in sites:
        start = monitor.owner(site)
        if start is None or start in seen:
            continue
        seen.add(start)
        body = rea("decompile", monitor.binary, "--procedure", hex(start),
                   "--format", "json")
        problem = error_of(body)
        if problem:
            alternate = rea("decompile", monitor.binary, "--address", hex(start),
                            "--format", "json")
            problem = error_of(alternate)
            if problem:
                section["errors"].append(f"decompile {start:#x}: {problem}")
                continue
            body = alternate
        section["functions"].append({"entry": start, "site": site,
                                     "source": decompiled_text(body)})
    return section


def render(sections, binary):
    lines = [f"# REA decompilation of `{os.path.basename(binary)}`", ""]
    traced = 0
    for section in sections:
        lines.append(f"## `{section['needle']}`")
        lines.append("")
        if section["sites"]:
            traced += 1
            where = ", ".join(f"`{va:#x}`" for va, _length in section["strings"])
            lines.append(f"string at {where}; "
                         f"{len(section['sites'])} reference(s) in __text")
            lines.append("")
            for entry in section["functions"]:
                lines.append(f"### function at `{entry['entry']:#x}` "
                             f"(referenced from `{entry['site']:#x}`)")
                lines.append("")
                lines.append("```c")
                lines.append((entry["source"] or "(empty)").strip())
                lines.append("```")
                lines.append("")
            if not section["functions"]:
                lines.append("no function body recovered")
                lines.append("")
        else:
            lines.append("no code reference recovered")
            lines.append("")
        if section["errors"]:
            lines.append("<details><summary>notes</summary>")
            lines.append("")
            for note in section["errors"]:
                lines.append(f"- {note}")
            lines.append("")
            lines.append("</details>")
            lines.append("")
    return "\n".join(lines), traced


def main(argv=None):
    parser = argparse.ArgumentParser(prog="dff.rea", description=__doc__)
    parser.add_argument("--binary", required=True, help="decoded SPTM Mach-O")
    parser.add_argument("--out", required=True, help="output directory")
    parser.add_argument("--needle", action="append", dest="needles",
                        help="string to trace; repeatable")
    parser.add_argument("--function", action="append", dest="functions",
                        help="decompile this address directly; repeatable")
    parser.add_argument("--json", action="store_true",
                        help="also write the raw section data")
    args = parser.parse_args(argv)

    import pathlib
    out = pathlib.Path(args.out)
    out.mkdir(parents=True, exist_ok=True)

    data = pathlib.Path(args.binary).read_bytes()
    overview = rea("analyze", args.binary, "--provider", "ghidra",
                   "--format", "json")
    (out / "analyze.json").write_text(json.dumps(overview, indent=2),
                                      encoding="utf-8")
    problem = error_of(overview)
    if problem:
        print(f"analyze failed: {problem}", file=sys.stderr)
        return 1

    monitor = Monitor(analyze.MachO(data))
    monitor.binary = args.binary
    print(f"__text {monitor.text.addr:#x}..{monitor.text.addr + monitor.text.size:#x}, "
          f"{len(monitor.starts)} prologues, "
          f"{len(monitor.references)} resolved addresses", file=sys.stderr)

    sections = []
    for address in args.functions or ():
        start = int(address, 0)
        body = rea("decompile", args.binary, "--procedure", hex(start),
                   "--format", "json")
        problem = error_of(body)
        sections.append({
            "needle": f"function {start:#x}",
            "strings": [(start, 0)],
            "sites": [] if problem else [start],
            "functions": ([] if problem else
                          [{"entry": start, "site": start,
                            "source": decompiled_text(body)}]),
            "errors": [] if not problem else [f"decompile {start:#x}: {problem}"],
        })

    needles = args.needles or ([] if args.functions else list(DEFAULT_NEEDLES))
    sections += [analyse(monitor, needle) for needle in needles]

    report, traced = render(sections, args.binary)
    (out / "decompilation.md").write_text(report, encoding="utf-8")
    if args.json:
        (out / "decompilation.json").write_text(json.dumps(sections, indent=2),
                                                encoding="utf-8")
    print(f"{traced}/{len(sections)} sections decompiled; "
          f"wrote {out / 'decompilation.md'}")
    return 0 if traced else 1


if __name__ == "__main__":
    sys.exit(main())
