"""Drive REA's decompiler over the monitor, on a host where it can run.

The A14 monitor is an arm64 Mach-O and this workspace's host is Windows, where
none of the available engines will open it: REA's native Mach-O inspector is
macOS-only, its Ghidra provider accepts PE on Windows, and Hopper does not exist
there. So the decompilation step runs on the macOS runner that already holds the
decoded corpus, and this module is the driver it calls.

What it produces is a report, not a verdict: for each string the monitor uses to
name its own lock machinery, the addresses that reference it and the decompiled
body of each of those functions. Reading it answers which table the lock groups
are indexed from - the question `docs/SPTM-BYPASS.md` leaves open.

REA's JSON shape is not part of its promise, so the parsing here is deliberately
tolerant: it walks the object for anything address-shaped rather than assuming a
schema, and records a command's error verbatim instead of failing the run.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shlex
import subprocess
import sys

DEFAULT_COMMAND = "npx -y rea-agents@6.7.0"

# The strings `analyze.py strings` finds in the monitor that name the CTRR path.
# Each one is a question: who reads it, and what do they do with the answer.
DEFAULT_NEEDLES = (
    "ctrr_map_lock_group",
    "ctrr_dt_get_lock_group",
    "amcc-ctrr-a",
    "lock-regs",
    "kernel-ctrr-to-be-enabled",
    "xnu_cttr_dispatch_table",
    "sptm_determine_kernel_ctrr",
    "assert_ctrr_group_region_unlocked",
)

HEX = re.compile(r"^0x[0-9a-fA-F]{4,16}$")


def command():
    return shlex.split(os.environ.get("REA_COMMAND", DEFAULT_COMMAND))


def rea(*args, expect_json=True):
    """Run one REA command. Returns parsed JSON, raw text, or {'error': ...}."""
    argv = command() + list(args)
    print(f"+ {' '.join(argv)}", file=sys.stderr)
    done = subprocess.run(argv, capture_output=True, text=True,
                          encoding="utf-8", errors="replace")
    if done.returncode != 0 and not done.stdout.strip():
        return {"error": {"message": done.stderr.strip()[-2000:],
                          "exit": done.returncode}}
    if not expect_json:
        return done.stdout
    try:
        return json.loads(done.stdout)
    except json.JSONDecodeError:
        return {"error": {"message": "not JSON", "raw": done.stdout[:2000]}}


def addresses(node, key_hint=()):
    """Every hex address anywhere in a decoded result, in stable order.

    REA reports an address under several names depending on the operation
    (`address`, `entry`, `from`, `target`...), and new ones appear between
    releases. Rather than enumerate them, take any string that looks like an
    address and is not the binary's own base.
    """
    found = []

    def visit(value, key):
        if isinstance(value, dict):
            for child_key, child in value.items():
                visit(child, child_key)
        elif isinstance(value, list):
            for child in value:
                visit(child, key)
        elif isinstance(value, str) and HEX.match(value.strip()):
            if key_hint and key not in key_hint:
                return
            found.append(value.strip().lower())

    visit(node, None)
    # Preserve order, drop duplicates.
    return list(dict.fromkeys(found))


def error_of(result):
    if isinstance(result, dict):
        problem = result.get("error")
        if isinstance(problem, dict):
            return problem.get("message") or json.dumps(problem)[:400]
        if isinstance(problem, str):
            return problem
    return None


def analyse(binary, needle):
    """One needle: its address, the sites that reference it, their bodies."""
    section = {"needle": needle, "string": None, "xrefs": [], "functions": [],
               "errors": []}

    found = rea("search", binary, needle, "--kind", "strings", "--format", "json")
    problem = error_of(found)
    if problem:
        section["errors"].append(f"search: {problem}")
        return section

    quoted = addresses(found)[:6]
    if not quoted:
        section["errors"].append("search: no address in the result")
        return section

    # The string that matches the needle is the one the code computes an
    # address for; a longer table of unrelated strings may come back too, so
    # take each candidate and let the cross-reference answer decide.
    for candidate in quoted:
        refs = rea("xrefs", binary, "--address", candidate, "--format", "json")
        problem = error_of(refs)
        if problem:
            section["errors"].append(f"xrefs {candidate}: {problem}")
            continue
        sites = [value for value in addresses(refs, ("address", "from", "site",
                                                     "source"))]
        if not sites:
            continue
        section["string"] = candidate
        section["xrefs"] = sites
        for site in sites[:8]:
            body = rea("decompile", binary, "--procedure", site, "--format", "json")
            problem = error_of(body)
            if problem:
                section["errors"].append(f"decompile {site}: {problem}")
                continue
            section["functions"].append({"site": site, "body": body})
        break

    if section["string"] is None:
        section["errors"].append("no candidate string had a code reference")
    return section


def render(sections, binary):
    lines = [f"# REA decompilation of `{os.path.basename(binary)}`", ""]
    ok = 0
    for section in sections:
        lines.append(f"## `{section['needle']}`")
        lines.append("")
        if section["string"]:
            ok += 1
            lines.append(f"string at `{section['string']}`; "
                         f"{len(section['xrefs'])} referencing site(s)")
            lines.append("")
            for entry in section["functions"]:
                body = entry["body"]
                text = body if isinstance(body, str) else json.dumps(body, indent=2)
                lines.append(f"### referenced from `{entry['site']}`")
                lines.append("")
                lines.append("```")
                lines.append(text.strip()[:20000])
                lines.append("```")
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
    return "\n".join(lines), ok


def main(argv=None):
    parser = argparse.ArgumentParser(prog="dff.rea", description=__doc__)
    parser.add_argument("--binary", required=True, help="decoded SPTM Mach-O")
    parser.add_argument("--out", required=True, help="output directory")
    parser.add_argument("--needle", action="append", dest="needles",
                        help="string to trace; repeatable")
    parser.add_argument("--json", action="store_true",
                        help="also write the raw section data")
    args = parser.parse_args(argv)

    import pathlib
    out = pathlib.Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    needles = args.needles or list(DEFAULT_NEEDLES)

    overview = rea("analyze", args.binary, "--provider", "ghidra",
                   "--format", "json")
    (out / "analyze.json").write_text(json.dumps(overview, indent=2),
                                      encoding="utf-8")
    print(f"overview: {error_of(overview) or 'ok'}", file=sys.stderr)

    sections = [analyse(args.binary, needle) for needle in needles]
    report, ok = render(sections, args.binary)
    (out / "decompilation.md").write_text(report, encoding="utf-8")
    if args.json:
        (out / "decompilation.json").write_text(json.dumps(sections, indent=2),
                                                encoding="utf-8")
    print(f"{ok}/{len(sections)} strings traced; wrote {out / 'decompilation.md'}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
