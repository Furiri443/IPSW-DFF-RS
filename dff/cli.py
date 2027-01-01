"""Command line: fetch Apple firmware members, decode them, map the DART graph.

Everything here is a thin driver over the Cyanide-terminus tools:

    dff ipsw builds   --machine iPhone13,2
    dff ipsw list     --url <ipsw> Firmware/DeviceTree
    dff ipsw fetch    --machine iPhone13,2 --build 24A446 --member Firmware/sptm.t8101.release.im4p -o out
    dff ipsw corpus   --machine iPhone13,2 --build 24A446 -o out
    dff dt map        --dt out/DeviceTree.d53gap.adt --md out/dart.md --json out/dart.json
    dff sptm model    --macho out/sptm.t8101.release.bin --json out/sptm-24A446.json

Only the members named are transferred: the IPSW is read through HTTP range
requests, so a full corpus run costs a few hundred kilobytes per build.
"""

import argparse
import json
import pathlib
import subprocess
import sys

from . import env

MEMBERS = (
    "Firmware/sptm.t8101.release.im4p",
    "Firmware/txm.iphoneos.release.im4p",
)

DEVICE_TREE = "Firmware/all_flash/DeviceTree."


def tools(explicit=None):
    return env.add_tools(explicit)


def run(script, *args):
    """Run one of the upstream tools and stream its output into the job log."""
    path = pathlib.Path(script)
    print(f"+ {path.name} {' '.join(str(a) for a in args)}", flush=True)
    subprocess.run([sys.executable, str(path), *[str(a) for a in args]], check=True)


def cmd_builds(args):
    tools(args.tools)
    import inventory
    firmwares = inventory.resolve_firmwares(args.machine)
    for build in sorted(firmwares):
        print(f"{build}  {firmwares[build]}")
    return 0


def cmd_list(args):
    tools(args.tools)
    run(pathlib.Path(args.tools) / "sptm" / "slicer.py", "list", args.url, *args.needle)
    return 0


def resolve_url(machine, build, explicit_tools):
    tools(explicit_tools)
    import inventory
    firmwares = inventory.resolve_firmwares(machine)
    if build not in firmwares:
        raise SystemExit(f"{build} is not published for {machine}: "
                         f"known builds {', '.join(sorted(firmwares))}")
    # {build: {"url": ..., "identifier": ..., "version": ...}}
    entry = firmwares[build]
    return entry["url"] if isinstance(entry, dict) else str(entry)


def cmd_fetch(args):
    url = args.url or resolve_url(args.machine, args.build, args.tools)
    out = pathlib.Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    slicer_py = pathlib.Path(args.tools) / "sptm" / "slicer.py"
    im4p = pathlib.Path(args.tools) / "sptm" / "im4p.py"

    for member in args.member:
        target = out / pathlib.Path(member).name
        run(slicer_py, "extract", url, member, "-o", target)
        if target.suffix == ".im4p":
            decoded = target.with_suffix(".bin")
            run(im4p, "decode", target, "-o", decoded)
            print(f"decoded {decoded} ({decoded.stat().st_size} bytes)")
    return 0


def cmd_corpus(args):
    """Everything one device/build needs: SPTM, TXM, the boot device tree."""
    url = resolve_url(args.machine, args.build, args.tools)
    out = pathlib.Path(args.out)
    out.mkdir(parents=True, exist_ok=True)

    members = list(MEMBERS)
    if args.devicetree:
        members.append(DEVICE_TREE + args.devicetree + ".im4p")
    slicer_py = pathlib.Path(args.tools) / "sptm" / "slicer.py"
    im4p = pathlib.Path(args.tools) / "sptm" / "im4p.py"

    # Read the zip central directory once and check what the build actually
    # ships before extracting anything. A member that is genuinely absent
    # (24A5390f has no TXM) is a note; a member that is there but fails to come
    # out is an error, and must not be mistaken for one of the former.
    import slicer as slicer_api
    reader = slicer_api.open_source(url)
    available = {entry.name: entry for entry in slicer_api.read_central_directory(reader)}

    produced = 0
    for member in members:
        target = out / pathlib.Path(member).name
        if member not in available:
            print(f"note: {args.build} does not ship {member}")
            continue
        run(slicer_py, "extract", url, member, "-o", target)
        if target.suffix == ".im4p":
            run(im4p, "decode", target, "-o", target.with_suffix(".bin"))
        produced += 1

    if not produced:
        raise SystemExit(f"no member of {args.build} could be extracted")
    return 0


def cmd_dt_map(args):
    tools(args.tools)
    from . import dart
    table = dart.iommu_table(args.dt)
    markdown = dart.render_markdown(table)
    if args.md:
        pathlib.Path(args.md).parent.mkdir(parents=True, exist_ok=True)
        pathlib.Path(args.md).write_text(markdown, encoding="utf-8")
    if args.json:
        pathlib.Path(args.json).parent.mkdir(parents=True, exist_ok=True)
        payload = {k: v for k, v in table.items() if k != "by_name"}
        pathlib.Path(args.json).write_text(
            json.dumps(payload, indent=2, sort_keys=True), encoding="utf-8")
    if not args.quiet:
        print(markdown)
    deny = [r for r in table["pmap"] if r["tag"] == "DENY"]
    print(f"# {len(table['darts'])} dart nodes, {len(table['masters'])} masters, "
          f"{len(deny)} DENY apertures", file=sys.stderr)
    return 0


def cmd_sptm_model(args):
    tools(args.tools)
    import analyze
    import el2_model
    macho = analyze.MachO(analyze.load_bytes(args.macho))
    model = el2_model.build_model(macho)
    text = json.dumps(model, indent=2, sort_keys=True)
    if args.json:
        pathlib.Path(args.json).parent.mkdir(parents=True, exist_ok=True)
        pathlib.Path(args.json).write_text(text, encoding="utf-8")
    print(text)
    return 0


def build_parser():
    parser = argparse.ArgumentParser(prog="dff", description=__doc__.splitlines()[0])
    parser.add_argument("--tools", default=None,
                        help="Cyanide-terminus tools/ directory (default: $CYANIDE_TOOLS "
                             "or a sibling checkout)")
    sub = parser.add_subparsers(dest="command", required=True)

    ipsw = sub.add_parser("ipsw", help="list and fetch IPSW members")
    ipsw_sub = ipsw.add_subparsers(dest="ipsw_command", required=True)

    p = ipsw_sub.add_parser("builds", help="builds Apple publishes for a device")
    p.add_argument("--machine", default="iPhone13,2")
    p.set_defaults(func=cmd_builds)

    p = ipsw_sub.add_parser("list", help="members inside one IPSW")
    p.add_argument("--url", required=True)
    p.add_argument("needle", nargs="*", help="substring filter")
    p.set_defaults(func=cmd_list)

    p = ipsw_sub.add_parser("fetch", help="fetch and decode named members")
    p.add_argument("--machine", default="iPhone13,2")
    p.add_argument("--build", required=True)
    p.add_argument("--url", default=None, help="override, for beta builds")
    p.add_argument("--member", action="append", required=True)
    p.add_argument("-o", "--out", required=True)
    p.set_defaults(func=cmd_fetch)

    p = ipsw_sub.add_parser("corpus", help="SPTM, TXM and the boot device tree")
    p.add_argument("--machine", default="iPhone13,2")
    p.add_argument("--build", required=True)
    p.add_argument("--devicetree", default="d53gap",
                   help="DeviceTree variant to pull (d53gap: iPhone13,2)")
    p.add_argument("-o", "--out", required=True)
    p.set_defaults(func=cmd_corpus)

    dt = sub.add_parser("dt", help="device tree analysis")
    dt_sub = dt.add_subparsers(dest="dt_command", required=True)
    p = dt_sub.add_parser("map", help="DART/IOMMU/master connectivity table")
    p.add_argument("--dt", required=True, help="decoded DeviceTree payload")
    p.add_argument("--md", default=None)
    p.add_argument("--json", default=None)
    p.add_argument("--quiet", action="store_true")
    p.set_defaults(func=cmd_dt_map)

    sptm = sub.add_parser("sptm", help="SPTM monitor analysis")
    sptm_sub = sptm.add_subparsers(dest="sptm_command", required=True)
    p = sptm_sub.add_parser("model", help="derive the EL2 model from a Mach-O")
    p.add_argument("--macho", required=True)
    p.add_argument("--json", default=None)
    p.set_defaults(func=cmd_sptm_model)

    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)
    if args.tools is None:
        try:
            args.tools = str(env.tools_dir())
        except env.ToolsNotFound as error:
            raise SystemExit(str(error))
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
