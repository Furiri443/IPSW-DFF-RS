"""Map the A14 bus-master graph: every DART, what it translates, who drives it.

The SPTM bypass question this answers is narrow. SPTM does not revalidate each
EL1 access; it gates the *map* call and then relies on CTRR lock groups plus a
monitor-owned IOMMU. So a page locked in CTRR is only reachable by a master that
(a) has a DART translation covering it and (b) sits in the lock group that
translation belongs to. Whether the GPU/DCP/ANE path is usable therefore turns
on the device tree, not on the SPTM text: which `dart,t8020` instances exist,
which `device_type = dart-mapper` sub-nodes hang off them, and which masters
name one through `iommu-parent`.

The device tree is a flat element stream with no structure of its own (see
Cyanide-terminus `tools/adt/parse.py`); nodes are implied by `name` keys, and
links between them are `AAPL,phandle` / `iommu-parent` integers. This module
rebuilds that structure and renders the connectivity table.
"""

import pathlib

from . import env

env.add_tools()

import parse as adtparse  # noqa: E402  (tools/adt/parse.py, no package there)


class Node:
    """One device-tree node: its `name` and the property elements under it."""

    __slots__ = ("name", "offset", "props")

    def __init__(self, name, offset):
        self.name = name
        self.offset = offset
        self.props = {}

    def get(self, key):
        return self.props.get(key)

    def text(self, key):
        element = self.props.get(key)
        if element is None or element.reference:
            return None
        payload = element.payload.rstrip(b"\x00")
        if not payload:
            return None
        parts = payload.split(b"\x00")
        try:
            return " | ".join(p.decode("ascii") for p in parts)
        except UnicodeDecodeError:
            return None

    def cells(self, key):
        """The payload as a list of 32-bit little-endian cells."""
        element = self.props.get(key)
        if element is None or element.reference:
            return []
        payload = element.payload
        return [int.from_bytes(payload[i:i + 4], "little")
                for i in range(0, len(payload) - 3, 4)]

    def quads(self, key):
        """The payload as a list of 64-bit little-endian values."""
        element = self.props.get(key)
        if element is None or element.reference:
            return []
        payload = element.payload
        return [int.from_bytes(payload[i:i + 8], "little")
                for i in range(0, len(payload) - 7, 8)]

    def u32(self, key):
        cells = self.cells(key)
        return cells[0] if cells else None

    def u64(self, key):
        quads = self.quads(key)
        return quads[0] if quads else None

    def regions(self, key="reg"):
        """(address, size) pairs, keeping only page-aligned plausible ones."""
        quads = self.quads(key)
        out = []
        for i in range(0, len(quads) - 1, 2):
            address, size = quads[i], quads[i + 1]
            if not 0x1000 <= address < (1 << 48) or address % 0x1000:
                continue
            if size == 0 or size % 0x1000 or size > (1 << 32):
                continue
            out.append((address, size))
        return out

    def __repr__(self):
        return f"<{self.name} {self.offset:#x}>"


def nodes(stream):
    """Rebuild nodes from the flat (key, value) stream.

    A node's properties run first and its `name` comes *last*: on the A14 boot
    payload `compatible dart,t8020`, `device_type dart`, `dart-options` and
    `instance TRADDART` are followed by `name dart-apcie1`, in that order. So a
    `name` whose value is a plain string closes the node it belongs to, and the
    properties after it belong to the next node. Property keys that repeat keep
    the first value, which is what a tree lookup returns.
    """
    out = []
    current = Node("<unnamed>", stream.start)
    for key, element in stream.pairs():
        if key is None:
            continue
        if key == "name":
            text = _ascii(element)
            if text is not None:
                current.name = text
                out.append(current)
                current = Node("<unnamed>", element.offset)
                continue
        current.props.setdefault(key, element)
    if current.props:
        out.append(current)
    return out


def _ascii(element):
    if element.reference or not element.payload:
        return None
    payload = element.payload.rstrip(b"\x00")
    if not payload or any(not 0x20 <= c <= 0x7E for c in payload):
        return None
    return payload.decode("ascii")


def phandles(all_nodes):
    """phandle value -> node, for `AAPL,phandle` and `phandle`."""
    table = {}
    for node in all_nodes:
        for key in ("AAPL,phandle", "phandle", "linux,phandle"):
            value = node.u32(key)
            if value is not None and value not in table:
                table[value] = node
    return table


def load(path):
    data = pathlib.Path(path).read_bytes()
    return adtparse.Adt(data)


def iommu_table(path):
    """The DART/IOMMU graph as plain data.

    Returns a dict with:

      darts      every node whose compatible names a dart or smmu, with the
                 register apertures it publishes
      masters    every node with an `iommu-parent`, resolved to a dart name
      pmap       `pmap-io-ranges` records: address, size, flags, tag
      tags       how many pmap records carry each tag
      unresolved iommu-parent phandles that name no node with a phandle
    """
    stream = load(path)
    all_nodes = nodes(stream)
    by_phandle = phandles(all_nodes)

    darts = []
    for node in all_nodes:
        compatible = node.text("compatible") or ""
        if not any(token in compatible for token in ("dart", "smmu", "iommu")):
            continue
        # The flat stream leaves some properties paired with the wrong node in
        # dense regions, so a `compatible` match alone is not enough: require the
        # node to also carry a register aperture or an instance name, which are
        # the two things a DART node cannot be without.
        regions = node.regions()
        instance = node.text("instance")
        if not regions and not instance:
            continue
        darts.append({
            "name": node.name,
            "offset": node.offset,
            "device_type": node.text("device_type"),
            "compatible": compatible,
            "instance": instance,
            "options": node.u32("dart-options"),
            "regions": regions,
            "phandle": node.u32("AAPL,phandle") or node.u32("phandle"),
        })

    by_name = {dart["name"]: dart for dart in darts}

    masters = []
    unresolved = []
    for node in all_nodes:
        parent = node.u32("iommu-parent")
        if parent is None:
            continue
        owner = by_phandle.get(parent)
        entry = {
            "name": node.name,
            "offset": node.offset,
            "iommu_parent": parent,
            "dart": owner.name if owner is not None else None,
            "compatible": node.text("compatible"),
            "vm_size": node.u32("iommu-vm-size"),
        }
        if owner is None:
            unresolved.append(entry)
        else:
            masters.append(entry)

    pmap = []
    element = next((node.get("pmap-io-ranges") for node in all_nodes
                    if node.get("pmap-io-ranges") is not None), None)
    if element is not None and not element.reference:
        records = adtparse.pmap_records(element.payload)
        if records:
            pmap = [{"address": address, "size": size, "flags": flags, "tag": tag}
                    for address, size, flags, tag in records]

    # The register windows of every DART and IOMMU are exact: pmap-io-ranges is a
    # fixed-size record list, not a parsed property stream. A window tagged DENY
    # cannot be mapped by EL1 at all; one tagged DART/DAPF/SMMU/DSID is mapped,
    # and is where a translation could be reprogrammed.
    windows = [dict(record) for record in pmap]
    notes = {}
    for record in pmap:
        notes.setdefault(record["tag"], 0)
        notes[record["tag"]] += 1

    return {
        "source": str(path),
        "elements": len(stream.elements),
        "nodes": len(all_nodes),
        "darts": darts,
        "masters": masters,
        "unresolved": unresolved,
        "pmap": pmap,
        "windows": windows,
        "tags": notes,
        "by_name": by_name,
    }


def render_markdown(table):
    """Render `iommu_table` as the report section the analysis doc quotes."""
    lines = []
    add = lines.append
    add(f"source `{table['source']}` - {table['elements']} elements, "
        f"{table['nodes']} nodes")
    add("")

    add("## DART instances")
    add("")
    add("| node | type | compatible | instance | options | apertures | phandle |")
    add("| --- | --- | --- | --- | --- | --- | --- |")
    for dart in table["darts"]:
        apertures = ", ".join(f"{a:#x}+{s:#x}" for a, s in dart["regions"]) or "-"
        options = "-" if dart["options"] is None else f"{dart['options']:#x}"
        phandle = "-" if dart.get("phandle") is None else f"{dart['phandle']:#x}"
        add(f"| `{dart['name']}` | {dart['device_type'] or '-'} | "
            f"`{dart['compatible'] or '-'}` | {dart['instance'] or '-'} | "
            f"{options} | {apertures} | {phandle} |")
    add("")

    add("## Masters that name an IOMMU parent")
    add("")
    add("| master | iommu-parent | resolves to | compatible | iommu-vm-size |")
    add("| --- | --- | --- | --- | --- |")
    for master in table["masters"]:
        size = master["vm_size"]
        add(f"| `{master['name']}` | {master['iommu_parent']:#x} | "
            f"`{master['dart']}` | `{master['compatible'] or '-'}` | "
            f"{'-' if size is None else f'{size:#x}'} |")
    if table["unresolved"]:
        add("")
        add(f"{len(table['unresolved'])} parent phandles resolve to no node "
            "with an `AAPL,phandle`; listed in the JSON output.")
    add("")

    add("## pmap-io-ranges")
    add("")
    add("`pmap-io-ranges` decides whether EL1 can map a page at all. A window "
        "tagged `DENY` is refused; one tagged `DART`, `DAPF`, `SMMU` or `DSID` "
        "is mapped, so a translation inside it can be reprogrammed from EL1 "
        "unless CTRR has the page locked.")
    add("")
    add("| address | size | end | flags | tag |")
    add("| --- | --- | --- | --- | --- |")
    for record in table["pmap"]:
        add(f"| {record['address']:#x} | {record['size']:#x} | "
            f"{record['address'] + record['size']:#x} | "
            f"{record['flags']:#x} | {record['tag']} |")
    add("")
    tags = ", ".join(f"{tag} {count}" for tag, count in sorted(table["tags"].items()))
    add(f"{len(table['pmap'])} records: {tags}")
    return "\n".join(lines) + "\n"
