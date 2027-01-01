"""Firmware decode-and-diff driver for the macOS CI runners.

Windows can read an IM4P, decode LZFSE and disassemble ARM64, but it cannot
keep a corpus: an A14 restore is 11 GB, a decoded SPTM is 1.2 MB, and the same
work has to be repeated for every build and every device. This package runs
that work on GitHub's macOS runners instead and publishes the results as
artifacts - decoded Mach-O binaries, disassembly listings, model JSON and
reports - which is what makes the analysis reproducible rather than local.
"""

__all__ = ["dart", "env"]
