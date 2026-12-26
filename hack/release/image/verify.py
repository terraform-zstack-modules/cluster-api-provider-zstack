#!/usr/bin/env python3
"""Rebuild offline and verify every archive byte and all provenance fields."""
import sys
import tempfile
from pathlib import Path

sys.dont_write_bytecode = True
import build


def main():
    args = build.arguments()
    for name in (build.ARCHIVE, build.METADATA):
        path = args.output / name
        build.require(path.is_file() and not path.is_symlink(), "missing or unsafe " + name)
    # Never extract or execute a supplied image. Only the rebuilt, trusted
    # source binary is probed. Equality covers index, layer and config as well.
    with tempfile.TemporaryDirectory() as directory:
        work = Path(directory)
        image = build.assemble(work, args.version)
        for name in (build.ARCHIVE, build.METADATA):
            build.require(build.digest(args.output / name) == build.digest(work / name),
                          "image verification failed: " + name)
    print(image)


if __name__ == "__main__":
    main()
