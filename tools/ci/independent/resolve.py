"""Resolve a pinned protocol edition or just one module and its prerequisites."""

import argparse
from pathlib import Path

from wire import compact, identifier, resolve


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--spec", type=Path, required=True)
    parser.add_argument("--sha256", required=True)
    parser.add_argument("--module")
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    document, resources, loaded = resolve(args.spec, args.module, args.sha256)
    args.out.write_bytes(compact(document))
    ids = {name: identifier(data) for name, data in resources.items()}
    print(compact(dict(modules=loaded, resources=ids)).decode())


if __name__ == "__main__":
    main()
