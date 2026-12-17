#!/usr/bin/env python3
"""Create the Azure Functions deployment zip with the generated catalog and dispatcher package."""
import argparse
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile


ROOT = Path(__file__).resolve().parents[1]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, help="Function deployment zip path")
    args = parser.parse_args()
    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    sources = ((ROOT / "mcp" / "defender", Path("")),
               (ROOT / "functions" / "defender_jobs", Path("defender_jobs")))
    with ZipFile(output, "w", compression=ZIP_DEFLATED) as archive:
        for source, prefix in sources:
            if not source.is_dir():
                raise FileNotFoundError(f"Function source directory does not exist: {source}")
            for path in sorted(source.rglob("*")):
                if not path.is_file() or "__pycache__" in path.parts or path.suffix == ".pyc":
                    continue
                relative = path.relative_to(source)
                archive.write(path, (prefix / relative).as_posix())
    print(f"Packaged Function app: {output}")


if __name__ == "__main__":
    main()
