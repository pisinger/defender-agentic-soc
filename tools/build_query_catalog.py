#!/usr/bin/env python3
"""Combine queries/**/*.yaml files (category subfolders) into the versioned catalog consumed by the Defender MCP."""
import argparse
from pathlib import Path

import yaml


ROOT = Path(__file__).resolve().parents[1]
QUERY_DIR = ROOT / "queries"
REQUIRED = {
    "id", "title", "description", "scenarios", "entity_types", "tables",
    "default_hours", "max_hours", "params", "kql",
}


def load_queries(query_dir=QUERY_DIR):
    # Queries live in category subfolders (queries/admin/, queries/device/, ...). The query ID, not the folder,
    # is the public name, so IDs stay unique across folders. Sort by file name to keep catalog order folder-independent.
    files = sorted(Path(query_dir).rglob("*.yaml"), key=lambda p: (p.name, str(p)))
    if not files:
        raise ValueError(f"No query YAML files found in {query_dir}")
    queries = []
    seen = set()
    for path in files:
        query = yaml.safe_load(path.read_text(encoding="utf-8"))
        if not isinstance(query, dict):
            raise ValueError(f"{path}: expected one query mapping")
        missing = REQUIRED - query.keys()
        if missing:
            raise ValueError(f"{path}: missing required fields: {', '.join(sorted(missing))}")
        query_id = query["id"]
        if not isinstance(query_id, str) or not query_id:
            raise ValueError(f"{path}: id must be a non-empty string")
        if path.stem != query_id:
            raise ValueError(f"{path}: filename must be {query_id}.yaml")
        if query_id in seen:
            raise ValueError(f"{path}: duplicate query ID {query_id}")
        if not isinstance(query["kql"], str) or not query["kql"].strip():
            raise ValueError(f"{path}: kql must be a non-empty string")
        seen.add(query_id)
        queries.append(query)
    return queries


class _Dumper(yaml.SafeDumper):
    pass


def _string(dumper, value):
    return dumper.represent_scalar("tag:yaml.org,2002:str", value,
                                   style="|" if "\n" in value else None)


_Dumper.add_representer(str, _string)


def build(output, query_dir=QUERY_DIR):
    queries = load_queries(query_dir)
    destination = Path(output)
    destination.parent.mkdir(parents=True, exist_ok=True)
    document = {"schema_version": 1, "queries": queries}
    destination.write_text(yaml.dump(document, Dumper=_Dumper, sort_keys=False,
                                     allow_unicode=True, width=120), encoding="utf-8")
    return len(queries)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, help="combined catalog YAML output path")
    parser.add_argument("--query-dir", default=str(QUERY_DIR), help="source query directory, searched recursively (default: repo queries/)")
    args = parser.parse_args()
    count = build(args.output, args.query_dir)
    print(f"Built catalog with {count} queries: {args.output}")


if __name__ == "__main__":
    main()
