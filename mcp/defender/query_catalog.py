"""Load the generated, packaged YAML catalog at Function startup."""
from pathlib import Path

import yaml


def _load_catalog():
    catalog_path = Path(__file__).parent / "queries" / "catalog.yaml"
    if not catalog_path.is_file():
        raise RuntimeError(
            f"Generated query catalog is missing at {catalog_path}; run tools/build_query_catalog.py"
        )
    document = yaml.safe_load(catalog_path.read_text(encoding="utf-8"))
    if not isinstance(document, dict) or document.get("schema_version") != 1:
        raise RuntimeError("Unsupported or invalid query catalog schema")
    queries = document.get("queries")
    if not isinstance(queries, list) or not queries:
        raise RuntimeError("Query catalog must contain a non-empty queries list")
    ids = [query.get("id") for query in queries if isinstance(query, dict)]
    if len(ids) != len(queries) or any(not query_id for query_id in ids) or len(ids) != len(set(ids)):
        raise RuntimeError("Query catalog entries must be objects with unique non-empty IDs")
    for query in queries:
        if not all(key in query for key in ("title", "description", "scenarios", "entity_types", "tables",
                                             "default_hours", "max_hours", "params", "kql")):
            raise RuntimeError(f"Query {query['id']} is missing a required field")
    return queries


QUERIES = _load_catalog()
CATALOG = {query["id"]: query for query in QUERIES}
