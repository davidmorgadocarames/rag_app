"""Extracts spec.versions[*].schema.openAPIV3Schema from a raw CustomResourceDefinition YAML
and closes every object sub-schema's additionalProperties, so kubeconform -strict can reject
an unknown field on it. Used by refresh.sh's fetch_crd_schema() (one subprocess call per CRD
kind) and unit-tested directly by backend/tests/test_gate_script.py (loaded by file path, not
installed anywhere -- this is a private ops script, not part of the backend package).

    python3 close_objects.py <bundle.yaml> <crd-metadata-name> <crd-version> <out.json>
"""

from __future__ import annotations

import json
import sys

import yaml


def close_objects(node: object) -> None:
    """Recursively add additionalProperties: false to every object sub-schema that defines
    `properties` and does not already have an `additionalProperties` key or opt out via
    `x-kubernetes-preserve-unknown-fields: true`. Recurses into every place a CRD schema can
    nest another schema: `properties` values, `items`, an already-present `additionalProperties`
    schema (a typed map, e.g. `additionalProperties: {type: string}` -- left as-is, but its
    own nested objects still get closed), `patternProperties` values, `oneOf`/`anyOf`/`allOf`,
    and `definitions`/`$defs` (OpenAPI/JSON Schema's own reusable-schema sections, not used by
    any CRD vendored here today, but a future CRD YAML could still use one)."""
    if not isinstance(node, dict):
        return
    if (
        "properties" in node
        and "additionalProperties" not in node
        and node.get("x-kubernetes-preserve-unknown-fields") is not True
    ):
        node["additionalProperties"] = False
    for key, value in node.items():
        if key in ("properties", "patternProperties") and isinstance(value, dict):
            for sub in value.values():
                close_objects(sub)
        elif key == "items":
            close_objects(value)
        elif key == "additionalProperties" and isinstance(value, dict):
            close_objects(value)
        elif key in ("oneOf", "anyOf", "allOf") and isinstance(value, list):
            for sub in value:
                close_objects(sub)
        elif key in ("definitions", "$defs") and isinstance(value, dict):
            for sub in value.values():
                close_objects(sub)


def main(argv: list[str]) -> int:
    bundle_path, crd_name, crd_version, out_path = argv[1:5]
    with open(bundle_path) as f:
        docs = [d for d in yaml.safe_load_all(f) if d]
    crd = next(
        d
        for d in docs
        if d.get("kind") == "CustomResourceDefinition" and d["metadata"]["name"] == crd_name
    )
    version = next(v for v in crd["spec"]["versions"] if v["name"] == crd_version)
    schema = version["schema"]["openAPIV3Schema"]
    close_objects(schema)
    with open(out_path, "w") as f:
        json.dump(schema, f, indent=2, sort_keys=True)
        f.write("\n")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
