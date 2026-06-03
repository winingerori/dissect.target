#!/usr/bin/env python
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from collections import defaultdict
from datetime import datetime, timezone
from importlib import metadata
from pathlib import Path
from typing import TYPE_CHECKING, Any

from dissect.target import plugin

if TYPE_CHECKING:
    from flow.record import RecordDescriptor

    from dissect.target.plugin import FunctionDescriptor

MANIFEST_VERSION = 1
PACKAGE_NAME = "dissect.target"


def _package_version() -> str | None:
    try:
        return metadata.version(PACKAGE_NAME)
    except metadata.PackageNotFoundError:
        return None


def _canonical_json(data: Any) -> str:
    return json.dumps(data, ensure_ascii=True, separators=(",", ":"), sort_keys=True)


def _fingerprint(record_name: str, fields: list[dict[str, Any]]) -> str:
    canonical = _canonical_json({"name": record_name, "fields": fields})
    return hashlib.sha256(canonical.encode()).hexdigest()


def _record_fields(record: RecordDescriptor) -> list[dict[str, Any]]:
    return [
        {"position": position, "name": field_name, "type": field_type}
        for position, (field_type, field_name) in enumerate(record.get_field_tuples())
    ]


def _records_from_function(function: FunctionDescriptor) -> list[RecordDescriptor]:
    records = function.record
    if records is None:
        return []
    if isinstance(records, list):
        return records
    return [records]


def _producer(function: FunctionDescriptor, index: str) -> dict[str, Any]:
    return {
        "function": function.name,
        "function_path": function.path,
        "index": index.removeprefix("__").removesuffix("__"),
        "module": function.module,
        "qualname": function.qualname,
        "method_name": function.method_name,
        "namespace": function.namespace,
    }


def build_manifest() -> dict[str, Any]:
    """Build a stable manifest of exported plugin record descriptors."""
    records_by_name: dict[str, dict[str, Any]] = {}
    producers_by_name: defaultdict[str, list[dict[str, Any]]] = defaultdict(list)
    failures: list[dict[str, str]] = []

    for index in ("__regular__", "__os__", "__child__"):
        for function in plugin.functions(index=index):
            if function.output != "record":
                continue

            try:
                records = _records_from_function(function)
            except Exception as e:
                failures.append({"function": function.name, "module": function.module, "error": str(e)})
                continue

            for record in records:
                fields = _record_fields(record)
                record_data = records_by_name.setdefault(
                    record.name,
                    {
                        "name": record.name,
                        "fingerprint": _fingerprint(record.name, fields),
                        "fields": fields,
                    },
                )

                if record_data["fields"] != fields:
                    failures.append(
                        {
                            "function": function.name,
                            "module": function.module,
                            "error": f"conflicting descriptor for record name {record.name!r}",
                        }
                    )
                    continue

                producers_by_name[record.name].append(_producer(function, index))

    records = []
    for record_name in sorted(records_by_name):
        record_data = records_by_name[record_name]
        record_data["producers"] = sorted(
            producers_by_name[record_name],
            key=lambda producer: (
                producer["index"],
                producer["function"],
                producer["module"],
                producer["qualname"],
                producer["method_name"],
            ),
        )
        records.append(record_data)

    return {
        "manifest_version": MANIFEST_VERSION,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "package": {
            "name": PACKAGE_NAME,
            "version": _package_version(),
            "module_file": str(Path(plugin.__file__).resolve()),
        },
        "records": records,
        "failures": failures,
    }


def _load_manifest(path: Path) -> dict[str, Any]:
    with path.open("r", encoding="utf-8") as fh:
        return json.load(fh)


def _records_by_name(manifest: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {record["name"]: record for record in manifest.get("records", [])}


def _field_map(record: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {field["name"]: field for field in record.get("fields", [])}


def _field_changes(old: dict[str, Any], new: dict[str, Any]) -> list[dict[str, Any]]:
    changes = []
    old_fields = _field_map(old)
    new_fields = _field_map(new)

    changes.extend(
        {"type": "field_added", "field": new_fields[field_name]}
        for field_name in sorted(set(new_fields) - set(old_fields))
    )
    changes.extend(
        {"type": "field_removed", "field": old_fields[field_name]}
        for field_name in sorted(set(old_fields) - set(new_fields))
    )

    for field_name in sorted(set(old_fields) & set(new_fields)):
        old_field = old_fields[field_name]
        new_field = new_fields[field_name]

        if old_field["type"] != new_field["type"]:
            changes.append(
                {
                    "type": "field_type_changed",
                    "field_name": field_name,
                    "old_type": old_field["type"],
                    "new_type": new_field["type"],
                }
            )

        if old_field["position"] != new_field["position"]:
            changes.append(
                {
                    "type": "field_position_changed",
                    "field_name": field_name,
                    "old_position": old_field["position"],
                    "new_position": new_field["position"],
                }
            )

    return changes


def diff_manifests(old: dict[str, Any], new: dict[str, Any]) -> dict[str, Any]:
    old_records = _records_by_name(old)
    new_records = _records_by_name(new)

    changes = {
        "old_package": old.get("package", {}),
        "new_package": new.get("package", {}),
        "added": [],
        "removed": [],
        "changed": [],
        "unchanged": [],
    }

    for record_name in sorted(set(new_records) - set(old_records)):
        changes["added"].append(new_records[record_name])

    for record_name in sorted(set(old_records) - set(new_records)):
        changes["removed"].append(old_records[record_name])

    for record_name in sorted(set(old_records) & set(new_records)):
        old_record = old_records[record_name]
        new_record = new_records[record_name]

        if old_record["fingerprint"] == new_record["fingerprint"]:
            changes["unchanged"].append(record_name)
            continue

        changes["changed"].append(
            {
                "name": record_name,
                "old_fingerprint": old_record["fingerprint"],
                "new_fingerprint": new_record["fingerprint"],
                "changes": _field_changes(old_record, new_record),
                "old_producers": old_record.get("producers", []),
                "new_producers": new_record.get("producers", []),
            }
        )

    return changes


def _print_diff(diff: dict[str, Any]) -> None:
    old_version = diff["old_package"].get("version") or "unknown"
    new_version = diff["new_package"].get("version") or "unknown"
    print(f"dissect.target schema diff: {old_version} -> {new_version}")
    print(
        "records: "
        f"{len(diff['added'])} added, "
        f"{len(diff['removed'])} removed, "
        f"{len(diff['changed'])} changed, "
        f"{len(diff['unchanged'])} unchanged"
    )

    for record in diff["added"]:
        print(f"+ {record['name']} ({record['fingerprint']})")

    for record in diff["removed"]:
        print(f"- {record['name']} ({record['fingerprint']})")

    for record in diff["changed"]:
        print(f"~ {record['name']} ({record['old_fingerprint']} -> {record['new_fingerprint']})")
        for change in record["changes"]:
            if change["type"] == "field_added":
                field = change["field"]
                print(f"  + field {field['position']}: {field['name']} {field['type']}")
            elif change["type"] == "field_removed":
                field = change["field"]
                print(f"  - field {field['position']}: {field['name']} {field['type']}")
            elif change["type"] == "field_type_changed":
                print(f"  ~ field {change['field_name']}: {change['old_type']} -> {change['new_type']}")
            elif change["type"] == "field_position_changed":
                print(
                    f"  ~ field {change['field_name']} position: {change['old_position']} -> {change['new_position']}"
                )


def snapshot(args: argparse.Namespace) -> int:
    manifest = build_manifest()
    output = json.dumps(manifest, indent=2 if args.pretty else None, sort_keys=True)

    if args.output:
        args.output.write_text(output + "\n", encoding="utf-8")
    else:
        print(output)

    return 1 if manifest["failures"] and args.fail_on_failure else 0


def diff(args: argparse.Namespace) -> int:
    changes = diff_manifests(_load_manifest(args.old), _load_manifest(args.new))

    if args.json:
        print(json.dumps(changes, indent=2, sort_keys=True))
    else:
        _print_diff(changes)

    has_changes = bool(changes["added"] or changes["removed"] or changes["changed"])
    return 1 if has_changes and args.fail_on_change else 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Snapshot and compare dissect.target plugin record schemas")
    subparsers = parser.add_subparsers(dest="command", required=True)

    snapshot_parser = subparsers.add_parser("snapshot", help="write a schema manifest for the installed package")
    snapshot_parser.add_argument("-o", "--output", type=Path, help="write the manifest to this path")
    snapshot_parser.add_argument("--pretty", action="store_true", help="pretty-print JSON")
    snapshot_parser.add_argument(
        "--fail-on-failure",
        action="store_true",
        help="return a non-zero exit code when a plugin descriptor could not be loaded",
    )
    snapshot_parser.set_defaults(func=snapshot)

    diff_parser = subparsers.add_parser("diff", help="compare two schema manifests")
    diff_parser.add_argument("old", type=Path, help="older schema manifest")
    diff_parser.add_argument("new", type=Path, help="newer schema manifest")
    diff_parser.add_argument("--json", action="store_true", help="output machine-readable JSON")
    diff_parser.add_argument(
        "--fail-on-change",
        action="store_true",
        help="return a non-zero exit code when records were added, removed, or changed",
    )
    diff_parser.set_defaults(func=diff)

    args = parser.parse_args()
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
