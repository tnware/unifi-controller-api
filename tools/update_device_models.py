#!/usr/bin/env python3
"""Build the SDK catalogue offline from a preserved baseline and reviewed bindings."""

import argparse
import copy
import hashlib
import json
import os
from pathlib import Path
import tempfile

ROOT = Path(__file__).resolve().parents[1]
MAX_INPUT_BYTES = 2_000_000


def reject_duplicates(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"Duplicate JSON key: {key}")
        result[key] = value
    return result


def reject_constant(value):
    raise ValueError(f"Non-JSON numeric constant: {value}")


def decode(data):
    if len(data) > MAX_INPUT_BYTES:
        raise ValueError("Catalogue input exceeds the size limit")
    return json.loads(data, object_pairs_hook=reject_duplicates,
                      parse_constant=reject_constant)


def encode(value, indent=2):
    return (json.dumps(value, indent=indent, ensure_ascii=False, allow_nan=False)
            + "\n").encode("utf-8")


def digest(data):
    return hashlib.sha256(data).hexdigest()


def validate_models(models):
    if not isinstance(models, dict) or not models:
        raise ValueError("Expected a non-empty model dictionary")
    for code, entry in models.items():
        if not isinstance(code, str) or not code.strip() or not isinstance(entry, dict):
            raise ValueError("Invalid model code or record")
        if not isinstance(entry.get("name"), str) or not entry["name"].strip():
            raise ValueError(f"Missing model name: {code}")
    return models


def source_models(source):
    if not isinstance(source, dict) or not isinstance(source.get("_meta"), dict):
        raise ValueError("Expected a scraper document with _meta and models")
    for field in ("source", "scraped_at"):
        if not isinstance(source["_meta"].get(field), str) or not source["_meta"][field]:
            raise ValueError(f"Missing source metadata: {field}")
    return validate_models(source.get("models"))


def pinned_input(directory, record):
    # The manifest selects local snapshot filenames, not paths or URLs to execute.
    name = record["file"]
    if not isinstance(name, str) or Path(name).name != name:
        raise ValueError("Snapshot must be a local filename")
    data = (directory / name).read_bytes()
    if digest(data) != record["sha256"]:
        raise ValueError(f"Checksum mismatch: {name}")
    return data


def merge_catalogue(baseline, source, bindings):
    """Keep baseline records verbatim; only explicitly bound new codes are added."""
    validate_models(baseline)
    incoming = source_models(source)
    if not isinstance(bindings, dict):
        raise ValueError("Bindings must be a dictionary")
    result = copy.deepcopy(baseline)
    added = []
    binding_conflicts = []
    used = set()
    for code, binding in sorted(bindings.items()):
        if not isinstance(code, str) or not code.strip() or not isinstance(binding, dict):
            raise ValueError("Invalid binding")
        for field in ("source_key", "expected_name", "type", "evidence"):
            if not isinstance(binding.get(field), str) or not binding[field].strip():
                raise ValueError(f"Missing binding {field}: {code}")
        sku = binding["source_key"]
        if sku not in incoming or incoming[sku]["name"] != binding["expected_name"]:
            raise ValueError(f"Source identity changed or missing for {code}: {sku}")
        used.add(sku)
        record = {
            "name": incoming[sku]["name"],
            "names": {"abbreviation": sku, "fullName": incoming[sku]["name"], "sku": sku},
            "type": binding["type"],
        }
        if code in baseline:
            if (baseline[code].get("names", {}).get("fullName") != record["names"]["fullName"]
                    or baseline[code].get("type") != record["type"]):
                binding_conflicts.append(code)
            continue
        # Never copy scraped spec/port/capability guesses into the SDK schema.
        result[code] = record
        added.append(code)
    # Common keys are not assumed to be equivalent: store SKUs and firmware codes
    # can collide with historic controller codes. Report differences, never replace.
    conflicts = [
        {"code": code, "retained_name": baseline[code].get("names", {}).get("fullName"),
         "source_name": incoming[code]["name"]}
        for code in sorted(set(baseline) & set(incoming))
        if baseline[code].get("names", {}).get("fullName") != incoming[code]["name"]
    ]
    report = {
        "baseline_count": len(baseline), "source_count": len(incoming),
        "output_count": len(result), "added_codes": added,
        "removed_codes": [], "modified_baseline_codes": [],
        "binding_conflicts_retained": binding_conflicts,
        "source_name_conflicts_retained": conflicts,
        "unbound_source_keys": sorted(set(incoming) - used - set(baseline)),
    }
    return result, report


def atomic_write(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(prefix=path.name + ".", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
        os.chmod(temporary, 0o644)
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data-dir", type=Path, default=ROOT / "tools/device-models")
    parser.add_argument("--output", type=Path,
                        default=ROOT / "unifi_controller_api/device-models.json")
    parser.add_argument("--report", type=Path,
                        default=ROOT / "tools/device-models/report.json")
    parser.add_argument("--check", action="store_true", help="Check generated bytes; do not write")
    parser.add_argument("--import-source", type=Path,
                        help="Validate and pin a fresh scraper JSON snapshot before generating")
    args = parser.parse_args(argv)
    if args.check and args.import_source:
        parser.error("--check and --import-source cannot be combined")
    try:
        manifest_path = args.data_dir / "sources.json"
        manifest = decode(manifest_path.read_bytes())
        baseline = decode(pinned_input(args.data_dir, manifest["baseline"]))
        original_source = pinned_input(args.data_dir, manifest["source"])
        source_bytes = (args.import_source.read_bytes() if args.import_source
                        else original_source)
        source = decode(source_bytes)
        source_models(source)
        if args.import_source:
            manifest["source"]["sha256"] = digest(source_bytes)
            manifest["source"]["scraped_at"] = source["_meta"]["scraped_at"]
            manifest["source"]["upstream_sources"] = source["_meta"]["source"]
        if (manifest["source"]["scraped_at"] != source["_meta"]["scraped_at"]
                or manifest["source"]["upstream_sources"] != source["_meta"]["source"]):
            raise ValueError("Source metadata does not match its manifest")
        catalogue, report = merge_catalogue(baseline, source, manifest["bindings"])
        report["baseline_sha256"] = manifest["baseline"]["sha256"]
        report["source_sha256"] = manifest["source"]["sha256"]
        output_bytes, report_bytes = encode(catalogue, indent=4), encode(report)
        if args.check:
            for path, expected in ((args.output, output_bytes), (args.report, report_bytes)):
                if not path.exists() or path.read_bytes() != expected:
                    raise ValueError(f"Generated file is stale: {path.name}")
        else:
            # Do not drop or change even a previously generated addition when a
            # later binding is accidentally removed or edited. Preservation is
            # checked before importing snapshots or writing either output.
            if args.output.exists():
                existing = validate_models(decode(args.output.read_bytes()))
                changed = sorted(code for code, entry in existing.items()
                                 if code not in catalogue or catalogue[code] != entry)
                if changed:
                    raise ValueError("Existing catalogue records would change: " + ", ".join(changed))
            # All checks and generation finish before any file is changed.
            if args.import_source:
                atomic_write(args.data_dir / manifest["source"]["file"], source_bytes)
                atomic_write(manifest_path, encode(manifest))
            atomic_write(args.output, output_bytes)
            atomic_write(args.report, report_bytes)
        print(json.dumps({key: report[key] for key in (
            "baseline_count", "source_count", "output_count", "added_codes",
            "removed_codes", "modified_baseline_codes")}))
        return 0
    except (OSError, ValueError, KeyError, TypeError) as error:
        parser.exit(1, f"Catalogue generation failed: {error}\n")


if __name__ == "__main__":
    raise SystemExit(main())
