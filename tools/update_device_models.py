#!/usr/bin/env python3
"""Maintain the bundled SDK device catalogue; offline unless --refresh is given.

Discovery/reference acknowledgement: @merlijntishauser's unifi-topology scraper
was useful while investigating catalogue maintenance:
https://github.com/merlijntishauser/unifi-topology/blob/2b460766e638e711384fb2281a9e1b611c480080/scripts/scrape_models.py
https://github.com/tnware/unifi-controller-api/pull/19#issuecomment-4722180806
This implementation uses Ubiquiti's primary metadata, not that scraper's curated
SKU/firmware bindings. No code from the reference scraper is incorporated.

See tools/device-models/README.md for refresh, review and source provenance.
"""
import argparse
import ast
import copy
import hashlib
import json
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from tempfile import NamedTemporaryFile

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "tools/device-models"
CATALOGUE = ROOT / "unifi_controller_api/device-models.json"
PRODUCT_URL = "https://static.ui.com/fingerprint/ui/public.json"
BUNDLE_HOST = "net-fe-static-assets.network-controller.svc.ui.com"
CODE = re.compile(r"[A-Za-z0-9_.+-]{1,64}\Z")
MAX_BYTES = 25_000_000


class CatalogueError(ValueError):
    """Invalid or inconsistent upstream input; no speculative import."""


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise CatalogueError("Duplicate JSON key: " + key)
        result[key] = value
    return result


def reject_constant(value):
    raise CatalogueError("Non-finite JSON number: " + value)


def decode(raw):
    return json.loads(raw, object_pairs_hook=unique_object, parse_constant=reject_constant)


def encode(value, *, sort_keys=True, ensure_ascii=True):
    return (json.dumps(value, indent=4, sort_keys=sort_keys, ensure_ascii=ensure_ascii, allow_nan=False) + "\n").encode()


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def valid_code(value):
    return isinstance(value, str) and CODE.fullmatch(value) is not None


def validate_hardware(rows, minimum=20):
    if not isinstance(rows, dict) or len(rows) < minimum:
        raise CatalogueError("Expected a nonempty hardware catalogue")
    for code, row in rows.items():
        if not valid_code(code) or not isinstance(row, dict):
            raise CatalogueError("Invalid hardware identity")
        if not isinstance(row.get("type"), str) or not row["type"]:
            raise CatalogueError("Missing hardware type: " + code)
        caps = row.get("deviceCapabilities")
        if not isinstance(caps, list) or not all(isinstance(c, str) for c in caps):
            raise CatalogueError("Invalid capabilities: " + code)
        if not isinstance(row.get("adoptability"), str) or not row["adoptability"]:
            raise CatalogueError("Missing adoptability: " + code)
    return rows


def extract_hardware(raw, minimum=20):
    if len(raw) > MAX_BYTES:
        raise CatalogueError("Bundle exceeds input limit")
    candidates = []
    # Decode literal strings as data only: never eval/execute downloaded JS.
    pattern = r"JSON\.parse\(\s*('(?:[^'\\]|\\.)*'|\"(?:[^\"\\]|\\.)*\")\s*\)"
    for match in re.finditer(pattern, raw.decode("utf-8")):
        literal = match.group(1)
        if "deviceCapabilities" not in literal:
            continue
        try:
            value = decode(ast.literal_eval(literal))
        except (ValueError, SyntaxError, TypeError) as error:
            raise CatalogueError("Unrecognized embedded metadata literal") from error
        if isinstance(value, dict) and len(value) >= minimum:
            candidates.append(validate_hardware(value, minimum))
    if len(candidates) != 1:
        raise CatalogueError("Expected one hardware catalogue; found " + str(len(candidates)))
    return candidates[0]


def project_products(raw):
    data = decode(raw)
    if not isinstance(data, dict) or not isinstance(data.get("version"), str) or not data["version"]:
        raise CatalogueError("Missing public catalogue version")
    if not isinstance(data.get("devices"), list) or not data["devices"]:
        raise CatalogueError("Missing public catalogue devices")
    products = []
    for row in data["devices"]:
        if not isinstance(row, dict):
            raise CatalogueError("Invalid public device record")
        unifi = row.get("unifi", {})
        if not isinstance(unifi, dict):
            raise CatalogueError("Invalid unifi metadata")
        network = unifi.get("network")
        if network is None:
            continue  # Protect, UISP, etc. are not Network controller identities.
        if not isinstance(network, dict) or not valid_code(network.get("model")):
            raise CatalogueError("Invalid Network model identity")
        product = row.get("product")
        if not isinstance(product, dict):
            raise CatalogueError("Missing product names")
        projected = {
            "model": network["model"], "type": network.get("type"),
            "id": row.get("id"), "name": product.get("name"),
            "abbreviation": product.get("abbrev"), "sku": row.get("sku"),
        }
        products.append(projected)
    validate_products(products)
    return sorted(products, key=lambda row: (row["model"], row["id"])), data["version"]


def validate_products(rows):
    if not isinstance(rows, list) or not rows:
        raise CatalogueError("Expected nonempty product snapshot")
    for row in rows:
        if not isinstance(row, dict) or not valid_code(row.get("model")):
            raise CatalogueError("Invalid product identity")
        for field in ("id", "type", "name", "abbreviation", "sku"):
            if not isinstance(row.get(field), str) or not row[field].strip():
                raise CatalogueError("Missing product field: " + field)
    return rows


def merge_fields(old, incoming):
    result = copy.deepcopy(old)
    for key, value in incoming.items():
        if isinstance(result.get(key), dict) and isinstance(value, dict):
            result[key] = merge_fields(result[key], value)
        else:
            result[key] = copy.deepcopy(value)
    return result


def generate(baseline, hardware, products):
    if not isinstance(baseline, dict) or not baseline:
        raise CatalogueError("Expected existing SDK catalogue")
    for code, row in baseline.items():
        if not valid_code(code) or not isinstance(row, dict) or not isinstance(row.get("name"), str) or not row["name"].strip():
            raise CatalogueError("Invalid baseline record")
    validate_hardware(hardware, minimum=1)
    validate_products(products)
    index = {}
    for row in products:
        index.setdefault(row["model"], []).append(row)
    result = copy.deepcopy(baseline)
    report: dict = {"appended": [], "updated": [], "pending": [],
              "retained_historical": sorted(set(baseline) - set(hardware)), "deleted": []}
    for code, hardware_row in sorted(hardware.items()):
        rows = index.get(code, [])
        # Same canonical code on different product records is not a safe binding.
        signatures = {tuple(row[k] for k in ("id", "type", "name", "abbreviation", "sku")) for row in rows}
        reason = None
        product = None
        if len(signatures) > 1:
            reason = "ambiguous_product"
        elif rows:
            product = rows[0]
            if product["type"] != hardware_row["type"]:
                reason = "source_type_conflict"
        else:
            reason = "missing_canonical_name"
        if code in baseline and baseline[code].get("type") != hardware_row["type"]:
            reason = "baseline_type_conflict"
        if reason:
            report["pending"].append({"code": code, "reason": reason, "existing": code in baseline})
            # Existing metadata can still refresh when only its name is absent.
            if code not in baseline or reason != "missing_canonical_name":
                continue
        incoming = copy.deepcopy(hardware_row)
        # Friendly names belong to the product source, not incidental bundle keys.
        incoming.pop("name", None)
        incoming.pop("names", None)
        if product is not None:
            incoming = merge_fields(incoming, {
                "name": product["abbreviation"],
                "names": {"abbreviation": product["abbreviation"],
                          "fullName": product["name"], "sku": product["sku"]},
            })
        original = result.get(code, {})
        updated = merge_fields(original, incoming)
        if code not in baseline:
            report["appended"].append(code)
        elif updated != original:
            report["updated"].append({"code": code, "fields": sorted(k for k in updated if k not in original or updated[k] != original[k])})
        result[code] = updated
    report["baseline_models"] = len(baseline)
    report["hardware_models"] = len(hardware)
    report["output_models"] = len(result)
    return result, report


def validate_bundle_url(url, version):
    parsed = urllib.parse.urlsplit(url)
    if not isinstance(version, str) or not re.fullmatch(r"[0-9]+(?:\.[0-9]+){2,3}", version):
        raise CatalogueError("Expected explicit Network frontend version")
    prefix = "/release/" + version + "/unifi/react/js/"
    if (parsed.scheme != "https" or parsed.netloc != BUNDLE_HOST
            or parsed.query or parsed.fragment or not parsed.path.startswith(prefix)
            or not re.fullmatch(r"[A-Za-z0-9_.-]+\.js", parsed.path[len(prefix):])):
        raise CatalogueError("Expected version-pinned Ubiquiti Network JS URL")


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def download(url):
    # No ambient proxies, credentials, redirects or disabled TLS verification.
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    request = urllib.request.Request(url, headers={"User-Agent": "unifi-controller-api-catalogue-maintenance"})
    deadline = time.monotonic() + 60
    try:
        with opener.open(request, timeout=20) as response:
            if response.status != 200:
                raise CatalogueError("Source did not return HTTP 200")
            chunks, size = [], 0
            while True:
                # read1 returns whatever has arrived, so the socket timeout bounds
                # each call and this loop enforces the overall deadline.
                chunk = response.read1(65536)
                if time.monotonic() > deadline:
                    raise CatalogueError("Source exceeded download deadline")
                if not chunk:
                    break
                size += len(chunk)
                if size > MAX_BYTES:
                    raise CatalogueError("Source exceeds input limit")
                chunks.append(chunk)
            return b"".join(chunks)
    except urllib.error.URLError as error:
        raise CatalogueError("Source download failed; check URL, connectivity and TLS") from error


def load_snapshots(directory):
    manifest = decode((directory / "sources.json").read_bytes())
    if not isinstance(manifest, dict) or manifest.get("schema_version") != 1:
        raise CatalogueError("Unsupported source manifest")
    validate_bundle_url(manifest["bundle"]["url"], manifest["bundle"]["version"])
    if manifest["products"]["url"] != PRODUCT_URL:
        raise CatalogueError("Unexpected product catalogue URL")
    values = []
    for key, filename in (("bundle", "hardware.json"), ("products", "products.json")):
        source = manifest[key]
        if not isinstance(source.get("version"), str) or not source["version"]:
            raise CatalogueError("Missing source version")
        if not re.fullmatch(r"[a-f0-9]{64}", source.get("sha256", "")):
            raise CatalogueError("Missing raw source SHA-256")
        raw = (directory / filename).read_bytes()
        if digest(raw) != source.get("snapshot_sha256"):
            raise CatalogueError("Snapshot hash mismatch: " + filename)
        values.append(decode(raw))
    return manifest, validate_hardware(values[0]), validate_products(values[1])


def write_if_changed(path, raw):
    if path.exists() and path.read_bytes() == raw:
        return False
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = None
    try:
        with NamedTemporaryFile(dir=path.parent, prefix="." + path.name, delete=False) as stream:
            temporary = Path(stream.name)
            stream.write(raw)
        temporary.chmod(0o644)
        temporary.replace(path)
    finally:
        if temporary is not None and temporary.exists():
            temporary.unlink()
    return True


def run(args):
    directory, catalogue = args.data_dir, args.catalogue
    manifest, hardware, products = load_snapshots(directory)
    outputs = {}
    if args.bundle_url is not None or args.network_version is not None:
        if not args.refresh or args.bundle_url is None or args.network_version is None:
            raise CatalogueError("Use --bundle-url and --network-version together with --refresh")
    if args.refresh:
        bundle_url = args.bundle_url or manifest["bundle"]["url"]
        version = args.network_version or manifest["bundle"]["version"]
        validate_bundle_url(bundle_url, version)
        bundle_raw, product_raw = download(bundle_url), download(PRODUCT_URL)
        hardware = extract_hardware(bundle_raw)
        products, product_version = project_products(product_raw)
        hardware_bytes, product_bytes = encode(hardware), encode(products)
        manifest = {"schema_version": 1,
                    "bundle": {"url": bundle_url, "version": version, "sha256": digest(bundle_raw), "snapshot_sha256": digest(hardware_bytes)},
                    "products": {"url": PRODUCT_URL, "version": product_version, "sha256": digest(product_raw), "snapshot_sha256": digest(product_bytes)}}
        outputs = {directory / "hardware.json": hardware_bytes,
                   directory / "products.json": product_bytes,
                   directory / "sources.json": encode(manifest)}
    baseline_raw = catalogue.read_bytes()
    baseline = decode(baseline_raw)
    candidate, report = generate(baseline, hardware, products)
    # Do not introduce formatting-only changes when the semantic result is equal.
    candidate_raw = baseline_raw if candidate == baseline else encode(
        {code: candidate[code] for code in sorted(candidate)}, sort_keys=False, ensure_ascii=False)
    report["sources"] = manifest
    report["catalogue_changed"] = candidate != baseline
    targets = {catalogue.resolve(), *(p.resolve() for p in outputs),
               *((directory / f).resolve() for f in ("hardware.json", "products.json", "sources.json"))}
    if args.report is not None and args.report.resolve() in targets:
        raise CatalogueError("Report must not overwrite a catalogue or source input")
    # All parsing, joins and output-path admission precede the first write.
    if not args.check:
        outputs[catalogue] = candidate_raw
        for path, raw in outputs.items():
            write_if_changed(path, raw)
    if args.report is not None:
        write_if_changed(args.report, encode(report))
    print(json.dumps({"catalogue_changed": report["catalogue_changed"],
                      "output_models": len(candidate), "appended": len(report["appended"]),
                      "updated": len(report["updated"]), "pending": len(report["pending"])}))
    return 1 if args.check and candidate != baseline else 0


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--refresh", action="store_true", help="Fetch primary sources, validate, regenerate snapshots and SDK JSON")
    mode.add_argument("--check", action="store_true", help="Offline read-only check; exit 1 when generation would change SDK JSON")
    parser.add_argument("--bundle-url", help="New immutable Network frontend JS URL; requires explicit version")
    parser.add_argument("--network-version", help="Network frontend version matching --bundle-url")
    parser.add_argument("--data-dir", type=Path, default=DATA)
    parser.add_argument("--catalogue", type=Path, default=CATALOGUE)
    parser.add_argument("--report", type=Path, help="Optional JSON change/pending report (not a committed rolling diff)")
    args = parser.parse_args(argv)
    try:
        return run(args)
    except (CatalogueError, OSError, ValueError, KeyError, TypeError) as error:
        print("Catalogue update failed: " + str(error), file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
