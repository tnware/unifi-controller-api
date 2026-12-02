"""Offline catalogue maintenance and runtime compatibility regressions."""

import copy
import importlib.util
import json
from pathlib import Path

import pytest

from unifi_controller_api.models.device import UnifiDevice
from unifi_controller_api.utils import resolve_model_names

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("catalogue_tool", ROOT / "tools/update_device_models.py")
assert SPEC is not None and SPEC.loader is not None
catalogue = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(catalogue)


def source(models):
    return {"_meta": {"source": "public test source", "scraped_at": "2026-01-01"},
            "models": models}


def binding(sku="NEW-SKU", name="New device"):
    return {"source_key": sku, "expected_name": name, "type": "udm",
            "evidence": "Reviewed manufacturer identity and controller code"}


BASE = {"OLD": {"name": "Old", "names": {"fullName": "Old device"}, "type": "uap",
                "unknown": {"nested": [1, {"historic": True}]}, "ports": {"eth0": "LAN"}}}


def test_additive_union_preserves_complete_records_and_does_not_mutate_inputs():
    baseline = copy.deepcopy(BASE)
    incoming = source({"NEW-SKU": {"name": "New device", "specs": {"ports": 99}},
                       "UNREVIEWED": {"name": "Unverified product"},
                       "OLD": {"name": "Different device"}})
    untouched = copy.deepcopy(incoming)
    result, report = catalogue.merge_catalogue(baseline, incoming, {"CODE": binding()})
    assert baseline == BASE and incoming == untouched
    assert result["OLD"] == BASE["OLD"]
    assert set(result) == {"OLD", "CODE"}
    assert "specs" not in result["CODE"] and "ports" not in result["CODE"]
    assert report["added_codes"] == ["CODE"]
    assert report["unbound_source_keys"] == ["UNREVIEWED"]
    assert report["source_name_conflicts_retained"] == [
        {"code": "OLD", "retained_name": "Old device", "source_name": "Different device"}]


def test_missing_from_source_and_case_sensitive_old_codes_survive():
    result, report = catalogue.merge_catalogue(BASE, source({"SKU": {"name": "New device"}}),
                                             {"old": binding("SKU")})
    assert result["OLD"] == BASE["OLD"] and "old" in result
    assert report["removed_codes"] == [] and report["modified_baseline_codes"] == []


def test_existing_binding_never_overwrites_historical_record():
    result, report = catalogue.merge_catalogue(BASE, source({"NEW-SKU": {"name": "New device"}}),
                                             {"OLD": binding()})
    assert result == BASE
    assert report["binding_conflicts_retained"] == ["OLD"]


@pytest.mark.parametrize("models", [{}, [], {"BAD": None}, {"BAD": {"name": ""}}])
def test_invalid_source_cannot_erase_catalogue(models):
    with pytest.raises(ValueError):
        catalogue.merge_catalogue(BASE, source(models), {})


@pytest.mark.parametrize("data", [b'{"A": 1, "A": 2}', b'{"A": {"name": 1, "name": 2}}',
                                  b'{"number": NaN}', b'{"number": Infinity}', b'{not json'])
def test_rejects_duplicate_and_malformed_json(data):
    with pytest.raises(ValueError):
        catalogue.decode(data)


def test_rejects_oversized_input():
    with pytest.raises(ValueError, match="size limit"):
        catalogue.decode(b" " * (catalogue.MAX_INPUT_BYTES + 1))


@pytest.mark.parametrize("entry", [{"name": "Unexpected rename"}, None])
def test_binding_identity_drift_requires_review(entry):
    incoming = {} if entry is None else {"NEW-SKU": entry}
    incoming["OTHER"] = {"name": "Another product"}
    with pytest.raises(ValueError, match="identity changed or missing"):
        catalogue.merge_catalogue(BASE, source(incoming), {"CODE": binding()})


@pytest.mark.parametrize("field", ["source_key", "expected_name", "type", "evidence"])
def test_binding_needs_explicit_provenance(field):
    incomplete = binding()
    incomplete.pop(field)
    with pytest.raises(ValueError, match="Missing binding"):
        catalogue.merge_catalogue(BASE, source({"NEW-SKU": {"name": "New device"}}),
                                 {"CODE": incomplete})


def test_deterministic_new_key_order():
    incoming = source({"NEW-SKU": {"name": "New device"}})
    first = catalogue.merge_catalogue(BASE, incoming, {"Z": binding(), "A": binding()})
    second = catalogue.merge_catalogue(BASE, incoming, {"A": binding(), "Z": binding()})
    assert catalogue.encode(first) == catalogue.encode(second)
    assert list(first[0]) == ["OLD", "A", "Z"]


def test_checksum_and_path_validation(tmp_path):
    record = {"file": "snapshot.json", "sha256": "0" * 64}
    (tmp_path / record["file"]).write_bytes(b"{}")
    with pytest.raises(ValueError, match="Checksum mismatch"):
        catalogue.pinned_input(tmp_path, record)
    with pytest.raises(ValueError, match="local filename"):
        catalogue.pinned_input(tmp_path, {"file": "../snapshot.json"})


def test_committed_output_reproduces_offline_and_preserves_all_history(monkeypatch):
    import socket
    monkeypatch.setattr(socket, "socket", lambda *a, **k: pytest.fail("Unexpected network access"))
    assert catalogue.main(["--check"]) == 0
    directory = ROOT / "tools/device-models"
    baseline = json.loads((directory / "baseline.json").read_text())
    runtime = json.loads((ROOT / "unifi_controller_api/device-models.json").read_text())
    assert all(runtime[code] == record for code, record in baseline.items())
    assert runtime["UDMA6A8"] == baseline["UDMA6A8"]
    assert runtime["UDMB"]["names"]["fullName"] == "Access Point BeaconHD"
    assert runtime["U7LR"]["names"]["fullName"] == "Access Point AC Long-Range"


def test_real_runtime_resolution_and_unknown_fallback():
    devices = [UnifiDevice(mac="00:00:00:00:00:00", model=code) for code in
               ["UDMA67A", "UDMA6A8", "UALR6V2", "FUTURE-UNKNOWN"]]
    resolve_model_names(devices)
    assert [d.model_name for d in devices] == [
        "Dream Router 7", "Cloud Gateway Fiber", "Access Point U7 Long-Range", "FUTURE-UNKNOWN"]
    devices[0].model_name = "User supplied"
    resolve_model_names(devices)
    assert devices[0].model_name == "User supplied"


def test_cli_drift_and_failed_import_write_nothing(tmp_path):
    output, report = tmp_path / "models.json", tmp_path / "report.json"
    options = ["--output", str(output), "--report", str(report)]
    assert catalogue.main(options) == 0
    first = output.read_bytes(), report.read_bytes()
    assert catalogue.main(options) == 0
    assert (output.read_bytes(), report.read_bytes()) == first
    output.write_bytes(b"drift")
    with pytest.raises(SystemExit) as error:
        catalogue.main(options + ["--check"])
    assert error.value.code == 1 and output.read_bytes() == b"drift"
    invalid = tmp_path / "invalid.json"
    invalid.write_text('{"models": {}}')
    with pytest.raises(SystemExit):
        catalogue.main(options + ["--import-source", str(invalid)])
    assert output.read_bytes() == b"drift" and report.read_bytes() == first[1]


def test_successful_import_pins_bytes_and_reproduces(tmp_path):
    import shutil
    directory = tmp_path / "inputs"
    shutil.copytree(ROOT / "tools/device-models", directory)
    document = json.loads((directory / "upstream-models.json").read_text())
    document["models"]["UNVERIFIED-SKU"] = {"name": "New product needs binding review"}
    document["_meta"]["scraped_at"] = "2026-12-03T00:00:00Z"
    fresh = tmp_path / "fresh.json"
    fresh.write_bytes(catalogue.encode(document))
    options = ["--data-dir", str(directory), "--output", str(tmp_path / "out.json"),
               "--report", str(tmp_path / "report.json")]
    assert catalogue.main(options + ["--import-source", str(fresh)]) == 0
    manifest = json.loads((directory / "sources.json").read_text())
    assert manifest["source"]["sha256"] == catalogue.digest(fresh.read_bytes())
    assert (directory / "upstream-models.json").read_bytes() == fresh.read_bytes()
    assert catalogue.main(options + ["--check"]) == 0
    assert "UNVERIFIED-SKU" not in json.loads((tmp_path / "out.json").read_text())


@pytest.mark.parametrize("mutation", ["remove", "rename"])
def test_write_refuses_to_lose_prior_generated_additions(tmp_path, mutation):
    import shutil
    directory = tmp_path / "inputs"
    shutil.copytree(ROOT / "tools/device-models", directory)
    output, report = tmp_path / "out.json", tmp_path / "report.json"
    options = ["--data-dir", str(directory), "--output", str(output), "--report", str(report)]
    assert catalogue.main(options) == 0
    manifest_path = directory / "sources.json"
    manifest = json.loads(manifest_path.read_text())
    if mutation == "remove":
        manifest["bindings"].pop("UDMA67A")
    else:
        manifest["bindings"]["UDMA67A"]["type"] = "wrong-type"
    manifest_path.write_bytes(catalogue.encode(manifest))
    watched = [manifest_path, directory / "upstream-models.json", output, report]
    before = [path.read_bytes() for path in watched]
    with pytest.raises(SystemExit) as error:
        catalogue.main(options)
    assert error.value.code == 1
    assert [path.read_bytes() for path in watched] == before
