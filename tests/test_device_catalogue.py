"""Offline catalogue-maintenance regressions; no controller or live downloads."""
import copy
import importlib.util
import json
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("catalogue_updater", ROOT / "tools/update_device_models.py")
assert SPEC is not None and SPEC.loader is not None
updater = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(updater)


def hardware(kind="uap"):
    return {"type": kind, "deviceCapabilities": ["ACCESS_POINT"], "adoptability": "adoptable",
            "features": {"upstream": True}, "ports": [{"id": 1}]}


def product(code="NEW", **changes):
    row = {"model": code, "id": "product-" + code, "type": "uap", "name": "Access Point " + code,
           "abbreviation": code, "sku": "SKU-" + code}
    row.update(changes)
    return row


def baseline():
    return {"OLD": {"name": "Historic", "type": "uap", "names": {"fullName": "Historic", "unknown": 7},
                    "features": {"unknown": {"keep": True}}, "compliance": {"retained": True},
                    "futureField": [1, 2]}}


def public_catalogue(rows):
    return updater.encode({"version": "public-version", "devices": [
        {"id": r["id"], "sku": r["sku"], "product": {"name": r["name"], "abbrev": r["abbreviation"]},
         "unifi": {"network": {"model": r["model"], "type": r["type"]}},
         "shortnames": ["NOT-A-CANONICAL-CODE"]} for r in rows]})


def bundle(rows):
    # JSON.stringify-compatible literal embedding, without executing JavaScript.
    return ("module.exports=JSON.parse(" + json.dumps(json.dumps(rows)) + ");").encode()


@pytest.fixture
def cli_inputs(tmp_path):
    directory = tmp_path / "data"
    directory.mkdir()
    hw = {"M" + str(i): hardware() for i in range(20)}
    products = [product(code) for code in hw]
    raw_hw, raw_products = updater.encode(hw), updater.encode(products)
    manifest = {"schema_version": 1,
                "bundle": {"url": "https://" + updater.BUNDLE_HOST + "/release/11.0.104.0/unifi/react/js/hardware.hash.js",
                           "version": "11.0.104.0", "sha256": "a" * 64, "snapshot_sha256": updater.digest(raw_hw)},
                "products": {"url": updater.PRODUCT_URL, "version": "v1", "sha256": "b" * 64,
                             "snapshot_sha256": updater.digest(raw_products)}}
    for filename, raw in (("hardware.json", raw_hw), ("products.json", raw_products), ("sources.json", updater.encode(manifest))):
        (directory / filename).write_bytes(raw)
    catalogue = tmp_path / "catalogue.json"
    catalogue.write_bytes(updater.encode(baseline()))
    args = SimpleNamespace(data_dir=directory, catalogue=catalogue, report=None, check=False,
                           refresh=False, bundle_url=None, network_version=None)
    return args, hw, products


def test_exact_join_retains_history_and_unknown_fields_without_mutating_inputs():
    old = baseline()
    hw = {"OLD": hardware(), "NEW": hardware()}
    inputs = copy.deepcopy((old, hw))
    candidate, report = updater.generate(old, hw, [product("OLD"), product()])
    assert candidate["OLD"]["features"] == {"unknown": {"keep": True}, "upstream": True}
    assert candidate["OLD"]["names"]["unknown"] == 7
    assert candidate["OLD"]["compliance"] == {"retained": True}
    assert candidate["OLD"]["futureField"] == [1, 2]
    assert candidate["NEW"]["names"]["fullName"] == "Access Point NEW"
    assert candidate["NEW"]["deviceCapabilities"] == ["ACCESS_POINT"]
    assert (old, hw) == inputs
    assert report["appended"] == ["NEW"]
    again, next_report = updater.generate(candidate, hw, [product("OLD"), product()])
    assert again == candidate
    assert next_report["appended"] == next_report["updated"] == []


def test_historical_only_record_is_preserved():
    candidate, report = updater.generate(baseline(), {"NEW": hardware()}, [product()])
    assert candidate["OLD"] == baseline()["OLD"]
    assert report["retained_historical"] == ["OLD"]
    assert report["deleted"] == []


def test_arrays_replace_atomically_and_nested_unknown_fields_survive():
    old = baseline()
    old["OLD"]["ports"] = [{"legacy": True}]
    candidate, _ = updater.generate(old, {"OLD": hardware()}, [product("OLD")])
    assert candidate["OLD"]["ports"] == [{"id": 1}]
    assert candidate["OLD"]["features"]["unknown"] == {"keep": True}


@pytest.mark.parametrize("reason,rows,kind", [
    ("missing_canonical_name", [product("new")], "uap"),
    ("source_type_conflict", [product("NEW", type="usp")], "usw"),
    ("ambiguous_product", [product(), product(id="different", name="Different")], "uap"),
])
def test_unsafe_new_bindings_stay_pending(reason, rows, kind):
    candidate, report = updater.generate(baseline(), {"NEW": hardware(kind)}, rows)
    assert "NEW" not in candidate
    assert report["pending"] == [{"code": "NEW", "reason": reason, "existing": False}]


def test_existing_conflict_is_retained_entirely():
    old = baseline()
    candidate, report = updater.generate(old, {"OLD": hardware("usw")}, [product("OLD", type="usw")])
    assert candidate == old
    assert report["pending"][0]["reason"] == "baseline_type_conflict"


def test_missing_existing_name_refreshes_hardware_not_name():
    candidate, report = updater.generate(baseline(), {"OLD": hardware()}, [product()])
    assert candidate["OLD"]["names"] == baseline()["OLD"]["names"]
    assert candidate["OLD"]["features"]["upstream"] is True
    assert report["pending"][0]["existing"] is True


def test_products_use_canonical_model_not_sku_shortnames_or_substrings():
    rows, version = updater.project_products(public_catalogue([product()]))
    assert version == "public-version"
    assert rows == [product()]
    hw = {code: hardware() for code in ("NEW", "new", "SKU-NEW", "NOT-A-CANONICAL-CODE", "NE")}
    candidate, report = updater.generate(baseline(), hw, rows)
    assert set(candidate) == {"OLD", "NEW"}
    assert len(report["pending"]) == 4


def test_non_network_products_are_not_projected():
    data = updater.decode(public_catalogue([product()]))
    data["devices"].append({"sku": "CAMERA", "unifi": {"protect": {"model": "CAMERA"}}})
    rows, _ = updater.project_products(updater.encode(data))
    assert rows == [product()]


@pytest.mark.parametrize("field", ["name", "abbreviation", "type", "sku", "id"])
def test_incomplete_product_fields_rejected(field):
    with pytest.raises(updater.CatalogueError):
        updater.validate_products([product(**{field: " "})])


@pytest.mark.parametrize("raw", [b'{"x":1,"x":2}', b'{"x":NaN}', b'{"x":Infinity}'])
def test_invalid_json_rejected(raw):
    with pytest.raises(updater.CatalogueError):
        updater.decode(raw)


def test_literal_extraction_rejects_ambiguous_or_executable_input(tmp_path):
    raw = bundle({"NEW": hardware()})
    assert updater.extract_hardware(raw, minimum=1) == {"NEW": hardware()}
    with pytest.raises(updater.CatalogueError):
        updater.extract_hardware(raw + raw, minimum=1)
    marker = tmp_path / "must-not-exist"
    executable = ("JSON.parse(require('fs').writeFileSync('" + str(marker) + "','executed'))").encode()
    with pytest.raises(updater.CatalogueError):
        updater.extract_hardware(executable, minimum=1)
    assert not marker.exists()


@pytest.mark.parametrize("url", [
    "http://" + updater.BUNDLE_HOST + "/release/11.0.104.0/unifi/react/js/a.js",
    "https://evil.example/release/11.0.104.0/unifi/react/js/a.js",
    "https://user:secret@" + updater.BUNDLE_HOST + "/release/11.0.104.0/unifi/react/js/a.js",
    "https://" + updater.BUNDLE_HOST + "/release/11.0.105.0/unifi/react/js/a.js",
    "https://" + updater.BUNDLE_HOST + "/release/11.0.104.0/unifi/react/js/../a.js",
    "https://" + updater.BUNDLE_HOST + "/release/11.0.104.0/unifi/react/js/a.js?download=1",
])
def test_unpinned_or_untrusted_bundle_urls_rejected(url):
    with pytest.raises(updater.CatalogueError):
        updater.validate_bundle_url(url, "11.0.104.0")


def test_default_and_check_are_offline_and_repeated_generation_is_a_true_noop(cli_inputs, monkeypatch):
    args, _, _ = cli_inputs
    monkeypatch.setattr(updater, "download", lambda url: pytest.fail("offline command fetched a URL"))
    args.check = True
    original = args.catalogue.read_bytes()
    assert updater.run(args) == 1
    assert args.catalogue.read_bytes() == original
    args.check = False
    assert updater.run(args) == 0
    paths = [args.catalogue, *args.data_dir.iterdir()]
    before = {p: (p.read_bytes(), p.stat().st_mtime_ns) for p in paths}
    assert updater.run(args) == 0
    args.check = True
    assert updater.run(args) == 0
    assert before == {p: (p.read_bytes(), p.stat().st_mtime_ns) for p in paths}


def test_snapshot_tampering_fails_before_catalogue_write(cli_inputs):
    args, _, _ = cli_inputs
    original = args.catalogue.read_bytes()
    (args.data_dir / "hardware.json").write_bytes(b"{}")
    with pytest.raises(updater.CatalogueError, match="hash mismatch"):
        updater.run(args)
    assert args.catalogue.read_bytes() == original


def test_refresh_validates_all_sources_before_any_write(cli_inputs, monkeypatch):
    args, hw, _ = cli_inputs
    args.refresh = True
    paths = [args.catalogue, *args.data_dir.iterdir()]
    before = {p: p.read_bytes() for p in paths}
    monkeypatch.setattr(updater, "download", lambda url: b"not-json" if url == updater.PRODUCT_URL else bundle(hw))
    with pytest.raises(ValueError):
        updater.run(args)
    assert before == {p: p.read_bytes() for p in paths}


def test_refresh_and_second_refresh_with_identical_bytes_are_noops(cli_inputs, monkeypatch):
    args, hw, products = cli_inputs
    args.refresh = True
    monkeypatch.setattr(updater, "download", lambda url: public_catalogue(products) if url == updater.PRODUCT_URL else bundle(hw))
    assert updater.run(args) == 0
    paths = [args.catalogue, *args.data_dir.iterdir()]
    before = {p: (p.read_bytes(), p.stat().st_mtime_ns) for p in paths}
    assert updater.run(args) == 0
    assert before == {p: (p.read_bytes(), p.stat().st_mtime_ns) for p in paths}


def test_report_cannot_overwrite_a_source(cli_inputs):
    args, _, _ = cli_inputs
    args.report = args.data_dir / "sources.json"
    before = {p: p.read_bytes() for p in [args.catalogue, *args.data_dir.iterdir()]}
    with pytest.raises(updater.CatalogueError, match="Report must not overwrite"):
        updater.run(args)
    assert before == {p: p.read_bytes() for p in before}


def test_redirect_handler_does_not_forward_requests():
    assert updater.NoRedirect().redirect_request(None, None, 302, "Found", {}, "https://evil.example") is None


def test_committed_snapshots_regenerate_current_json_and_sdk_loads_without_login(monkeypatch):
    _, hw, products = updater.load_snapshots(ROOT / "tools/device-models")
    current = updater.decode((ROOT / "unifi_controller_api/device-models.json").read_bytes())
    candidate, report = updater.generate(current, hw, products)
    assert candidate == current
    assert report["appended"] == report["updated"] == []
    assert current["UDMA67A"]["names"]["fullName"] == "Dream Router 7"
    assert current["UDMB"]["names"]["fullName"] == "Access Point BeaconHD"
    assert current["U7LR"]["names"]["fullName"] == "Access Point AC Long-Range"
    assert current["UALR6v2"]["names"]["fullName"] == "Access Point U6 Long-Range"
    assert all(code not in current for code in ("USPDA2B", "USPDA2C", "USPED18"))
    from unifi_controller_api import UnifiController
    controller = object.__new__(UnifiController)
    controller._device_models = None
    controller.model_db_path = str(ROOT / "unifi_controller_api/device-models.json")
    monkeypatch.setattr(UnifiController, "authenticate", lambda self: pytest.fail("must not authenticate"))
    loaded = controller.load_device_models()
    assert loaded == current
    assert all(row.get("name") and row.get("type") for row in loaded.values())


def test_actual_cli_read_only_check():
    result = subprocess.run([sys.executable, str(ROOT / "tools/update_device_models.py"), "--check"],
                            text=True, capture_output=True, timeout=30)
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout)["catalogue_changed"] is False


def test_incidental_bundle_names_cannot_override_retained_names():
    hw = hardware()
    hw.update({"name": "Unverified", "names": {"fullName": "Unverified"}})
    candidate, _ = updater.generate(baseline(), {"OLD": hw}, [product()])
    assert candidate["OLD"]["name"] == "Historic"
    assert candidate["OLD"]["names"] == baseline()["OLD"]["names"]


def test_new_null_field_is_reported_as_an_update():
    hw = hardware()
    hw["futureNullable"] = None
    _, report = updater.generate(baseline(), {"OLD": hw}, [product("OLD")])
    assert "futureNullable" in report["updated"][0]["fields"]


@pytest.mark.parametrize("failure", [None, "status", "size", "deadline"])
def test_download_bounds_and_transport_policy(monkeypatch, failure):
    closed = []

    class Response:
        status = 503 if failure == "status" else 200
        chunks = iter([b"data", b""])

        def __enter__(self):
            return self

        def __exit__(self, *args):
            closed.append(True)

        def read(self, size):
            assert size == 65536
            return next(self.chunks)

    class Opener:
        def open(self, request, timeout):
            assert request.full_url == updater.PRODUCT_URL
            assert timeout == 20
            return Response()

    def build_opener(*handlers):
        assert len(handlers) == 2
        assert isinstance(handlers[0], updater.urllib.request.ProxyHandler)
        assert handlers[0].proxies == {}
        assert isinstance(handlers[1], updater.NoRedirect)
        return Opener()

    monkeypatch.setattr(updater.urllib.request, "build_opener", build_opener)
    if failure == "size":
        monkeypatch.setattr(updater, "MAX_BYTES", 3)
    if failure == "deadline":
        clock = iter([0, 61])
        monkeypatch.setattr(updater.time, "monotonic", lambda: next(clock))
    if failure:
        with pytest.raises(updater.CatalogueError):
            updater.download(updater.PRODUCT_URL)
    else:
        assert updater.download(updater.PRODUCT_URL) == b"data"
    assert closed == [True]


def test_invalid_refresh_options_do_not_download_or_write(cli_inputs, monkeypatch):
    args, _, _ = cli_inputs
    args.refresh = True
    args.bundle_url = "https://example.invalid/unpinned.js"
    before = args.catalogue.read_bytes()
    monkeypatch.setattr(updater, "download", lambda url: pytest.fail("invalid options fetched a URL"))
    with pytest.raises(updater.CatalogueError):
        updater.run(args)
    assert args.catalogue.read_bytes() == before
