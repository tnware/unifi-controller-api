"""Typed conversion and export contracts.

Default outputs are pinned to what v0.4.0 produced (fixtures/model_to_dict_v0_4_0.json,
generated from the v0.4.0 tag with tests/model_samples.py), so any change to a
model's to_dict() shape has to update the snapshot deliberately. Uniform handling
of unknown fields is opt-in through the export helpers' `extra_fields` argument.
"""

import csv
import json
from pathlib import Path
from unittest import mock

import pytest
import requests

from unifi_controller_api import UnifiController, export_csv, export_json, to_dict_list
from unifi_controller_api.export import EXTRA_FIELD_MODES
from unifi_controller_api.models import LLDPEntry, UnifiClient, UnifiDevice

from model_samples import EXTRAS, samples

SNAPSHOT = json.loads((Path(__file__).parent / "fixtures" / "model_to_dict_v0_4_0.json").read_text(encoding="utf-8"))
MASK = "********"

# Deliberate changes from v0.4.0 output. Anything else must match the snapshot.
INTENTIONAL_CHANGES = {
    "UnifiDevice": {"x_authkey": MASK},  # device keys are masked by default after 0.4.0
}


# ----------------------------------------------------------- default shapes


@pytest.mark.parametrize("name", sorted(SNAPSHOT))
def test_default_to_dict_matches_v0_4_0(name):
    expected = {**SNAPSHOT[name], **INTENTIONAL_CHANGES.get(name, {})}
    assert json.loads(json.dumps(samples()[name].to_dict())) == expected


def test_device_and_wlan_keys_are_masked_without_touching_the_model():
    device = UnifiDevice(mac="f4:e2:c6:00:00:01", x_authkey="adopt-key", x_vwirekey="uplink-key", x_fingerprint="ab:cd")
    data = device.to_dict()
    assert data["x_authkey"] == data["x_vwirekey"] == MASK
    assert data["x_fingerprint"] == "ab:cd"  # a public fingerprint, not a secret
    assert device.x_authkey == "adopt-key"  # attributes keep the real values

    wlan = samples()["UnifiWlanConf"]
    wlan.x_iapp_key = "iapp-key"
    assert wlan.to_dict()["x_iapp_key"] == wlan.to_dict()["x_passphrase"] == MASK
    assert UnifiDevice(mac="f4:e2:c6:00:00:02").to_dict()["x_authkey"] is None  # unset stays None
    assert to_dict_list([device], extra_fields="merge")[0]["x_authkey"] == MASK


def test_default_export_mode_is_each_models_own_output():
    items = list(samples().values())
    assert to_dict_list(items) == to_dict_list(items, extra_fields="model") == [item.to_dict() for item in items]


# ------------------------------------------------- uniform unknown fields


def test_merge_puts_unknown_fields_at_the_top_level_for_every_model():
    for name, item in samples().items():
        if not getattr(item, "_extra_fields", None):
            continue  # containers and samples without unknown fields
        data = to_dict_list([item], extra_fields="merge")[0]
        assert "_extra_fields" not in data, name
        assert data["unknown_field"] == "kept", name
        assert data["x_unknown_secret"] == MASK, name


def test_merge_keeps_intentional_masking_and_model_values():
    wlan = samples()["UnifiWlanConf"]
    data = to_dict_list([wlan], extra_fields="merge")[0]
    assert data["x_passphrase"] == MASK
    assert data["name"] == "Home"


def test_merge_reaches_nested_models():
    health = samples()["UnifiHealth"]
    data = to_dict_list([health], extra_fields="merge")[0]
    assert data["wlan"]["unknown_field"] == "kept"
    assert data["site_name"] == "default"


def test_omit_keeps_only_modelled_fields_for_every_model():
    for name, item in samples().items():
        data = to_dict_list([item], extra_fields="omit")[0]
        assert "unknown_field" not in json.dumps(data), name
        assert "_extra_fields" not in data, name


def test_raw_dicts_pass_through_every_mode_unchanged():
    raw = {"name": "default", "unknown_field": "kept", "x_passphrase": "wifi-secret"}
    for mode in EXTRA_FIELD_MODES:
        assert to_dict_list([raw], extra_fields=mode) == [raw]


def test_unknown_mode_is_rejected():
    with pytest.raises(ValueError, match="extra_fields"):
        to_dict_list([], extra_fields="all")


def test_export_helpers_accept_the_mode(tmp_path):
    site = samples()["UnifiSite"]
    export_json([site], str(tmp_path / "sites.json"), extra_fields="merge")
    assert json.loads((tmp_path / "sites.json").read_text())[0]["unknown_field"] == "kept"

    export_csv([site], str(tmp_path / "sites.csv"), extra_fields="omit")
    with open(tmp_path / "sites.csv", newline="", encoding="utf-8") as handle:
        header = next(csv.reader(handle))
    assert "unknown_field" not in header and "_extra_fields" not in header


# ------------------------------------------------- conversion preserves data


def make_controller(records):
    def get(url, **kwargs):
        response = requests.Response()
        response.status_code = 200
        response._content = json.dumps({"meta": {"rc": "ok"}, "data": records}).encode()
        return response

    with mock.patch.object(UnifiController, "authenticate"):
        controller = UnifiController("https://controller.example", "user", "password")
    controller.session = mock.Mock(get=get, cookies=requests.cookies.RequestsCookieJar())
    return controller


def test_typed_clients_keep_unknown_fields_without_changing_to_dict():
    record = {"_id": "client1", "mac": "a4:83:e7:12:34:56", "site_id": "site1", "hostname": "laptop", **EXTRAS}
    client = make_controller([record]).get_unifi_site_client("default", raw=False)[0]

    assert isinstance(client, UnifiClient)
    assert client._extra_fields == EXTRAS
    assert client.to_dict() == {"_id": "client1", "mac": "a4:83:e7:12:34:56", "site_id": "site1", "hostname": "laptop"}
    assert to_dict_list([client], extra_fields="merge")[0]["unknown_field"] == "kept"


def test_unknown_lldp_fields_no_longer_drop_the_device():
    record = {
        "mac": "f4:e2:c6:00:00:01",
        "model": "U7PRO",
        "lldp_table": [{"chassis_id": "aa:bb", "local_port_idx": 1, "new_controller_field": "value"}],
    }
    devices = make_controller([record]).get_unifi_site_device("default", detailed=True, raw=False)

    assert len(devices) == 1
    entry = devices[0].lldp_info[0]
    assert isinstance(entry, LLDPEntry)
    assert entry.chassis_id == "aa:bb"
    assert entry._extra_fields == {"new_controller_field": "value"}
    assert devices[0].to_dict()["lldp_info"][0]["new_controller_field"] == "value"


def test_known_lldp_entries_convert_exactly_as_before():
    device = UnifiDevice(mac="f4:e2:c6:00:00:01", lldp_table=[{"chassis_id": "aa:bb", "local_port_idx": 1}])
    assert device.to_dict()["lldp_info"] == [
        {
            "chassis_descr": None,
            "chassis_id": "aa:bb",
            "chassis_id_subtype": None,
            "local_port_idx": 1,
            "local_port_name": None,
            "port_descr": None,
            "port_id": None,
            "power_allocated": None,
            "power_requested": None,
            "is_wired": None,
        }
    ]


@pytest.mark.parametrize(
    "method, record",
    [
        ("get_unifi_site_client", {"_id": "c1", "mac": "a4:83:e7:12:34:56", "site_id": "s1", **EXTRAS}),
        ("get_unifi_site_device", {"mac": "f4:e2:c6:00:00:01", "lldp_table": [{"unexpected": 1}], **EXTRAS}),
        ("get_unifi_site_wlanconf", {"name": "Home", "x_passphrase": "wifi-secret", **EXTRAS}),
    ],
)
def test_raw_mode_returns_controller_records_unchanged(method, record):
    records = [record]
    assert getattr(make_controller(records), method)("default") == records
