import csv
import logging
from dataclasses import dataclass

from unifi_controller_api import UnifiClient, export_csv, to_dict_list
from unifi_controller_api.models import UnifiPortConf


def make_client():
    return UnifiClient(_id="c1", mac="a4:83:e7:12:34:56", site_id="s1", hostname="laptop", ip="192.168.1.50")


def test_client_to_dict_leaves_out_unset_fields():
    assert make_client().to_dict() == {
        "_id": "c1",
        "mac": "a4:83:e7:12:34:56",
        "site_id": "s1",
        "hostname": "laptop",
        "ip": "192.168.1.50",
    }


def test_port_profile_to_dict_keeps_id_and_extra_fields():
    profile = UnifiPortConf(_id="p1", name="Cameras", poe_mode="auto")
    profile._extra_fields = {"tagged_vlan_mgmt": "auto"}

    data = profile.to_dict()

    assert data["_id"] == "p1"
    assert data["name"] == "Cameras"
    assert data["tagged_vlan_mgmt"] == "auto"
    assert "site_id" not in data
    assert "_extra_fields" not in data


def test_export_csv_writes_typed_clients(tmp_path):
    output = tmp_path / "clients.csv"

    export_csv([make_client()], str(output), fields=["mac", "hostname", "ip"])

    with open(output, newline="", encoding="utf-8") as handle:
        rows = list(csv.DictReader(handle))
    assert rows == [{"mac": "a4:83:e7:12:34:56", "hostname": "laptop", "ip": "192.168.1.50"}]


def test_to_dict_list_falls_back_to_asdict_for_other_dataclasses():
    @dataclass
    class Plain:
        name: str = "switch"

    assert to_dict_list([Plain()]) == [{"name": "switch"}]


def test_to_dict_list_warns_about_items_it_cannot_convert(caplog):
    with caplog.at_level(logging.WARNING, logger="unifi_controller_api"):
        result = to_dict_list([object()])

    assert result == []
    assert "Skipping object in export" in caplog.text
