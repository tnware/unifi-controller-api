import csv
import json
from unittest import mock

from unifi_controller_api import UnifiController, UnifiDevice, UnifiSite


class FakeResponse:
    status_code = 200
    text = ""

    def __init__(self, payload):
        self._payload = payload

    def json(self):
        return self._payload

    def raise_for_status(self):
        return None


class DeviceSession:
    cookies = {}

    def __init__(self, devices_by_site):
        self.devices_by_site = devices_by_site
        self.get_calls = []

    def get(self, url, **kwargs):
        self.get_calls.append(url)
        site = url.split("/api/s/")[1].split("/")[0]
        return FakeResponse({"meta": {"rc": "ok"}, "data": self.devices_by_site.get(site, [])})


def make_controller(session):
    with mock.patch.object(UnifiController, "authenticate"):
        controller = UnifiController("https://controller.example", "user", "password")
    controller.session = session  # type: ignore[assignment]
    return controller


SITES = [UnifiSite(name="default", desc="Main office"), {"name": "branch", "desc": "Branch"}]
DEVICES = {
    "default": [{"mac": "f4:e2:c6:00:00:01", "model": "U7PRO", "name": "office-ap"}],
    "branch": [{"mac": "f4:e2:c6:00:00:02", "model": "USPM24P", "name": "branch-sw"}],
}


def test_devices_report_returns_typed_devices_from_every_site():
    session = DeviceSession(DEVICES)
    controller = make_controller(session)

    report = controller.devices_report(SITES)

    assert [type(device) for device in report] == [UnifiDevice, UnifiDevice]
    assert [device.site_name for device in report] == ["default", "branch"]
    assert [device.model_name for device in report] == [
        "Access Point WiFi 7 Pro",
        "Switch Pro Max 24 PoE",
    ]
    assert all(url.endswith("/stat/device") for url in session.get_calls)


def test_devices_report_uses_a_custom_model_database(tmp_path):
    models = tmp_path / "models.json"
    models.write_text(json.dumps({"U7PRO": {"names": {"fullName": "Custom AP name"}}}))
    controller = make_controller(DeviceSession(DEVICES))

    report = controller.devices_report(SITES[:1], device_models_json_path=str(models))

    assert report[0].model_name == "Custom AP name"


def test_generate_device_report_writes_a_row_per_device(tmp_path):
    output = tmp_path / "report.csv"
    controller = make_controller(DeviceSession(DEVICES))

    controller.generate_device_report(SITES, str(output), fields=["site_name", "name", "model_name"])

    with open(output, newline="", encoding="utf-8") as handle:
        rows = list(csv.DictReader(handle))
    assert rows == [
        {"site_name": "default", "name": "office-ap", "model_name": "Access Point WiFi 7 Pro"},
        {"site_name": "branch", "name": "branch-sw", "model_name": "Switch Pro Max 24 PoE"},
    ]
