from unittest import mock

import pytest

from unifi_controller_api import UnifiController


class FakeResponse:
    status_code = 200
    text = ""

    def json(self):
        return {"meta": {"rc": "ok"}, "data": []}

    def raise_for_status(self):
        return None


class StatsSession:
    cookies = {}

    def __init__(self):
        self.request_calls = []

    def request(self, method, url, **kwargs):
        self.request_calls.append((method, url, kwargs))
        return FakeResponse()


def make_controller():
    with mock.patch.object(UnifiController, "authenticate"):
        controller = UnifiController("https://controller.example", "user", "password")
    controller.session = StatsSession()  # type: ignore[assignment]
    return controller


# Each report method and the `stat/report/<interval>.<scope>` endpoint it must call.
REPORTS = [
    ("get_site_stats_5minutes", "5minutes.site"),
    ("get_site_stats_hourly", "hourly.site"),
    ("get_site_stats_daily", "daily.site"),
    ("get_site_stats_monthly", "monthly.site"),
    ("get_aps_stats_5minutes", "5minutes.ap"),
    ("get_aps_stats_hourly", "hourly.ap"),
    ("get_aps_stats_daily", "daily.ap"),
    ("get_client_stats_daily", "daily.user"),
    ("get_client_stats_monthly", "monthly.user"),
    ("get_gateway_stats_5minutes", "5minutes.gw"),
    ("get_gateway_stats_hourly", "hourly.gw"),
    ("get_gateway_stats_daily", "daily.gw"),
    ("get_gateway_stats_monthly", "monthly.gw"),
    ("get_speedtest_results", "archive.speedtest"),
]


@pytest.mark.parametrize("method_name, report", REPORTS)
def test_stats_methods_request_their_own_report(method_name, report):
    controller = make_controller()

    getattr(controller, method_name)("default")

    method, url, _ = controller.session.request_calls[0]
    assert method == "POST"
    assert url == f"https://controller.example/api/s/default/stat/report/{report}"


def test_daily_ap_stats_default_to_ap_attributes_and_filter_by_mac():
    controller = make_controller()

    controller.get_aps_stats_daily("default", mac="F4-E2-C6-AA-BB-CC")

    payload = controller.session.request_calls[0][2]["json"]
    assert payload["attrs"] == ["bytes", "num_sta", "time"]
    assert payload["mac"] == "f4:e2:c6:aa:bb:cc"
