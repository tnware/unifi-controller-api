"""V2 client filters use different names on the wire than in Python."""

from urllib.parse import parse_qsl, urlsplit

import pytest

from test_response_contract_regressions import response_with, v2_controller


@pytest.mark.parametrize("is_os", [False, True])
@pytest.mark.parametrize("resource, options, expected", [
    ("active", {}, {"includeTrafficUsage": "true", "includeUnifiDevices": "true"}),
    ("active", {"include_traffic_usage": False},
     {"includeTrafficUsage": "false", "includeUnifiDevices": "true"}),
    ("active", {"include_unifi_devices": False},
     {"includeTrafficUsage": "true", "includeUnifiDevices": "false"}),
    ("history", {},
     {"onlyNonBlocked": "true", "includeUnifiDevices": "true", "withinHours": "0"}),
    ("history", {"only_non_blocked": False, "within_hours": 24},
     {"onlyNonBlocked": "false", "includeUnifiDevices": "true", "withinHours": "24"}),
    ("history", {"include_unifi_devices": False, "within_hours": 0},
     {"onlyNonBlocked": "true", "includeUnifiDevices": "false", "withinHours": "0"}),
])
def test_v2_client_query(monkeypatch, is_os, resource, options, expected):
    rows = [{"usage_bytes": 0, "future": {"nested": [None, False]}}]
    client, calls = v2_controller(monkeypatch, response_with(rows))
    client.controller_url = "https://controller.example" + ("/proxy/network" if is_os else "")
    get_clients = (client.get_active_clients_v2 if resource == "active"
                   else client.get_offline_clients_v2)
    assert get_clients("west", **options) == rows

    url, = calls
    assert url.split("?")[0] == f"{client.controller_url}/v2/api/site/west/clients/{resource}"
    query = parse_qsl(urlsplit(url).query, keep_blank_values=True)
    assert sorted(query) == sorted(expected.items())
