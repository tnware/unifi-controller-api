"""Live site topology is a GET, distinct from the Wi-Fi roaming query."""

import pytest

from test_modern_network_resources import ORIGIN, controller, response
from unifi_controller_api.exceptions import UnifiAPIError, UnifiDataError


@pytest.mark.parametrize("is_os", [False, True])
@pytest.mark.parametrize("snapshot", [
    {"vertices": [], "edges": []},
    {
        "gateway_mac": "00:00:5e:00:53:01",
        "vertices": [
            {"type": "DEVICE", "mac": "00:00:5e:00:53:01"},
            {"type": "CLIENT", "mac": "00:00:5e:00:53:02", "future": False},
        ],
        "edges": [{"uplink_mac": "00:00:5e:00:53:01", "downlink_mac": "00:00:5e:00:53:02",
                   "uplink_port_number": 3, "rate_mbps": 1000, "future": {"value": None}}],
        "future": [False, None],
    },
    {"future": "no required keys"},
])
def test_live_snapshot_preserves_the_whole_object(is_os, snapshot):
    client = controller([response(snapshot)], os=is_os)
    assert client.get_site_topology_v2("west") == snapshot
    (method, url, kwargs), = client.session.calls
    assert method == "GET"
    assert url == ORIGIN + ("/proxy/network" if is_os else "") + "/v2/api/site/west/topology/snapshot/live"
    assert "json" not in kwargs and not kwargs.get("params")
    assert kwargs["verify"] is True and kwargs["timeout"] == 8
    assert kwargs["allow_redirects"] is False


@pytest.mark.parametrize("site", ["", "../west", "west?extra", "west/east"])
def test_live_snapshot_validates_site_before_io(site):
    client = controller([])
    with pytest.raises(ValueError):
        client.get_site_topology_v2(site)
    assert not client.session.calls


@pytest.mark.parametrize("body, error", [
    ([], UnifiDataError), (None, UnifiDataError), ("invalid", UnifiDataError),
    ({"meta": {"rc": "error", "msg": "api.err.NoPermission"}, "data": []}, UnifiAPIError),
])
def test_live_snapshot_rejects_non_objects_and_api_errors(body, error):
    client = controller([response(body)])
    with pytest.raises(error):
        client.get_site_topology_v2("west")
    assert len(client.session.calls) == 1
