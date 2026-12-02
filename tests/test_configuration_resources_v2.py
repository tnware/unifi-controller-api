"""Synthetic fixtures for raw configuration preservation, not complete controller schemas."""
import pytest

from unifi_controller_api.exceptions import UnifiAPIError, UnifiDataError
from test_modern_network_resources import controller, response

COLLECTIONS = [
    ("get_acl_rules_v2", "acl-rules"),
    ("get_nat_rules_v2", "nat"),
    ("get_static_dns_records_v2", "static-dns"),
    ("get_wlan_defaults_v2", "wlan/defaults"),
]
OBJECTS = [
    ("get_port_profile_defaults_v2", "port-profiles/defaults"),
    ("get_wlan_capabilities_v2", "wlan-capabilities"),
    ("get_wan_defaults_v2", "wan/defaults"),
    ("get_wan_load_balancing_config_v2", "wan/load-balancing/configuration"),
    ("get_wan_load_balancing_status_v2", "wan/load-balancing/status"),
]
ALL = COLLECTIONS + OBJECTS


@pytest.mark.parametrize("helper,resource", ALL)
@pytest.mark.parametrize("is_os", [False, True])
def test_readers_use_exact_site_resource_and_existing_transport(helper, resource, is_os):
    expected = ([{"future": {"enabled": False, "items": [None, 0]}}]
                if (helper, resource) in COLLECTIONS else
                {"future": {"enabled": False, "items": [None, 0]}})
    client = controller([response(expected)], os=is_os)
    assert getattr(client, helper)("selected-site") == expected
    assert len(client.session.calls) == 1
    method, url, kwargs = client.session.calls[0]
    prefix = "/proxy/network" if is_os else ""
    assert method == "GET"
    assert url == "https://controller.example" + prefix + "/v2/api/site/selected-site/" + resource
    assert kwargs["allow_redirects"] is False
    assert kwargs["verify"] is True and kwargs["timeout"] == 8
    assert "json" not in kwargs


@pytest.mark.parametrize("helper,resource", COLLECTIONS)
@pytest.mark.parametrize("records", [[], [{"_id": "synthetic", "unknown": {"retained": True}}]])
def test_collections_preserve_empty_and_nonempty_success(helper, resource, records):
    client = controller([response(records)])
    assert getattr(client, helper)("default") == records


@pytest.mark.parametrize("helper,resource", OBJECTS)
@pytest.mark.parametrize("data", [{}, {"known": None, "future": [False, {"deep": 1}]}])
def test_objects_preserve_nulls_false_flags_and_unknown_fields(helper, resource, data):
    client = controller([response(data)])
    assert getattr(client, helper)("default") == data


@pytest.mark.parametrize("helper,resource", COLLECTIONS)
@pytest.mark.parametrize("data", [None, {}, {"data": []}, [None], ["not-a-record"]])
def test_collection_shape_mismatch_is_not_empty_success(helper, resource, data):
    client = controller([response(data)])
    with pytest.raises(UnifiDataError):
        getattr(client, helper)("default")
    assert len(client.session.calls) == 1


@pytest.mark.parametrize("helper,resource", OBJECTS)
@pytest.mark.parametrize("data", [None, [], "invalid", 5, False])
def test_object_shape_mismatch_is_not_coerced(helper, resource, data):
    client = controller([response(data)])
    with pytest.raises(UnifiDataError):
        getattr(client, helper)("default")
    assert len(client.session.calls) == 1


@pytest.mark.parametrize("helper,resource", ALL)
@pytest.mark.parametrize("status", [200, 400, 401, 403, 404, 500])
def test_application_and_http_errors_raise_without_endpoint_fallback(helper, resource, status):
    body = {"meta": {"rc": "error", "msg": "api.err.Example"}, "unknown": {"detail": True}}
    client = controller([response(body, status)])
    with pytest.raises(UnifiAPIError) as error:
        getattr(client, helper)("default")
    assert error.value.status_code == status
    assert error.value.response_json == body
    assert error.value.method == "GET"
    assert len(client.session.calls) == 1


@pytest.mark.parametrize("helper,resource", ALL)
@pytest.mark.parametrize("site", [" default ", "../other", "encoded%2fsite", "", None])
def test_readers_reject_malformed_site_without_network_io(helper, resource, site):
    client = controller([])
    with pytest.raises(ValueError):
        getattr(client, helper)(site)
    assert client.session.calls == []


def test_wlan_defaults_are_variants_not_a_single_configuration_object():
    variants = [
        {"setting_preference": "example-one", "enabled": False, "future": [None]},
        {"setting_preference": "example-two", "enabled": True, "future": {"extra": 1}},
    ]
    client = controller([response(variants)])
    assert client.get_wlan_defaults_v2("default") == variants


def test_wan_configuration_and_status_are_distinct_and_not_flattened():
    configuration = {"mode": "future-mode", "wan_interfaces": [{"future": 1}]}
    status = {"wan_interfaces": [{"future": 2, "available": False}], "extra": None}
    client = controller([response(configuration), response(status)])
    assert client.get_wan_load_balancing_config_v2("default") == configuration
    assert client.get_wan_load_balancing_status_v2("default") == status
    assert client.session.calls[0][1].endswith("/configuration")
    assert client.session.calls[1][1].endswith("/status")


@pytest.mark.parametrize("helper,resource", ALL)
def test_non_json_is_not_fabricated_configuration(helper, resource):
    reply = response({})
    reply._content = b"<html>not configuration</html>"
    client = controller([reply])
    with pytest.raises(UnifiDataError):
        getattr(client, helper)("default")
    assert len(client.session.calls) == 1


def test_static_dns_a_records_preserve_uuid_ttl_and_enabled_fields():
    record = {'_id': '11111111-2222-4333-8444-555555555555',
              'key': 'example.invalid', 'record_type': 'A', 'value': '192.0.2.10',
              'ttl': 60, 'enabled': True, 'future': {'kept': [False, None]}}
    changed = {**record, 'value': '192.0.2.11'}
    client = controller([response([record]), response([changed]), response([])])
    assert client.get_static_dns_records_v2('default') == [record]
    assert client.get_static_dns_records_v2('default') == [changed]
    assert client.get_static_dns_records_v2('default') == []
    assert len(client.session.calls) == 3
