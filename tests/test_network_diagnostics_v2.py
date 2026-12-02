"""Raw-preserving contracts for firewall, enriched configuration and Wi-Fi reads."""
import base64
import copy
import json
import logging
from urllib.parse import parse_qs, urlsplit

import pytest

from unifi_controller_api.exceptions import UnifiAPIError, UnifiDataError
from test_modern_network_resources import controller, response

COLLECTIONS = [
    ('get_firewall_policies_v2', 'firewall-policies'),
    ('get_firewall_zones_v2', 'firewall/zone'),
    ('get_firewall_zone_defaults_v2', 'firewall/zone/defaults'),
    ('get_firewall_zone_matrix_v2', 'firewall/zone-matrix'),
    ('get_wlan_enriched_configuration_v2', 'wlan/enriched-configuration'),
    ('get_wan_enriched_configuration_v2', 'wan/enriched-configuration'),
    ('get_static_dns_devices_v2', 'static-dns/devices'),
    ('get_mdns_services_v2', 'lan/mdns'),
    ('get_firewall_application_blocks_v2', 'firewall-app-blocks'),
    ('get_wireless_links_v2', 'device/wireless-links'),
]
OBJECTS = [
    ('get_firewall_policy_defaults_v2', 'firewall-policies/defaults'),
    ('get_device_wireless_links_v2', 'device/00%3A00%3A5e%3A00%3A53%3A01/wireless-links'),
]
STATISTICS = [
    ('get_wifi_radio_statistics_v2', 'wifi-stats/radios'),
    ('get_wifi_connectivity_statistics_v2', 'wifi-connectivity'),
]
QUERIES = [
    ('get_wifi_connectivity_events_v2', 'wifi-connectivity/events'),
    ('get_wifi_roaming_topology_v2', 'wifi-connectivity/roaming/topology'),
]
ALL = COLLECTIONS + OBJECTS + STATISTICS + QUERIES
QUERY = {'timestampFrom': 0, 'timestampTo': 1_000, 'pageNumber': 0, 'pageSize': 25,
         'fastRoaming': False, 'clientMacs': [], 'future': {'values': [None, False, 0]}}


def invoke(client, case, site='selected-site'):
    name, _ = case
    args = ((0, 1_000) if case in STATISTICS else (copy.deepcopy(QUERY),) if case in QUERIES
            else ('00:00:5e:00:53:01',) if name == 'get_device_wireless_links_v2' else ())
    return getattr(client, name)(site, *args)


@pytest.mark.parametrize('case', ALL)
@pytest.mark.parametrize('is_os', [False, True])
def test_exact_method_path_query_and_existing_transport(case, is_os):
    expected = [{'future': [None, False, {'value': 0}]}] if case in COLLECTIONS else {'future': [None, False, 0]}
    client = controller([response(expected)], os=is_os)
    assert invoke(client, case) == expected
    assert len(client.session.calls) == 1
    method, url, kwargs = client.session.calls[0]
    parsed = urlsplit(url)
    assert method == ('POST' if case in QUERIES else 'GET')
    assert parsed.path == ('/proxy/network' if is_os else '') + '/v2/api/site/selected-site/' + case[1]
    assert kwargs['verify'] is True and kwargs['timeout'] == 8 and kwargs['allow_redirects'] is False
    expected_params = {'start': ['0'], 'end': ['1000']} if case in STATISTICS else {}
    if case[0] == 'get_wifi_connectivity_statistics_v2':
        expected_params.update(apMac=['all'], clientMac=['all'], radioBand=['all'])
    assert parse_qs(parsed.query) == expected_params
    if case in QUERIES:
        assert kwargs['json'] == QUERY
    else:
        assert 'json' not in kwargs


@pytest.mark.parametrize('case', COLLECTIONS)
@pytest.mark.parametrize('data', [[], [{'future': {'items': [False, 0, None]}}]])
def test_collections_keep_empty_results_and_complete_records(case, data):
    assert invoke(controller([response(data)]), case) == data


@pytest.mark.parametrize('case', OBJECTS + STATISTICS + QUERIES)
@pytest.mark.parametrize('data', [{}, {'future': [False, 0, None]}])
def test_objects_are_not_unwrapped_or_normalized(case, data):
    assert invoke(controller([response(data)]), case) == data


@pytest.mark.parametrize('case', COLLECTIONS)
@pytest.mark.parametrize('data', [None, {}, {'data': []}, [None], ['not-a-record']])
def test_bad_collection_shapes_raise_without_an_empty_fallback(case, data):
    client = controller([response(data)])
    with pytest.raises(UnifiDataError):
        invoke(client, case)
    assert len(client.session.calls) == 1


@pytest.mark.parametrize('case', OBJECTS + STATISTICS + QUERIES)
@pytest.mark.parametrize('data', [None, [], 'invalid', False, 1])
def test_bad_object_shapes_raise_without_coercion(case, data):
    client = controller([response(data)])
    with pytest.raises(UnifiDataError):
        invoke(client, case)
    assert len(client.session.calls) == 1


@pytest.mark.parametrize('case', ALL)
@pytest.mark.parametrize('site', ['', ' default ', '../other', 'encoded%2fsite', None])
def test_bad_site_is_rejected_before_network_io(case, site):
    client = controller([])
    with pytest.raises(ValueError):
        invoke(client, case, site)
    assert client.session.calls == []


@pytest.mark.parametrize('case', ALL)
@pytest.mark.parametrize('status', [200, 400, 401, 403, 404, 500])
def test_application_and_http_errors_keep_details_without_fallback(case, status):
    body = {'meta': {'rc': 'error', 'msg': 'api.err.Example'}, 'data': [], 'future': False}
    client = controller([response(body, status)])
    with pytest.raises(UnifiAPIError) as caught:
        invoke(client, case)
    assert caught.value.response_json == body and caught.value.status_code == status
    assert caught.value.method == ('POST' if case in QUERIES else 'GET')
    assert len(client.session.calls) == 1


@pytest.mark.parametrize('case', ALL)
def test_malformed_json_is_not_fabricated_data(case):
    reply = response()
    reply._content = b'<html>not a resource</html>'
    client = controller([reply])
    with pytest.raises(UnifiDataError):
        invoke(client, case)
    assert len(client.session.calls) == 1


@pytest.mark.parametrize('case', ALL)
@pytest.mark.parametrize('status', [204, 307])
def test_no_content_or_redirect_is_not_an_object_or_collection(case, status):
    reply = response({}, status)
    client = controller([reply])
    with pytest.raises(UnifiDataError if status == 204 else UnifiAPIError):
        invoke(client, case)
    assert len(client.session.calls) == 1


@pytest.mark.parametrize('case', STATISTICS)
@pytest.mark.parametrize('start,end', [(True, 1), (0, False), (0.0, 1), (0, 1.0), (-1, 0), (2, 1), (None, 1), ('0', 1)])
def test_invalid_millisecond_window_is_rejected_before_network_io(case, start, end):
    client = controller([])
    with pytest.raises(ValueError):
        getattr(client, case[0])('default', start, end)
    assert client.session.calls == []


@pytest.mark.parametrize('case', STATISTICS)
def test_point_window_keeps_zero_and_no_implicit_time_conversion(case):
    client = controller([response({})])
    getattr(client, case[0])('default', 0, 0)
    assert parse_qs(urlsplit(client.session.calls[0][1]).query)['end'] == ['0']


@pytest.mark.parametrize('case', QUERIES)
@pytest.mark.parametrize('payload', [None, [], '', 0, False])
def test_history_queries_need_a_dict_without_inventing_filter_defaults(case, payload):
    client = controller([])
    with pytest.raises(ValueError):
        getattr(client, case[0])('default', payload)
    assert client.session.calls == []


@pytest.mark.parametrize('case', QUERIES)
def test_history_queries_preserve_body_and_use_the_existing_csrf_owner(case):
    client = controller([response({'data': []})], os=True)
    token = base64.urlsafe_b64encode(json.dumps({'csrfToken': 'synthetic-csrf'}).encode()).decode().rstrip('=')
    client.session.cookies.set('TOKEN', 'header.' + token + '.signature', domain='controller.example')
    payload = copy.deepcopy(QUERY)
    before = copy.deepcopy(payload)
    assert getattr(client, case[0])('default', payload) == {'data': []}
    assert payload == before and client.session.calls[0][2]['json'] == before
    assert client.session.calls[0][2]['headers']['X-Csrf-Token'] == 'synthetic-csrf'
    assert len(client.session.calls) == 1


def test_events_preserve_the_whole_page_and_cursor_without_loading_more():
    page = {'data': [{'id': 'synthetic-event', 'client': {'future': False}}],
            'total_element_count': 75, 'total_page_count': 3, 'page_number': 0,
            'last_event_cursor': {'future': [None, 0]}, 'or_more': True, 'future': {'kept': True}}
    client = controller([response(page)])
    assert client.get_wifi_connectivity_events_v2('default', QUERY) == page
    assert len(client.session.calls) == 1


def test_matrix_and_roaming_graph_are_not_flattened():
    matrix = [{'_id': 'synthetic-zone', 'data': [{'future': {'action': 'example'}}]}]
    graph = {'edges': [{'future': False}], 'vertices': [{'future': [None]}], 'extra': 0}
    client = controller([response(matrix), response(graph)])
    assert client.get_firewall_zone_matrix_v2('default') == matrix
    assert client.get_wifi_roaming_topology_v2('default', QUERY) == graph


def test_firewall_policy_usage_counters_are_preserved_and_can_change_between_reads():
    policy = {'_id': 'example-policy', 'enabled': True, 'action': 'ALLOW', 'index': 1,
              'source': {'zone_id': 'example-source'}, 'destination': {'zone_id': 'example-destination'},
              'hits': 7, 'last_hit': None, 'future': {'kept': False}}
    later = {**policy, 'hits': 8, 'last_hit': 1234}
    client = controller([response([policy]), response([later])])
    first = client.get_firewall_policies_v2('default')
    second = client.get_firewall_policies_v2('default')
    assert first == [policy] and second == [later] and first != second
    assert {k: v for k, v in first[0].items() if k not in ['hits', 'last_hit']} == {
        k: v for k, v in second[0].items() if k not in ['hits', 'last_hit']}


@pytest.mark.parametrize('case', [COLLECTIONS[-2], COLLECTIONS[-1], QUERIES[0], QUERIES[1]])
def test_sensitive_results_are_returned_intact_but_not_logged(case, caplog):
    canary = 'synthetic-sensitive-value'
    item = {'configuration': {'x_passphrase': canary, 'future_password': canary},
            'statistics': {'client': {'name': canary}}, 'future': [False, None]}
    data = [item] if case in COLLECTIONS else {'data': [item], 'cursor': canary}
    client = controller([response(data)])
    with caplog.at_level(logging.DEBUG, logger='unifi_controller_api'):
        assert invoke(client, case) == data
    assert canary not in caplog.text
