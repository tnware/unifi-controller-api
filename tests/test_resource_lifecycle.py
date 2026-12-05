"""Synthetic lifecycle contracts; fixtures contain no live controller records."""
import base64
import copy
import json

import pytest
import requests

from test_modern_network_resources import controller, response
from unifi_controller_api.exceptions import UnifiAPIError, UnifiDataError

CASES = [
    ('create_qos_rule_v2', 'POST', '/v2/api/site/selected-site/qos-rules', 'create'),
    ('update_qos_rule_v2', 'PUT', '/v2/api/site/selected-site/qos-rules/example-id', 'update'),
    ('delete_qos_rules_v2', 'POST', '/v2/api/site/selected-site/qos-rules/batch-delete', 'batch'),
    ('create_content_filtering_policy_v2', 'POST', '/v2/api/site/selected-site/content-filtering/create', 'create'),
    ('update_content_filtering_policy_v2', 'PUT', '/v2/api/site/selected-site/content-filtering/example-id', 'update'),
    ('delete_content_filtering_policy_v2', 'DELETE', '/v2/api/site/selected-site/content-filtering/example-id', 'delete'),
    ('create_network_configuration', 'POST', '/api/s/selected-site/rest/networkconf', 'create'),
    ('delete_network_configuration', 'DELETE', '/api/s/selected-site/rest/networkconf/example-id', 'delete'),
    ('update_network_configuration', 'PUT', '/api/s/selected-site/rest/networkconf/example-id', 'update'),
    ('create_dhcp_option', 'POST', '/api/s/selected-site/rest/dhcpoption', 'create'),
    ('update_dhcp_option', 'PUT', '/api/s/selected-site/rest/dhcpoption/example-id', 'update'),
    ('delete_dhcp_option', 'DELETE', '/api/s/selected-site/rest/dhcpoption/example-id', 'delete'),
    ('create_port_profile', 'POST', '/api/s/selected-site/rest/portconf', 'create'),
    ('update_port_profile', 'PUT', '/api/s/selected-site/rest/portconf/example-id', 'update'),
    ('delete_port_profile', 'DELETE', '/api/s/selected-site/rest/portconf/example-id', 'delete'),
    ('create_static_dns_record_v2', 'POST', '/v2/api/site/selected-site/static-dns', 'create'),
    ('update_static_dns_record_v2', 'PUT', '/v2/api/site/selected-site/static-dns/example-id', 'update'),
    ('delete_static_dns_record_v2', 'DELETE', '/v2/api/site/selected-site/static-dns/example-id', 'delete'),
]


def returned(case, body):
    """Port-profile methods return the data list, like the other /api/s methods."""
    return body['data'] if case[2].startswith('/api/s/') else body


def invoke(client, case, site='selected-site', identifier='example-id', payload=None):
    name, _, _, kind = case
    if payload is None:
        payload = {'enabled': False, 'future': {'nested': [None, False, 0]}}
    method = getattr(client, name)
    if kind == 'create':
        return method(site, payload)
    if kind == 'update':
        return method(site, identifier, payload)
    if kind == 'batch':
        return method(site, [identifier])
    return method(site, identifier)


@pytest.mark.parametrize('case', CASES)
@pytest.mark.parametrize('is_os', [False, True])
def test_exact_method_path_payload_csrf_and_existing_transport(case, is_os):
    expected = {'unknown': {'nested': [None, False]}, 'data': [{'future': 1}]}
    client = controller([response(expected)], os=is_os)
    encoded = base64.urlsafe_b64encode(json.dumps({'csrfToken': 'synthetic-csrf'}).encode()).decode().rstrip('=')
    client.session.cookies.set('TOKEN', 'header.'+encoded+'.signature', domain='controller.example')
    payload = {'_id': 'example-id', 'enabled': False, 'future': {'items': [None, 0]}}
    before = copy.deepcopy(payload)
    assert invoke(client, case, payload=payload) == returned(case, expected)
    assert payload == before
    assert len(client.session.calls) == 1
    method, url, kwargs = client.session.calls[0]
    assert method == case[1]
    assert url == 'https://controller.example'+('/proxy/network' if is_os else '')+case[2]
    assert kwargs['verify'] is True and kwargs['timeout'] == 8
    assert kwargs['allow_redirects'] is False
    if is_os:
        assert kwargs['headers']['X-Csrf-Token'] == 'synthetic-csrf'
    if case[3] in ['create', 'update']:
        assert kwargs['json'] == payload
    elif case[3] == 'batch':
        assert kwargs['json'] == ['example-id']
    else:
        assert 'json' not in kwargs


@pytest.mark.parametrize('case', CASES)
@pytest.mark.parametrize('site', ['', None, '../other', ' encoded ', 'encoded%2fsite', 'one/two'])
def test_invalid_site_fails_before_io(case, site):
    client = controller([])
    with pytest.raises(ValueError):
        invoke(client, case, site=site)
    assert client.session.calls == []


@pytest.mark.parametrize('case', [case for case in CASES if case[3] != 'create'])
@pytest.mark.parametrize('identifier', ['', None, '../other', ' id ', 'encoded%2fid', 'one/two', 'id?query', 'id#fragment'])
def test_invalid_ids_are_not_repaired_or_sent(case, identifier):
    client = controller([])
    with pytest.raises(ValueError):
        invoke(client, case, identifier=identifier)
    assert client.session.calls == []


@pytest.mark.parametrize('case', [case for case in CASES if case[3] in ['create', 'update']])
@pytest.mark.parametrize('payload', [[], 'configuration', False, 7])
def test_non_object_payload_fails_without_io(case, payload):
    client = controller([])
    with pytest.raises(ValueError):
        invoke(client, case, payload=payload)
    assert client.session.calls == []


@pytest.mark.parametrize('case', [case for case in CASES if case[3] == 'update'])
def test_mismatched_payload_identity_is_not_silently_rewritten(case):
    client = controller([])
    payload = {'_id': 'different-id', 'future': True}
    with pytest.raises(ValueError):
        invoke(client, case, payload=payload)
    assert payload['_id'] == 'different-id' and client.session.calls == []


@pytest.mark.parametrize('ids', [[], (), 'example-id', None, [None], ['good-id', '../bad']])
def test_batch_delete_requires_nonempty_explicit_id_list(ids):
    client = controller([])
    with pytest.raises(ValueError):
        client.delete_qos_rules_v2('selected-site', ids)
    assert client.session.calls == []


def test_batch_delete_preserves_explicit_order_without_guessing_or_deduplication():
    client = controller([response({'future': False})])
    ids = ['second-id', 'first-id', 'second-id']
    assert client.delete_qos_rules_v2('selected-site', ids) == {'future': False}
    assert client.session.calls[0][2]['json'] == ids
    assert ids == ['second-id', 'first-id', 'second-id']


@pytest.mark.parametrize('case', CASES)
@pytest.mark.parametrize('status', [200, 400, 401, 403, 404, 500])
def test_errors_propagate_without_endpoint_fallback_or_write_replay(case, status):
    body = {'meta': {'rc': 'error', 'msg': 'api.err.Synthetic'}, 'future': {'preserved': True}}
    client = controller([response(body, status)])
    with pytest.raises(UnifiAPIError) as error:
        invoke(client, case)
    assert error.value.status_code == status
    assert error.value.method == case[1]
    assert error.value.response_json == body
    assert len(client.session.calls) == 1


@pytest.mark.parametrize('case', CASES)
def test_non_json_success_is_not_fabricated_configuration(case):
    reply = response({})
    reply._content = b'<html>not JSON</html>'
    client = controller([reply])
    with pytest.raises(UnifiDataError):
        invoke(client, case)
    assert len(client.session.calls) == 1


@pytest.mark.parametrize('case', [case for case in CASES if case[3] in ['create', 'update']])
@pytest.mark.parametrize('data', [None, [], False, 5, 'literal'])
def test_create_and_update_require_objects_but_do_not_invent_schemas(case, data):
    client = controller([response(data)])
    with pytest.raises(UnifiDataError):
        invoke(client, case)


@pytest.mark.parametrize('case', [case for case in CASES if case[3] in ['delete', 'batch']])
@pytest.mark.parametrize('status', [200, 204])
def test_known_empty_deletion_success_needs_no_json_or_second_request(case, status):
    reply = response(status=status)
    reply._content = b''
    client = controller([reply])
    assert invoke(client, case) == ([] if case[2].startswith('/api/s/') else None)
    assert len(client.session.calls) == 1


@pytest.mark.parametrize('case', [case for case in CASES if case[3] in ['delete', 'batch']])
def test_nonempty_whitespace_deletion_body_is_not_accepted_as_empty(case):
    reply = response()
    reply._content = b' '
    with pytest.raises(UnifiDataError):
        invoke(controller([reply]), case)


def test_generic_json_transport_remains_strict_for_empty_http_200():
    reply = response()
    reply._content = b''
    with pytest.raises(UnifiDataError):
        controller([reply]).request_json('DELETE', '/api/example')


def test_qos_preserves_controller_normalization_and_assigned_fields():
    sent = {'enabled': False, 'source': {'matching_target': 'CLIENT', 'port_matching_type': 'ANY'}}
    normalized = {'_id': 'assigned-id', 'index': 9, 'enabled': False, 'source': {'matching_target': 'CLIENT'}, 'future': None}
    client = controller([response(normalized)])
    assert client.create_qos_rule_v2('selected-site', sent) == normalized
    assert sent['source']['port_matching_type'] == 'ANY'


def test_filter_engine_array_and_port_profile_records_are_not_coerced():
    policy = {'enabled': False, 'safe_search': [], 'future': {'retained': 1}}
    envelope = {'meta': {'rc': 'ok', 'future': True}, 'data': [{'_id': 'profile-id', 'forward': 'normalized', 'future': []}]}
    client = controller([response(policy), response(envelope)])
    assert client.create_content_filtering_policy_v2('selected-site', policy) == policy
    assert client.create_port_profile('selected-site', {'name': 'example'}) == envelope['data']


@pytest.mark.parametrize('case', [case for case in CASES if case[0].endswith('port_profile') and case[3] != 'delete'])
@pytest.mark.parametrize('body', [{'meta': {'rc': 'ok'}}, {'meta': {'rc': 'ok'}, 'data': {'_id': 'x'}}])
def test_port_profile_writes_need_a_data_list(case, body):
    with pytest.raises(UnifiDataError, match='may still have been applied'):
        invoke(controller([response(body)]), case)


@pytest.mark.parametrize('case', CASES)
def test_timeouts_do_not_trigger_another_write(case):
    client = controller([requests.exceptions.Timeout('synthetic timeout')])
    with pytest.raises(UnifiAPIError):
        invoke(client, case)
    assert len(client.session.calls) == 1
