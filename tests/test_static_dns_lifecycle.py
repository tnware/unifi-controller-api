"""Synthetic DNS fixtures; they are preservation contracts, not record-type qualification."""
import copy
import logging
from typing import cast

import pytest

from test_modern_network_resources import Session as RecordingSession, controller, response

RECORD_ID = '11111111-2222-4333-8444-555555555555'
RECORD = {'key': 'example.invalid', 'value': '192.0.2.10', 'record_type': 'A',
          'ttl': 60, 'enabled': True}


def test_created_record_keeps_uuid_ttl_enabled_and_unknown_fields_on_http_201():
    payload = {**RECORD, 'future_input': {'items': [False, None, 0]}}
    before = copy.deepcopy(payload)
    stored = {**payload, '_id': RECORD_ID, 'future_response': {'retained': True}}
    client = controller([response(stored, 201)])
    assert client.create_static_dns_record_v2('selected-site', payload) == stored
    assert payload == before


@pytest.mark.parametrize('record_type', ['A', 'TXT', 'FUTURE_TYPE'])
def test_record_type_and_value_are_passed_as_given_not_coerced_or_validated(record_type):
    payload = {**RECORD, 'record_type': record_type, 'value': 'synthetic opaque value', 'enabled': False}
    client = controller([response({**payload, '_id': RECORD_ID})])
    result = client.create_static_dns_record_v2('selected-site', payload)
    assert result['record_type'] == record_type and result['value'] == payload['value']
    assert result['enabled'] is False
    assert cast(RecordingSession, client.session).calls[0][2]['json'] == payload


@pytest.mark.parametrize('is_os', [False, True])
def test_update_uses_uuid_id_not_dns_key_and_preserves_complete_payload(is_os):
    current = {**RECORD, '_id': RECORD_ID, 'future': {'items': [None, False]}}
    changed = copy.deepcopy(current)
    changed['value'] = '192.0.2.11'
    expected = {**changed, 'future_response': 0}
    client = controller([response(expected)], os=is_os)
    assert client.update_static_dns_record_v2('selected-site', RECORD_ID, changed) == expected
    assert current['value'] == '192.0.2.10'
    assert changed['future'] == current['future']
    method, url, kwargs = cast(RecordingSession, client.session).calls[0]
    assert method == 'PUT'
    prefix = '/proxy/network' if is_os else ''
    assert url == f'https://controller.example{prefix}/v2/api/site/selected-site/static-dns/{RECORD_ID}'
    assert 'example.invalid' not in url and kwargs['json'] == changed


@pytest.mark.parametrize('body', [None, False, 0, 'deleted', {'future': False}, [{'future': None}]])
def test_delete_preserves_nonempty_json_response_without_inventing_an_envelope(body):
    client = controller([response(body)])
    assert client.delete_static_dns_record_v2('selected-site', RECORD_ID) == body
    method, url, kwargs = cast(RecordingSession, client.session).calls[0]
    assert method == 'DELETE' and url.endswith('/static-dns/'+RECORD_ID)
    assert 'json' not in kwargs


def test_dns_payload_and_returned_record_are_not_logged(caplog):
    key = 'synthetic-dns-name-canary.invalid'
    canary = 'synthetic-dns-private-value-canary'
    record = {**RECORD, 'key': key, 'future': {'private': canary}, '_id': RECORD_ID}
    client = controller([response(record), response(record)])
    with caplog.at_level(logging.DEBUG):
        assert client.create_static_dns_record_v2('selected-site', record) == record
        assert client.update_static_dns_record_v2('selected-site', RECORD_ID, record) == record
    assert key not in caplog.text and canary not in caplog.text
