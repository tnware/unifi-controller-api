"""Native capture lifecycle and streamed-download contracts; no live controller."""
import base64
import gzip
import io
import json
from unittest.mock import Mock

import pytest
import requests
from requests.adapters import BaseAdapter

from unifi_controller_api.exceptions import UnifiAPIError, UnifiDataError
from test_modern_network_resources import controller, response

MAC = '00:00:5e:00:53:01'
ENCODED_MAC = '00%3A00%3A5e%3A00%3A53%3A01'
ARCHIVE = gzip.compress(b'synthetic capture data', mtime=0)
METHODS = ['start_packet_capture_v2', 'get_packet_capture_status_v2',
           'stop_packet_capture_v2', 'download_packet_capture_v2']


def invoke(client, method, site='selected-site', mac=MAC, **kwargs):
    args = ('network-id',) if method == 'start_packet_capture_v2' else ()
    return getattr(client, method)(site, mac, *args, **kwargs)


def binary_reply(body=ARCHIVE, status=200):
    reply = response(None, status)
    reply._content = False
    reply.raw = io.BytesIO(body)
    reply.close = Mock(wraps=reply.close)
    return reply


@pytest.mark.parametrize('is_os', [False, True])
@pytest.mark.parametrize('method', METHODS)
def test_exact_lifecycle_contract_and_transport(method, is_os):
    reply = binary_reply() if method.startswith('download') else response('CAPTURING')
    client = controller([reply], os=is_os)
    token = base64.urlsafe_b64encode(json.dumps({'csrfToken': 'csrf-test'}).encode()).decode().rstrip('=')
    client.session.cookies.set('TOKEN', 'header.' + token + '.signature')
    actual = invoke(client, method)
    assert actual == (ARCHIVE if method.startswith('download') else 'CAPTURING')
    verb, url, kw = client.session.calls[0]
    suffix = {'start_packet_capture_v2': 'pcap-start',
              'stop_packet_capture_v2': f'pcap-stop/{ENCODED_MAC}',
              'get_packet_capture_status_v2': f'pcap-status/{ENCODED_MAC}',
              'download_packet_capture_v2': f'pcap-get/{ENCODED_MAC}'}[method]
    assert url.endswith(('/proxy/network' if is_os else '') + '/v2/api/site/selected-site/' + suffix)
    assert verb == ('POST' if method.startswith(('start', 'stop')) else 'GET')
    assert kw['verify'] is True and kw['timeout'] == 8 and kw['allow_redirects'] is False
    if verb == 'POST' and is_os:
        assert kw['headers']['X-Csrf-Token'] == 'csrf-test'
    if method.startswith('start'):
        assert kw['json'] == {'cmd': 'pcap-start', 'mac': MAC, 'network_id': 'network-id',
                              'traffic_type': 'WIRED', 'duration': 30}
    elif method.startswith('stop'):
        assert kw['json'] == {'cmd': 'pcap-stop'}
    else:
        assert 'json' not in kw
    if method.startswith('download'):
        assert kw['stream'] is True
        reply.close.assert_called_once()
    else:
        assert 'stream' not in kw  # preserve older request defaults


@pytest.mark.parametrize('mac', ['00-00-5E-00-53-01', '0000.5e00.5301', '00005e005301'])
def test_mac_normalization(mac):
    client = controller([response('NOT_FOUND')])
    invoke(client, 'get_packet_capture_status_v2', mac=mac)
    assert client.session.calls[0][1].endswith('/pcap-status/' + ENCODED_MAC)


@pytest.mark.parametrize('method', METHODS)
@pytest.mark.parametrize('site,mac', [('../escape', MAC), (' default ', MAC), ('default', '../escape'),
                                     ('default', None), ('default', '00:00:5e:00:53:0100')])
def test_invalid_targets_never_reach_transport(method, site, mac):
    client = controller([])
    with pytest.raises(ValueError):
        invoke(client, method, site=site, mac=mac)
    assert client.session.calls == []


@pytest.mark.parametrize('kwargs', [{'duration': True}, {'duration': 29}, {'duration': 301},
                                    {'duration': 30.0}, {'traffic_type': 'ANY'},
                                    {'radio_bands': []}, {'traffic_type': 'WIRELESS'},
                                    {'traffic_type': 'WIRELESS', 'radio_bands': [None]}])
def test_invalid_start_options_never_send(kwargs):
    client = controller([])
    with pytest.raises(ValueError):
        invoke(client, METHODS[0], **kwargs)
    assert client.session.calls == []


def test_wireless_body_and_raw_ack_preserve_values():
    ack = {'future': [False, None], 'data': {'unknown': 0}}
    client = controller([response(ack)])
    bands = ['na', 'ng']
    assert invoke(client, METHODS[0], traffic_type='WIRELESS', radio_bands=bands, duration=300) == ack
    assert client.session.calls[0][2]['json']['radio_bands'] == bands
    assert bands == ['na', 'ng']


@pytest.mark.parametrize('status', ['NOT_FOUND', 'CAPTURING', 'FUTURE_STATE', {'future': False}, None])
def test_status_is_raw_and_does_not_invent_readiness(status):
    assert invoke(controller([response(status)]), METHODS[1]) == status


@pytest.mark.parametrize('method', METHODS)
@pytest.mark.parametrize('status', [200, 400, 401, 403, 404, 500])
def test_controller_errors_not_capture_results(method, status):
    body = {'meta': {'rc': 'error', 'msg': 'api.err.Example'}, 'future': False}
    reply = response(body, status)
    reply._content_consumed = True
    reply.close = Mock(wraps=reply.close)
    client = controller([reply])
    with pytest.raises(UnifiAPIError) as caught:
        invoke(client, method)
    assert caught.value.response_json == body
    assert caught.value.status_code == status
    assert len(client.session.calls) == 1
    if method.startswith('download'):
        reply.close.assert_called_once()


@pytest.mark.parametrize('body', [b'', b'<html>login</html>', b'{}', b'not a capture'])
def test_non_archive_success_is_rejected_and_closed(body):
    reply = binary_reply(body)
    with pytest.raises(UnifiDataError, match='gzip'):
        invoke(controller([reply]), METHODS[3])
    reply.close.assert_called_once()


@pytest.mark.parametrize('limit', [True, False, 0, -1, 1.0, None])
def test_bad_download_limit_fails_before_io(limit):
    client = controller([])
    with pytest.raises(ValueError):
        invoke(client, METHODS[3], max_bytes=limit)
    assert not client.session.calls


def test_download_size_bound_and_timeout():
    reply = binary_reply()
    client = controller([reply])
    with pytest.raises(UnifiDataError, match='max_bytes'):
        invoke(client, METHODS[3], max_bytes=3, timeout=2)
    reply.close.assert_called_once()
    assert client.session.calls[0][2]['timeout'] == 2
    assert invoke(controller([binary_reply()]), METHODS[3], max_bytes=len(ARCHIVE)) == ARCHIVE


def test_stream_failure_closes_and_never_returns_partial_bytes():
    reply = binary_reply()
    def chunks(**kwargs):
        yield b'\x1f\x8b'
        raise requests.ConnectionError('synthetic interrupted download')
    reply.iter_content = chunks
    with pytest.raises(UnifiAPIError, match='Capture download failed'):
        invoke(controller([reply]), METHODS[3])
    reply.close.assert_called_once()


def test_real_session_stream_renewal_and_redirect_fence():
    class Adapter(BaseAdapter):
        def __init__(self):
            self.sent = []
            self.replies = []
        def send(self, request, **kwargs):
            self.sent.append((request, kwargs))
            reply = binary_reply(b'{}', 401 if len(self.sent) == 1 else 307)
            reply.request = request
            reply.url = request.url
            reply.headers['Location'] = 'https://external.example/capture'
            self.replies.append(reply)
            return reply
        def close(self):
            pass
    client = controller([])
    client.session = requests.Session()
    client.session.trust_env = False
    adapter = Adapter()
    client.session.mount('https://', adapter)
    client.auth_retry_enabled = True
    client.auth_retry_count = 1
    client._username, client._password = 'synthetic', 'synthetic'
    client.authenticate = Mock()
    with pytest.raises(UnifiAPIError, match='redirect refused'):
        invoke(client, METHODS[3])
    assert len(adapter.sent) == 2
    assert all(request.url.startswith('https://controller.example/') and kw['stream']
               for request, kw in adapter.sent)
    assert all(reply.close.call_count >= 1 for reply in adapter.replies)
    client.authenticate.assert_called_once()


@pytest.mark.parametrize('method', METHODS[:1] + METHODS[2:3])
@pytest.mark.parametrize('code', [200, 204])
def test_empty_successful_command_ack_does_not_hide_committed_capture(method, code):
    reply = response(None, code)
    reply._content = b''
    assert invoke(controller([reply]), method) is None


@pytest.mark.parametrize('method', METHODS[:1] + METHODS[2:3])
def test_malformed_command_ack_requires_status_reconciliation(method):
    reply = response()
    reply._content = b'not JSON'
    with pytest.raises(UnifiDataError, match='read the state back'):
        invoke(controller([reply]), method)


@pytest.mark.parametrize('authentication_fails', [False, True])
def test_streams_close_after_exhausted_or_failed_authentication(authentication_fails):
    from unifi_controller_api.exceptions import UnifiAuthenticationError
    first, second = binary_reply(b'{}', 401), binary_reply(b'{}', 401)
    client = controller([first, second])
    client.auth_retry_enabled = True
    client._username, client._password = 'synthetic', 'synthetic'
    client.authenticate = Mock(side_effect=UnifiAuthenticationError('synthetic') if authentication_fails else None)
    with pytest.raises(UnifiAuthenticationError):
        invoke(client, METHODS[3])
    assert first.close.call_count >= 1
    if not authentication_fails:
        second.close.assert_called_once()


class CountingBody(io.BytesIO):
    """A response body that records how many bytes were read from it."""

    def __init__(self, data):
        super().__init__(data)
        self.bytes_read = 0

    def read(self, size=-1):
        chunk = super().read(size)
        self.bytes_read += len(chunk)
        return chunk


BIG = 4 * 1024 * 1024
LIMIT = 65536 + 8192  # the kept prefix plus one chunk


@pytest.mark.parametrize('status', [404, 500])
def test_streamed_error_body_is_read_only_up_to_a_limit(status):
    reply = binary_reply(b'x' * BIG, status)
    body = CountingBody(b'x' * BIG)
    reply.raw = body
    client = controller([reply])
    with pytest.raises(UnifiAPIError) as caught:
        invoke(client, METHODS[3])
    assert caught.value.status_code == status
    assert body.bytes_read <= LIMIT
    assert caught.value.response_json is None and len(caught.value.response_text) <= 65536
    reply.close.assert_called()


def test_small_streamed_error_body_keeps_its_json():
    error = {'meta': {'rc': 'error', 'msg': 'api.err.Example'}}
    reply = binary_reply(json.dumps(error).encode(), 400)
    with pytest.raises(UnifiAPIError) as caught:
        invoke(controller([reply]), METHODS[3])
    assert caught.value.response_json == error
    assert 'api.err.Example' in str(caught.value)


def test_streamed_redirect_body_is_not_read_by_requests():
    body = CountingBody(b'x' * BIG)

    class Adapter(BaseAdapter):
        def send(self, request, **kwargs):
            reply = requests.Response()
            reply.status_code = 307
            reply.headers['Location'] = 'https://external.example/capture'
            reply.raw = body
            reply.url = request.url
            reply.request = request
            return reply

        def close(self):
            pass

    client = controller([])
    client.session = requests.Session()
    client.session.trust_env = False
    client.session.mount('https://', Adapter())
    with pytest.raises(UnifiAPIError, match='redirect refused'):
        invoke(client, METHODS[3])
    # requests would otherwise read the whole body to prepare Response.next.
    assert body.bytes_read <= LIMIT
