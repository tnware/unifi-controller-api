# Response contracts and safe reads

## Inspect installed interfaces

Use the installed package's source/signatures or its matching documentation before
calling optional methods or passing new keywords. Do not assume current main,
an open PR and a published wheel have identical behavior. The guarded inventory
script exercises the common public site/device helpers without requiring newer
constructor keywords.

With an already authenticated client, select the return shape explicitly:

```python
sites = controller.get_unifi_site(include_health=False, raw=True)
raw_devices = controller.get_unifi_site_device(
    site_name=internal_site_name, detailed=False, raw=True,
)
typed_devices = controller.get_unifi_site_device(
    site_name=internal_site_name, detailed=False, raw=False,
)
# Example of a deliberately small output projection:
summary = {"site_count": len(sites), "device_count": len(raw_devices)}
```

Raw rows use dictionary access; typed rows use attributes. Undocumented fields may
be retained in `_extra_fields`; do not discard those when building an integration.
A typed result can omit malformed rows in some SDK paths: where completeness is
important, compare counts and exact identities with raw rows in memory. Do not
print those identities just to prove agreement. Two live reads are not an atomic
snapshot, so report a mismatch honestly and do not retry indefinitely.

## Typed model details

Only methods with a `raw` argument can return models. Other helpers have their
own contracts: collections, JSON objects or scalars, raw Responses and binary
downloads are not interchangeable. Within typed rows:

- Up to 0.4.0, `UnifiClient` has no `_extra_fields`, so `raw=False` drops unknown
  client fields. Later releases keep them, and their `to_dict_list()`/export helpers
  take `extra_fields="merge"` or `"omit"` to treat every model alike.
- `to_dict()` handles unknown fields per model: devices, firewall rules, port
  profiles, events and alarms merge `_extra_fields` back in; sites keep it as a
  nested `_extra_fields` key; WLANs, networks, rogue APs and health data omit it.
  Use raw rows when every controller field must survive conversion or export.
- A row that fails to map is skipped and logged at ERROR. Up to 0.4.0 that log line
  holds **the complete input record**, including a WLAN's `x_passphrase`; later
  releases log only the model and missing field names. Check the installed version
  and keep those logs private. Where completeness matters, releases that offer it
  accept `strict_mapping=True` on the constructor, which raises `UnifiDataError`
  (model and missing field names) instead of skipping the row.
- `UnifiWlanConf.to_dict()` masks `x_passphrase`; the attribute and raw rows do not.
- Attribute names replace hyphens: `tx_bytes-r` becomes `tx_bytes_r`. Raw rows keep
  the controller's spelling.
- For rogue APs, `signal` is the strength in dBm; `rssi` is relative to the noise floor.

## Identifiers and units

- `site_name` takes a site's internal `name`. `move_device_to_site()` takes the
  destination site's `_id` instead.
- Client connection commands (block, unblock, reconnect, guest authorization,
  forget) take MAC addresses. Client record edits (name, note, fixed IP, user group)
  take the record `_id` as `client_id`, for example from `get_client_details()`.
- Device-manager commands (adopt, restart, provision, locate, port power cycle,
  spectrum scan) take MAC addresses. Device record edits (name, LED, disable,
  radios, raw settings) take the device `_id` as `device_id`.
- MAC arguments are normalised to lowercase, colon-separated form before sending.
- Statistics, speed-test and IPS-event windows are Unix milliseconds (`start_ms`,
  `end_ms`). Session and authorization windows are seconds (`start_s`, `end_s`).
  Event, client-history and guest lookbacks are hours. Each report method has its own
  default window; read it from the installed source rather than assuming one.
- After sign-in on UniFi OS, `controller_url` already ends in `/proxy/network`. Build
  `invoke_get_rest_api_call()` URLs from it rather than adding the prefix again.

## Version-specific defects

Releases up to and including 0.3.2 contain these defects. Source after PR #36
(commit `742c823`) fixes them, but a source checkout can still declare 0.3.2, so
inspect the installed implementation before relying on these helpers:

- `devices_report()` always returns an empty list, and `generate_device_report()`
  writes an empty CSV. Instead, read each authorized site with
  `get_unifi_site_device(site_name=..., detailed=True, raw=False)`.
- `get_aps_stats_daily()` requests `stat/report/hourly.user`, which is hourly client
  data, instead of `daily.ap`. Do not report its rows as daily access-point statistics.
- `UnifiClient` and `UnifiPortConf` have no `to_dict()`, and `to_dict_list()`,
  `export_csv()` and `export_json()` skip them silently, writing empty output. Export
  raw rows instead.

Releases up to and including 0.4.0 also skip a whole device in typed reads
(`raw=False`) when its LLDP table holds a field the model doesn't define; the skip
is logged at ERROR. Where every device must appear, read with `raw=True`. Their
`to_dict()` and exports also include devices' `x_authkey` and `x_vwirekey` and
WLANs' `x_iapp_key` in clear text; later releases mask them.

## HTTP is only one success layer

Controllers can return HTTP 200 with `{"meta": {"rc": "error", ...}}`.
Do not treat this envelope as an empty collection or device record. Handling varies
by SDK revision and helper family. The guarded example rejects such envelopes
before older SDK response processing. Unrecognized or malformed JSON is not
permission to return plausible empty data.

`invoke_get_rest_api_call(url, ...)` returns a `requests.Response`. Decode with
`.json()` before examining an envelope; iterating the response yields bytes.
Check the installed signature before supplying its optional timeout argument.
Confirm HTTP status, application status and expected successful shape separately.

On revisions with structured `UnifiAPIError`, properties such as `status_code`,
`method`, `response_json` and `response_text` may aid private diagnosis. Older
revisions may expose fewer fields. Use `getattr`/feature inspection as appropriate.
**Neither the exception string nor structured body is automatically safe to log**:
URLs, authentication reflections and configuration secrets can be embedded there.
Return fixed failure categories and approved numeric status values, not `str(error)`
or full tracebacks. Treat permission failures as failures, not empty success.

## Endpoints without a helper

Prefer a package helper. If none exists, first verify the endpoint, method and
payload for the target Network version. Similar official API resources need not
have equivalent local/private semantics. Site settings flags don't describe every
policy: content filtering, traffic rules, QoS and zone-based firewall policies are
separate resources, so a disabled flag or an empty firewall rule list is not proof
that no policy is active.

From 0.5.0, `request()` and `request_json()` send any request through the client's
signed-in session, with its CSRF handling, timeouts and session renewal. Before
0.5.0, the only route was the private `_invoke_api_call`, an unstable,
version-bound escape hatch: inspect that exact implementation, constrain the
operation, and keep the integration isolated and regression-tested. Do not write a
second authentication stack or substitute bare Session writes that omit the SDK's
CSRF handling. Missing helper support is a
package improvement candidate, not a reason to expand live scope.

## Native packet capture

When present in the installed version, `start_packet_capture_v2`,
`get_packet_capture_status_v2`, `stop_packet_capture_v2` and
`download_packet_capture_v2` use the native Network API, not gateway SSH.
Start/stop require diagnostic-command authorization. Select the exact device MAC,
network configuration `_id` and internal site name. Durations are seconds.

Check activity and coordinate ownership first: capture state and the downloadable
artifact are device-scoped, with no SDK-generated job identity. Start can replace
an existing archive; stop can affect another operator's capture. Command success
may be an empty HTTP 200/204 (`None`); a malformed nonempty acknowledgement is an
error whose outcome must be reconciled through status before retrying. Status is
raw JSON, often a string; do not index it as a fabricated job object or coerce an
unknown state to success. Acknowledgement, active capture, completed upload and
file availability are separate observations.

Download returns gzip archive **bytes**, not JSON, a URL or a local filename. It
uses the existing TLS/session/timeout owner, rejects redirects, bounds the streamed
body with `max_bytes` and closes it after reading or failure. Save locally using
an operator-chosen path and restrictive permissions. Never log capture content,
follow returned URLs, blindly extract tar paths or publish capture files with a
public PR. The helpers don't delete the controller's retained artifact.

Qualify packet visibility with real control traffic before drawing conclusions.
Hardware offload, truncation and unreported capture drops can limit the evidence,
and native capture mode can itself affect the datapath. A changed transfer rate
while capture is active is an observer effect to investigate, not proof of a
specific dropping component. Do not enable SSH or alter offload to unblock this
API path. See the documentation's Packet capture guide for usage and limits.

## Model names

Use exact controller model codes, preserving case. A store SKU is not necessarily
a controller code: Dream Router 7 may be `UDMA67A`, not `UDR7`. Friendly-name
coverage depends on the installed model JSON; new hardware can legitimately fall
back to its code. Preserve custom names and historical model identities. Only use
catalogue maintenance tooling when present in the selected repository revision;
never assume an unmerged catalogue refresh shipped with the installed wheel.
