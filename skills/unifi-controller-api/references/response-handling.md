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

## Missing helpers and modern resources

Prefer a first-class package helper. If none exists, first verify the endpoint,
method and payload for the target Network version. Similar official API resources
need not have equivalent local/private semantics. Legacy settings also may not
represent modern content-filter or traffic policies; false legacy flags are not
proof that no modern policy is active.

The private `_invoke_api_call` is an unstable, version-bound escape hatch, not a
promised public request interface. If its use is necessary, inspect that exact
implementation, constrain the operation, and keep the integration isolated and
regression-tested. Do not write a second authentication stack or substitute bare
Session writes that omit the SDK's CSRF handling. Missing helper support is a
package improvement candidate, not a reason to expand live scope.

## Model names

Use exact controller model codes, preserving case. A store SKU is not necessarily
a controller code: Dream Router 7 may be `UDMA67A`, not `UDR7`. Friendly-name
coverage depends on the installed model JSON; new hardware can legitimately fall
back to its code. Preserve custom names and historical model identities. Only use
catalogue maintenance tooling when present in the selected repository revision;
never assume an unmerged catalogue refresh shipped with the installed wheel.
