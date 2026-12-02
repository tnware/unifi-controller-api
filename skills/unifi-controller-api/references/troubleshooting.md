# Bounded troubleshooting

- **Import/distribution missing:** verify the selected virtual environment and use
  its Python/pip consistently. Distribution is `unifi-controller-api`; import is
  `unifi_controller_api`. An installation-only check proves no controller access.
- **Unexpected constructor keyword:** inspect the installed signature. In particular,
  published 0.3.2 lacks `request_timeout`, while later source may still declare
  0.3.2. Use matching examples or the guarded compatibility example; do not silently
  fall back to unbounded requests or an unapproved Git install.
- **TLS verification failed:** verify origin/hostname, chain and the approved CA
  bundle. Do not switch off verification, suppress warnings or auto-trust a
  certificate retrieved over an unverified connection.
- **Authentication failed:** verify local account versus SSO/API-key credentials,
  UniFi OS versus legacy mode and exact origin/port with the operator. Do not guess
  passwords, rotate accounts, disable MFA or increase roles. A login is an audit
  event even when all later operations are read-only.
- **401/403:** distinguish expired authentication from insufficient authorization.
  Stop on denied access. Don't automatically try alternate accounts or private and
  official API backends. The example disables retries to avoid authentication loops.
- **Redirect blocked:** the example intentionally stops before following any
  redirect. Inspect the destination privately and confirm the canonical origin,
  application path and mode. Do not automatically forward credentials or relax the
  allowlist, even for a same-origin redirect.
- **Multiple/no accessible sites:** request the exact authorized internal site name.
  Don't select the first site or substitute its display label. The example checks
  membership in the accessible site roster before device reads.
- **200 but no expected data:** inspect the envelope in a protected context; check
  `meta.rc`, JSON validity and actual shape. Empty success, denied access and an
  unsupported endpoint must remain distinct outcomes.
- **404/405:** establish which controller/Network version and API family owns the
  resource. A missing GET-by-ID does not prove a collection is unavailable. Do not
  probe alternate write verbs to discover an endpoint.
- **Raw/typed inventory mismatch:** data can change between reads or typed parsing
  can omit a malformed row. Report incomplete verification, inspect safe schema
  details privately and allow at most a separately justified bounded retry.
- **Empty device report or export file:** on 0.3.2 and earlier, `devices_report()`,
  `generate_device_report()` and exports of client or port-profile models return
  nothing. See [version-specific defects](response-handling.md#version-specific-defects).
  Empty output is not evidence that the site has no devices or clients.
- **Daily access-point statistics look hourly or client-shaped:** the same releases
  request the wrong report from `get_aps_stats_daily()`. Check the installed source.
- **Model code instead of friendly name:** check the installed catalogue and exact
  code/case. This is not proof of adoption or connectivity failure. Never replace
  the older model list wholesale with a store scrape.
- **Write failed despite successful reads:** confirm authorization and matching SDK
  CSRF/payload handling. Re-read the target before retrying; successful reads are
  neither write permission nor evidence the failed write had no effect.

Do not enable broad DEBUG logging or print full `UnifiAPIError` values to resolve
these issues. SDK errors can contain controller-reflected text and older auth
logging can expose response bodies. Even INFO output names sites, URLs and MAC
addresses. Up to 0.4.0, the event query and user-group edit helpers also log their
request payloads at INFO, failed requests log the controller's error text, and a
record that fails to map is logged at ERROR in full, including WLAN passphrases;
later releases log none of those. Whitelist only the necessary nonsecret fields
before any diagnostic output or retention. Report a blocker instead of fabricating
success or trying unrelated network changes.
