---
name: unifi-controller-api
description: Set up and use the Python UniFi client safely.
license: MIT
compatibility: Python 3.9+ with unifi-controller-api installed; live use requires authorized network access and a local controller account.
metadata:
  author: tnware
  version: "1.1"
---

# UniFi Controller API

## When to use

Use this skill when asked to install, connect to, diagnose, or automate a UniFi
Network controller using the `unifi-controller-api` Python package. It is an
agent-neutral procedure: no particular assistant, secret manager, shell, or
private environment is required. If skill installation is unavailable, read this
file and its linked resources directly from the same repository revision.

This is an **unofficial local/private-controller client** using local account
credentials. It is not the official API-key SDK. Consult the
[official UniFi API](https://developer.ui.com/) when choosing an integration; do
not silently switch authentication, endpoints, IDs, pagination or return shapes
because an official resource has a similar name.

## Operating contract

1. Establish the requested outcome and authorization. Setup and investigation
   authorize dependency installation only in the agreed environment, authentication
   and selected reads—not firewall changes, adoption, provisioning, firmware,
   restarts, credential rotation or configuration experiments.
2. Establish the controller origin, UniFi OS versus legacy mode, site scope and
   certificate trust. Obtain missing nonsecret settings from the operator. Never
   guess credentials, request passwords in chat or put them in command arguments.
   Use an approved secret-store handoff or a local password prompt.
3. Inspect the installed distribution version, constructor and relevant methods
   **before connecting**: construction authenticates immediately. A source checkout
   can declare the same version as an older release; record its Git revision too.
   Never imply merged changes are available on PyPI without checking the artifact.
4. Use an isolated environment. Keep TLS verification enabled; use the correct
   hostname and a trusted CA bundle for private certificates. Do not default to
   `verify_ssl=False` or disable warnings to get past certificate failures.
5. Use finite HTTP timeouts and bounded attempts. Prefer `request_timeout` when
   supported. Older releases lack that constructor option: do not pass an invented
   argument or silently continue with unbounded authentication. The accompanying
   isolated CLI example enforces timeouts at the transport boundary on both paths.
6. Start with basic read-only discovery. Use actual internal site names, not UI
   display labels, and never silently pick the first of several sites. Only read
   what is necessary; prefer package helpers over another login implementation.
7. Whitelist output before it reaches logs, chat or files. Avoid full responses,
   cookies, headers, credentials, VPN/network objects, client inventories, MACs,
   serials and device names/addresses unless specifically required and authorized.
   Error strings can contain URLs or controller-reflected values too.
8. Keep mutations separately authorized, scoped and verified. Follow
   [change safety](references/change-safety.md); discovery success grants no write
   permission and an SDK method name is not a safety boundary.

## First successful connection

Follow [setup and compatibility](references/setup.md). Inspect the complete skill
folder before running supplied code; do not pipe downloaded code into a shell.

The commands below assume a repository checkout. If the skill is installed
elsewhere, resolve its actual directory and run that copy of `scripts/read_only_inventory.py`;
do not assume the agent's current working directory contains the repository.

The included example is deliberately limited to site discovery and basic device
counts. It blocks all other requests, including redirects and configuration writes:

```sh
python skills/unifi-controller-api/scripts/read_only_inventory.py --check-install
python skills/unifi-controller-api/scripts/read_only_inventory.py \
  --url https://controller.example.com --mode unifi-os
```

The second command prompts locally for the account and password. For an approved
noninteractive secret-provider handoff, use `--credentials-stdin`; its contract is
in [setup](references/setup.md). Do not paste that input into chat or shell history.
If several sites exist, supply the approved `--site INTERNAL_NAME` explicitly.
Use `--ca-bundle /path/to/trusted-ca.pem` where appropriate.

Report installed version/source identity, verified controller mode/site scope,
which bounded checks ran, safe summary counts, and remaining limitations. Never
claim live access from an offline example test or installation-only check.

## Correct API use

Read [response handling](references/response-handling.md) before expanding beyond
the example. Key rules:

- `get_unifi_site(include_health=False, raw=True)` returns site dictionaries.
  `include_health` has no default. A site's `name` is the internal ID that every
  `site_name` argument takes; `desc` is only its display label.
- `get_unifi_site_device(site_name=..., detailed=False, raw=False)` returns typed
  device objects; `raw=True` returns dictionaries. Choose explicitly.
- `invoke_get_rest_api_call(...)` returns a `requests.Response`, not decoded JSON.
  Its `timeout` parameter is also version-dependent. Inspect the installed API.
- HTTP 200 can still carry `meta.rc == "error"`. Error handling differs by package
  revision. Never interpret an error envelope as a record or empty success.
- Preserve unknown fields and exact model codes; friendly names can lag new
  hardware. Unknown-code fallback does not establish connection failure.
- Look a helper up before writing a request. The documentation's
  [method index](https://tnware.github.io/unifi-controller-api/reference/methods/) lists every public
  `UnifiController` method with its HTTP verb, private endpoint and summary, read
  from the documented release's source. Confirm the signature in the installed package.
- Mind units and identifiers: statistics, speed-test and IPS windows are Unix
  milliseconds, session/authorization windows are seconds, and history lookbacks
  are hours. Connection commands take MAC addresses; record edits take `_id` values.
  See [response handling](references/response-handling.md#identifiers-and-units).
- Releases up to 0.3.2 have helper defects that later source fixes. Check them in
  [version-specific defects](references/response-handling.md#version-specific-defects)
  before relying on device reports, daily AP statistics or model exports.
- For missing helpers, first verify an endpoint against the target Network version.
  The leading-underscore authenticated invoker is private/version-bound, not a
  stable public request API. Do not use it casually or bypass CSRF with bare writes.

## Troubleshooting and limits

Use [troubleshooting](references/troubleshooting.md) for TLS, authentication,
authorization, endpoint and model-mapping differences. Stop on denied access;
do not rotate accounts, change roles, scan alternate controllers or try writes.
Do not enable SDK DEBUG logging on unreviewed credentials/responses just to debug
an older release. Never print an exception object or traceback indiscriminately.

## Resources

- [Setup and compatibility](references/setup.md)
- [Response handling](references/response-handling.md)
- [Authorized change safety](references/change-safety.md)
- [Troubleshooting](references/troubleshooting.md)
- [Executable read-only example](scripts/read_only_inventory.py)
- [Project README](https://github.com/tnware/unifi-controller-api/blob/main/README.md)
- [Documentation](https://tnware.github.io/unifi-controller-api/): guides, the generated
  [method index](https://tnware.github.io/unifi-controller-api/reference/methods/) and
  [Python API reference](https://tnware.github.io/unifi-controller-api/api/unifi_controller_api/), also as
  [Markdown](https://tnware.github.io/unifi-controller-api/api/unifi_controller_api/llms.txt). The site is
  published from each release and its footer names the version and commit; it can be
  newer than the installed artifact.
- [llms.txt](https://tnware.github.io/unifi-controller-api/llms.txt): an index of the
  documentation for language models, with abridged and complete text versions.

Keep this procedure versioned with the package. Validate examples offline in CI
and against any claimed released artifacts; live tests require their own scope,
credentials and transport restrictions. This skill does not grant network access.
