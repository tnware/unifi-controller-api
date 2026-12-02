# Setup and compatibility

## Establish scope first

Ask for the controller HTTPS origin, deployment type and intended read-only task.
Use the origin only, for example `https://controller.example.com` or
`https://controller.example.com:8443`; do not append `/proxy/network` yourself.
UniFi OS normally uses 443 and `is_udm_pro=True`; older software controllers often
use 8443 and `False`. These are conventions, not discovery evidence: respect an
explicitly configured nonstandard port and do not scan alternatives unasked.

Use a local controller account with the minimum permissions needed. A cloud/SSO
login or official API key is not interchangeable with that account. Do not create
accounts, expand permissions or change authentication policy during setup.
The constructor authenticates immediately; installing/importing the package does not.

## Isolated installation

Use the user's existing dependency manager/environment where one exists. For a
new standalone environment, either workflow is sufficient; do not mix managers:

```sh
python -m venv .venv
# POSIX: . .venv/bin/activate
# Windows PowerShell: .venv\Scripts\Activate.ps1
python -m pip install unifi-controller-api
```

Or:

```sh
uv venv
uv pip install --python .venv unifi-controller-api
```

Choose/pin the approved artifact in the consuming project. Stable installation
must not silently become a mutable Git-main install to obtain an unreleased fix.
If an unreleased feature is necessary, explain why and obtain approval for an
exact commit install, then record its source identity. A Git checkout's declared
version alone does not prove it matches a released wheel.

Obtain the **whole skill directory** from one reviewed repository revision:
`SKILL.md`, `references/`, and `scripts/`. If an agent's installer only fetches a
single Markdown file, fetch/review the relative resources too or read the full
checkout directly. Do not guess vendor-specific installation commands. Markdown
skill support is convenient, not necessary for following this procedure.

## Verify without connecting

The commands here assume the SDK repository root. For an installed skill, replace
`skills/unifi-controller-api/` with the actual installed skill directory. It has no
dependency on a repository-relative data file or the current working directory.

```sh
python skills/unifi-controller-api/scripts/read_only_inventory.py --check-install
```

This reports package metadata and whether the actual constructor exposes
`request_timeout`; it does not prompt for secrets or make network requests.
Python 3.9+ is required. PyPI 0.3.2 does not have the later constructor timeout
option. More recent source changes may still declare 0.3.2: use actual signatures
and artifact provenance, not a simplistic version comparison. The example's
transport guard provides a finite timeout on either version without changing the
installed SDK. This compatibility shim is local to the example, not an SDK fix.

## TLS and credentials

Keep certificate verification enabled. Use a hostname matching the certificate;
for a private CA, supply a trusted CA bundle obtained through an approved channel.
Do not download an unverified certificate and automatically trust it. The example
has no insecure-TLS switch and never changes the controller's certificate policy.

Interactive local use:

```sh
python skills/unifi-controller-api/scripts/read_only_inventory.py \
  --url https://controller.example.com --mode unifi-os \
  --ca-bundle /path/to/trusted-ca.pem --site INTERNAL_NAME
```

Omit `--ca-bundle` for a normally trusted certificate. Omit `--site` only when one
accessible site is expected; ambiguous discovery stops before device reads.
Passwords are entered using a local hidden terminal prompt, not through an agent
conversation. The SDK retains credentials in process memory for authentication;
process cleanup is not a claim of cryptographic memory erasure.

For agents/automation, an approved secret provider may supply UTF-8 JSON on stdin
with two nonempty string fields: `username` and `password`. Add
`--credentials-stdin` to the command. No concrete secret-manager command is imposed:
use the operator's authorized integration and pipe/handoff its result without
printing it, recording the JSON in an artifact, or putting secrets in argv or
shell history. Noninteractive use without this explicit handoff fails closed.
The CLI does not save credentials and emits only counts and verification metadata.

## Boundaries of the example

The script allows one exact login POST and at most three exact discovery GETs:
site listing and two basic-device reads for raw/typed agreement. It rejects
redirects (including same-origin redirects), commands, writes, alternate origins
and unexpected endpoints; it disables authentication retries and ambient
proxy/netrc inheritance. If an approved network requires a proxy, stop and adapt
its explicit trust configuration rather than bypassing these restrictions.

The SDK currently lacks public constructor session injection, so the script
briefly patches its Session factory before immediate authentication. This is an
isolated, single-threaded CLI example, **not** a pattern to copy into a concurrent
application. It also suppresses SDK logging while credentials/responses are in
scope and does not print raw exceptions. Unknown device-friendly names do not
block this basic inventory check; model mapping is deliberately off here.

A timeout bounds individual HTTP requests, not the whole operation or every DNS
resolver implementation. There are no retry/poll loops. Report any failed or
blocked check accurately; never fabricate device data to complete setup.
