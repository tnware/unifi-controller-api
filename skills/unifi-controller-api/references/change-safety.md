# Authorized change safety

The default setup/discovery procedure does not authorize configuration writes.
The included guarded example cannot be used to execute them. Never remove its
restrictions to make an unrelated operation succeed; prepare a separately scoped
operator workflow after approval.

## Before a write

- Establish the exact controller, site, resource ID and intended field changes.
  Re-read the current object; don't act from a remembered name or stale inventory.
- Confirm the matching SDK method, request shape, application-level error handling
  and CSRF behavior for the installed revision and target controller version.
- Explain affected traffic and failure domains. A gateway is the live network edge;
  rule creation, route edits, VLAN changes, adoption, provisioning and firmware
  operations are not harmless API smoke tests.
- Obtain explicit approval for the concrete mutation, acceptance checks and recovery
  path. Do not infer it from permission to authenticate or list devices.
- Preserve adjacent fields and identities. Prefer the smallest field update; if a
  full object is required, retain unknown and unrelated fields without publishing
  the object. Existing secret fields stay in the protected execution context.
- Prepare restoration of the exact prior state using the same object identity,
  accounting for controller provisioning delay. Do not create broad backup dumps
  containing credentials or private configurations as a convenience.

## Execute and verify

Use the matching package mutation helper when available. Non-GET UniFi OS requests
can require CSRF handling; don't replace the authenticated SDK path with a bare
`session.put/post`. This is not permission to call its private invoker blindly.

After an error or timeout, read the exact object before retrying. A request might
have committed even if its response was lost. Never blindly replay create/delete
or device commands. HTTP success, an SDK return value and actual network behavior
are separate observations.

Read back the target and verify that only approved fields changed. Then test from
the affected network/client, not merely from the API host:

- Intended blocked/changed traffic behaves as requested.
- Necessary allowed traffic still works.
- Adjacent networks/routes/DNS/services remain unchanged.

Keep provisioning waits bounded. Restore the approved prior state if the acceptance
criteria fail, and verify the restoration. Stop if recovery cannot be verified;
do not layer new speculative changes on top of an unknown result.

## Report

Report the resource class, safe change summary, readback and functional evidence,
remaining uncertainty and restoration outcome. Keep credentials, tokens, client
identities and private payloads out of public issue/PR text. Authorization to
operate a private controller is not authorization to publish its configuration.
