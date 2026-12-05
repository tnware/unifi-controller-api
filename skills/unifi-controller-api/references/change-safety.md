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

## Know what a call does

A method name is not a safety boundary. Several `get_*` helpers send POST requests to
report or command endpoints (statistics, events, backup listing, site-admin listing)
and still only read; the documentation's method index marks state-changing calls
from method names alone. Confirm the verb, endpoint and command in the installed
source before treating any call as harmless.

Some calls interrupt service at once or cannot be undone:

- `forget_client()` deletes the controller's history for those clients.
- `delete_device()` removes a device from the site until it is adopted again.
- The `delete_*` methods for QoS rules, content filtering policies, port profiles,
  static DNS records, firewall rules and user groups can't be undone;
  `delete_qos_rules_v2()` deletes with a POST.
- `update_port_profile()` changes every port that uses the profile.
- `reboot_cloudkey()` restarts the console that hosts the controller, ending the session.
- `restart_device(reboot_type="hard")` and `power_cycle_switch_port()` cut PoE power to
  whatever is attached.
- `start_spectrum_scan()` takes an access point's radios off channel while it runs.
- `block_client()` and `reconnect_client()` disconnect users immediately.

Device commands return before the device finishes. Verify the outcome with a fresh
read of the device rather than from the command's return value.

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

## DHCP and network addressing

A DHCP pool is an allocation range within a subnet, not a VLAN or security
boundary. Shrinking it does not revoke existing leases or immediately free those
addresses for static reuse. The DHCP/IP table may include offline configured
reservations; neither it nor the computed excluded-address view proves an IP is
unused or provides an arbitrary exclusion-range editor.

Use the actual network and client record IDs. Clear a reservation with
`set_client_fixed_ip(..., False)` to retain its client/history; `forget_client`
is a separate destructive operation. Custom option definitions have an `_id`
and a numeric code: per-network `dhcpd_user_option_<id>` keys use the definition
ID. Remove network references before deleting a definition.

Network creation/deletion can provision the gateway and create/remove
controller-owned zone membership, policies and UI metadata, even when the new
network has no clients. Bound temporary fixtures by exact owned IDs and verify
these dependencies disappear, alongside unchanged pre-existing configuration.
Separate short provisioning telemetry transitions from actual DNS/HTTPS or
client-connectivity failures, and never replay an ambiguous write while waiting.
