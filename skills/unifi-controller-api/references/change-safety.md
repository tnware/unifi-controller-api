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

A DHCP pool is the range the gateway hands out within a subnet; it isn't a VLAN
or a security boundary. Shrinking it doesn't end existing leases, so don't reuse
the dropped addresses straight away. The DHCP/IP table can list offline clients
that have reservations, and neither it nor the excluded-address view shows every
address in use.

Target networks and clients by `_id`. Clear a reservation with
`set_client_fixed_ip(..., False)`, which keeps the client record; `forget_client`
deletes the client's history. A custom DHCP option has an `_id` and a numeric
code, and a network stores its value under `dhcpd_user_option_<_id>`. Remove the
value from every network before deleting the option.

Creating or deleting a network can make the gateway reprovision even when the
network has no clients, and the controller can add or remove its own zone and
policy entries with it. After a network change, check connectivity through the
gateway, not just the stored record. If a write times out, read the state back
instead of sending it again.
