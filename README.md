# unifi-controller-api

A Python client library for interacting with Ubiquiti UniFi Network Controllers.

[![PyPI - Downloads](https://img.shields.io/pypi/dw/unifi-controller-api)](https://pypi.org/project/unifi-controller-api/)
[![PyPI - Version](https://img.shields.io/pypi/v/unifi-controller-api)](https://pypi.org/project/unifi-controller-api/)

**Documentation:** <https://tnware.github.io/unifi-controller-api/>: guides, a method index with the controller
endpoint each method calls, and the generated Python API reference.

> **Warning:** This package is under active development and is subject to breaking changes, incomplete or incorrect documentation, etc.

## Relationship to the official UniFi API

Ubiquiti provides an [official UniFi API reference](https://developer.ui.com/),
including the [UniFi Network API](https://developer.ui.com/network).
There is substantial overlap with this library; consult the official documentation
when choosing an API for a new integration.

This project is an **unofficial local-controller client**, not Ubiquiti's official
SDK. It currently authenticates with a local username/password and uses the
controller's private APIs, rather than the official API-key authentication flow.
It provides convenience methods, optional typed models, and access to additional
controller endpoints that are not necessarily covered by the official API.
Availability and behavior depend on the controller and Network application version.

Existing methods retain their private-API behavior: an overlapping official endpoint
does not mean that a method uses it or silently switches to it. Do not assume that
legacy settings describe every modern policy; these may be separate resources on
newer controllers.

## Core Features

*   **Structured Data Models:** Optionally parses API responses into typed Python objects (e.g., `UnifiDevice`, `UnifiSite`, `UnifiClient`, `LLDPEntry`, `UnifiWlanConf`).
*   **Automatic Model Mapping:** Translates model codes (e.g., `U7PG2`) to friendly names ("UniFi® AC Pro AP") via the `model_name` attribute.
*   **Convenience Methods:** Includes helpers for data export (`export_csv`, `export_json`).
*   **Minimal Dependencies:** Requires only `requests`.
*   **Python >= 3.9**

---

## Installation

```bash
pip install unifi-controller-api
```

---

## Use with an AI agent

This repository includes an [Agent Skills](https://agentskills.io/)-compatible
[UniFi Controller API skill](skills/unifi-controller-api/SKILL.md), references and
a tested, guarded read-only example. It works as plain instructions too; no
particular agent or secret manager is required. Review the skill and scripts
before running them, and keep all resources at the same repository revision.

**Copy this prompt into your agent to set up the package or use an existing install.**
For a tag, commit or PR preview, replace `main` in the URL with that reviewed ref.

```text
Help me set up or use tnware/unifi-controller-api for my UniFi controller.

Read https://github.com/tnware/unifi-controller-api/blob/main/skills/unifi-controller-api/SKILL.md
and its referenced setup, response-handling, change-safety and troubleshooting
files from the same repository revision. If you support skills, install the whole
skill folder using your normal reviewed installation mechanism; otherwise follow
those instructions directly. Inspect supplied code before executing it.

Use my existing project environment, or create an isolated one. Confirm my HTTPS
controller URL, UniFi OS versus legacy mode, site scope and certificate trust.
Obtain credentials only through my approved secret manager or a local hidden
prompt—never ask me to paste passwords into chat or put them in command arguments.
Keep TLS verification enabled. Check the installed package version, source and
supported arguments before connecting; do not silently install Git main.

Start with the skill's bounded, guarded read-only inventory example. Do not change
configuration, permissions, firmware, devices or services without separate approval.
Report the checks actually run and a sanitized summary, not full responses, client
identities, credentials or raw exceptions. Stop and explain missing access or
unsupported behavior rather than guessing or claiming success.
```

The skill's [setup guide](skills/unifi-controller-api/references/setup.md) covers
normal pip/uv installation and approved noninteractive credential handoffs. Skill
installation alone neither installs the Python dependency nor grants network access.

---

## Quick Start

The example below matches this source checkout. Older published artifacts may
lack newer arguments such as `request_timeout`; inspect the installed interface
or use the skill's guarded compatibility example before connecting.

```python
from unifi_controller_api import UnifiController

# 1. Initialize & Authenticate
controller = UnifiController(
    controller_url="https://<CONTROLLER_IP_OR_HOSTNAME>", # Use :443 for UniFi OS, :8443 for legacy
    username="<LOCAL_ADMIN_USER>",
    password="<PASSWORD>",
    is_udm_pro=True, # Set True for UniFi OS devices (UDM, Cloud Key Gen2+), False for legacy software/hardware controllers
    verify_ssl=True, # Recommended; use a trusted CA bundle path for private certificates
    auto_model_mapping=True, # Optional: Attempt to map device model codes to friendly names
    model_db_path=None, # Optional: Path to a custom model database file
    auth_retry_enabled=True, # Optional: Enable automatic retries on authentication failure
    auth_retry_count=3, # Optional: Number of authentication retries
    auth_retry_delay=5, # Optional: Delay in seconds between authentication retries
    request_timeout=30 # Optional: Timeout in seconds for controller HTTP requests
)

# 2. Fetch Data (Example: Devices for the 'default' site)
site_name = "default" # Use the internal site name
try:
    devices = controller.get_unifi_site_device(site_name=site_name, detailed=True, raw=False)

    # 3. Use the Typed Data
    for device in devices:
        print(f"- {device.name} ({device.model_name}): {device.ip} / {device.mac}")
        if device.lldp_info:
            print(f"  LLDP: {len(device.lldp_info)} neighbors")

except Exception:
    # Exception strings can include controller-reflected data and private URLs.
    print("Device discovery failed; inspect only approved, sanitized diagnostics.")

# Other available methods:
# sites = controller.get_unifi_site(include_health=False)
# clients = controller.get_unifi_site_client(site_name)
# wlans = controller.get_unifi_site_wlanconf(site_name)
# alarms = controller.get_unifi_site_alarm(site_name)
# events = controller.get_unifi_site_event(site_name)
# rogue_aps = controller.get_unifi_site_rogueap(site_name)
# networks = controller.get_unifi_site_networkconf(site_name)
# firewall_rules = controller.get_unifi_site_firewallrule(site_name)
# report = controller.devices_report(site_names=['site1', 'site2'])

# Exporting data:
# from unifi_controller_api.export import export_csv, export_json
# if devices:
#     export_csv(devices, "devices.csv")
#     export_json(devices, "devices.json")
```

---

## Connectivity Notes

*   Requires direct network access to the controller.
*   The `controller_url` should include the scheme (https) and port (e.g., `https://192.168.1.1:443` for UniFi OS, `https://unifi.example.com:8443` for older software controllers).
*   Requires direct network access to the controller.
*   Uses **HTTPS port 443** by default for UniFi OS devices (UDM, Cloud Key Gen2+).
*   Uses **HTTPS port 8443** by default for legacy controllers (Software, Cloud Key Gen1).
*   Requires a **local controller account**, not a UniFi Cloud/SSO account.
*   Set `is_udm_pro=True` when connecting to UniFi OS based controllers (like UDM Pro, UDM SE, Cloud Key Gen2 Plus running UniFi OS). Set to `False` for software-based controllers or older Cloud Keys not running UniFi OS.
*   For `verify_ssl`, keep `True` for a normally trusted certificate, or provide an approved CA bundle path for a private CA. `False` disables certificate verification and is not a safe setup default.
*   `auto_model_mapping` (default `True`) automatically translates device model codes (e.g., "U7PG2") to human-readable names (e.g., "UniFi AC Pro AP").
*   `auth_retry_enabled` (default `True`) allows the client to automatically retry authentication on failure, useful for temporary network issues.

---

## Firewall Rules

Firewall rule support follows the same raw/typed pattern as the rest of the client:

```python
rules = controller.get_unifi_site_firewallrule("default", raw=False)
for rule in rules:
    print(rule.name, rule.ruleset, rule.action, rule.protocol, rule.dst_port)
```

Mutating helpers are available for callers that deliberately want to manage rules:

```python
controller.create_unifi_site_firewallrule(
    "default",
    {
        "name": "Block example traffic",
        "enabled": True,
        "action": "drop",
        "ruleset": "WAN_OUT",
        "protocol": "tcp",
        "dst_port": "25",
    },
)
```

> **Caution:** Firewall rule endpoints are private UniFi Network APIs. Valid fields,
> rule index conventions, and controller-side validation can vary across UniFi
> Network versions. Prefer read-only listing first, keep writes explicit, and inspect
> `UnifiAPIError.response_json` when the controller rejects a payload.

---

## Data Models

The library automatically maps JSON API responses to Python data classes located in `unifi_controller_api.models`. Key models include:

*   `UnifiSite`: Represents a controller site.
*   `UnifiDevice`: Represents a network device (AP, Switch, Gateway).
*   `LLDPEntry`: Holds LLDP neighbor details (nested within `UnifiDevice`).
*   `UnifiClient`: Represents a connected client (wired or wireless).
*   `UnifiWlanConf`: Represents a Wireless LAN configuration.
*   `UnifiNetworkConf`: Represents a Network configuration.
*   `UnifiFirewallRule`: Represents a firewall rule.
*   `UnifiAlarm`: Represents a controller alarm.
*   `UnifiEvent`: Represents a controller event.
*   `UnifiRogueAp`: Represents a detected rogue access point.

Use standard object attribute access (e.g., `device.ip`, `site.desc`) to work with the data.

---

## Logging

Uses standard Python `logging`. Start with ordinary informational logging:

```python
import logging
logging.basicConfig(level=logging.INFO)
logging.getLogger("unifi_controller_api").setLevel(logging.INFO)
```

Review the installed version's logging before enabling DEBUG: older releases can
log authentication payloads, and error messages can include controller responses
or private URLs. Even INFO output can identify sites/devices. For agent setup,
prefer the skill's guarded example, which suppresses SDK logs while credentials
and responses are in scope and emits only an allowlisted summary.

---

## Disclaimer

This is an unofficial library using APIs that may change without notice. Not affiliated with Ubiquiti Inc. Use at your own risk.
