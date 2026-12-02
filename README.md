<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/tnware/unifi-controller-api/main/.github/readme/banner-dark.svg">
    <img alt="unifi-controller-api: an unofficial Python client for local UniFi Network controllers" src="https://raw.githubusercontent.com/tnware/unifi-controller-api/main/.github/readme/banner-light.svg" width="720">
  </picture>
</p>

<p align="center">
  <a href="https://pypi.org/project/unifi-controller-api/"><img alt="PyPI - Version" src="https://img.shields.io/pypi/v/unifi-controller-api"></a>
  <a href="https://pypi.org/project/unifi-controller-api/"><img alt="PyPI - Downloads" src="https://img.shields.io/pypi/dw/unifi-controller-api"></a>
  <a href="https://pypi.org/project/unifi-controller-api/"><img alt="Python 3.9+" src="https://img.shields.io/badge/python-3.9%2B-blue"></a>
  <a href="https://github.com/tnware/unifi-controller-api/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/tnware/unifi-controller-api/actions/workflows/ci.yml/badge.svg?branch=main"></a>
  <a href="https://github.com/tnware/unifi-controller-api/blob/main/LICENSE"><img alt="License: MIT" src="https://img.shields.io/pypi/l/unifi-controller-api"></a>
</p>

<p align="center">
  <a href="https://tnware.github.io/unifi-controller-api/"><strong>Documentation</strong></a> ·
  <a href="https://tnware.github.io/unifi-controller-api/getting-started/quick-start/">Quick start</a> ·
  <a href="https://tnware.github.io/unifi-controller-api/reference/methods/">Method index</a> ·
  <a href="https://tnware.github.io/unifi-controller-api/api/unifi_controller_api/">API reference</a> ·
  <a href="https://tnware.github.io/unifi-controller-api/project/changelog/">Changelog</a>
</p>

Script your UniFi network from Python. unifi-controller-api is an unofficial client for the UniFi Network
controller you run yourself, on a UniFi OS console or as the self-hosted Network application. It signs in with a
local account and calls the same API the controller's web UI uses.

| Job | Start with | Changes state? |
| --- | --- | --- |
| Inventory devices and clients | `get_unifi_site_device()`, `get_unifi_site_client()` | No |
| Read network configuration | `get_unifi_site_networkconf()`, `get_traffic_routes_v2()`, … | No |
| Pull statistics | `get_site_stats_hourly()` and the other `get_*_stats_*()` reports | No |
| Export to CSV or JSON | `export_csv()`, `export_json()` | No |
| Send device commands | `locate_device()`, `restart_device()`, … | **Yes** |
| Call an endpoint without a method | `request_json()`, `request()` | Depends on the HTTP method |

## Get connected

```sh
python -m pip install unifi-controller-api
```

Python 3.9 or newer; the only dependency is `requests`. Use a local controller account, not a UI.com login, and keep
its details in environment variables:

```python
import os

from unifi_controller_api import UnifiController

controller = UnifiController(
    controller_url=os.environ["UNIFI_CONTROLLER_URL"],  # e.g. https://unifi.home.example
    username=os.environ["UNIFI_USERNAME"],
    password=os.environ["UNIFI_PASSWORD"],
    is_udm_pro=True,  # False for the self-hosted Network application
    verify_ssl=os.environ.get("UNIFI_CA_BUNDLE", True),  # True, or the path to your CA bundle
    request_timeout=30,
)
```

The client signs in straight away and keeps one session for every later call. Keep TLS verification on; for a
private certificate, pass the CA bundle that signed it.
[Connecting to a controller](https://tnware.github.io/unifi-controller-api/getting-started/connecting/) covers
console types, accounts and certificates.

Every snippet below uses this `controller` and the site named `default`. Methods return the controller's JSON as
dicts; those that take `raw=False` return typed models instead.

## Use with an AI agent

The repository ships an [Agent Skills](https://agentskills.io/)-compatible
[skill](https://github.com/tnware/unifi-controller-api/blob/main/skills/unifi-controller-api/SKILL.md) that tells an
agent how to install the package, connect and read safely, with a guarded read-only example. Paste this prompt into
your agent:

```text
Help me set up or use the unifi-controller-api Python package with my UniFi controller.
Follow its agent skill and the references next to it, from the same revision:
https://github.com/tnware/unifi-controller-api/blob/main/skills/unifi-controller-api/SKILL.md
Use the docs for agents: https://tnware.github.io/unifi-controller-api/llms.txt
Keep TLS verification enabled, never ask me to paste passwords into chat, and make no
changes to my controller or network without separate approval.
```

To pin a tag or commit, replace `main` in the URL. Installing the skill doesn't install the package or grant network
access; review the skill and its scripts before running them.

## What you can do with it

### Inventory devices and clients

```python
for d in controller.get_unifi_site_device("default", detailed=True, raw=False):
    print(d.name, d.model_name, d.ip, f"{len(d.lldp_info)} LLDP neighbours")

for c in controller.get_unifi_site_client("default", raw=False):
    print(c.hostname or c.mac, c.ip, "wired" if c.is_wired else "wireless")
```

`model_name` turns model codes into product names (`U7PRO` is "Access Point U7 Pro").
Guides: [Sites and devices](https://tnware.github.io/unifi-controller-api/guides/sites-and-devices/) ·
[Clients](https://tnware.github.io/unifi-controller-api/guides/clients/)

### Read network configuration

```python
for net in controller.get_unifi_site_networkconf("default", raw=False):
    print(net.name, net.purpose, net.ip_subnet, net.vlan)

routes = controller.get_traffic_routes_v2("default")
nat_rules = controller.get_nat_rules_v2("default")
```

Wi-Fi networks, port profiles, firewall and traffic rules, QoS, content filtering, switch ACLs, static DNS and WAN
load balancing each have a reader. None of them change anything.
Guide: [Network configuration](https://tnware.github.io/unifi-controller-api/guides/network-configuration/)

### Pull statistics

```python
import time

day_ago_ms = int(time.time() * 1000) - 24 * 60 * 60 * 1000
for row in controller.get_site_stats_hourly("default", start_ms=day_ago_ms):
    print(row["time"], row.get("num_sta"), row.get("bytes"))
```

Five-minute, hourly, daily and monthly reports for sites, access points, clients and gateways, plus speed tests and
DPI. Guide: [Statistics](https://tnware.github.io/unifi-controller-api/guides/statistics/)

### Export to CSV or JSON

```python
from unifi_controller_api import export_csv, export_json

devices = controller.get_unifi_site_device("default", detailed=True, raw=False)
export_csv(devices, "devices.csv", fields=["name", "model_name", "ip", "mac", "version"])
export_json(devices, "devices.json")
```

Wi-Fi passphrases and device keys are masked when you export models.
Guide: [Exporting data](https://tnware.github.io/unifi-controller-api/guides/exporting/)

### Send device commands

> [!WARNING]
> These calls change controller state and act on real hardware straight away. Try a new script on one device first.

```python
controller.locate_device("default", "f4:e2:c6:00:00:01")  # flash the LED
controller.restart_device("default", "f4:e2:c6:00:00:01")
controller.power_cycle_switch_port("default", switch_mac="f4:e2:c6:12:34:56", port_index=7)
```

Client actions (block, reconnect, rename) and firewall rule changes work the same way.
Guides: [Device commands](https://tnware.github.io/unifi-controller-api/guides/device-commands/) ·
[Clients](https://tnware.github.io/unifi-controller-api/guides/clients/#changing-clients) ·
[Firewall rules](https://tnware.github.io/unifi-controller-api/guides/firewall-rules/)

### Call an endpoint without a method

```python
policies = controller.request_json("GET", "/v2/api/site/default/content-filtering")
```

`request()` and `request_json()` send any request through the signed-in session, with the same timeouts and session
renewal. The path is the same on both kinds of controller. A `POST`, `PUT` or `DELETE` sent this way changes
controller state like any other write.
Guide: [Calling other endpoints](https://tnware.github.io/unifi-controller-api/guides/other-endpoints/)

## Relationship to the official UniFi API

Ubiquiti publishes an [official UniFi API](https://developer.ui.com/), including the
[UniFi Network API](https://developer.ui.com/network), which uses API keys and is documented and supported. This
library is unofficial: it signs in with a local account and uses the controller's private endpoints, which can reach
data and actions the official API doesn't offer but can change in any Network application release. What is
available depends on your controller version.
[Official UniFi API](https://tnware.github.io/unifi-controller-api/project/official-api/) explains when to use which.

## Documentation

Maintainers: [Refreshing the bundled device catalogue](tools/device-models/README.md) describes the
primary-source generator, offline checks, pending identities and review-only refresh workflow.
The SDK itself reads bundled JSON; it never downloads catalogue sources at runtime.

| Page | What's there |
| --- | --- |
| [Quick start](https://tnware.github.io/unifi-controller-api/getting-started/quick-start/) | From an empty environment to a device list |
| [Method index](https://tnware.github.io/unifi-controller-api/reference/methods/) | Every method, the endpoint it calls and whether it changes anything |
| [Typed models or raw dicts](https://tnware.github.io/unifi-controller-api/guides/models-and-raw-data/) | What `raw=False` returns and what the models leave out |
| [Errors and logging](https://tnware.github.io/unifi-controller-api/guides/errors-and-logging/) | Exception types, controller error payloads and what the logs contain |
| [Python API reference](https://tnware.github.io/unifi-controller-api/api/unifi_controller_api/) | Every class, method and model, generated from the docstrings |
| [Changelog](https://tnware.github.io/unifi-controller-api/project/changelog/) | Release history; the package is pre-1.0, so read it before upgrading |
| [llms.txt](https://tnware.github.io/unifi-controller-api/llms.txt) | These docs as plain text for language models |

## License

[MIT](https://github.com/tnware/unifi-controller-api/blob/main/LICENSE). Issues and pull requests are welcome; see
[Contributing](https://tnware.github.io/unifi-controller-api/project/contributing/).

unifi-controller-api is an independent open-source project. It is not affiliated with or endorsed by Ubiquiti Inc.
UniFi is a trademark of Ubiquiti Inc. The private API it uses can change without notice; use it at your own risk.
