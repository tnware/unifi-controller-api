"""Deterministic model instances for the to_dict() contract tests.

Each sample sets every required field, one optional field, a None field where
the model has one, its `_id` where it has one, and unknown fields (including an
`x_` secret) in `_extra_fields`. The same builder produced the v0.4.0 snapshot in
fixtures/, so the contract test compares like with like.
"""

from typing import Any, Dict

from unifi_controller_api import models

EXTRAS = {"unknown_field": "kept", "x_unknown_secret": "s3cret"}


def _with_extras(obj: Any) -> Any:
    if hasattr(obj, "_extra_fields"):
        obj._extra_fields = dict(EXTRAS)
    return obj


def samples() -> Dict[str, Any]:
    health = models.UnifiHealth(site_name="default")
    health.add_subsystem(_with_extras(models.UnifiSubsystemHealth(subsystem="wlan", status="ok", num_user=3)))
    return {
        "UnifiSite": _with_extras(models.UnifiSite(name="default", desc="Main office", _id="site1")),
        "UnifiDevice": _with_extras(
            models.UnifiDevice(
                mac="f4:e2:c6:00:00:01",
                name="office-ap",
                model="U7PRO",
                _id="dev1",
                x_authkey="device-secret",
                lldp_table=[{"chassis_id": "aa:bb", "local_port_idx": 1, "port_id": "eth0"}],
            )
        ),
        "UnifiClient": models.UnifiClient(_id="client1", mac="a4:83:e7:12:34:56", site_id="site1", hostname="laptop"),
        "UnifiEvent": _with_extras(models.UnifiEvent(_id="evt1", key="EVT_AP_Connected", time=1, datetime="2026-01-01T00:00:00Z", msg="AP connected", site_id="site1")),
        "UnifiAlarm": _with_extras(models.UnifiAlarm(_id="alm1", key="EVT_AP_Lost", time=1, datetime="2026-01-01T00:00:00Z", msg="AP lost", site_id="site1")),
        "UnifiWlanConf": _with_extras(
            models.UnifiWlanConf(
                _id="wlan1", name="Home", site_id="site1", enabled=True, security="wpapsk", wpa_mode="wpa2",
                wpa_enc="ccmp", wpa3_support=False, wpa3_transition=False, pmf_mode="optional",
                networkconf_id="net1", usergroup_id="ug1", schedule_enabled=False, bss_transition=True,
                minrate_setting_preference="auto", minrate_na_enabled=False, minrate_na_data_rate_kbps=6000,
                minrate_ng_enabled=False, minrate_ng_data_rate_kbps=1000, mac_filter_enabled=False,
                mac_filter_policy="allow", x_passphrase="wifi-secret",
            )
        ),
        "UnifiRogueAp": _with_extras(
            models.UnifiRogueAp(
                _id="rogue1", ap_mac="f4:e2:c6:00:00:02", bssid="00:11:22:33:44:55", band="na", bw=80,
                channel=36, essid="Neighbour", freq=5180, is_adhoc=False, is_rogue=False, is_ubnt=False,
                last_seen=1, noise=-95, oui="Acme", radio="na", radio_name="wifi1", report_time=1, rssi=30,
                rssi_age=1, security="WPA2", signal=-65, site_id="site1",
            )
        ),
        "UnifiNetworkConf": _with_extras(models.UnifiNetworkConf(_id="net1", name="LAN", site_id="site1", enabled=True, purpose="corporate")),
        "UnifiFirewallRule": _with_extras(models.UnifiFirewallRule(_id="rule1", name="Block SMTP", action="drop")),
        "UnifiSubsystemHealth": _with_extras(models.UnifiSubsystemHealth(subsystem="wan", status="ok")),
        "UnifiHealth": health,
        "UnifiPortConf": _with_extras(models.UnifiPortConf(_id="port1", name="Cameras", poe_mode="auto")),
    }
