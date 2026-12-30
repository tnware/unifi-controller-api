# Changelog

## [0.7.0](https://github.com/tnware/unifi-controller-api/compare/v0.6.0...v0.7.0) (2026-12-30)


### Features

* configure site-wide SNMP monitoring ([#55](https://github.com/tnware/unifi-controller-api/issues/55)) ([a6a7e35](https://github.com/tnware/unifi-controller-api/commit/a6a7e357c263325c5cc5aa9baad406cddac13bf6))


### Bug Fixes

* honor V2 client history and traffic usage filters ([#56](https://github.com/tnware/unifi-controller-api/issues/56)) ([b037bbb](https://github.com/tnware/unifi-controller-api/commit/b037bbb9e064ec17e305ba7bcfecbd82e13c871d))

## [0.6.0](https://github.com/tnware/unifi-controller-api/compare/v0.5.0...v0.6.0) (2026-12-05)


### Features

* add DHCP and network addressing operations ([#54](https://github.com/tnware/unifi-controller-api/issues/54)) ([6cec15e](https://github.com/tnware/unifi-controller-api/commit/6cec15e530587efb32fe9aee96507915f498e819))
* add native packet capture lifecycle and downloads ([#52](https://github.com/tnware/unifi-controller-api/issues/52)) ([81596bd](https://github.com/tnware/unifi-controller-api/commit/81596bd9d803ab8fc6c1812f4ecca207067a35ff))

## [0.5.0](https://github.com/tnware/unifi-controller-api/compare/v0.4.0...v0.5.0) (2026-12-03)


### Features

* add 99 device models to the bundled catalogue ([69e0027](https://github.com/tnware/unifi-controller-api/commit/69e002733027364a6625db6ee9bc34e2c6b0e4d1))
* add configuration management and network diagnostics ([#47](https://github.com/tnware/unifi-controller-api/issues/47)) ([8b47e74](https://github.com/tnware/unifi-controller-api/commit/8b47e7436fe273793652daa8c8f004e1d6ca1193))
* add extra_fields to the export helpers for uniform unknown-field handling ([f70dd78](https://github.com/tnware/unifi-controller-api/commit/f70dd788ce44e2df2da6f5b7bd8be0829343060a))
* add network discovery readers ([#49](https://github.com/tnware/unifi-controller-api/issues/49)) ([9f374d1](https://github.com/tnware/unifi-controller-api/commit/9f374d1ff5c1b583c940934c9f60492d0c7fe917))
* add request()/request_json() and readers for traffic rules, routes, QoS, content filtering and speed-test history ([c563cd0](https://github.com/tnware/unifi-controller-api/commit/c563cd05af34aaebabc56bec7e863c3adaf2c79b))
* add strict_mapping to raise on records typed reads can't map ([f70dd78](https://github.com/tnware/unifi-controller-api/commit/f70dd788ce44e2df2da6f5b7bd8be0829343060a))
* manage static DNS records ([#48](https://github.com/tnware/unifi-controller-api/issues/48)) ([19eca83](https://github.com/tnware/unifi-controller-api/commit/19eca83c3e464e37c5347f4661e603a191f0f6f2))
* read ACL, NAT, DNS, configuration defaults and WAN status ([#45](https://github.com/tnware/unifi-controller-api/issues/45)) ([7d399a0](https://github.com/tnware/unifi-controller-api/commit/7d399a051b50b7fd5ec89bc12dc6376e08c85cb8))


### Bug Fixes

* keep controller data and request values out of SDK logs ([f70dd78](https://github.com/tnware/unifi-controller-api/commit/f70dd788ce44e2df2da6f5b7bd8be0829343060a))
* keep unknown fields in typed models (LLDP entries, clients) ([f70dd78](https://github.com/tnware/unifi-controller-api/commit/f70dd788ce44e2df2da6f5b7bd8be0829343060a))
* mask device and WLAN keys in to_dict() by default ([f70dd78](https://github.com/tnware/unifi-controller-api/commit/f70dd788ce44e2df2da6f5b7bd8be0829343060a))
* update 61 device model names to Ubiquiti's current names (for example, U7PRO is now Access Point U7 Pro) ([69e0027](https://github.com/tnware/unifi-controller-api/commit/69e002733027364a6625db6ee9bc34e2c6b0e4d1))


### Documentation

* add searchable device catalogue reference ([#51](https://github.com/tnware/unifi-controller-api/issues/51)) ([b64eaaa](https://github.com/tnware/unifi-controller-api/commit/b64eaaa91ea01aa3f133191fe7ff908348efe519))
* overhaul the README ([#46](https://github.com/tnware/unifi-controller-api/issues/46)) ([fdfa44b](https://github.com/tnware/unifi-controller-api/commit/fdfa44bb967d2ec321f86b894619c5346e25d606))

## [0.4.0](https://github.com/tnware/unifi-controller-api/compare/v0.3.2...v0.4.0) (2026-12-02)


### Features

* add configurable request timeout ([#22](https://github.com/tnware/unifi-controller-api/issues/22)) ([824af80](https://github.com/tnware/unifi-controller-api/commit/824af806da044b7f3c9f8492497196172c44058b))
* allow per-call GET request timeouts ([#24](https://github.com/tnware/unifi-controller-api/issues/24)) ([0446e67](https://github.com/tnware/unifi-controller-api/commit/0446e6754e89fbd4a0372bd6712bb7bb69a9dbf5))


### Bug Fixes

* device reports, daily AP stats, and exporting clients and port profiles ([#36](https://github.com/tnware/unifi-controller-api/issues/36)) ([742c823](https://github.com/tnware/unifi-controller-api/commit/742c8232babba5adab95f9d3cb2f8e90a37ccb5e))
* preserve V2 errors and omit unknown auth payload logs ([c2ac435](https://github.com/tnware/unifi-controller-api/commit/c2ac4358affcb16de0ef997a643eddb680ddb3fe))
* redact invalid JWT cookie log ([#25](https://github.com/tnware/unifi-controller-api/issues/25)) ([b7d6021](https://github.com/tnware/unifi-controller-api/commit/b7d6021149565bbe627f25c5e45e625d579db745))
* surface UniFi API error payloads ([#21](https://github.com/tnware/unifi-controller-api/issues/21)) ([0ba396f](https://github.com/tnware/unifi-controller-api/commit/0ba396fadc7a2cfc465cb176d3f3d4262692db7a))


### Documentation

* publish a tested public UniFi agent skill and setup prompt ([#35](https://github.com/tnware/unifi-controller-api/issues/35)) ([e7fd43b](https://github.com/tnware/unifi-controller-api/commit/e7fd43bac9cabc1f41df06db0906c755ad613a09))
* replace the Sphinx site with an Astro Starlight site ([#34](https://github.com/tnware/unifi-controller-api/issues/34)) ([88743ec](https://github.com/tnware/unifi-controller-api/commit/88743ece1d64bc3c0093689f5cd474b9e4ec1fb3))
* update the agent skill ([#37](https://github.com/tnware/unifi-controller-api/issues/37)) ([3567bbf](https://github.com/tnware/unifi-controller-api/commit/3567bbf0019d51e412a05292dbfa928ad9dcdfde))

## [0.3.2](https://github.com/tnware/unifi-controller-api/releases/tag/v0.3.2) - 2025-12-27

See the GitHub release for notes on the latest authentication fix release.

## [0.3.1](https://github.com/tnware/unifi-controller-api/releases/tag/v0.3.1) - 2025-12-08

See the GitHub release for notes on UniFi OS authentication fixes.

## [0.3.0](https://github.com/tnware/unifi-controller-api/releases/tag/v0.3.0) - 2025-04-14

See the GitHub release for notes on the 0.3.0 release.

## [0.2.1](https://github.com/tnware/unifi-controller-api/releases/tag/v0.2.1) - 2025-04-06

See the GitHub release for notes on the 0.2.1 patch release.

## [0.2.0](https://github.com/tnware/unifi-controller-api/releases/tag/v0.2.0) - 2025-04-06

See the GitHub release for notes on the 0.2.0 release.

## [0.1.1](https://github.com/tnware/unifi-controller-api/releases/tag/v0.1.1) - 2025-04-04

See the GitHub release for notes on the 0.1.1 patch release.

## [0.1.0](https://github.com/tnware/unifi-controller-api/releases/tag/v0.1.0) - 2025-04-04

Initial public release.
