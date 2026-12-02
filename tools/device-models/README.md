# Reproducible device catalogue maintenance

## Two separate operations

1. **Discovery** queries changing public Ubiquiti sources. It is not reproducible
   across dates and is not guaranteed to list every discontinued or current model.
2. **Generation** uses committed, checksum-verified snapshots and reviewed bindings.
   It is entirely offline and byte-for-byte reproducible on supported SDK Python
   versions. Neither scraping nor generation runs when the SDK is imported.

Do not replace `unifi_controller_api/device-models.json` with a store/firmware
scrape. That data mixes store SKUs, firmware platform codes and hand-maintained
aliases, and does not have the SDK's historical schema or complete older coverage.

## Inputs and preservation policy

- `baseline.json`: the complete historical SDK catalogue after accepted PR #19.
  Its commit and SHA-256 are recorded in `sources.json`. Treat it as immutable.
- `upstream-models.json`: the public-source discovery snapshot. Its exact bytes,
  scrape date, collector revision, collector-file hashes and exercised environment
  are recorded in `sources.json`. The included snapshot was freshly collected,
  not copied from the upstream repository's older committed model output.
- `sources.json` → `bindings`: reviewed **exact, case-sensitive controller codes**
  mapped to source product keys, expected names, device types and evidence.
- `report.json`: generated additions, retained name conflicts and unbound source
  keys. An unbound key is a discovery candidate, **not** a supported controller code.

Every baseline record, including unknown/nested fields, is copied unchanged.
Existing entries are never overwritten, even when a source disagrees or drops the
product. New entries contain identity/name/type only: no guessed ports, radios,
capabilities or unsupported-feature flags. The write command also refuses to
remove or alter previously generated records already in the output.

Names can differ merely because of abbreviations, so reported name conflicts are
not all errors. Some are material: for example, the upstream scraper aliases
`UDMB` to `UDM-SE`, whereas this SDK retains `UDMB` as BeaconHD. Historical `U7LR`
must also continue to mean AC Long-Range, not be renamed to a WiFi 7 product.

The Dream Router 7 illustrates the binding requirement: the store key `UDR7`
does not by itself cover controller code `UDMA67A`. The uppercase `UALR6V2`
controller code is likewise explicitly bound, not inferred by lowercasing keys.

## Regenerate or check, without network access

From the SDK repository root:

```sh
python tools/update_device_models.py
python tools/update_device_models.py --check
```

The first command writes the catalogue and report. The second writes nothing and
fails if input hashes/metadata are wrong or either generated file differs. CI runs
this check on every supported Python version. Tests also exercise malformed JSON,
duplicate keys, identity drift, preservation, deterministic ordering and actual SDK
name resolution/unknown-code fallback.

## Collect fresh discovery data

Credit: [Merlijn Tishauser's scripts](https://github.com/merlijntishauser/unifi-topology/tree/2b460766e638e711384fb2281a9e1b611c480080/scripts),
shared in [PR #19's discussion](https://github.com/tnware/unifi-controller-api/pull/19#issuecomment-4722180806).
They read `store.ui.com` and `fw-update.ubnt.com`. The MIT notice is retained in
`UPSTREAM-LICENSE.txt`.

Use a separate checkout, not the SDK's runtime environment. This is the collector
revision and environment exercised for the included snapshot:

```sh
git clone https://github.com/merlijntishauser/unifi-topology.git ../unifi-topology-catalogue
git -C ../unifi-topology-catalogue checkout --detach 2b460766e638e711384fb2281a9e1b611c480080
(cd ../unifi-topology-catalogue && \
  uv run --python 3.14.7 --with requests==2.34.2 python scripts/scrape_models.py)
```

Inspect the actual collector source before executing a different revision. If
upgrading it, record the new revision, file hashes and environment in `sources.json`.
A pinned collector is not a guarantee that the live store layout remains compatible.
The scraper currently skips missing product-detail specs and can return an empty
category. Review its output/coverage; a successful exit does not establish an
exhaustive catalogue. The included run found 349 mixed discovery keys; the SDK
accepts only the two newly reviewed controller bindings, not 349 new devices.

`python scripts/scrape_specs_playwright.py` is the contributor's optional second
step for physical specifications. It is not needed for SDK name resolution and
its fields are deliberately not imported into the SDK schema.

## Review and import

1. Examine the fresh output, especially selected identities and source metadata.
2. For new controller codes, confirm the exact code and type using an authorized
   read-only device inventory or another suitable primary source. A product page
   establishes a product name/SKU, not its private-controller code. Never put
   controller credentials, MACs, serials or private inventories in these files.
3. Add a binding with `source_key`, `expected_name`, `type` and `evidence` to
   `sources.json`. Do not automatically promote every scraper key or alias.
4. Import the fresh snapshot, pin its checksum/date, and regenerate:

```sh
python tools/update_device_models.py --import-source \
  ../unifi-topology-catalogue/src/unifi_topology/assets/models.json
python tools/update_device_models.py --check
pytest -q
```

The importer validates the prospective result before writing. Invalid/missing
selected identities fail instead of silently keeping a misleading binding.
Review `report.json`, the generated diff, and the manifest/snapshot together;
commit all changes in a normal PR. Repeated offline generation must be identical.
Do not edit the baseline or delete an established binding to resolve a scraper
conflict. Retain the old record and review an additional exact code instead.

This workflow intentionally produces reviewable updates, not automatic merges,
and does not authorize installing firmware or changing controller configuration.
