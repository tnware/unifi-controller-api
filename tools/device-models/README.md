# Maintaining the device catalogue

The SDK loads `unifi_controller_api/device-models.json` locally. Only this
maintainer tool contacts public upstream sources; package installation and SDK
runtime do not scrape anything, sign in, or contact a controller.

## Normal refresh

From a clean checkout of current `main`, create a branch and run:

```sh
git switch -c fix/device-catalogue-refresh
python tools/update_device_models.py --refresh --report ../device-catalogue-report.json
python tools/update_device_models.py --check
python -m pip install -e '.[dev]'
ruff check .
pytest -q
git diff --stat
git diff -- unifi_controller_api/device-models.json tools/device-models/sources.json
```

Review the report and JSON diff, commit the four generated files together, and
open a PR. There is no manual model/SKU binding step. Unresolved rows are reported
instead of prompting maintainers to choose a product. Do not add guessed aliases
to make the report empty.

`--refresh` downloads the currently pinned Network bundle and the current public
product catalogue. Both are parsed and validated before any output is written.
Source bytes have SHA-256 provenance; the committed, minimal data snapshots have
their own checked hashes. Writes replace individual files atomically and skip
identical bytes. Do not run two local refreshes concurrently. An interrupted
multi-file write can leave mismatched snapshots: restore the four generated files
from Git and repeat the refresh rather than editing their hashes by hand.

An identical refresh changes **nothing**, including mtimes; it creates no rolling
timestamp or committed change report. A source version/raw hash change is a real
provenance change, even if the resulting SDK JSON is unchanged. Irrelevant changes
to public catalogue images can therefore update provenance without renaming a
device. Review such a provenance-only PR normally.

### From GitHub Actions

After this workflow is merged, run **Actions → Refresh device catalogue → Run
workflow**. Leave both optional inputs blank for a normal refresh. The workflow:

1. Leaves an existing `automation/device-catalogue` PR untouched for its reviewer.
2. Refreshes the four files and puts the complete report in the run summary.
3. Does nothing further if all four tracked files are already current.
4. Otherwise runs Ruff/tests and opens a **draft PR**; it never merges or releases.
5. Explicitly dispatches the ordinary CI workflow on the pushed branch, because a
   PR created using `GITHUB_TOKEN` does not itself trigger `pull_request` CI.

Repository Actions settings must permit GitHub Actions to create PRs. The job
needs contents/PR writes plus actions write for explicit CI dispatch; it needs no
controller secret, PAT, store account or scheduled agent. A dispatch/PR failure is
an error, not a successful update. Check the run and exact-head CI before marking
the draft ready. If the automation branch remains after a closed, unmerged PR,
review/delete it explicitly before retrying; the workflow never force-pushes it.
There is deliberately no schedule or automatic merge.

## Moving to a newer Network frontend

A normal refresh does **not** silently select a new Network version. To change
hardware metadata, obtain the version-pinned JavaScript asset containing the
hardware catalogue from Ubiquiti's public Network frontend release. The asset
must be under:

```text
https://net-fe-static-assets.network-controller.svc.ui.com/release/<version>/unifi/react/js/<asset>.js
```

For example, inspect the public release's JS assets for a literal `JSON.parse`
object containing model-keyed `deviceCapabilities`, `type` and `adoptability`.
This is a release-source selection step, not per-device validation. Pass the
actual asset URL and its matching frontend version together:

```sh
python tools/update_device_models.py --refresh \
  --network-version 11.0.104.0 \
  --bundle-url https://net-fe-static-assets.network-controller.svc.ui.com/release/11.0.104.0/unifi/react/js/swai.cb2dacd6f83ee6c03ed0.js \
  --report ../device-catalogue-report.json
```

The same two values are optional workflow inputs. Host/path/version validation,
verified TLS, no redirects, finite timeouts and download size limits apply. If
upstream changes packaging or schema, the tool fails rather than executing JS or
selecting an arbitrary object. Repair the extractor with synthetic tests first.
Nothing deploys that Network version to a controller.

## Offline generation and CI

```sh
python tools/update_device_models.py          # apply committed snapshots locally
python tools/update_device_models.py --check  # no downloads or catalogue writes
```

`--check` returns 0 when the merge is current, 1 when SDK JSON would change, and 2
on invalid inputs. An explicitly supplied `--report` can write a report in either
mode. `--refresh` and `--check` are mutually exclusive. CI uses committed snapshots,
not moving upstream responses, so ordinary tests/builds are reproducible offline.

Four generated files form one refresh:

- `hardware.json`: all fields of the extracted Network hardware records.
- `products.json`: canonical Network identities, product ID/type, name, abbreviation
  and SKU projected from `https://static.ui.com/fingerprint/ui/public.json`.
- `sources.json`: source URLs/versions/raw byte hashes and snapshot hashes. Raw
  source hashes record acquisition provenance, not a manufacturer signature; raw
  JS and the full mixed-product catalogue are not redistributed. The committed
  snapshot bytes are the offline reproducibility boundary.
- `../../unifi_controller_api/device-models.json`: the bundled SDK output, also the
  next generation's historical baseline. (From this directory its path is
  `../../unifi_controller_api/device-models.json`.)

Do not manually edit generated source snapshots or SDK records. Fix the source
projection/merge policy with a regression test and regenerate instead. The tool
uses the existing SDK JSON as its historical baseline: ordinary absence from a
new upstream source is never deletion authorization.

## Merge policy and review checklist

- Join names only by exact, case-sensitive `unifi.network.model`. Store SKUs,
  `shortnames`, firmware platforms, substrings and case folding are not identities.
- Multiple different product records for a code are ambiguous. Conflicting source
  or existing-baseline types leave the entire record unchanged/pending.
- New hardware without an unambiguous, type-consistent name stays out of the SDK
  JSON. Existing hardware with no current name match can refresh while retaining
  its old name. The report distinguishes these through `pending[].existing`.
- Preserve every historical record and every field absent from incoming data,
  including unknown nested fields and old compliance metadata. Incoming scalar
  values update; objects merge recursively; arrays replace atomically. No radio,
  capability or compliance fields are inferred from names/SKUs.
- `name` is the published product abbreviation; `names` contains `abbreviation`,
  `fullName` and `sku`. Other existing `names` keys survive. Upstream wording changes
  are visible changes and should be reviewed, not hidden as new capabilities.
- The SDK only reads the names (`names.fullName` becomes `model_name`). Every other
  field, such as `adoptability` or `features`, mirrors Ubiquiti's data as published,
  quirks included: for example, the initial refresh marks Cloud Gateway Fiber
  (`UDMA6A8`) as `adoptable` and gives the non-PoE Switch Pro Max 48 (`USPM48`)
  `features.poe`. Don't correct such values by hand; they change when the source does.
- Inspect appended, updated, retained and pending entries separately. Pending is
  expected and does not make an otherwise valid partial refresh fail CI. Do not
  mistake model count for controller/firmware compatibility or CRUD qualification.
- Verify `--check`, offline tests, package build and exact-head CI. No controller
  smoke test, manual SKU assignment, firmware deployment or network write is part
  of catalogue maintenance. Revert the refresh commit to roll back.

The initial refresh adds 99 models, updates 146 existing records and retains all
168 previous records (267 total). Of the 48 pending hardware/name joins, 21 are new
codes (18 missing canonical names, three power-device type disagreements); the
other 27 retain existing names. These are initial-source observations, not counts
future refreshes must satisfy.

## Sources and acknowledgement

Hardware/product metadata and trademarks originate with Ubiquiti; source locations
and hashes are recorded in `sources.json`. The generator code is part of this
MIT-licensed project; upstream metadata attribution is not a claim to ownership
of Ubiquiti's names or trademarks.

Thanks to **@merlijntishauser** for sharing the
[unifi-topology scraper](https://github.com/merlijntishauser/unifi-topology/blob/2b460766e638e711384fb2281a9e1b611c480080/scripts/scrape_models.py)
in [this discussion](https://github.com/tnware/unifi-controller-api/pull/19#issuecomment-4722180806).
It was a useful discovery/reference point while investigating maintenance.
This generator does not incorporate its code or curated SKU/firmware bindings.
