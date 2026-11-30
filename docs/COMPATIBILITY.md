# VyOS build compatibility

First30 VyOS **0.2.2** selects features by installed native API signatures and
command availability. A version such as `2026.03` does not have to match a
timestamped nightly name. There is no exact-version allowlist or force bypass.

## Runtime checks

Run from the code directory in VyOS operational mode:

```bash
sudo bash ./vy-start.sh preflight
sudo bash ./vy-start.sh preflight --json
```

Menu **15** shows the same report. Each feature reports `available` and the
missing methods/commands. Read-only audits can continue when write-only modules
are absent, provided the configuration-read APIs remain available.

| Feature | Required native interfaces |
|---|---|
| Configuration reads | Config dictionary/tree export and ConfigTree serializers |
| Configuration changes | Candidate session, set/delete/commit/discard/save signatures, native commit-in-progress probe, systemctl for timer checks |
| Management trials | Configuration requirements plus commit_confirm(minutes), native config-mgmt helper, archive access, confirm and revert_soft |
| Service restart | Native operational wrapper and an unambiguous supported loaded unit |
| Session termination | Native base checks plus loginctl and identified operator/target sessions |
| Reboot | Native base checks, saved configuration, console acknowledgment, no pending trial |

Capability checks do not create a write session or modify configuration. Native
commands still validate syntax when an actual candidate is prepared; unexpected
candidate changes are discarded before commit. Existing protections remain:
previews, explicit apply, backups, current-session protection, pending-trial
blocking, saved/running comparison, HA/remote-auth restrictions and verification.

The archive adapter accepts the module-level `get_config_tree_revision(0)`
function or the older `ConfigMgmt().get_config_tree_revision(0)` form. Service
inventory checks both `isc-kea-dhcp*-server.service` and
`kea-dhcp*-server.service`, plus SSH/DNS unit aliases. Aliases with the same
canonical systemd ID count once. Multiple distinct loaded candidates are refused.

## Reviewed build profiles

Latest published rolling image checked on **November 30, 2026**:
`2026.11.26-0016-rolling`. The following list includes that image and **ten prior
published builds**, rather than assuming a build exists every calendar day.

| Build | Public source snapshot | Validation scope |
|---|---|---|
| `2026.11.26-0016-rolling` | `f0610eafbe11` | Source/API contract + transaction fixture |
| `2026.11.25-0017-rolling` | `28edd86b5005` | Source/API contract + transaction fixture |
| `2026.11.22-0018-rolling` | `26e21ab663b3` | Source/API contract + transaction fixture |
| `2026.11.21-0016-rolling` | `5a6b1a3a868e` | Source/API contract + transaction fixture |
| `2026.11.20-0016-rolling` | `74e452db71c7` | Source/API contract + transaction fixture |
| `2026.11.18-0016-rolling` | `4fc9e3676920` | Source/API contract + transaction fixture |
| `2026.11.17-0016-rolling` | `a7d6f0ad37b3` | Source/API contract + transaction fixture |
| `2026.11.16-0022-rolling` | `ab852425fe06` | Source/API contract + transaction fixture |
| `2026.11.15-0018-rolling` | `5665f89e414d` | Source/API contract + transaction fixture |
| `2026.11.14-0016-rolling` | `5665f89e414d` | Source/API contract + transaction fixture |
| `2026.11.13-0016-rolling` | `95afe65e7dc8` | Source/API contract + transaction fixture |
| `2026.03` Stream | Installed APIs probed at runtime | Stream-label, compatible API, legacy archive/unit and transaction fixtures |

For each rolling entry, the snapshot is the latest public rolling commit before
its nominal build timestamp. This is a reproducible source review; the exact
contents of each ISO were not extracted or booted. All four core configuration,
configuration-session, config-management and restart source files are byte-identical
across these reviewed snapshots. The login helper has two variants whose difference
is a TACACS-server validation check; configured account/hash/role interfaces are retained.

`tests/fixtures/upstream-contracts.json` records the full revisions, file blob
hashes, and Python signatures extracted from checksum-verified source. Tests
check those API contracts and run the production transaction adapter fixture
under all eleven nightly labels plus `2026.03`. The Stream contract/legacy
fixtures are not a verified copy of Stream's installed packages.

A future or custom version label may work when the installed native capabilities
match. Unknown or changed required signatures are refused for the affected
feature. The latest-reviewed label is informational and does not require an
upgrade from your Stream installation.

**No live VM integration is claimed for this matrix.** Use the
[VM smoke test](VALIDATION.md), especially native commit/save, new-login checks,
service restart and management timer expiry, on each image you deploy.

## Update an existing installation

From the ordinary user's source clone:

```bash
git pull --ff-only origin main
sudo bash ./vy-start.sh version
sudo bash ./vy-start.sh preflight
```

If you normally run the root-owned copy at `/config/scripts/first30-vyos`, copy
the updated source there again using the README installation steps. Updating
only the home-directory clone does not change that separate installed copy.
Keep `lib/compat.py` and the complete `lib/` directory beside the launcher.
Existing `/config/first30-vyos` reports, backups and transaction journals retain
their paths; the update does not erase or migrate them.
