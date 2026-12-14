# Implementation sources

Reviewed November 29–30, 2026. Official documentation and first-party source code informed the native adapter. No live VM compatibility is implied by reviewing source.

## Original reference image

- [VyOS nightly release `2026.11.26-0016-rolling`](https://github.com/vyos/vyos-nightly-build/releases/tag/2026.11.26-0016-rolling).
- [Requested generic amd64 ISO](https://github.com/vyos/vyos-nightly-build/releases/download/2026.11.26-0016-rolling/vyos-2026.11.26-0016-rolling-generic-amd64.iso).
- The release metadata reports the ISO SHA-256 as `4693a84c40317ff113470c06d4bc83a6087f34e8881f2539cc0b88c7fe262b6a`. This was read from release metadata; the ISO bytes were not downloaded or verified in this work.

## Official guides

| Guide | Used for |
|---|---|
| [Command scripting](https://docs.vyos.io/en/rolling/automation/command-scripting.html) | Native operational/configuration commands, persistent scripts directory, vyattacfg session ownership |
| [Login/user management](https://docs.vyos.io/en/rolling/configuration/system/login.html) | Configured users, password hashes, disable state, SSH keys and remote authentication |
| [Command-line interface](https://docs.vyos.io/en/rolling/cli.html) | Commit/save distinction, confirmed commits, reload versus reboot behavior |
| [IPv4 firewall](https://docs.vyos.io/en/rolling/configuration/firewall/ipv4.html) | Router input filtering, ordered rules, jump/return semantics, source/destination/interface criteria |
| [IPv6 firewall](https://docs.vyos.io/en/rolling/configuration/firewall/ipv6.html) | Matching IPv6 management scope |
| [SSH](https://docs.vyos.io/en/rolling/configuration/service/ssh.html) | Actual listening port/address and authentication review |
| [DNS forwarding](https://docs.vyos.io/en/rolling/configuration/service/dns.html) | Selected native service operations |

## Reviewed source snapshot

The implementation review used VyOS `vyos-1x` commit [`f0610eafbe113c65256693bb5e08e171756c49ea`](https://github.com/vyos/vyos-1x/commit/f0610eafbe113c65256693bb5e08e171756c49ea), the latest commit returned before the image's nominal `2026-11-26T00:16:00Z` timestamp. The release notes mention the OpenVPN fix merged at that revision. This is a reproducible review snapshot, **not a verified mapping of the ISO's installed packages**.

| Source at that revision | Used for |
|---|---|
| [config.py](https://github.com/vyos/vyos-1x/blob/f0610eafbe113c65256693bb5e08e171756c49ea/python/vyos/config.py) | Effective configuration reads, candidate reads and change detection |
| [configsession.py](https://github.com/vyos/vyos-1x/blob/f0610eafbe113c65256693bb5e08e171756c49ea/python/vyos/configsession.py) | Session setup, native set/commit/save/discard |
| [config_mgmt.py](https://github.com/vyos/vyos-1x/blob/f0610eafbe113c65256693bb5e08e171756c49ea/python/vyos/config_mgmt.py) | Native timer, revision archive, confirmation and soft reload |
| [HTTP API router](https://github.com/vyos/vyos-1x/blob/f0610eafbe113c65256693bb5e08e171756c49ea/src/services/api/rest/routers.py) | Correct `IN_COMMIT_CONFIRM`/`COMMIT_CONFIRM_TIME` environment and `commit_confirm()` followed by `commit()` sequence |
| [system_login.py](https://github.com/vyos/vyos-1x/blob/f0610eafbe113c65256693bb5e08e171756c49ea/src/conf_mode/system_login.py) | Native hash application, OS group assignment, operator role handling and account locking |
| [restart.py](https://github.com/vyos/vyos-1x/blob/f0610eafbe113c65256693bb5e08e171756c49ea/src/op_mode/restart.py) | Selected native service map and expected units |
| [SSH restart definition](https://github.com/vyos/vyos-1x/blob/f0610eafbe113c65256693bb5e08e171756c49ea/op-mode-definitions/restart-ssh.xml.in) | `restart ssh` operational command |
| [DHCP definitions](https://github.com/vyos/vyos-1x/blob/f0610eafbe113c65256693bb5e08e171756c49ea/op-mode-definitions/dhcp.xml.in) | DHCPv4/v6 restart paths |
| [DNS forwarding definitions](https://github.com/vyos/vyos-1x/blob/f0610eafbe113c65256693bb5e08e171756c49ea/op-mode-definitions/dns-forwarding.xml.in) | DNS forwarding restart path |

The rolling login guide broadly describes local users as administrative; the reviewed implementation also has explicit operator-only roles. The toolkit therefore combines configured role checks with actual OS UID/group membership instead of assuming every configured account is administrative.

## Multi-build compatibility update

- [Official rolling releases](https://github.com/vyos/vyos-nightly-build/releases) and [VyOS rolling downloads](https://vyos.io/vyos-rolling-release) identify the current published rolling image and its predecessors.
- [VyOS Stream](https://vyos.io/vyos-stream) identifies `2026.03` as a Stream release, explaining why it differs from the original timestamped nightly identifier.
- [The build matrix](COMPATIBILITY.md) records 11 reviewed rolling source profiles. File blob hashes and extracted Python signatures are in `tests/fixtures/upstream-contracts.json`. The configuration read/session, config-management and restart source files are byte-identical across these reviewed snapshots; the login helper has two variants differing in TACACS validation.
- Runtime compatibility is determined from installed native interfaces. The adapter supports both `config_mgmt.get_config_tree_revision()` and `ConfigMgmt().get_config_tree_revision()` and probes installed service unit aliases. Neither a version label nor a source-contract fixture proves live behavior.
- Stream 2026.03 is covered by version-format and compatible/legacy-API regression fixtures. Its exact source bundle/installed package contents have not been verified here; the runtime capability report and VM smoke test remain the deployment checks.

## Python cache handling

- [Python 3.11 command-line options](https://docs.python.org/3.11/using/cmdline.html) document `-B` for disabling import-time bytecode writes and `-I` for isolated execution. The launcher uses both; the entry point also sets `sys.dont_write_bytecode` before local imports.
- [Python compileall](https://docs.python.org/3.11/library/compileall.html) documents explicit bytecode-cache generation. The verification guide instead uses an in-memory `compile()` syntax checker, so it does not require write access to source/cache directories.

## Login inventory

- [GNU Coreutils: who](https://www.gnu.org/software/coreutils/manual/html_node/who-invocation.html) describes login accounting and `-u` output, including the login process ID. The adapter merges these records even when logind returns a nonempty but incomplete list.
- [systemd pam_systemd](https://www.freedesktop.org/software/systemd/man/257/pam_systemd.html) documents PAM session registration with logind. utmp and logind are distinct evidence sources; their inventories can differ.
- [Linux man-pages: proc_pid_stat](https://man7.org/linux/man-pages/man5/proc_pid_stat.5.html) defines parent/session IDs, controlling terminal and process start time. The probe uses these fields for ancestry and process identity; unregistered fallback entries are never sent to automatic termination.

## Encrypted backup recovery

The [VyOS package dependencies](https://github.com/vyos/vyos-1x/blob/f0610eafbe113c65256693bb5e08e171756c49ea/debian/control) include `python3-cryptography` at the reviewed revision. [ConfigSourceTree](https://github.com/vyos/vyos-1x/blob/f0610eafbe113c65256693bb5e08e171756c49ea/python/vyos/configsource.py) and [ConfigSession.load_config](https://github.com/vyos/vyos-1x/blob/f0610eafbe113c65256693bb5e08e171756c49ea/python/vyos/configsession.py) support offline parsing and native candidate loading. These capabilities are checked when used. Check the installed image before relying on them.
