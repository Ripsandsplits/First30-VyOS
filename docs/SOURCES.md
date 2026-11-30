# Implementation sources

Reviewed November 29, 2026. Official documentation and first-party source code informed the native adapter. No live VM compatibility is implied by reviewing source.

## Target image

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
