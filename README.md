# First30 VyOS Toolkit 0.3.0

Open **menu 16** for [encrypted backups and configuration recovery](RECOVERY.md). Use **1** in that submenu to create an encrypted copy, then **3** to verify it. Existing plaintext backups remain in place.

An interactive administration toolkit for **installed VyOS Stream and rolling builds with compatible native APIs**, including the `2026.03` version format. It provides an opening audit, protected recovery backups, local password rotation, selective session termination, selected service restarts, TCP checks, timed management restrictions, and a report viewer. Output defaults to readable tables.

**Compatibility:** version strings do not gate changes. `preflight` checks the native API signatures, archive interface and commands required by each feature. It reports missing capabilities and refuses the affected operation. Public source/API profiles were checked for the latest published rolling release, `2026.11.26-0016-rolling`, and ten preceding releases; `2026.03` Stream behavior and legacy API variants have regression fixtures. See [the build matrix](docs/COMPATIBILITY.md). It has **not been integration-tested on live VyOS VMs**. Complete [the VM smoke test](docs/VALIDATION.md) on a disposable clone before relying on changes.

The shell launcher uses the router's native Python 3 installation, standard-library modules, `libcrypt`, and VyOS configuration APIs. Encrypted backups additionally use the system Python `cryptography` module. It does not invoke PHP, install software, or require pip. Local administrative access and UID 0 are required for OS inventory and changes. Persistent changes use native configuration sessions/commit/save; generated OS account, SSH, service, and firewall files are not edited by this toolkit.

## Contents

| File | Purpose |
|---|---|
| `vy-start.sh` | Bash launcher and entry point |
| `lib/vy_start.py` | Isolated Python entry point and error handling |
| `lib/common.py` | Tables, native hash checks, private storage and locking |
| `lib/compat.py` | Non-mutating API/command probes and archive compatibility |
| `lib/native.py` | VyOS configuration, OS, service and session adapter |
| `lib/recovery.py` | Encrypted backup files, private decryption and restore confirmation |
| `lib/sessions.py` | Merged logind/utmp inventory and process identity checks |
| `lib/toolkit.py` | Tools, command parser, menu, transaction journal |
| [RECOVERY.md](RECOVERY.md) | Backup and recovery workflow with VM checks |
| `HELP.txt` | Offline command reference |
| `docs/VALIDATION.md` | Automated coverage and VM smoke test |
| `docs/COMPATIBILITY.md` | Reviewed builds, runtime checks and upgrade instructions |
| `docs/SOURCES.md` | Official documentation and reviewed source revision |
| `tests/` | Simulated-router, adapter-boundary and PTY tests |
| `tests/check_syntax.py` | Read-only Python syntax check without cache writes |
| `SHA256SUMS` | Package file checksums |

## 1. Prepare your practice VM

Install your [Stream](https://vyos.io/vyos-stream) or [rolling](https://vyos.io/vyos-rolling-release) image to the VM disk; booting only the installer ISO is insufficient for persistence. Use a disposable router clone and keep the hypervisor console open. For an isolated Hyper-V lab, connect LAN and a test workstation to one Private switch, and leave WAN disconnected or on a separate Private switch. The workstation must not bridge the isolated network to your real network.

Establish normal IP addressing, an administrative login, and any required SSH access using the native CLI. Example addresses in this guide are documentation addresses: replace `192.0.2.1` with your router and `192.0.2.10` with your workstation/source as the router sees it. Download/transfer files before disconnecting an update network. Take a clean powered-off VM checkpoint.

A full configuration restore can change interface addresses, NAT, DHCP and DNS settings. The toolkit cannot verify hypervisor isolation or take VM checkpoints.

## 2. Copy and install the complete folder

The source repository is [Ripsandsplits/First30-VyOS](https://github.com/Ripsandsplits/First30-VyOS).
If Git is already available on the practice VM, clone it from operational mode:

```bash
cd /home/vyos
git clone https://github.com/Ripsandsplits/First30-VyOS.git first30-vyos
```

Use your actual administrator's home directory when it differs. Continue with the
root-owned installation below. For an existing source clone, run
`git pull --ff-only origin main` inside that clone, then copy the updated code into
`/config/scripts/first30-vyos` again. Do not run a Git update as root in an
untrusted working directory. Git access is optional; the archive transfer works too.

Alternatively, use GitHub's **Code → Download ZIP**, extract it on Windows, and rename the extracted source folder to `first30-vyos` for the examples below. Keep the complete `lib/` directory. If SSH/SCP is already enabled for the practice network, run this from PowerShell in the extracted folder's parent:

```powershell
scp -r .\first30-vyos vyos@192.0.2.1:/home/vyos/
ssh vyos@192.0.2.1
```

Use your real administrative username in place of `vyos` when appropriate. Do not replace or enable an account merely to match the example. If SCP is unavailable, use your approved local transfer method.

From VyOS **operational mode**, install the code under the persistent scripts directory:

```bash
sudo install -d -o root -g root -m 0755 /config/scripts/first30-vyos
sudo cp -R /home/vyos/first30-vyos/. /config/scripts/first30-vyos/
sudo chown -R root:root /config/scripts/first30-vyos
sudo chmod -R u+rwX,go+rX,go-w /config/scripts/first30-vyos
cd /config/scripts/first30-vyos
sha256sum -c SHA256SUMS
sudo bash ./vy-start.sh preflight
```

The permission command makes the code readable and prevents ordinary users from modifying code run as root. Runtime reports and backups are created separately with root-only permissions. Keep the code out of boot scripts and commit-hook directories; it is an on-demand tool.

Use `sudo bash ./vy-start.sh` to open the menu. If the executable bit was preserved, `sudo ./vy-start.sh` works too. Use Bash rather than `sh`; the launcher is a Bash script. The native adapter switches to the **vyattacfg effective group and appropriate native umask for configuration sessions**, then restores them. This addresses the configuration-session ownership concern described in the official scripting guide.

Run from operational mode rather than inside a candidate configuration session. Pause edits from other shells/API clients while applying changes. Configuration commands refuse an active native confirmed-commit trial and require the running and saved configuration to match. Review intentional unsaved changes in the native CLI before committing/saving them; the toolkit does not silently discard or save another candidate.

## 3. Use the menu

```bash
sudo bash ./vy-start.sh
```

| Option | Tool |
|---|---|
| 1 | Opening audit and recovery backup |
| 2 | Requested recovery backup, with preview |
| 3 | Rotate eligible local passwords |
| 4 | List login sessions and mark the operator's session |
| 5 | Terminate selected logind sessions |
| 6 | Review configured SSH key fingerprints |
| 7 | List supported configured services |
| 8 | Restart one selected service |
| 9 | Check IP/TCP endpoints |
| 10 | Management access tools |
| 11 | View saved logs and reports |
| 12 | Help and command reference |
| 13 | Reboot, requiring `REBOOT` confirmation |
| 14 | Enter or clear a provided default password |
| 15 | Check native API compatibility and saved configuration |
| 16 | Encrypt, verify, decrypt or restore a backup |
| 0 | Exit and forget the provided default |

The menu uses the same command handlers as direct commands. Changes preview and ask before applying. It holds no toolkit operation lock while waiting at ordinary menu prompts. Native rollback timers operate independently of the menu and the originating SSH process. An audit saves files but does not alter router configuration.

The launcher disables Python bytecode writes. Running the toolkit with `sudo` therefore does not create private root-owned `__pycache__` files in your ordinary user's source clone.

VyOS has no pfSense-style PHP web GUI sessions to revoke. Option 6 inventories SSH key fingerprints instead. It does not remove keys. Password rotation leaves authorized keys and active sessions valid; review those separately.

## 4. Audit and backups

```bash
sudo bash ./vy-start.sh audit
sudo bash ./vy-start.sh accounts
sudo bash ./vy-start.sh keys
sudo bash ./vy-start.sh backup
sudo bash ./vy-start.sh backup --apply
```

The audit includes managed users, OS-only privileged users, roles, privileged groups, disabled/locked/expired status, local default-password checks, configured SSH key fingerprints, SSH settings, selected service status, login sessions, IP addresses, routes and listening sockets. It lists selected firewall/NAT match fields and inventories boot/commit hooks, cron and sudoers files by metadata and digest. It also identifies configuration areas and scheduled-task names for manual review. It does not print passwords, password hashes, private keys, OTP secrets, RADIUS/TACACS shared secrets, or full private configuration. The policy inventory is a selected configuration summary; compare it with native active firewall output.

Each audit and applied administrative operation that takes a backup stores a unique directory below `/config/first30-vyos/backups/`. It contains `running.boot`, `saved.boot`, a sensitive `shadow.reference`, and recovery metadata. `running.boot` is an export for the current software version; prefer the version-bearing `saved.boot` for ordinary native recovery. Neither is a backup of every package, home directory, container, or arbitrary script on disk.

Those files contain real credential material. They are root-owned, mode 0600, below mode 0700 directories. They are excluded from the log viewer. Do not upload them to a public repository. The shadow file is a reference for OS-only account investigation, not an automatic restore input.

Reports are under `/config/first30-vyos/runs/`; administrative events are in `/config/first30-vyos/actions.jsonl`. The state directory must remain private. Symlinks, hard links, traversal paths and nonprivate report files are rejected.

## 5. Enter the initial default and rotate passwords

1. Choose **14**, then **1**. Enter the supplied initial password twice. Input is hidden.
2. Choose **1** or run the account inventory from that menu. An account matching a checked default is marked `Known default: Yes`.
3. Choose **3**. Enter specific usernames, or leave the selection blank for eligible privileged users. Answer `y` to restrict the selection to defaults when desired.
4. Review the selected names and apply. Enter a separate replacement password for each selected account, confirming each entry.
5. Open a **new login** for each changed account. Keep console access until authentication and normal administrative commands work.

Built-in checks cover empty passwords, `vyos`, and each account's username. The provided default supplements those checks. Comparison uses the local password hash through `libcrypt`; it does not attempt logins or contact an authentication server. Unsupported hash schemes are reported as unknown, not as a successful check.

The provided default stays only in the current Python process. It is absent from command arguments, environment variables, package files, reports, and journals. Only its presence is recorded as a boolean. Clear it with **14**, then **2**; exiting forgets it. Python strings are not guaranteed to be physically zeroed in RAM. Core dumps are disabled by the entry point.

Direct commands can also prompt for a default for that one invocation:

```bash
sudo bash ./vy-start.sh accounts --prompt-default
sudo bash ./vy-start.sh rotate --defaults-only --prompt-default
sudo bash ./vy-start.sh rotate --user vyos
sudo bash ./vy-start.sh rotate --user vyos --apply
```

Only managed privileged accounts with matching configured/OS hashes and enabled, unlocked, unexpired status are eligible. Configured operator-only users are excluded unless their actual OS group membership grants administrative privileges. OS-only accounts, missing OS accounts, key-only accounts without a configured hash and inconsistent hashes require manual review. A locked OS `root` account is expected on modern VyOS; this toolkit does not enable it.

Replacement passwords require at least 12 characters, at most 1024 UTF-8 bytes, and no NUL/newline. Spaces and punctuation are preserved. Checked defaults and the existing password are refused. The helper generates and verifies a random-salt SHA-512-crypt hash locally; only that hash enters the native candidate. Native tools may expose the encrypted hash to privileged local process inspection and configuration history; plaintext replacements are never passed in arguments or configuration commands. All selected hashes are submitted in one native transaction, committed and saved, then checked against both configuration and OS state.

Native apply hooks can fail after changing OS state. The toolkit reports that possibility and keeps the backup/journal; it does not claim a failed commit restored everything. Inspect configuration, OS state and authentication before retrying. Remote authentication, HA and config-sync deployments require adaptation; their secrets are not rotated here.

## 6. Sessions and services

```bash
sudo bash ./vy-start.sh sessions
sudo bash ./vy-start.sh sessions-kill --session 2
sudo bash ./vy-start.sh sessions-kill --session 2 --apply
sudo bash ./vy-start.sh sessions-kill --others --apply
sudo bash ./vy-start.sh services
sudo bash ./vy-start.sh service-restart --service ssh
sudo bash ./vy-start.sh service-restart --service ssh --apply
```

Menu 4 and `sessions` combine `loginctl` records with `who -u` (utmp), even when `loginctl` succeeds but omits a login. Entries are matched by terminal, login name and UID. Both password and key logins are included when recorded by either source; authentication method is not inferred. The current process ancestry can identify the operator's SSH login when accounting records are absent, including when `sudo` creates a different pseudo-terminal.

| Field | Meaning |
|---|---|
| `id` | Native logind ID, or a listing-only `utmp-PID` / `proc-PID` ID |
| `detection` | Accounting sources that supplied the entry |
| `current` | Operator's login, protected from termination |
| `terminable` | Whether a live native logind target was identified; current protection still applies |
| `review` | Explanation for an entry that is listing-only |

Use IDs and keys from your actual inventory. Termination uses `loginctl terminate-session` for selected registered sessions after rechecking the target's leader PID, process start time and session identity. Fallback entries remain visible but cannot be automatically terminated. If the operator cannot be identified or the target changes identity, termination refuses. `--others` selects other entries with a terminal; a selection containing any listing-only entry is refused before terminating anything. Select eligible registered IDs explicitly in that case. Untracked processes, scheduled tasks and SSH forwarding without a recognized session need separate inspection. This inventory does not scan every process on the router.

Native restarts are implemented for configured SSH, DNS forwarding, DHCPv4, DHCPv6 and SNMP services in the default VRF. The service must be enabled and one supported systemd unit unambiguously loaded. Both `isc-kea-dhcp*-server` and `kea-dhcp*-server` naming variants are detected; SSH aliases are deduplicated by canonical unit ID. Multiple distinct loaded candidates require manual review. Inventory is limited to supported keys; a missing key is not proof that a daemon is absent. The restart command verifies that the target reports active, then you must check the application from a client. SSH restart can interrupt access; DNS/DHCP restart can affect clients. Services are selected individually rather than restarted together.

## 7. Management access with native rollback

The management tool uses **IPv4 and IPv6 input filters** on traffic addressed to the router. It adds scoped jump rules before all existing input rules on selected ingress interfaces/TCP ports. Sources on the allowed list return to the original policy; unmatched sources are dropped. A family with no allowed source is blocked for those selected ports/interfaces. Forwarded traffic and NAT policy are retained. Existing connection state may keep old connections alive, so use a new SSH connection for testing.

There must be sufficient unoccupied rule numbers starting at 1 before every existing input rule. Existing rules are never renumbered. VRF, VPP and zone-policy designs are refused. Include every ingress interface and TCP management port you intend to protect; other interfaces, UDP services, and other ports remain outside this operation. Use the actual SSH port, including any nondefault port. Review raw/policy routing and package-generated rules manually.

Prepare native **reload** recovery first; the platform's default timeout action may reboot. This explicit step also retains at least 10 commit revisions:

```bash
sudo bash ./vy-start.sh rollback-mode
sudo bash ./vy-start.sh rollback-mode --console-ready --apply
```

Check that the running configuration is saved, native revision 0 matches it, and console access works. Preview the trial (replace the interface, sources and ports):

```bash
sudo bash ./vy-start.sh management-stage --interface eth1 --allow 192.0.2.10/32 --ports 22 --minutes 3
```

Apply after reviewing the plan:

```bash
sudo bash ./vy-start.sh management-stage --interface eth1 --allow 192.0.2.10/32 --ports 22 --minutes 3 --console-ready --apply
```

**Unlike the pfSense toolkit's multi-step trial, VyOS `management-stage --apply` immediately enforces the restriction through native `commit-confirm`.** It leaves the boot configuration unchanged while the native timer is active. The timeout is 1–10 minutes. Record the printed token. It verifies the timer identity; a failure after commit requires immediate console review because changes may already be active.

From your allowed workstation open a **new SSH TCP connection**, with connection multiplexing disabled:

```powershell
ssh -o ControlMaster=no -o ControlPath=none vyos@192.0.2.1
```

Then, in that new login:

```bash
cd /config/scripts/first30-vyos
sudo bash ./vy-start.sh management-status
sudo bash ./vy-start.sh management-confirm --token TOKEN --access-tested
sudo bash ./vy-start.sh management-confirm --token TOKEN --access-tested --apply
```

Replace `TOKEN`. A remotely staged trial requires a different identified remote session **and SSH connection tuple**. The adapter can recover `SSH_CONNECTION` from process ancestry when sudo clears it. If it cannot identify the staging tuple, stage from the recovery console. A console-origin trial uses `--access-tested` as your assertion that a fresh allowed remote login worked. Test a denied source too. Confirmation stops the native timer, saves the verified configuration, and checks persistence. It refuses near the conservative deadline or when the configuration, boot file, boot identity, archive or timer changed unexpectedly.

To undo an unchanged pending trial from the console:

```bash
sudo bash ./vy-start.sh management-rollback --token TOKEN
sudo bash ./vy-start.sh management-rollback --token TOKEN --apply
```

This requests the native baseline reload, verifies it and cancels the remaining timer. You can also let the timer expire; verify the baseline afterward with `management-status`. Native reload can regenerate/restart affected subsystems, so test application availability. Other toolkit changes remain blocked while a trial needs review. Do not make concurrent CLI/API edits, save a trial manually, or start another native confirmed commit during it; external commits can change the platform's rollback revision, and the toolkit then refuses automated recovery.

If confirmation succeeds but save fails, the journal records `confirmed-unsaved`. Repeat the token's `management-confirm --apply` after verifying status; save recovery refuses an unrelated saved-file edit. Unexpected states such as `preparing`, `needs-review` or `confirming` require inspection of running configuration and the native timer. Keep the journal rather than deleting it to bypass a refusal. If the VM rebooted or state is uncertain, recover using the clean checkpoint/native console procedure.

## 8. Read logs, export results and check applications

Choose **11** to list and view saved reports. The viewer formats JSON/JSONL into tables without modifying the original files. Use arrow keys or Page Up/Page Down in `less`, then `q` to return. Without `less`, output prints normally. The pager disables shell escapes, external filters and history.

```bash
sudo bash ./vy-start.sh logs --list
sudo bash ./vy-start.sh logs --file runs/RUN/audit.json
sudo bash ./vy-start.sh logs --file actions.jsonl
sudo bash ./vy-start.sh logs --file actions.jsonl --raw
sudo bash ./vy-start.sh audit --json
sudo bash ./vy-start.sh check --tcp 192.0.2.20:443 --tcp '[2001:db8::20]:22'
```

Use actual file keys from `logs --list`. `--raw` streams original bytes, including any original control characters. The formatted viewer sanitizes terminal controls; malformed JSON is shown as text. Files above 8 MiB require explicit `--raw`. Native system logs outside the toolkit directory are viewed through the native CLI. Log reading works without loading the VyOS configuration APIs.

The tables default to console width (80 columns if it cannot be detected), reserving two columns to avoid terminal wrapping. To choose a width: `sudo env COLUMNS=100 bash ./vy-start.sh audit`. Long values wrap rather than truncate. `--json` produces a single result document for an individual command; errors go to stderr. It cannot be combined with `--raw` or the interactive menu.

TCP checks accept literal IP addresses, up to 32 endpoints, with a timeout up to 10 seconds per endpoint. They originate on the router and establish TCP connectivity only. Validate DNS, authentication, content and application behavior from the client network as well. A failed target exits 2. Ordinary errors exit 1; cancellation exits 130.

## 9. Console recovery

Use [menu 16](RECOVERY.md) to recover a private copy or restore a complete configuration. Option 5 in that submenu commits and saves the selected configuration after explicit confirmation. It may interrupt traffic immediately. The following native procedure is available for manual recovery.

Prefer reverting the clean VM checkpoint if the practice system's integrity is uncertain. For configuration recovery on the same VyOS image:

1. Open the hypervisor console and inspect `management-status` and the native rollback timer. Let a valid pending native reload finish before starting another recovery transaction, or deliberately use the toolkit's verified rollback command.
2. Identify the intended private backup directory using the audit/action report. Use `sudo` to inspect it locally. Prefer `saved.boot` for the last saved baseline; `running.boot` can contain intentionally unsaved changes and is an export for the same software version.
3. Copy the selected backup to a **mode 0600 file owned by your actual administrative user**, in that user's home directory, using `sudo install -m 0600 -o YOUR_ADMIN -g users BACKUP_PATH /home/YOUR_ADMIN/first30-recovery.boot`. Substitute the actual user and paths. This allows the native user CLI to load the private recovery file.
4. In the native CLI, enter `configure`, `load /home/YOUR_ADMIN/first30-recovery.boot`, and `compare`. Review the full change before `commit` and `save`; then `exit`. Use console access throughout. Loading is a complete configuration replacement, unlike the toolkit's scoped operations.
5. Verify a new login, IP addressing, routes, firewall/NAT and client applications. Do not copy `shadow.reference` over `/etc/shadow`; restore managed passwords through native user configuration and investigate OS-only users separately.

The backup cannot prove the router was clean before it was taken. A configuration load does not remove arbitrary files, malicious packages, hooks or untracked OS changes. Use the VM checkpoint/reinstallation for that recovery scope.

## 10. Run the local automated checks

Run on Linux with Python 3, the Python `cryptography` package, Bash and libcrypt.

```bash
python3 -B -m unittest discover -s tests -v
bash -n vy-start.sh
python3 -B tests/check_syntax.py
```

Tests run with a simulated router, native API boundary stubs, a real local TCP listener and a real pseudo-terminal for hidden default entry. They never change real accounts, host firewall rules, services, or router settings. See [validation](docs/VALIDATION.md) for exact coverage and remaining native checks, and [sources](docs/SOURCES.md) for the reviewed official interfaces.

The syntax checker parses sources in memory without executing them or writing cache files. It works with readable source files in a directory you cannot write. `bash -n` is silent when it passes.

### Existing Python cache permission errors

Older toolkit runs with `sudo` may have created root-owned `lib/__pycache__` files with private permissions. The old `python3 -m compileall` command explicitly writes cached bytecode, so an ordinary user can receive `PermissionError` even when the source syntax is valid. Updating the launcher prevents new caches; existing cache ownership is not changed automatically.

From your ordinary user's **home-directory source clone**, repair the generated cache owner if needed:

```bash
ls -ld lib/__pycache__
sudo chown -R "$(id -u):$(id -g)" lib/__pycache__
python3 -B tests/check_syntax.py
```

This repair is limited to generated cache files. Keep the installed code at `/config/scripts/first30-vyos` root-owned as described above; the new syntax checker only needs read access there. Routine syntax checks no longer need `compileall` or elevated permissions.
