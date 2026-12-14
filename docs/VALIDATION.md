# Validation and practice-VM smoke test

Scope: **installed VyOS Stream and rolling images with the required native APIs**. The reviewed build profiles cover the latest published rolling image plus ten predecessors, and regression fixtures cover the reported Stream `2026.03` label. See [compatibility](COMPATIBILITY.md).

The implementation has automated tests on Linux using simulated router state and native API stubs. A real VyOS VM test is still required. Passing these tests does not establish that native account hooks, configuration normalization, service names, logind data or nftables generation behave identically on your installed image.

## Automated coverage

| Area | Evidence |
|---|---|
| Backup recovery | Real AES-GCM and PBKDF2, private copy, tag failures, link refusal, menu selection, rollback copy, native candidate comparison and simulated commit/save |
| Native transaction adapter | Group context, clean candidate, exact planned diff, stale/unsaved refusal, commit then save, confirmed-commit preparation then actual commit, timer check, cleanup/environment restoration, partial-commit and save failures |
| Accounts | Built-in and supplied default checks, operator roles and actual sudo membership, locked/disabled/expired exclusion, OS-only and key-only exclusions, hash consistency, explicit-user validation |
| Password entry | New-password confirmation and length, local crypt verification, no plaintext in report/journal, real PTY echo suppression for supplied default, clear/exit behavior |
| Management | Both IP families, preserved NAT/existing input rules, no new unconditional allow bypass, safe head-rule numbering, timer/boot/archive/config checks, fresh session and SSH tuple, native rollback observation, confirm-save recovery |
| Sessions | Two utmp logins with only one logind entry, UID 1002, deduplication, sudo pseudo-terminals, accounting failure, SSH ancestry fallback, missing leaders, PID reuse, current protection and fallback termination refusal before partial batches |
| Services | Selective restart, preview/apply, loaded service unit variants and aliases, state verification, missing-capability/HA/remote-auth refusal |
| Build compatibility | No exact-version gate; 11 reviewed upstream source profiles, Stream format, read/write capability separation, changed/missing signatures, legacy archive API, real Native.change boundary fixture across 12 version labels |
| Reports/storage | JSON/JSONL read-only formatting, sensitive-backup exclusion, root-style private permissions, symlink/hardlink/traversal rejection, atomic writes, lock contention |
| CLI/network | JSON round trip, shell help/version, invalid option handling, non-router refusal, real loopback TCP success/failure, literal endpoint validation |

Run from the package directory:

```bash
python3 -B -m unittest discover -s tests -v
bash -n vy-start.sh
python3 -B tests/check_syntax.py
```

`TEST-RESULTS.txt` records the delivered run. The adapter-boundary tests execute the production `Native.change` method with API stubs; they check the important distinction that `ConfigSession.commit_confirm()` must be followed by `commit()` with the native confirmed-commit environment set.

Cache regression tests launch both the Bash wrapper and the direct Python entry point in fresh source copies, asserting that neither creates bytecode files. The syntax checker is tested against unwritable sources and an inaccessible existing cache, and must report invalid syntax without executing valid source code. Syntax validation writes no `.pyc` files; the test command uses `-B` to avoid import-time caches too.

## Record your native VM results

Use a disposable clone with a clean checkpoint, two isolated networks if needed, a test workstation, console access and a known-good normal administrator. Use a different source VM for denied-source tests. Do not connect the seeded/test router to your real LAN for these checks.

| Check | Expected result | Native result |
|---|---|---|
| `show version` | Record installed image and reported build/family | Not yet measured |
| Toolkit `preflight` | Required capabilities available, running=saved, timer state readable | Not yet measured |
| Audit/report | Tables and JSON are complete; hashes absent from report | Not yet measured |
| Recovery export | Private running/saved files load correctly on same image | Not yet measured |
| Supplied default | Matches the correct managed local account | Not yet measured |
| Password rotation | Candidate, OS hash, new login and reboot persistence agree | Not yet measured |
| Session termination | Selected other session ends; operator stays connected | Not yet measured |
| SSH/DNS restarts | Native operation succeeds and clients still work | Not yet measured |
| Timed trial | Native timer armed and effective nft rules match scope | Not yet measured |
| Expiry | Original configuration returns without reboot | Not yet measured |
| Confirmation | New SSH connection confirms and persists after reboot | Not yet measured |
| Explicit rollback | Original baseline returns and timer stops | Not yet measured |

## A. Startup and evidence

1. Record `show version`, addressing and intended users in your own private notes. Record the version family and capability report rather than comparing against one allowed build string. Ensure a normal CLI configuration change can be committed and saved before testing the toolkit.
2. Install the package with root-owned code as described in README. Run `sudo bash ./vy-start.sh preflight`, then `audit`.
3. Compare accounts with native user configuration and `sudo getent passwd`. Inspect actual sudo policy and native `/etc/shadow` privately. Reports should show metadata, not hashes. Compare interface/route/socket data with native commands.
4. Inspect permissions with `sudo ls -ld /config/first30-vyos` and `sudo find /config/first30-vyos -type f -printf '%m %u %p\n'`. Directories should be 0700 and toolkit files 0600. Sensitive backups must not appear under menu 11.
5. In a **separate disposable checkpoint**, rehearse loading a chosen `saved.boot` backup through the native CLI. Use the recovery instructions; do not overwrite `/etc/shadow`.

## B. Credential workflow

1. Create a disposable normal administrative account using native `system login user` configuration, with a known initial password. Commit and save it.
2. In toolkit menu 14 enter that password. Verify the intended user's default match and ensure other users with different passwords do not match it. Verify hidden input and clear/re-enter behavior.
3. Preview `rotate --user TESTUSER`; check it selects only that account. Apply it with a replacement password. Verify configuration and OS hashes agree **privately**, and test a new login plus administrative command.
4. Reboot deliberately from console after saving and test again. Verify existing SSH keys remained present and password rotation did not silently revoke or add one.
5. On a separate checkpoint, test disabled and operator-only users, a key-only account without a configured password hash, and an intentionally inconsistent OS hash. Confirm the tool refuses automatic rotation for excluded accounts. Restore the checkpoint afterward rather than relying on an inconsistent router.

## C. Session and service workflow

1. Open two independent SSH logins, including a password login if enabled. Run `sudo who -u`, `loginctl list-sessions --no-pager`, and `tty` separately, then toolkit `sessions` or menu 4. Both recorded logins should appear even if logind lists only one. Confirm your original SSH terminal is marked current when launching through `sudo`; inspect `detection` and `terminable`. No authentication method is inferred.
2. Preview termination of a second **registered, terminable** session, then apply. The second login should end; the operator must remain connected. Attempt selecting the operator session and confirm refusal. A `utmp-*` or `proc-*` entry must refuse termination. If `--others` includes such an entry, no selected session should be terminated; choose registered IDs explicitly. If inventory cannot identify the operator, termination must refuse rather than guess. Do not remove native accounting records just to test this on a live router.
3. Preview one configured service restart. Apply it with console access available, then test the service from the workstation. Check DNS responses/DHCP leases as applicable; process state alone is insufficient.
4. Check the journal for attempted and verified changes. A failed verification should not report a verified success.

## D. Management rollback before confirmation

1. Have an allowed workstation and a denied workstation on the selected isolated ingress network. Record both source addresses. Configure ordinary policy to allow the wanted test access, and save the baseline.
2. Use the native CLI to inspect the input rule numbers for both families. If there is no free head space, the toolkit should refuse. Do not let a practice script renumber your existing policy automatically.
3. Preview/apply `rollback-mode` from the console. Verify `system config-management commit-confirm action reload` and commit revision retention using the native CLI. Save the baseline. Confirm native revision 0 agrees with the active configuration.
4. Preview a 1- or 2-minute management trial, selecting the actual ingress interface, SSH port and allowed source. Apply from the console and record the token. The console remains your recovery path.
5. Immediately inspect `sudo systemctl status commit-confirm.timer` and the native/nftables input rules. Verify scoped jumps exist in both IP families. Confirm allowed sources return through existing policy, unmatched sources drop, transit rules remain intact, and no broad accept was introduced.
6. Establish a new allowed SSH connection. Attempt a new connection from the denied source. Test both IPv4 and IPv6, including the intentional block when no source of a family was allowed. Include a client transit/application test.
7. **Do not confirm this first trial.** Let its timer expire while observing the console. Verify the original baseline returns, the system did not reboot, access recovers and client applications work. Run `management-status`; it should observe a rolled-back phase.

If the timer does not arm or expiry does not restore policy, stop here and restore the checkpoint. Do not test confirmation until rollback has been verified on this exact image.

## E. Confirm and save

1. Stage another trial, preferably from a remote SSH login once console-origin expiry worked.
2. Try confirming from the originating session; it must refuse. Try a second channel on the same multiplexed SSH TCP connection; it must refuse when the connection tuple is unchanged.
3. Open a genuinely new connection with `ssh -o ControlMaster=no -o ControlPath=none USER@ROUTER`. Verify access and confirm well before the deadline with the printed token and `--access-tested --apply`.
4. Verify the native timer stopped, the running and saved configurations match, and the state says `confirmed`. Reboot deliberately and verify the selected policy persisted.
5. On another clean trial, test explicit `management-rollback`. Verify baseline restoration and cancellation of the old timer. Do not make unrelated native edits while a trial is active.

## F. Encrypt and recover

Follow the [menu 16 VM exercise](../RECOVERY.md#practice-on-a-disposable-clone). Check the installed system Python for `cryptography`, verify the two configuration sources and confirm that the native loader rejects incompatible inputs. Use a disposable clone to test a full commit and save.

## Remaining limitations

- The package has not been integration-tested inside these installed VMs. Reviewed rolling source revisions are near each image's build time, not proof of its exact packaged source commit. The Stream 2026.03 checks use compatible API/legacy behavior fixtures, not an extracted copy of its installed packages.
- There is no universal Linux compromise detector. OS-only accounts, arbitrary sudoers policies, scripts, containers, routing changes and packages need human review.
- Confirmed commit is a router-wide native mechanism. The toolkit checks baseline/config/archive/timer identities but cannot make another administrator's concurrent commit safe; pause other configuration clients throughout a trial.
- If native hooks fail, OS changes can be partial even when a configuration command reports failure. Verify actual state and use console/checkpoint recovery.
- Restarts are supported for a small explicit native service map, in the default VRF. Other services and topology families need their own adapters and native tests.
- Native configuration-session permissions, logind identity, service names and commit-confirm behavior can change between builds. Required capability probes and native validation remain active; a different version string alone does not cause refusal.
