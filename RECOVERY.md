# Encrypted backups and recovery on VyOS

Open **menu 16** with `sudo bash ./vy-start.sh`. Update the installed launcher and the entire `lib/` directory, including `recovery.py`. Run from operational mode outside any configuration session.

## Choose an operation

| Option | What happens |
| --- | --- |
| 1 | Encrypt the current saved configuration directly. No additional plaintext export is kept. |
| 2 | Select an existing plaintext backup by number and create an encrypted copy. The original remains in place. |
| 3 | Verify a backup and preview the configuration without displaying secret values or writing a plaintext copy. |
| 4 | Select an encrypted backup and type `DECRYPT` to write a separate private plaintext file. The running system stays unchanged. |
| 5 | Select a plaintext or encrypted configuration. Inspect the preview and enter the exact `RESTORE` phrase shown to replace the configuration. |
| 0 | Return without selecting a backup. |

**Start with 1, then reopen 16 and use 3.** Enter a unique passphrase twice when encrypting. Use at least 12 bytes and at most 512 bytes on one line. Entry is hidden and independent of any login or default-password setting. Store it separately in a password manager. A lost passphrase cannot be reset.

The source list includes `backups/<id>/saved.boot` and `running.boot` under `/config/first30-vyos`. Prefer `saved.boot` for the last saved configuration. `running.boot` can contain unsaved changes and is for a matching software build. Option 1 reads `/config/config.boot`. To capture a running configuration that differs from it, use main menu 2 first, then encrypt the matching `running.boot` with option 2 in the recovery menu. The separate `shadow.reference` file stays private and is excluded. Never restore it over `/etc/shadow`.

## Store a copy off the router

First30 writes private files under `/config/first30-vyos/backups/recovery/`. Files use mode `0600` and the directory uses `0700`. Encrypted configuration names look like `20261213-170000-ab12cd34.boot.f30` and use UTC. Keep the full filename when copying a backup through your approved secure transfer method. Record the device, release, filename and purpose somewhere separate. To import it, open this menu once to create the directory, then copy it back there as a regular root-owned file with mode `0600`. Reopen the menu and verify it with 3.

**Encryption is opt-in.** Automatic backups, original files, reports and pre-restore safety copies stay on disk in plaintext. Protect those files and manage them under your retention policy. Only transfer the encrypted file when you need an encrypted export. A VM checkpoint and native backup are useful if the router itself becomes unavailable.

The First30 `.f30` format uses AES-256-GCM, a fresh 16-byte salt, PBKDF2-HMAC-SHA256 with 600,000 iterations and a separate authentication tag for each 1 MiB block. The platform, type, length and block order are authenticated. A wrong passphrase, damaged tag, truncation or wrong platform stops recovery. Encryption uses the system Python `cryptography` module. Check with `/usr/bin/python3 -I -B -c "from cryptography.hazmat.primitives.ciphers.aead import AESGCM"`. Missing support stops encrypted operations. No packages are installed. The configuration limit is 16 MiB. Use this same toolkit to decrypt before importing into a native GUI or CLI.

## Restore safely

Only restore a trusted backup for this device and release. A valid encrypted file can still contain old credentials, permissive rules or unwanted startup commands. The preview summarizes selected sections and cannot prove the configuration is safe. Plaintext files have no authenticated origin. If in doubt, decrypt privately and review the full configuration before continuing.

Keep a working VM or physical console open, pause other configuration writers and take a checkpoint. If you need to cancel, press Enter at the final confirmation. A confirmed restore makes a fresh private backup first. If the operation reports an error, check the console, the safety copy and the saved configuration before attempting any reboot or additional change.

The restore checks the parsed configuration, Ethernet interface names, an enabled local administrator with authentication, remote authentication, HA, configuration sync, pending trials and unsaved edits. It takes a private safety snapshot under `backups/`, loads the file into a fresh native configuration session, compares the candidate to the selected backup and then commits and saves. It checks the resulting running and saved configurations. The journal is `/config/first30-vyos/actions.jsonl`.

**Commit can interrupt traffic and disconnect SSH immediately.** No automatic rollback timer is started. If the commit succeeds but the save fails, inspect both configurations from the console before retrying. The running router may already have changed. If the native load or parse API is missing, use option 4 and follow [console recovery](README.md#9-console-recovery).

## Practice on a disposable clone

1. Take a VM checkpoint, record the original hostname and verify a spare administrator login.
2. Create an encrypted backup with 1. Try 3 with a wrong passphrase, then verify with the correct one. Check that the failed attempt left no decrypted file.
3. Use 4 to recover a private copy. Compare it locally with the saved configuration. Keep its contents out of screenshots and support logs.
4. Change only the hostname through the native interface and save. Use 5, select the original encrypted file, and cancel. Check that the new hostname still applies.
5. Repeat from the VM console and type the displayed confirmation. Check that the safety copy exists. Check that the running and saved configurations match.
6. Verify the original hostname, a fresh administrator login, management access, DNS, firewall policy and client traffic. Test the safety copy as a second recovery point.

These are VM acceptance steps. Automated tests use real cryptography and simulated router operations.
