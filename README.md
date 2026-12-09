# Kitsune — Active Directory CTF Writeup

> **Target:** `10.1.239.67` — `DC01.kitsune.local` (`kitsune.local`)
> **Platform:** HACK_SMARTER
> **OS:** Windows Server 2025 Build 26100 (Domain Controller)
> **Result:** Full domain compromise — `user.txt` + `root.txt`
> **Author:** [OxHos1](https://github.com/OxHos1)

> ⚠️ **Authorized lab only.** This was a CTF lab. All credentials, hashes, and flags below are lab artefacts and are published here for educational purposes only. Do not reuse them anywhere.

---

## Flags

| Flag | Value |
|---|---|
| `user.txt` | `HSM{823c2a4327e8b2e6bd762996115c071a}` |
| `root.txt` | `HSM{13c4897877292fc104173ad41e4d166a}` |

---

## TL;DR

A guest-readable SMB share leaked a Password Safe vault. Cracking it gave a domain user, who could enroll in an **ESC13** certificate template linked to the `HelpDesk` group. That group had `GenericAll` over another user, who had WinRM access and a stored PowerShell credential. The stored credential was a second user in `IT`, which could read a **gMSA** password. The gMSA was a member of **Backup Operators**, which allowed SMB **backup-intent** reads of Administrator-only files — including `root.txt`.

```mermaid
flowchart LR
    A[Guest SMB] --> B[Files share]
    B --> C[logins.psafe3]
    C -->|john + Twofish| D[ranch]
    D --> E[ADCS ESC13]
    E -->|HelpDesk linked group| F[GenericAll over schlop]
    F --> G[Reset password / WinRM]
    G --> H[user.txt + networkAuth.cred]
    H -->|Import-Clixml| I[pebble / IT]
    I --> J[gMSA svc_gmsa$]
    J -->|Backup Operators| K[SMB backup intent]
    K --> L[Administrator root.txt]
```

---

## Tools

`nxc (netexec)` · `smbclient` · `john` · `certipy-ad` · `bloodyad` · `impacket` · `evil-winrm` · `python3` + `libgcrypt`

---

## 1. Recon

`nxc smb` identified a domain controller running Windows Server 2025:

![Target info](evidence/screenshots/01-target-info.png)

A null session was accepted for authentication, but share enumeration was denied. The `guest` account with an empty password worked and exposed a readable `Files` share:

![Null and guest shares](evidence/screenshots/02-null-shares.png)

RID brute-forcing over the guest session enumerated the domain users and groups. The interesting accounts were `ranch`, `HelpDesk`, `schlop`, `pebble`, `IT`, and the gMSA `svc_gmsa$`:

![RID brute](evidence/screenshots/03-rid-brute.png)

---

## 2. Share loot

The `Files` share contained three PDFs and a Password Safe V3 vault:

![Files share](evidence/screenshots/04-files-share.png)

The vault master password was cracked with john's `pwsafe` format:

```bash
john --format=pwsafe loot/psafe.hash
john --show --format=pwsafe loot/psafe.hash
# login:hellokitty
```

![Password Safe crack](evidence/screenshots/05-pwsafe-crack.png)

Password Safe uses Twofish. Since `pypwsafe`/`mcrypt` were unavailable, I decrypted the vault with `libgcrypt` through `ctypes` (see `decrypt_psafe3.py` in the companion skill). The vault held three records:

- SQL: `root` / `a%KlRhqbuRgL`
- Duo: `admin` / `I#zmE{z[n3HM`
- Network: **`ranch` / `R@nch2026!`**

![Password Safe decrypt](evidence/screenshots/06-pwsafe-decrypt.png)

---

## 3. Foothold — `ranch`

`ranch` authenticated over SMB and LDAP, and gained write access to the `Files` share:

![ranch validation](evidence/screenshots/07-ranch-validation.png)

`bloodyad get writable` showed `ranch` had no direct path to another user — only write on its own object, an FSP object, and **`CREATE_CHILD` on both AD-integrated DNS zones** (an ADIDNS pivot, but not the finish line):

![bloodyad ranch writable](evidence/screenshots/08-bloodyad-ranch-writable.png)

---

## 4. ADCS — ESC13

`certipy-ad find` found one immediately useful template: **`Kitsune-User`**.

- Client Authentication EKU
- Enrollable by `Domain Users`
- Issuance policy linked to **`CN=HelpDesk`**

That is **ESC13**: the issued certificate carries the linked group in the Kerberos PAC.

![certipy find — ESC13](evidence/screenshots/09-certipy-find-esc13.png)

RPC enrollment timed out on the filtered DC, but DCOM worked. The template required a 4096-bit key:

```bash
certipy-ad req -u ranch@kitsune.local -p 'R@nch2026!' \
  -dc-ip 10.1.239.67 -target DC01.kitsune.local -target-ip 10.1.239.67 \
  -ca kitsune-DC01-CA -template Kitsune-User \
  -out esc13 -dcom -key-size 4096
```

![certipy request](evidence/screenshots/10-certipy-request-esc13.png)

PKINIT authentication returned a TGT and the account's NT hash (UnPAC-the-hash):

```bash
certipy-ad auth -pfx esc13.pfx -dc-ip 10.1.239.67 -domain kitsune.local -username ranch
```

![certipy auth](evidence/screenshots/11-certipy-auth-esc13.png)

With the ESC13 ccache, `bloodyad get writable` now showed **`GenericAll` over `schlop`** — the `HelpDesk` link had landed:

![bloodyad ESC13 writable](evidence/screenshots/12-bloodyad-esc13-writable.png)

> Note: `tokenGroups` did not show the linked group. The reliable check is `bloodyad get writable` with the new ticket.

---

## 5. `schlop` takeover → WinRM

`GenericAll` includes the right to reset the password:

```bash
bloodyad -d kitsune.local -u ranch -k ccache=ranch.ccache \
  -H DC01.kitsune.local -i 10.1.239.67 \
  set password schlop 'Pwn3d!Schlop2026'
```

`schlop` was in **Remote Management Users**, so WinRM worked and showed a low-privileged token:

![schlop takeover](evidence/screenshots/13-schlop-takeover.png)

![WinRM whoami](evidence/screenshots/14-winrm-whoami.png)

The user flag was on `schlop`'s desktop:

![user.txt](evidence/screenshots/15-user-flag.png)

---

## 6. Credential pivot — `networkAuth.cred`

`schlop`'s Documents contained `networkAuth.cred`, a PowerShell CLIXML-exported `PSCredential`. It is not ciphertext at the file level — `Import-Clixml` decrypts the DPAPI blob under the exporting profile:

```powershell
$c = Import-Clixml -Path C:\Users\schlop\Documents\networkAuth.cred
"USER=" + $c.UserName
"PASS=" + $c.GetNetworkCredential().Password
```

Result: **`pebble` / `PebbleIs47!`**

![CLIXML credential](evidence/screenshots/16-clixml-cred.png)

---

## 7. gMSA — `svc_gmsa$`

`pebble` was a member of `IT`, and `IT` was in the gMSA's `msDS-GroupMSAMembership`. `nxc ldap --gmsa` read the managed password:

```bash
nxc ldap 10.1.239.67 -u pebble -p 'PebbleIs47!' --gmsa
```

```
Account: svc_gmsa$   NTLM: b8696283f6628ac0ccee1434a519ba06
PrincipalsAllowedToReadPassword: IT
```

![gMSA read](evidence/screenshots/17-pebble-gmsa.png)

The gMSA password authenticated over SMB. It could not WinRM, but it had something better: membership in **Backup Operators**, which gave `C$` and `ADMIN$` access:

![gMSA shares](evidence/screenshots/18-gmsa-shares.png)

The Default Domain Controllers Policy confirmed `SeBackupPrivilege` / `SeRestorePrivilege` for `S-1-5-32-551` (Backup Operators):

![GPO privileges](evidence/screenshots/20-gpo-privileges.png)

---

## 8. Root — SMB backup intent

Windows honours the SMB2 **`FILE_OPEN_FOR_BACKUP_INTENT`** flag for tokens holding `SeBackupPrivilege`, bypassing NTFS ACLs on readable files. Normal `smbclient`/impacket reads do not set this flag, so I used a small `SMBConnection` script (`smb_backup_intent_reader.py`) that does.

Listing `C:\Users\Administrator\Desktop` and reading `root.txt`:

![Backup intent root](evidence/screenshots/19-backup-intent-admin.png)

`NTDS.dit` and the registry hives are held open by the OS and return `STATUS_SHARING_VIOLATION`, so a VSS shadow copy would be needed for a full NTDS dump. The root flag did not require it.

---

## 9. Final flags

![Flags](evidence/screenshots/21-flags.png)

---

## Why the chain worked

1. **Guest-readable share** leaked a password vault.
2. **Weak vault master password** (`hellokitty`) exposed domain credentials.
3. **ESC13** let a normal `Domain Users` member obtain `HelpDesk` rights via certificate issuance policy.
4. **`GenericAll` over `schlop`** allowed a password reset and WinRM access.
5. **Stored CLIXML credential** in the user profile leaked `pebble`.
6. **`IT` could read the gMSA password**, and the gMSA was a **Backup Operator**.
7. **SMB backup intent** turned `SeBackupPrivilege` into an ACL bypass for Administrator files.

## Remediation ideas

- Remove guest access from file shares; audit share ACLs.
- Enforce strong vault master passwords and rotate credentials found in documents.
- Review ADCS templates with issuance policies linked to groups; remove broad enrollment rights.
- Remove unnecessary `GenericAll`/`WriteDacl`/`ForceChangePassword` ACEs.
- Do not store reusable credentials in user profiles; prefer gMSA/Managed Identities and scoped secrets.
- Limit `Backup Operators` membership; monitor `FILE_OPEN_FOR_BACKUP_INTENT` reads of sensitive paths.
- Rotate the gMSA and the disclosed domain credentials.

---

## Evidence index

| # | Evidence | Raw |
|---|---|---|
| 01 | Target info | [raw](evidence/raw/01-target-info.txt) |
| 02 | Null/guest shares | [raw](evidence/raw/02-null-shares.txt) |
| 03 | RID brute | [raw](evidence/raw/03-rid-brute.txt) |
| 04 | Files share | [raw](evidence/raw/04-files-share.txt) |
| 05 | Password Safe crack | [raw](evidence/raw/05-pwsafe-crack.txt) |
| 06 | Password Safe decrypt | [raw](evidence/raw/06-pwsafe-decrypt.txt) |
| 07 | ranch validation | [raw](evidence/raw/07-ranch-validation.txt) |
| 08 | bloodyad ranch writable | [raw](evidence/raw/08-bloodyad-ranch-writable.txt) |
| 09 | certipy ESC13 finding | [raw](evidence/raw/09-certipy-find-esc13.txt) |
| 10 | certipy request | [raw](evidence/raw/10-certipy-request-esc13.txt) |
| 11 | certipy auth | [raw](evidence/raw/11-certipy-auth-esc13.txt) |
| 12 | bloodyad ESC13 writable | [raw](evidence/raw/12-bloodyad-esc13-writable.txt) |
| 13 | schlop takeover | [raw](evidence/raw/13-schlop-takeover.txt) |
| 14 | WinRM whoami | [raw](evidence/raw/14-winrm-whoami.txt) |
| 15 | user.txt | [raw](evidence/raw/15-user-flag.txt) |
| 16 | CLIXML credential | [raw](evidence/raw/16-clixml-cred.txt) |
| 17 | gMSA read | [raw](evidence/raw/17-pebble-gmsa.txt) |
| 18 | gMSA shares | [raw](evidence/raw/18-gmsa-shares.txt) |
| 19 | Backup-intent root | [raw](evidence/raw/19-backup-intent-admin.txt) |
| 20 | GPO privileges | [raw](evidence/raw/20-gpo-privileges.txt) |
| 21 | Flags | [raw](evidence/raw/21-flags.txt) |
