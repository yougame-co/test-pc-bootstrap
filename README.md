# pc1

Copy this line, open **Terminal** on pc1, paste it and press Enter. Click **Yes** when Windows asks.

```powershell
irm https://raw.githubusercontent.com/yougame-co/test-pc-bootstrap/cf869f805492025d23b81f28e0adeb9615b9de99/pc1.ps1 -OutFile $env:TEMP\pc1.ps1; powershell -ExecutionPolicy Bypass -File $env:TEMP\pc1.ps1
```

It sets up OpenSSH, the agents' Windows user and Tailscale. You only sign in to Tailscale when its page opens.

# New test PC bootstrap

`setup-test-pc.ps1` configures a dedicated new Windows test PC. Run it in elevated,
64-bit Windows PowerShell 5.1 with `-NoProfile`, with Windows installed at `C:\Windows`.
It creates separate administration and test accounts, configures optional SSH and desktop
settings, assigns a pending computer name from the label, and schedules a reboot after
successful readback. The original setup administrator remains the recovery account.

## Parameters

| Parameter | Behavior |
| --- | --- |
| `-Label <label>` | Required. Pattern `^pc(?:[3-9]\|[1-9][0-9]{1,8})$`; determines the pending computer name. |
| `-CheckOnly` | Probe and print intended changes; no bootstrap mutations or reboot. Continue independent probes after a failure and exit 1 if any fail. |
| `-PublicKey <text>` | One structurally valid Ed25519 public key. An optional ASCII comment is dropped; comparison and storage use exactly `ssh-ed25519 ` plus the base64 blob. No client key file is read. |
| `-NoSsh` | Skip all SSH steps and public-key validation. Base accounts and logon rights still apply. |
| `-NoPrivateNetwork` | Skip changing current connection profiles to Private. SSH may remain unreachable on Public networks. |
| `-NoFirewallQuiet` | Skip disabling firewall listen notifications. |
| `-NoUpdateHours` | Skip both the Eastern time zone and update active-hours settings. |
| `-NoPower` | Skip AC sleep, hibernate and monitor timeout changes. |
| `-NoAutologon` | Skip automatic test-account sign-in and the first-sign-in privacy-screen setting. |
| `-AdminUser <name>` | Optional, default `ygadmin`. Name of the managed administrator account (lowercase letters and digits, 3-20 characters, never `ygtest`). |

An opt-out skips both the probe and the change; it does not undo a previous run's settings.
Omitting an opt-out selects that setting. Review the selected settings before a live run.
The draft default public key is deliberately unusable. **Release step:** embed the approved
public key, without its comment, in the script default in the commit that will be pinned;
then calculate the final SHA256 and publish the exact commit and digest. The draft keeps
its placeholder until that release step. A live SSH-enabled run rejects an invalid key
before changing anything; `-PublicKey` can explicitly supply approved public text.

## Steps

Each enabled step probes before applying and reads back afterward. A live failure stops
with exit 1 and no reboot; successful earlier changes remain.

| Printed step | Opt-out | Selected behavior |
| --- | --- | --- |
| `preflight` | none | Require PS 5.1, 64-bit, administrator and `C:\Windows`; no elevation attempt. |
| `account-<AdminUser>` | none | Managed enabled administrator account, random password, Administrators only, no password/account expiry. |
| `account-ygtest` | none | Managed enabled standard account, random password, Users only, no password/account expiry. |
| `logon-rights` | none | Deny local/RDP sign-in to the admin account and network/RDP sign-in to ygtest; preserve other rights. |
| `c-src` | none | Create `C:\src` atomically: Administrators owner, protected Administrators/SYSTEM inheritable Full, ygtest root-only read/execute; refuse existing ACL drift. |
| `ssh-capability` | `-NoSsh` | Install OpenSSH Server only from Windows Update. |
| `ssh-directory` | `-NoSsh` | Create an admin-only directory atomically or check the existing owner/write access. |
| `ssh-first-start` | `-NoSsh` | Require config and Ed25519 host public key. If either is missing, disable the named SSH rule, start once, wait up to 30 seconds for the public key, then stop. |
| `ssh-public-key` | `-NoSsh` | Write the comment-free ASCII key with CRLF and an exact protected Administrators/SYSTEM Full ACL and Administrators owner. |
| `ssh-config` | `-NoSsh` | Restrict users to the admin account, disable passwords, enable public keys, set the full sftp path above the stock administrators Match block. |
| `ssh-service` | `-NoSsh` | Validate with `sshd -t`, set Automatic, start/restart only when needed. |
| `ssh-firewall` | `-NoSsh` | Named inbound Allow TCP 22 rule: Private profile, LocalSubnet remote addresses, edge traversal Block. No interface-type restriction; Wi-Fi is supported. |
| `private-network` | `-NoPrivateNetwork` | Set all current connection profiles to Private; no policy for future networks. |
| `firewall-quiet` | `-NoFirewallQuiet` | Set NotifyOnListen False on Domain/Private/Public; check persistent and effective state. |
| `eastern-time` | `-NoUpdateHours` | Eastern Standard Time, including daylight saving time. |
| `update-hours` | `-NoUpdateHours` | ActiveHoursStart=8, ActiveHoursEnd=2, SmartActiveHoursState=0. |
| `ac-power` | `-NoPower` | AC sleep/hibernate/monitor timeouts=0; retain battery settings. |
| `computer-name` | none | Set the pending name derived from the label. |
| `autologon` | `-NoAutologon` | Store the random ygtest password through LSA, set sign-in values, remove plaintext DefaultPassword by value name. |
| `privacy-screen` | `-NoAutologon` | Set machine OOBE DisablePrivacyExperience=1. |
| `restart` | `-CheckOnly` | Schedule reboot in 60 seconds after all enabled steps and identity checks pass. |

Unmanaged account namesakes, unsafe/reparse paths and unsupported SSH configurations are
refused. The config filter handles both `Keyword value` and `Keyword=value`. Extra Match
blocks and Include directives require separate review. A rejected config restores the
original bytes. The script does not audit unrelated firewall rules or override domain
policy. No drivers, capture tools, lane software or per-user toolchains are installed.

## Verified delivery

Use a public HTTPS raw-file URL pinned to an immutable 40-hex commit and an independently
approved SHA256. Reject unset URL, digest and label placeholders before downloading.
Do not use a private repository URL, credentials, query tokens or a sign-in.

The reviewed delivery procedure must do these steps, in order, from an elevated PS 5.1
console:

1. Download only the reviewed script with `Invoke-WebRequest -UseBasicParsing`. Do not
   execute response text. Rewind `RawContentStream`, copy its bytes to a MemoryStream,
   and hash `ToArray()` with SHA256. Do not hash decoded `.Content`.
2. Compare the digest to the independently pinned expected digest and stop on mismatch.
3. Define the single GUID-subfolder path used by all commands below, in the same console:

   ```powershell
   $downloadRoot = 'C:\ProgramData\YouGameBootstrapDownload'
   $runId = [Guid]::NewGuid().ToString('N')
   $verifiedScript = Join-Path (Join-Path $downloadRoot $runId) 'setup-test-pc.ps1'
   ```

   Retain this `$runId` through creation, verification and execution. The definition
   alone does not create or verify directories.
4. Verify `$downloadRoot` is an administrator-controlled, non-reparse directory with
   Administrators/SYSTEM-only write access. Refuse unsafe existing directories and
   reparse ancestors. Create the `$runId` subfolder with Administrators owner and
   protected Administrators/SYSTEM Full ACL **in the creation call**. CreateNew
   `$verifiedScript` with an admin-only file ACL and write the verified bytes. Never
   stage the file directly in the download root.
5. Rehash that exact staged file and parse it using the actual PS 5.1 parser. For example,
   with `$expectedHash` independently supplied as 64 hex characters:

   ```powershell
   if ($expectedHash -notmatch '^[0-9a-fA-F]{64}$') { throw 'Expected SHA256 required.' }
   if ((Get-FileHash -LiteralPath $verifiedScript -Algorithm SHA256).Hash -ine $expectedHash) { throw 'SHA256 mismatch.' }
   $tokens = $null; $parseErrors = $null
   [void][System.Management.Automation.Language.Parser]::ParseFile($verifiedScript, [ref]$tokens, [ref]$parseErrors)
   if ($parseErrors.Count) { throw 'PowerShell 5.1 parse failed.' }
   ```
6. Set `$label` to the selected label and run that same verified GUID-subfolder file.
   The one-line live delivery command is:

   ```powershell
   & 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' -NoProfile -ExecutionPolicy Bypass -File $verifiedScript -Label $label
   ```

Append the reviewed opt-outs as needed. `-ExecutionPolicy Bypass` applies to this child
process only and changes no machine execution policy. It does not disable AMSI or Defender.
`Invoke-Expression` or `ScriptBlock::Create` on downloaded text is not allowed. Do not
change machine execution policy or security settings to make delivery work.

Changing any script byte, including the embedded public key, changes its hash. A URL and
digest supplied by the same page share that page's trust root; an independently controlled
expected digest provides a separate check. The staging/downloader implementation needs
its own review; the bootstrap does not implement the delivery procedure above.

## CheckOnly and receipts

Use the same verified file and selected switches for a read-only probe:

```powershell
& 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' -NoProfile -ExecutionPolicy Bypass -File $verifiedScript -Label $label -CheckOnly
```

Each step prints `ok`, `changed`, `skipped` or `FAIL` and its name. CheckOnly prints `ok`
for a match, `skipped ... (switch)` for an opt-out, or `skipped ... (CheckOnly: would ...)`
for a difference. A malformed public key prints `FAIL ssh-public-key`, continues the
other probes and yields exit 1. Parameter binding and preflight failures stop earlier.
CheckOnly does not generate passwords, write settings, start services or schedule reboot.

When identity collection succeeds, its distinct final line is:

```text
checkonly, would be <target name> on <current name> <ips> <fingerprint>
```

It can contain `unavailable`, and is printed even after a failed step probe; consult the
`FAIL` lines and exit status. CheckOnly never prints `done,`. Only a successful live run
prints this receipt after scheduling its reboot:

```text
done, <target name> <ips> <fingerprint>
```

Addresses are comma-separated preferred IPv4 and IPv6 addresses, excluding loopback,
unspecified and link-local addresses. The fingerprint is SHA256 of the Ed25519 host
**public** key, obtained through the absolute `ssh-keygen.exe` path. A live run requires
a usable address and, unless SSH is opted out, that fingerprint. Only a live run's
`done,` line may be used to pin `known_hosts`, after independent fingerprint verification.
A CheckOnly receipt must never be used for pinning.

On a converged live rerun, configuration steps report `ok`: passwords are not reset or
retrieved, and files/services are not rewritten/restarted. Every successful live run
still schedules a reboot. These are setup-console operations; the reboot may close apps.
The autologon receipt records only account SID and PasswordLastSet ticks. It avoids
retrieving a secret but cannot prove that an outside actor has not changed or removed
that secret; verify automatic sign-in after reboot. Plaintext password absence is checked
by value name only. Native output and exception details are suppressed.
