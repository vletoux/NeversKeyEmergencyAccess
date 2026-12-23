# NeversKey Emergency Access - Architecture

NeversKey Emergency Access gives administrators back their access to Windows machines when Entra ID is compromised or unavailable. It adds no code to the machines: it relies on what Windows ships, PKU2U and the built-in local identity provider, reached through Remote Desktop in Restricted Admin mode, PowerShell remoting, SMB and RPC.

A root CA that belongs to the customer is created offline in peacetime and kept in a safe ("the vault"). During a crisis it issues a certificate valid a few hours for a local break-glass account (the **NeversKey**), carried by a USB key that EIDVirtual turns into a PIV smart card, by the TPM of the administrator's workstation or by a PIV card (YubiKey).

## 1. Goals and non-goals

Goals:

- Administrator access to Entra-joined or workgroup machines with **no dependency on Entra ID, Intune, Active Directory or any network service**.
- A trust anchor (the root private key) that stays **offline**, restored from a printed QR code or from Shamir shares.
- A deployment through GPO, Intune or any tool that runs a script, and a check of each machine.
- Two native executables, without runtime dependency, with a window and a command line.

Non-goals:

- Replace an enterprise PKI or Windows Hello for Business.
- Recover machines that were wiped, re-imaged or whose NeversKey settings an attacker removed: the check of a machine detects it, nothing can prevent it.
- Console logon: PKU2U covers network logons (Remote Desktop, remoting, SMB). A console logon needs a third-party identity provider (premium edition, section 9).

## 2. The Windows mechanism

![What the workstation and the target need, and the two crossed checks](pku2u-trust.svg)

| Element | Behaviour |
|---|---|
| Identity provider | The built-in local identity provider `{6D0F37E4-4FAC-4E44-9C07-6B8343FE4953}` (name `.`) maps a certificate to a local account. Its trusted roots are the `Local Cert Issuer` store of the machine, absent by default. It is enabled by `HKLM\SOFTWARE\Microsoft\IdentityStore\LoadParameters\{6D0F37E4-...}` `Enabled` = 1; its `Providers` key is not writable, even by SYSTEM. |
| Mapping | The certificate issuer must be in the provider's trusted roots (`certpoleng!IntPstMapCertificateToProvider`). The CN must be an **existing, enabled local account** of the target. |
| Logon CAs | **Every CA in `Local Cert Issuer` can issue logons for every enabled local account**. A pinned certificate **without** CA basic constraints and keyCertSign is not a logon CA. |
| Acceptor | The target answers with a certificate and private key of `LocalMachine\My` whose issuer is in `Local Cert Issuer` on both sides. Its chain must build and end in the target's **own** store; intermediates are refused; the name is not checked. |
| Negotiation | PKU2U is reached through NegoEx only (Negotiate without Kerberos and NTLM). `HKLM\SYSTEM\CurrentControlSet\Control\Lsa\pku2u` `AllowOnlineID` = 1 on **both** sides. |
| Remote Desktop | `mstsc /restrictedadmin`: the session reuses the PKU2U network logon and no credential is delegated; the target needs `DisableRestrictedAdmin` = 0. The certificate is saved in credman as `CRED_TYPE_DOMAIN_CERTIFICATE` under the bare host name. LSASS opens the key silently: a key that needs a PIN fails. |
| Other ways in | PowerShell remoting (WinRM, the host in `TrustedHosts`, the client naming the service `WSMAN/<host>`: by default it asks for `HTTP/<host>` (Microsoft KB 4549715), which PKU2U refuses; Windows 11 and Windows Server 2025 clients connect either way), SMB (`C$`), the service manager and WMI over DCOM use the same credman entry. Only the built-in Administrator (RID 500) gets a full token over the network: any other local administrator gets a filtered token and these ways answer *Access is denied*, Remote Desktop excepted. A service that authenticates its RPC itself, under its own account, makes PKU2U open the acceptor key in that account's name: the event log (`LOCAL SERVICE`) does, so the acceptor key is readable by `NT SERVICE\EventLog` alone (section 7.2); granting `LOCAL SERVICE` would also let Remote Registry authenticate the performance counters itself, and PDH would stop falling back to the registry path that works (TTD of LSASS, RemoteRegistry and PDH). Windows Server 2019, Windows Server 2022 and Windows 10 refuse WMI over DCOM; Windows Server 2025 and Windows 11 accept it. Device Manager has no remote mode since Windows 8; Disk Management (VDS) and the sessions of Shared Folders refuse the PKU2U context: the Storage and PnP cmdlets of a PowerShell session replace them. |
| Revocation, validity | A CDP is checked (an unreachable one fails the logon); the validity period is enforced. |
| When LSASS reads the store | At the first PKU2U use after it starts. From then on it watches the `.Default` physical store if it existed at that moment; a change there reloads every physical store. `.GroupPolicy` is never watched. The first exchange after a boot or a change fails: a throw-away `InitializeSecurityContext` primes it. |

Consequences for the design:

1. The root goes into `Local Cert Issuer`, **not** into `Root`: it is trusted by the local identity provider only, not for TLS or code signing. It can be pushed as registry data; the `.reg` also creates the `.Default` store and touches it, so that LSASS reloads at once.
2. Nothing else may go into `Local Cert Issuer` without becoming a logon CA: the check of a machine reports any other certificate there.
3. Each target needs an **acceptor certificate** whose issuer is in its own store and in the workstation's: the only per-machine element (section 7).
4. Each target needs an **enabled local account** named like the CN of the crisis certificates. The built-in Administrator, its password managed by Windows LAPS, is the default and the only account that gets every way in; nobody needs to know its password.
5. The administrator workstation needs the root, `Enabled`, `AllowOnlineID` and a credman entry per target: NeversKey makes these changes during the crisis and undoes them afterwards (section 8).
6. `AllowOnlineID` = 1 contradicts DISA STIG WN11-SO-000185 and CIS 2.3.11.3; the [README](../README.md#the-one-setting-that-needs-explaining-pku2u) explains why it is a deliberate exception.

## 3. Threat model

The root private key opens every enrolled machine: NeversKey is a deliberate, controlled back door, and its security is the protection of that key and the visibility of its use.

| Threat | Mitigation |
|---|---|
| Theft of the root backup | Encrypted with the ceremony passphrase, optionally split into Shamir shares (k of n custodians, each with an optional passphrase); created and used on an offline ceremony machine only. A root without passphrase exists only when asked for (`--no-passphrase`, a confirmation in the window): its page is then the key and the safe is its only protection, as the page says. |
| An attacker who controls Entra ID or Intune removes or replaces the settings | Cannot be prevented. The check of a machine reports a missing root, an unknown CA in `Local Cert Issuer`, a missing acceptor or account, `Enabled` not set. A deployment channel independent from Intune (GPO, script) is recommended where it exists. |
| Theft of a crisis USB key | The certificate is valid a few hours (8 by default, 72 at most) and its key was generated on the card. The key is used **without PIN** (PKU2U has no PIN, section 10): the USB key is a bearer token for its validity, to be kept like a key to the server room. Emergency stop: disable the break-glass account. |
| Interception or substitution of the remote exchange | The request holds an identifier and an ephemeral public key only; a substituted request is caught by the code read out by phone; the response opens only on the requesting workstation and account (DPAPI), once; `install` checks the certificate against the root and that the 9E key signs with the key of that certificate. |
| Misuse by an insider | A ceremony needs the passphrase or k custodians; every issuance is written to the issuance log; every logon is a 4624 event (PKU2U network logon, then the session) for the SIEM to alert on. |
| A rogue CA added to `Local Cert Issuer` | Any CA there is a logon CA. The check compares both physical stores with the expected thumbprints and reports any other certificate. |
| Theft of an acceptor private key | The acceptor is self-signed without CA rights and pinned (section 7): its key lets the thief impersonate that machine towards a workstation, it cannot issue logons. Whoever can read it is SYSTEM on that machine anyway. |
| Clock skew on the targets | `notBefore` is set 10 minutes in the past. |

Certificates issued by NeversKey:

- Serial numbers are positive DER integers.
- **No CDP, no AIA**.
- Crisis certificates: EKU Smart Card Logon and Client Authentication, CN = the break-glass account, validity in hours.
- Root: CA, path length 0 (intermediates are refused).
- Marking, non-critical, on the root and the crisis certificates: a **certificate template** extension (`1.3.6.1.4.1.311.21.7`) with a NeversKey template OID whose version is the major.minor version of the NeversKey that made it, and **certificate policies** with a NeversKey policy and the CPS URL `https://www.mysmartlogon.com` (never fetched during validation). The OIDs follow the form AD CS gives its templates, under `1.3.6.1.4.1.311.21.8.3840272.4802507.1638820.5585073.1528787.6340709`: `.844.30505871` root template, `.979.54528241` crisis template, `.267.80804580` policy.

## 4. Revocation

No CDP is put in the certificates and no CRL is hosted:

- an unreachable CDP would make the logon fail during the crisis, when the network may be isolated;
- a CRL must be signed again before its `nextUpdate`, which would bring the offline root online regularly;
- customer machines would depend on a vendor domain.

Short validity (crisis certificates) and renewal (acceptors) replace revocation. Without a CDP the local identity provider makes no revocation check.

## 5. Lifecycle

```mermaid
flowchart LR
    A[1. Create the vault<br/>offline ceremony] --> B[2. Deploy<br/>GPO / Intune / script]
    B --> C[3. Check<br/>on each machine]
    C -->|drift| B
    C --> D[4. Crisis<br/>issue + connect]
    D --> E[5. End of the crisis<br/>workstation cleaned up]
```

### 5.1 Create the vault (offline ceremony)

1. The root key pair (RSA 3072 by default) is generated with CNG in memory and the root certificate is self-signed.
2. The backup is printed: one QR code holds the key (`p` and `q`, encrypted with the ceremony passphrase) and the parameters of the root certificate, which is rebuilt identically from them. **The printed page alone restores the key and its certificate.** Options: an encrypted key file, the QR text, Shamir shares (one self-contained page per custodian).
3. The root certificate is exported: it is public and goes to the workstations and into the deployment.
4. The key is wiped from memory; nothing unencrypted is written.

### 5.2 Deploy

The deployment script (`export-scripts`), run once per machine as SYSTEM by any tool, writes the settings below and creates the acceptor (section 7.2). The settings alone also exist as a `.reg` (`export-deploy`) for a GPO registry preference. Nothing keeps running afterwards.

| # | Setting | Data |
|---|---|---|
| T1 | Root in `Local Cert Issuer` | `Blob` under `SOFTWARE\Policies\Microsoft\SystemCertificates\Local Cert Issuer\Certificates\<SHA-1>` (GPO physical store), the empty `.Default` store and a key created then deleted in it, so that LSASS reloads |
| T2 | Local identity provider | `IdentityStore\LoadParameters\{6D0F37E4-...}` `Enabled` = 1 |
| T3 | Account | The built-in Administrator enabled, its password managed by Windows LAPS (or another local administrator, Remote Desktop only) |
| T4 | Remote access | Remote Desktop with NLA, `DisableRestrictedAdmin` = 0, `AllowOnlineID` = 1; optionally PowerShell remoting and the firewall rules of files, services and WMI |
| T5 | Acceptor | Per machine, section 7 |

Check this PC and `local-fix` make the same changes on one machine, one at a time, elevated (section 6.1).

### 5.3 Check of a machine

Check this PC (`check` on the command line), read-only, on the machine itself:

- the root in `Local Cert Issuer` with the expected thumbprint, and any other certificate there;
- `Enabled`, `AllowOnlineID`, `DisableRestrictedAdmin`, Remote Desktop and NLA, PowerShell remoting and the firewall rules;
- the acceptor: present, valid, pinned, without CA rights, its expiry and thumbprint (the one shown when a workstation adds the machine during a crisis);
- the break-glass account: present, enabled, administrator, and whether it is the built-in Administrator (the other ways in need it, or `LocalAccountTokenFilterPolicy` = 1 for every local administrator, which the window offers with a warning).

The state is read natively into an `NKAUDIT:` line (section 6) and evaluated into findings, each with its button.

### 5.4 Crisis

```mermaid
sequenceDiagram
    participant W as Administrator workstation
    participant V as NeversKey Vault (offline)
    participant T as Target machine
    W->>W: request: ephemeral ECDH key, private part kept (DPAPI)
    W-->>V: request file, code read out by phone
    V->>V: code checked, root reloaded (QR page, shares)
    V->>V: PIV card in memory, RSA 2048 key generated in slot 9E
    V->>V: crisis certificate, N hours, written in object 5FC101
    V-->>W: response: card sealed for the request (ECDH + AES-256-GCM)
    W->>W: install: opened, checked against the root, written on the USB key
    W->>T: add the machine: its acceptor read and pinned
    W->>T: mstsc /restrictedadmin, PowerShell, C$, Computer Management
    T->>T: local identity provider: token of the break-glass account
```

When the USB key can be brought to the ceremony machine, `issue --drive` writes the card directly and the exchange is skipped. With a TPM or a PIV card the vault signs a key request instead (section 11).

**The card is built by NeversKey.** The EIDVirtual library (section 6.3) runs a PIV card in memory, which NeversKey provisions by APDU as a card management system would: PIN and management key replaced by random values never shown, PUK blocked, RSA 2048 key generated **on the card** in slot 9E, certificate signed by the root and written in the 9E certificate object `5FC101`. Before it leaves memory the card is hardened, then reloaded as the reader will load it and checked: its certificate is the issued one and its 9E key signs without PIN.

What travels in the remote exchange:

- the request: a random identifier and an ephemeral P-256 public key, nothing about the USB key, the machine or the user;
- its **request code** (first 8 bytes of its SHA-256), read out by phone and typed at the ceremony: a replaced request is refused;
- the response, useless without the private key left on the requesting workstation for the requesting account, deleted once installed;
- `install` refuses a card whose certificate is not signed by the root or is expired.

### 5.5 End of the crisis

**End the crisis** (`connect --cleanup`) deletes the card or the key, and undoes every change NeversKey made on the workstation: credman entries, user store entries, pinned acceptors, the root if NeversKey added it, `Enabled` and `AllowOnlineID` back to their earlier values. The service name of the WinRM client (`spn_prefix` = `WSMAN`) stays: it is a client-wide setting that Kerberos also accepts once the `WSMAN/` names are registered. The certificate expires anyway after a few hours.

## 6. Program structure

Two native executables built from the same sources (C17, Win32, x64 and ARM64). Without arguments each opens its window; with a command it runs in the console that started it.

- `NeversKeyEmergencyAccessVault.exe`, on the offline ceremony machine: the root key and the issuance. It holds no Remote Desktop, WinRM, SSPI or network code.
- `NeversKeyEmergencyAccess.exe`, on the administrator workstations: the root certificate, the NeversKey, the deployment, the check of a machine and the crisis connections. It holds no code that rebuilds a root key.

The common code is the static library `NeversKeyEmergencyAccessCore`; each executable links only what it calls. Hybrid CRT: the C runtime comes from the system UCRT, so neither needs a redistributable.

### 6.1 Commands

`NeversKeyEmergencyAccessVault.exe`: `init`, `verify-backup`, `split`, `check-share`, `issue`. `NeversKeyEmergencyAccess.exe`: `export-deploy`, `export-scripts`, `check`, `local-fix`, `request`, `install`, `token-*`, `connect`, `retrieve-server-cert`. Both: `trace`, `trace add`, `trace show`, `trace remove`. Each command takes `--log <file>`.

| Command | Role |
|---|---|
| `init` | Create the root: the QR page to print and the root certificate; `--backup-files` adds the encrypted key file and the QR text; `--no-passphrase` for a page kept in a safe. |
| `verify-backup` | Reload the key from a backup and check it without exposing it; `--out` writes the root certificate rebuilt from the backup. |
| `split` | Split the key into n Shamir shares, any k of which rebuild it; `--passphrases` for custodian passphrases. |
| `check-share` | A custodian alone checks their share with their passphrase; the key is not rebuilt. |
| `issue` | Build the crisis card (`--account`, `--hours`): on a USB key here (`--drive`), sealed for a request (`--request --code --out`), or a certificate for a key request. |
| `export-deploy`, `export-scripts` | The deployment settings as a `.reg`; the deployment script (settings and acceptor). Public data only. |
| `check` | This machine as a target, as Check this PC shows it. |
| `local-fix` | Elevated, one change that makes this machine recoverable: `root`, `idp`, `onlineid`, `restrictedadmin`, `rdp` (with PowerShell remoting and the firewall rules of files, services and WMI), `nla`, `account`, `acceptor`, `remove`, `tokenfilter`. |
| `request`, `install` | Remote workstation: make a card request; write the card of the response on the USB key. |
| `token-status`, `token-generate`, `token-request`, `token-install`, `token-end` | The NeversKey on the TPM (`--tpm`) or a PIV card (`--piv`), section 11. |
| `retrieve-server-cert` | Elevated, during a crisis: a PKU2U logon to the target (Remote Desktop, else WinRM; `--winrm`: WinRM only), its acceptor read from the reply, kept only if it signed it, pinned once validated (`--thumbprint`, or a person at the console or in a window). |
| `connect` | Prepare the workstation for a target, then start `mstsc /restrictedadmin`, or with `--powershell`, `--files`, `--manage` the other ways in; `--no-mstsc` prepares only; `--machine-only` makes only the elevated changes; `--cleanup` undoes everything. |
| `trace ...` | Record the ETW trace of NeversKey (elevated), show it, remove it (section 6.5). |

The root is reloaded from `--key-file`, `--qr-text`, `--qr-image` (photo or scan), `--shares` (text files or photos) or `--qr` (camera). Every backup holds its root certificate: `--cert` only checks it.

### 6.2 Source files

```
src/
  NeversKeyEmergencyAccessCore.vcxproj, NeversKeyEmergencyAccess.vcxproj, NeversKeyEmergencyAccessVault.vcxproj, NeversKeyEmergencyAccess.props
  main.c, cli.c, console.c      window or command, the commands of each executable, console and --log
  trace.c, trace_record.c       ETW provider; trace add / show / remove
  util.c, buffer.c, secmem.c    helpers, checked byte layouts, locked and wiped memory
  gui_*.c, ui_*.c, darkmode.c   the main window, its wizards, task dialogs, pickers, light and dark themes
  vault_app.c, station_app.c    the states and actions of each window
  ceremony.c, rootkey.c         create, back up and reload the root; issuance log
  backup.c, shamir.c, backup_collect.c   key file and QR payload, Shamir shares, collecting a backup
  qr_encode.c, qr_decode.c, camera.c     QR codes printed and read (files, WIC, Media Foundation camera)
  base45.c, bignum.c            RFC 9285; n / p
  deploy_reg.c, enroll_script.c .reg settings; deployment script (scripts/Enroll.ps1, a resource)
  check_probe.c, check_eval.c, check_fix.c   read this machine, evaluate it, fix it
  acceptor_cert.c, winrm_enable.c            acceptor created natively; PowerShell remoting enabled natively
  cert_rights.c, cert_format.c  CA rights of an acceptor, certificate text
  issue.c, piv.c, card_request.c the crisis card by APDU; request, sealed response, install
  token.c                       the NeversKey on the TPM or a PIV card
  pku2u_retrieve.c              the acceptor read from a PKU2U reply (Remote Desktop or WinRM transport)
  connect.c, connect_card.c     connect and its cleanup; the card, TPM key or PIV card found
lib/eidvirtual/                 EIDVirtual provisioning library, prebuilt (section 6.3)
third_party/qrcodegen/          Nayuki QR Code generator 1.8.0 (MIT)
third_party/quirc/              QR code decoder 1.2 by Daniel Beer (ISC); changes marked in identify.c
tests/                          unit tests (NkUnitTests), AddressSanitizer build, command line tests
```

Coding rules: SAL annotations on every parameter, braces always, one statement per line, `goto Cleanup` for the error path, every failure traced where it happens.

### 6.3 EIDVirtual

NeversKey links a prebuilt static library of EIDVirtual, `EIDVirtualProvision.lib` (PIV applet, Java Card runtime, container format and card vault, C API in `eidvprov.h`), under `lib/eidvirtual/` for x64 and ARM64. Its source stays in the EIDVirtual repository. The library holds the EIDVirtual container master secret, as every EIDVirtual binary does.

On the workstation, **EIDVirtual Crisis Edition** provides the reader that presents the card of the USB key, the PIV mode, and the PIV minidriver registered for the PIV ATR of the reader (`EIDVirtual PIV`, ATR `MySmartLogonPIV`), which announces the 9E key as usable without PIN (section 10). The minidriver is signed by Microsoft's LSA file signing service: a protected LSASS (RunAsPPL) loads it.

### 6.4 QR codes and the camera

The page and the shares are QR codes (version 20 for RSA 3072). They are read from image files (WIC) or from the camera (Media Foundation, the Y plane of NV12 or YUY2 frames given to quirc); an image where nothing is found is decoded again at half size. Reading stops on a root QR code of the expected root, or once k shares of one split are collected; codes of another root or split are listed and refused. `NEVERSKEY_TEST_CAMERA` (image files separated by `;`) stands for a camera in tests.

### 6.5 Sensitive memory and tracing

Private material lives only in locked pages, is wiped after use, never written unencrypted, never traced and excluded from crash dumps (`WerRegisterExcludedMemoryBlock`).

Both executables trace through ETW, provider `{F88AA186-45F8-4646-BE9A-7E9CFFF4C41E}`, one string per event (`Function(line) : message`). Every failed call is traced where it fails, with its arguments and error. Nothing is written to disk unless asked: `trace add` (elevated) records to a circular 64 MB file in `%ProgramData%\NeversKey\Logs`, now and at each boot, keeping four earlier boots; `trace show` prints it; `trace remove` deletes it. Secrets are never traced.

NeversKey runs no script: `local-fix` makes its changes through Win32 and COM interfaces. The processes it starts (`mstsc`, PowerShell, Computer Management, Explorer) are traced with their command line.

## 7. Acceptor certificate

### 7.1 Choice

Each target presents a self-signed certificate **without CA rights**, pinned in its own `Local Cert Issuer`, and pinned on the workstation when it adds the machine. A pinned certificate without CA basic constraints and keyCertSign cannot issue logons; its key only lets its holder impersonate that machine, and that holder is SYSTEM there.

Alternatives set aside: a certificate issued by the root (the root would come out for every new machine); a self-signed certificate pinned on the workstation only (refused by the acceptor); a certificate of an existing PKI or the Entra P2P certificate (their CA would become a logon CA for every local account).

### 7.2 Created by the deployment script

PowerShell 5.1, as SYSTEM, idempotent:

1. An existing acceptor (friendly name `NeversKey acceptor`, valid more than 30 days, pinned) is only reported.
2. Otherwise a machine key, RSA 2048, not exportable: the Platform Crypto Provider (TPM) when available, else the software key storage provider.
3. Self-signed certificate: CN and DNS SAN = host name, EKU Server and Client Authentication, no CA basic constraints, no keyCertSign, valid 2 years.
4. Pinned in `LocalMachine\Local Cert Issuer`, `.Default` store (effective at once).
5. Its key readable by `NT SERVICE\EventLog` (read access added to its DACL, which stays protected): the remote Event Viewer authenticates in that service's name.
6. One output line, `NKACC:<host>:<certificate in Base64>`, for the deployment tool's log.

30 days before expiry a new certificate is made and pinned beside the old one, removed once expired. A workstation that added the machine sees a new certificate and adds it again.

### 7.3 No machine list

No inventory is collected. The workstation reads the acceptor from the target the first time it connects to it (**Add a machine**, `retrieve-server-cert`), as an SSH client learns a host key: the acceptor sends its certificate in clear in its PKU2U reply (`PA-PK-AS-REP`), signed with its key, and NeversKey keeps it only if the signature checks and it has no CA rights. The administrator decides from the thumbprint shown, which Check this PC on the machine also shows.

## 8. Connect

On the administrator workstation, with the NeversKey valid. Every change is recorded before it is made, so that **End the crisis** puts the workstation back as it was. The window runs as a standard user and asks for elevation only for the machine changes.

| Step | What | Refused when |
|---|---|---|
| 1 | The NeversKey found: a card in a reader (its minidriver, its containers, the certificate checked against the root, a silent signature checked), else the PIV card or the TPM key | no card, card of another root, expired, key that needs a PIN |
| 2 | Root into `Local Cert Issuer` (`.Default` store); any other certificate there reported | elevation needed |
| 3 | `Enabled` = 1, `AllowOnlineID` = 1, earlier values recorded; `spn_prefix` = `WSMAN` under `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\WSMAN\Client` when absent (a different value is reported and kept) | elevation needed |
| 4 | **Add a machine**: its acceptor read from a PKU2U exchange, checked and pinned | no certificate presented, a signature that does not verify, CA rights, elevation needed |
| 5 | The certificate in `CurrentUser\My` bound to the key, then the credman entry of the target (bare host name, no PIN) | a saved `TERMSRV/<host>` credential, which would make mstsc send a password |
| 6 | Priming: `InitializeSecurityContext` up to the first token, retried once | its error and its meaning |
| 7 | **Connect** (`mstsc /v:<host> /restrictedadmin`), **PowerShell** (`Enter-PSSession -Authentication Negotiate`, the host in `TrustedHosts`), **Files** (Explorer on `\\<host>\C$`) or **Manage** (Computer Management of the host) | client SKU: its console user must sign out first (one session) |

LSASS reads `Local Cert Issuer` at its first PKU2U use after it starts: a root or acceptor added during the crisis may need one restart of the workstation, which `connect` says when it adds one. A workstation prepared in peacetime (root deployed, `.Default` store present) avoids it for the root.

The name typed must be the name the machine was added under: PKU2U does not check it, credman does. Connecting by IP address is not supported.

## 9. Editions

The source of the free edition is public. Premium code lives in a separate repository and is built into a separate module.

| Feature | Free | Premium |
|---|---|---|
| Vault, printed backup, Shamir shares, camera | yes | yes |
| Deployment script, `.reg`, check of a machine | yes | yes |
| Crisis issuance (USB key, TPM, PIV card), connections | yes | yes |
| Third-party identity provider: no local account, synthetic SIDs, per-certificate restrictions (machines, time window, blocklist), console logon | - | yes |
| Consolidated audit of many sites with history | - | yes |
| Root in an HSM, quorum approval | - | yes |

A third-party security package in LSASS needs Microsoft's LSA signature, as the minidriver does.

## 10. The crisis key in PIV slot 9E

LSASS opens the key of the credman certificate silently and PKU2U has no PIN to give: a key that needs a PIN cannot be used. The inbox PIV minidriver announces a PIN for every container, 9E included, so the smart card KSP refuses before reaching the card.

Hence:

- the EIDVirtual PIV applet keeps the 9E key usable without PIN on a hardened card (sealed under the open key of the card vault);
- the reader presents a PIV-specific ATR, so a PIV minidriver can be registered for these cards only;
- the minidriver of EIDVirtual Crisis Edition announces `ROLE_EVERYONE` and `EmptyPinType` for 9E: the card signs inside LSASS with no PIN;
- NeversKey issues PIV cards only.

The PIN still protects the card for other uses; the 9E key has none, which the threat model accepts: whoever holds the card file and the USB key can use it during its validity.

## 11. The NeversKey on a TPM or a PIV card

The key can also be born on its support and never leave it: the TPM of the workstation, or a PIV card (YubiKey). The vault then only signs a certificate: nothing secret travels.

1. `token-generate`: TPM, a key `NeversKey crisis` of the Platform Crypto Provider, RSA 2048, per user, not exportable, no PIN. PIV, a key pair generated in slot 9E (management key 9B; the YubiKey PIN and touch policies set to never).
2. `token-request`: `NKKEY:` + Base45 of the public key; its code is read out by phone.
3. `issue --request` on the vault: the code checked, a crisis certificate for that key.
4. `token-install`: the certificate checked against the root and the key, then bound to it (the user store entry for the TPM, object `5FC101` for the PIV card).
5. `connect` uses a card in a reader first, else the PIV card or the TPM key.
6. `token-end`: the TPM key deleted; the PIV certificate emptied and the 9E key replaced.

Not yet validated: that Remote Desktop accepts a TPM key for PKU2U, and a YubiKey with a minidriver that announces 9E without PIN.

## 12. Data formats

Every format carries a magic, a version and the SHA-256 thumbprint of the root certificate (or its first bytes), so a mismatch is found before any cryptography.

| File | Content |
|---|---|
| QR backup | `NK:` + Base45 of: "NK", version 3, kind 1, iterations, root thumbprint (8 bytes), salt, nonce, cipher length, root parameters (serial, validity, name, certificate profile), ciphertext of `p ‖ q`, GCM tag; the header is the authenticated data. Key: PBKDF2-HMAC-SHA256 of the passphrase, AES-256-GCM. The key is rebuilt from `p` and `q` and the certificate signed again from its parameters: PKCS #1 v1.5 is deterministic, so it is the same certificate, byte for byte. 758 characters for RSA 3072. Version 2 is still read. |
| Shamir share | Same layout, kind 2, with a split identifier, index, threshold k and count n (at most 16). Each byte of `p ‖ q` is the constant term of a random polynomial of degree k - 1 over GF(256), constant-time arithmetic. Key: PBKDF2 of the custodian passphrase, or a zero key without passphrase (the tag then only detects damage). |
| `*.nkroot` | Root certificate and the key, encrypted as the QR backup. |
| `*.nkreq` | `NKREQ:` + Base45 of "NR", version, 16-byte identifier, P-256 public key. Its code: the first 8 bytes of its SHA-256. |
| `*.nkcard` | "NKCD", version 2, identifier, ephemeral P-256 key, nonce, ciphertext, GCM tag. Key: SHA-256("NeversKey card v1" ‖ ECDH secret ‖ identifier). Plaintext: certificate and card state (EIDVirtual XML, not hardened yet). |
| `*.nkpending` | `%LOCALAPPDATA%\NeversKey\<identifier>.nkpending`: the ECDH private key under DPAPI (current user). Deleted by a successful install. |
| `EIDVirtual2.bin` | The card container at the root of the USB key (EIDVirtual format, hardened card vault, AES-256-GCM with a key derived from the device identity). |
| `NKACC:` line | Output of the deployment script: `NKACC:<host>:<certificate in Base64>`. |
| `NKAUDIT:` line | The state of a machine: `key=value` pairs separated by `;` (`v`, `rootsha1`, `host`, `time`, `build`, `server`, `root`, `watched`, `acceptor`, `acceptorexpires`, `acceptorpinned`, `acceptorca`, `acceptorname`, `extra`, `idp`, `onlineid`, `restrictedadmin`, `rdp`, `nla`, `winrm`, `remoteadmin`, `tokenfilter`, `account`, `accountstate`, `accountadmin`, `builtinadmin`). Short enough for the 2,048 characters of an Intune detection script output. |
| `connect.state` | `%ProgramData%\NeversKey\connect.state` (machine changes) and `%LOCALAPPDATA%\NeversKey\connect.state` (user changes): one `key=value` line per change, written before the change. |
| Issuance log | `NeversKey-log.txt` beside the vault: date, account, validity, serial, kind of card. |
