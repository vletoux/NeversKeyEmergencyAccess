# NeversKey Emergency Access

Emergency administrator access to Windows machines when Entra ID is compromised or unavailable.

> In *Le Bossu* (Paul Féval, 1857), the Duke of Nevers has a secret sword thrust that nobody can parry: the *botte de Nevers*, the move kept for the end, when everything else has failed.
> NeversKey is that move for Windows machines: a key prepared in peacetime and locked in a safe, which still opens the machines when Entra ID cannot. A key you hope to never use.

## How it works

A root certificate authority that belongs to you is created on an offline machine and printed: one QR code, or one page per custodian. Its certificate is deployed to the machines. During a crisis the root issues a certificate valid a few hours for a local break-glass account, the **NeversKey**, and the administrator connects with it to any prepared machine, with no Entra ID, Intune, Active Directory or network service involved.

Windows already ships everything this needs: PKU2U, its built-in local identity provider, and Remote Desktop in Restricted Admin mode. **Nothing is installed on the machines**: no agent, no service, no driver, only settings and a machine certificate.

![What the workstation and the target need](docs/pku2u-trust.svg)

## Two applications

- **NeversKey Vault** (`NeversKeyEmergencyAccessVault.exe`), on the offline machine: creates the root key ("the vault"), prints its backup, tests it, splits it into Shamir shares, and issues the NeversKey during a crisis. It holds no Remote Desktop, WinRM or network code.
- **NeversKey** (`NeversKeyEmergencyAccess.exe`), on the administrator workstations: works with the certificate of the vault, never with its key. It writes the deployment, checks a machine (**Check this PC**), and during a crisis carries the NeversKey and opens the machines: Remote Desktop, PowerShell remoting, their files (`C$`) or Computer Management.

The NeversKey lives:

- on a **USB key** that EIDVirtual turns into a PIV smart card. The workstation needs **EIDVirtual Crisis Edition**: its reader, the PIV mode, and a PIV minidriver that lets Windows use the card key without a PIN. The minidriver is signed by Microsoft for LSA, so it loads where LSA protection (RunAsPPL) is on;
- or in the **TPM** of the workstation or on a **PIV card** (YubiKey): the key is born there and never leaves it, the vault only signs its certificate.

## Deploying

- The **deployment script** (`export-scripts`), run once per machine as SYSTEM by Intune, a GPO or any tool, writes the settings and creates the machine certificate. It uses public data only and nothing keeps running afterwards. The settings alone also exist as a `.reg` (`export-deploy`).
- **Check this PC** (`check`), read-only on a machine, tells whether a crisis logon can reach it and why not, with a button for each fix.

The break-glass account is a local account of the machines, named in the NeversKey. Use the **built-in Administrator**, enabled, its password managed by Windows LAPS: over the network Windows gives any other local administrator a filtered token, and PowerShell, the files and Computer Management then answer *Access is denied*; only Remote Desktop works.

## The one setting that needs explaining: PKU2U

The crisis logon is a PKU2U logon, so the settings set *Network security: Allow PKU2U authentication requests to this computer to use online identities* to Enabled (`AllowOnlineID` = 1) on the machines and on the administrator workstation.

- Microsoft's guidance for this policy: Disabled for on-premises only environments, **Enabled for hybrid and Entra joined environments**, where remote connections to Entra joined devices need it. It is on by default on Windows clients since Windows 10 1607, off on servers.
- The DISA STIG (Windows 11: WN11-SO-000185) and CIS 2.3.11.3 ask for Disabled. The STIG rationale is about domain-joined systems whose authentication is managed centrally, but its check has no exception for Entra joined machines.
- To stay compliant, some turn off Network Level Authentication for Remote Desktop instead, which is far worse: every machine then opens a session and shows its logon screen to anyone on the network, before any authentication.
- What it opens with NeversKey: a PKU2U logon is accepted only with a certificate whose chain ends in the machine's own `Local Cert Issuer` store. NeversKey puts there its offline root and the machine's own certificate, which cannot issue logons. A NeversKey is valid a few hours, every logon is a 4624 event (package `Pku2u`) to alert on, and Check this PC reports any other certificate in that store.

Record it as a deliberate, audited exception in your compliance tool.

## Documentation

- [User guide](docs/GUIDE.md): the two windows, state by state
- [Architecture](docs/ARCHITECTURE.md): the Windows mechanism, the threat model, the formats

## Build

Visual Studio 2026 (toolset v145), Windows SDK 10.0.26100:

```
msbuild NeversKeyEmergencyAccess.sln /p:Configuration=Release /p:Platform=x64
```

The outputs are `x64\Release\NeversKeyEmergencyAccessVault.exe` and `x64\Release\NeversKeyEmergencyAccess.exe`, each a single file that depends only on Windows. The version comes from git: `GenerateVersion.ps1` writes `src\version.h` from the last tag `vMAJOR.MINOR.PATCH` and the number of commits since it; `NK_FORCE_VERSION=a.b.c.d` imposes one.

Tests: `x64\Release\NkUnitTests.exe` (unit tests of the common code), `tests\Test-Asan.ps1` (the same with AddressSanitizer), `tests\Test-Cli.ps1` (end to end, in a temporary folder; on a PC with a TPM it also runs a NeversKey in the TPM and removes it). `NEVERSKEY_TEST_CAMERA` (image files separated by `;`) stands for a camera, `NEVERSKEY_TEST_DEVICE` for a USB key, `NEVERSKEY_TEST_PIV=1` lets an EIDVirtual card in PIV mode stand for a YubiKey.

## Command line

Without arguments each application opens its window, which runs as a standard user and asks for elevation only for the steps that change the workstation. Every command takes `--log <file>`.

```
# NeversKey Vault, offline
NeversKeyEmergencyAccessVault init --name "Contoso Rescue Root" --out E:\ceremony          # QR page to print, root certificate
NeversKeyEmergencyAccessVault verify-backup --qr-image photo.jpg --out root.cer            # the page alone gives back the key and its certificate
NeversKeyEmergencyAccessVault split --qr-image photo.jpg --threshold 3 --count 5 --out shares --passphrases
NeversKeyEmergencyAccessVault check-share --cert root.cer --shares share-2-of-5.txt        # a custodian alone, with their passphrase
NeversKeyEmergencyAccessVault issue --qr --drive E: --account Administrator --hours 8      # USB key plugged in here
NeversKeyEmergencyAccessVault issue --qr --request card.nkreq --code 1A2B-3C4D-5E6F-7081 --out card.nkcard
NeversKeyEmergencyAccessVault issue --qr --request tpm.nkreq --code 9F0E-1D2C-3B4A-5968 --out tpm.cer

# NeversKey, peacetime
NeversKeyEmergencyAccess export-scripts --cert root.cer --out scripts
NeversKeyEmergencyAccess export-deploy --cert root.cer --out deploy.reg
NeversKeyEmergencyAccess check --cert root.cer
NeversKeyEmergencyAccess local-fix --fix rdp                                               # elevated, one change at a time

# NeversKey, crisis: get the NeversKey
NeversKeyEmergencyAccess request --out card.nkreq                                          # USB key, remote vault: gives a request code
NeversKeyEmergencyAccess install --response card.nkcard --cert root.cer --drive E:
NeversKeyEmergencyAccess token-generate --tpm                                              # or --piv
NeversKeyEmergencyAccess token-request --tpm --out tpm.nkreq
NeversKeyEmergencyAccess token-install --tpm --response tpm.cer --cert root.cer

# NeversKey, crisis: open the machines
NeversKeyEmergencyAccess retrieve-server-cert --cert root.cer --target SRV01               # elevated, once per machine
NeversKeyEmergencyAccess connect --cert root.cer --target SRV01                            # Remote Desktop
NeversKeyEmergencyAccess connect --cert root.cer --target SRV01 --powershell               # or --files, --manage
NeversKeyEmergencyAccess connect --cleanup                                                 # end of the crisis
```

## License

[Functional Source License 1.1, Apache 2.0 future license](LICENSE.md) (FSL-1.1-ALv2): any use is permitted except a competing use: making it available to others in a commercial product or service that substitutes for NeversKey or offers substantially similar functionality. Each version becomes Apache 2.0 two years after it is published. The third-party components below keep their own licences.

## Third-party components

| Component | Licence | Where |
|---|---|---|
| [QR Code generator](https://www.nayuki.io/page/qr-code-generator-library) 1.8.0, Project Nayuki | MIT | `third_party/qrcodegen` (notice in the files) |
| [quirc](https://github.com/dlbeer/quirc) 1.2, Daniel Beer | ISC | `third_party/quirc` (`LICENSE`); NeversKey changes marked in `identify.c` |
| EIDVirtual provisioning library, MySmartLogon | proprietary, prebuilt | `lib/eidvirtual` |
