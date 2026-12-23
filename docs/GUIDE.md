# NeversKey - User guide

NeversKey comes as two applications, built from the same sources:

| | NeversKey Vault (`NeversKeyEmergencyAccessVault.exe`) | NeversKey (`NeversKeyEmergencyAccess.exe`) |
|---|---|---|
| Where | the ceremony machine, offline | the administrator workstations |
| Who | the custodians of the root | the administrators |
| What it holds | the root key, when the vault is open | the certificate of the vault (`.cer`) and the NeversKey |
| What it does | create the vault, back it up, issue NeversKeys, test the backups | deployment script, request and install the NeversKey, connect |
| What it cannot do | no Remote Desktop, no WinRM, no network code | no code that rebuilds a root key, no camera |

Each application has one main window, sized to what it shows: the object it is about, its state, and the actions of that state. Each action opens its own wizard over the main window; its **Next** button does the action (Create, Back up, Issue...), enabled once its fields are filled, and the wizard closes once the action is done. The main window then shows the new state. The command line does the same things (see the [README](../README.md)).

Both run as a standard user. The only steps that change the administrator workstation say so and ask for elevation themselves, see [Elevation](#elevation).

## NeversKey Vault

The window draws the door of the vault. Its state decides what can be done; the name of the vault, its validity and its whole SHA-1 thumbprint are under the door; a click on the thumbprint shows the certificate.

| State | Door | Actions |
|---|---|---|
| No vault | dashed | **Create a vault**, Open a vault, Check my share |
| Created, not backed up | ajar, with "!" and a red band | **Back up**; issuing and closing wait for a backup |
| Open | ajar, amber band, closes by itself after 5 minutes without use | **Issue a NeversKey**, Answer a request, Back up again, Export the certificate, Close the vault |
| Closed | closed, with its wheel | **Open the vault**, Test the backups, Check my share, Forget this vault |

![NeversKey Vault, the vault open: its actions, the countdown before it closes by itself, the status line](images/vault-open.png)

Only the certificate of the vault is remembered (`HKCU\Software\NeversKey\Vault`), with the folder of its backups: the next time, the vault shows closed. The key itself is only ever in memory, while the vault is open. Each action opens its own window over the main one. Once the action is done, that window closes and a message says what was done, with a button for the next step when there is one (**Print the shares**, **Copy the path**, **Connect now**); an action that fails keeps its window open and says why. The status line says what was just done, or what comes next (an icon tells an error from a success; right-click copies it); at its right, how long ago the backups were last tested (in amber after 90 days or when never) and how many NeversKeys were issued; a click opens the issuance log.

### Create a vault

Name, key (RSA 3072 or 4096) and validity. The root key is generated and stays in memory: the vault is open, not backed up yet, and the window says so until it is.

![The vault just created: the red band says the root key is only in memory, Back up comes first](images/vault-created.png)

### Back up

- **A page to print (QR code)**: one QR code that alone restores the key and its certificate, reloaded and checked before anything is written. The next page shows it: **Print…** prints it and ends the backup, **Close** keeps the files of the folder to print later. **Passphrase**: 12 characters or more, asked again whenever the vault is opened. It can be left empty: the page is then the key itself, protected only by the safe it is kept in; NeversKey asks for confirmation, and the page says it. **Also keep it as files**: an encrypted key file and the text of the QR code, for offline media.
- **Shares among custodians**: Shamir shares, one page per custodian: **Custodians** (how many shares are written, 16 at most) and **Needed to open the vault** (*k*): any *k* of them rebuild the key, fewer reveal nothing. Each custodian may protect their share with their own passphrase: the window asks each one in turn ("Custodian 2 of 5"), the others look away. Once they are written and read back, the window closes and a message offers **Print the shares**: one page per share, with a line for the name of its custodian, as often as needed (Close leaves the `.svg` files of the folder to print later).

| | |
|---|---|
| ![Shares: Custodians, then Needed to open the vault](images/vault-backup-shares.png) | ![Each custodian chooses the passphrase of their share](images/vault-custodian-passphrase.png) |
| ![The shares written and read back: the message offers to print them](images/vault-shares-written.png) | ![Print the page: one QR code, the whole backup; Print… or Close](images/vault-page-to-print.png) |

The folder also receives the certificate of the vault (`.cer`, public) and the issuance log `NeversKey-log.txt`. Backing up again does not revoke the earlier backups: it is one more copy to keep safe. Only a new vault makes them useless.

### Open the vault, test the backups

The page lists the backups, one link each: **Image files of the backup** (saved photos or scans of the printed page, or of the shares: one file or several at once), **Show it to the camera**, **A folder of shares**, **The key file (.nkroot)** and **The text of the QR code (.txt)** (both written by **Back up** when "Also keep it as files" is checked). A link opens the Windows dialog for its file or folder (the camera needs none) and the backup is read at once; Cancel leaves the list as it was. A backup without passphrase opens the vault straight away; one protected by a passphrase goes to a page that asks for it, and **Back** returns to the list, erasing what was read. Shares ask for the passphrase of each custodian in turn. When the window already knows the certificate, the backup must be this vault's. **Test the backups** opens a backup, checks it and erases the key again; the test goes to the issuance log, so that the date of the last test is known, and a message gives its result.

![Open the vault: one link per kind of backup](images/vault-open-backup.png)

A passphrase refused is said right under the field, with what to check before trying another backup: Caps Lock, and the keyboard layout of this machine (an offline machine just installed often has another one than the custodian expects); the eye in the field shows what was typed.

![A wrong passphrase: what to check, with the keyboard layout of this machine](images/vault-wrong-passphrase.png)

### Check my share

A custodian checks their own share, alone: it opens with their passphrase and belongs to this vault. The key is not rebuilt and no other share is needed. Two links: **A file of my share** (a saved photo or scan, or its text file), or **Show my share to the camera**. A share that opens closes the window, and a message says so.

![Check my share: a file of the share, or the camera](images/vault-check-share.png)

### Issue a NeversKey, answer a request

A NeversKey is a certificate of the vault for a local account (default `Administrator`), valid a few hours (8 by default, 72 at most). Every one issued goes to the issuance log, with a copy of its certificate.

- **A USB key plugged in here**: it becomes an EIDVirtual smart card, its key generated on the card, in its card authentication slot, used without PIN. Until it expires, the USB key is a bearer token, to be kept like the key to the server room.
- **A request file from a workstation**, and the code its administrator reads out by phone. A request for a USB key gets the card sealed for that workstation and account (`.nkcard`). A request for a key of a TPM or a PIV card gets its certificate (`.cer`): nothing secret travels. The code is written in groups of four as it is typed (case, spaces and dashes do not matter, O is read as 0) and compared with the request as soon as its 16 characters are there: a code that differs means the request file may have been swapped, do not issue.

![Answer a request: the code typed loosely, written back in groups of four](images/vault-answer-request.png)

**Export the certificate** writes the `.cer` the administrator workstations work with.

## NeversKey

The top line names the vault this workstation works with (its certificate, remembered in `HKCU\Software\NeversKey\Workstation`); **Change vault** loads another one. Its whole SHA-1 thumbprint is under it; a click shows the certificate. A certificate loaded is shown before it is used: trust it only if its SHA-1 thumbprint is the one printed on the backup page of the vault. Nothing becomes trusted by itself. When this PC does not trust the vault yet (root in `Local Cert Issuer`, local identity provider, PKU2U online identities), an amber band says "This PC is not set up for crisis connections yet" and **Set up this PC** makes only those changes, elevated: the elevation prompt comes at once, and declining it changes nothing.

The title says where the crisis stands ("Step 1 of 3: prepare the key"), and with nothing to report the status line says what comes next. Without the certificate of the vault, **Where do I get the certificate?** explains that it comes from NeversKey Vault, on the offline machine: the vault never runs on a connected PC.

| | |
|---|---|
| ![No certificate of a vault loaded yet](images/workstation-no-certificate.png) | ![The vault loaded, this PC not set up yet, step 1 of 3](images/workstation-step1.png) |

The window draws what carries the NeversKey, found by itself: a key inserted (YubiKey or other PIV card, USB key) comes first, else the TPM of this PC. When several are there, a selector under the drawing chooses. Its badge gives the state: key generated, request waiting, valid (green), expired (red).

### On a TPM or a PIV card (YubiKey): three steps

1. **Generate the key**: in the TPM (Microsoft Platform Crypto Provider, not exportable, no PIN), or in slot 9E of the PIV card (PIN and touch policies never). The PIV card needs its management key: the default one is tried, else it is asked.
2. **Request the certificate**: the request holds the public key only. Bring it to the vault (the window names the file while it waits) and read its code out by phone: the code is the fingerprint of the request, so the vault signs this key and no other. The letters of the code are spelled under it (B Bravo, D Delta). On the vault, the code is checked against the request as soon as its 16 characters are typed; spaces, case and dashes do not matter, O is read as 0.
3. **Install the certificate** the vault sends back: it is checked against the vault and against the key, then bound to it (the user store for the TPM, the certificate object of slot 9E for the card).

Not validated yet: whether `mstsc` and CredSSP accept, for PKU2U, a key of the TPM or slot 9E of a YubiKey without PIN as they accept the EIDVirtual card.

### On a USB key: EIDVirtual

The card arrives sealed for this workstation and this Windows account, once. **Install EIDVirtual** first when its reader is missing (this edition includes the PIV mode and the minidriver that lets Windows use the card key without PIN, as PKU2U requires). Then **Request a NeversKey**, read the code out by phone, and **Install the response**.

### Once the NeversKey is valid

The machines added on this PC are listed with the thumbprint of their certificate.

- **Add a machine** (shield), once per machine (once added, the message that says so offers **Connect now**, in the same window): NeversKey starts a PKU2U exchange with it over Remote Desktop, or WinRM when Remote Desktop does not answer, reads the certificate the machine presents and checks that it signed the reply. It then shows the certificate, as Remote Desktop does for one it cannot verify, and pins it in `Local Cert Issuer` only once you trust it. Compare it with the certificate of the machine that **Check this PC** lists on that machine (**View**). A certificate that changed since the machine was added is flagged. **Type the machine's name, never its IP address**: a crisis logon by IP address is not possible, and NeversKey refuses one.
- **Connect**, on a machine: NeversKey finds the NeversKey and checks that its key signs without PIN, saves it as the Windows credential for the machine, checks that PKU2U can start an exchange, and opens `mstsc /restrictedadmin`.
- Under each machine, the other ways in, prepared the same way: **PowerShell** (`Enter-PSSession`, see below), **Files** (the Explorer on `\\machine\C$`) and **Manage** (Computer Management of the machine: services, shared folders, local users, disks). Its Event Viewer works once the deployment script or the machine certificate fix of this version has run on the machine (Check this PC warns otherwise). Device Manager has no remote mode since Windows 8, and Disk Management and the sessions of Shared Folders do not accept the NeversKey: use a PowerShell session (`Get-Disk`, `Get-Volume`, `Get-PnpDevice`, `pnputil`). Windows Server 2019, Windows Server 2022 and Windows 10 refuse WMI over DCOM. As for PowerShell, only the built-in Administrator gets a full token over the network, unless `LocalAccountTokenFilterPolicy` = 1.
- **End the crisis**: the NeversKey is deleted (the TPM key and its certificate, slot 9E emptied and its key replaced, or the card of the USB key), and every change of the connections is undone. Every change was recorded before it was made; the machine part asks for elevation.

A change of `Local Cert Issuer` may need one restart of the workstation before Windows uses it: NeversKey says so when it makes one.

Connect, End the crisis and Add a machine show their steps as a check list, filled as each step ends (a grey row while the part that runs elevated works); **Advanced: show the log** shows the log instead. Once every step succeeded the window closes and a message says what was done; a failed step keeps the list on screen.

![Add a machine](images/workstation-add-machine.png)

### Check this PC, prepare the machines

The bottom row has two groups. **This PC**, on the left, needs nothing: **Check this PC** works with or without the certificate of a vault. **All your machines**, on the right, needs the certificate of the vault.

- **Check this PC**: this PC as a target, read directly by NeversKey (the same elements as `check` on the command line, and the same verdict). A summary says whether a crisis logon can reach it. Below are the elements, one row each with its state: what it means first, then the Windows name of the setting: trusts the vault (root in `Local Cert Issuer`), accepts certificate logons (local identity provider), accepts PKU2U logons (online identities), Restricted Admin mode, remote access (Remote Desktop, PowerShell, files, administration), Network Level Authentication, the local account, and the certificate of the machine. A row that blocks has its button: **Install**, **Enable**, **Allow**, **Turn on** (Remote Desktop, PowerShell remoting, and the firewall rules of files, services, WMI and the event log for Files and Manage), **Full token…** (`LocalAccountTokenFilterPolicy` = 1, after a confirmation that says why the built-in Administrator is the better crisis account), **Require**, **Create** or **Renew**. Each button makes that one change and asks for elevation once; the check runs again afterwards. Under them, every certificate of `Local Cert Issuer` with what it is: the vault root, the certificate of this PC, the root of another NeversKey vault, an unknown CA, or a certificate without CA rights. **View** opens it; **Remove** (elevated, after a confirmation) takes a CA out of the store. A certificate deployed by a policy comes back at the next refresh unless the policy changes. The local account checked is the one of the NeversKey of this PC, else the built-in administrator (renamed or localized). It must be a local account: a NeversKey never logs on to an Entra ID account. **Advanced: show the log** shows every finding and the `NKAUDIT:` line.

- **Deployment script…** saves the script where you choose (Save As) and says what was written, or why not. Run it once per machine as SYSTEM with your usual tool (Intune remediation or platform script, GPO startup script, ConfigMgr). It writes the deployment settings (the root in `Local Cert Issuer`, not in the trusted roots: it is only trusted for PKU2U logons; the local identity provider; PKU2U online identities; Restricted Admin mode) and creates the certificate of the machine: a key and a self-signed certificate without CA rights in `LocalMachine\My`, pinned in `Local Cert Issuer`. It is idempotent and renews the certificate 30 days before it expires. Nothing needs to come back: there is no machine list, the workstation reads the certificate from the machine when it adds it. It names no account: the NeversKey names the local account it logs on to.

- **Export the settings as .reg**: the deployment settings alone, for a GPO registry preference.

The link ℹ on these pages explains the one setting that needs explaining, PKU2U online identities; the [README](../README.md#the-one-setting-that-needs-explaining-pku2u) has the same text.

### PowerShell remoting during a crisis

Each machine added has two buttons: **Connect** (Remote Desktop) and **PowerShell**, which opens `Enter-PSSession` to it with the NeversKey, in its own window. It needs:

- the machine accepts WinRM: **Check this PC**, run on it, sets up PowerShell remoting with Remote Desktop (`Turn on`: Remote Desktop, then `Enable-PSRemoting`); `audit --local` reports `winrm=` and warns when it is off;
- with no Kerberos, the workstation must trust the machine name for WinRM: the first time, **PowerShell** asks for elevation and adds it to `TrustedHosts` (a policy that sets the list must name it); **End the crisis** puts `TrustedHosts` back as it was;
- the WinRM client of the workstation must name the service `WSMAN/<machine>` rather than `HTTP/<machine>`, its default (Microsoft KB 4549715): connect sets `spn_prefix` = `WSMAN` under `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\WSMAN\Client` when the value is absent, and leaves it in place after the crisis. A different value already there is reported and kept;
- a local account other than the built-in Administrator gets a filtered token over the network (UAC remote restrictions), so WinRM refuses it unless `LocalAccountTokenFilterPolicy` = 1: to use remoting, make the built-in Administrator (managed by Windows LAPS) the break-glass account. Check this PC says so when the crisis account is another one;
- from the command line: `NeversKey connect --cert root.cer --target <machine> --powershell` (and, elevated, `connect --machine-only --powershell --target <machine>` for `TrustedHosts`); a script also works with `Invoke-Command -ComputerName <machine> -FilePath .ix.ps1`, without `-Credential`, once connected.

## In every window

- What an action did shows as a check list, filled step by step; **Advanced: show the log** shows the log instead.
- The status lines are read out by screen readers (Narrator) as they change; the main window reads its texts in order and its buttons have full names ("Connect to SRV01").
- The passphrase fields have an eye (or Alt+F8) that shows what was typed, to check it; the passphrases are hidden again once read.
- The fields and the file dialogs start from what is likely: the folder picked last by the application, else `Documents\NeversKey`; the request and the response found on the USB key; the deployment files and the report in that folder. Correct them only when needed.
- **About NeversKey**, at the bottom of the main windows: why this name, and https://neverskey.com/.

## Elevation

| Where | What needs elevation | How |
|---|---|---|
| Set up this PC | Root in `Local Cert Issuer`, local identity provider, PKU2U online identities, `WSMAN` as service name of the WinRM client, on the workstation | Asks for elevation at once, with no window; declined, nothing changes and the status line says so (`connect --machine-only`). |
| Check this PC | Each change of a row, each removal of a certificate | One elevation per button (`local-fix`). |
| Add a machine | The certificate of the machine pinned in `Local Cert Issuer` of the workstation | Runs only that part elevated (`retrieve-server-cert`); its window asks before pinning. |
| Connect | The changes above, when still missing | Asked first, then the connection runs as a standard user. |
| PowerShell | The changes above, and the machine in `TrustedHosts` of WinRM, when still missing | Asked first (`connect --machine-only --powershell --target`), then PowerShell runs as a standard user. |
| Files, Manage | The changes above, when still missing | Asked first, then the Explorer or Computer Management opens (Computer Management asks for its own elevation, as always). |
| End the crisis | Undoing those changes, except the service name of the WinRM client, which stays | After the user part, the machine part elevated. |
| Install EIDVirtual | The EIDVirtual setup | The setup asks for it. |

Everything else (the vault, backups, scripts, the NeversKey on the TPM, the PIV card or the USB key, the credentials of Connect) runs as a standard user.

