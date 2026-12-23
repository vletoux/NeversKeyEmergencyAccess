// Command line mode of NeversKey and NeversKey Vault: the commands, their
// options, and what they print. Exit codes: 0 done, 1 failed, 2 wrong usage.

#include "nk.h"
#include "cert_format.h"
#include "ui.h"
#include "version.h"
#include <stdlib.h>
#include <stdio.h>
#include <errno.h>
#include <strsafe.h>
#include <evntrace.h>

#define NK_EXIT_OK      0
#define NK_EXIT_FAILED  1
#define NK_EXIT_USAGE   2

#define NK_USAGE_TRACE \
    L"  trace add\n" \
    L"      Administrator: record the trace of " NK_APP_NAME L" to\n" \
    L"      %%ProgramData%%\\NeversKey\\Logs\\NeversKey.etl (circular, 64 MB), from now on and\n" \
    L"      at each boot, until trace remove.\n" \
    L"  trace show [<file.etl>] [--since <yyyy-mm-ddThh:mm:ss[.fff]Z>]\n" \
    L"      Print the events recorded, one per line: UTC time, process, thread, level, text.\n" \
    L"  trace remove\n" \
    L"      Administrator: stop the recording, delete it and its files.\n" \
    L"  trace\n" \
    L"      Whether the trace is recorded, and where.\n"

static VOID Usage(VOID)
{
#if defined(NK_APP_VAULT)
    NkPrint(NK_APP_NAME L" " NK_VERSION_STRING L" - the offline root of NeversKey\n\n"
        L"Without arguments, NeversKey Vault opens its window. Run it on the offline\n"
        L"ceremony machine: it keeps the root key and issues the NeversKeys; it has no\n"
        L"remote desktop and no network code.\n\n"
        L"  init --name <root name> [--out <folder>] [--bits 3072|4096] [--years <n>]\n"
        L"       [--backup-files] [--no-passphrase]\n"
        L"      Create a new offline root: QR code to print (the whole backup, nothing\n"
        L"      else is needed to restore the key) and root certificate. --backup-files:\n"
        L"      also an encrypted key file and the text of the QR code. --no-passphrase:\n"
        L"      the printed page alone is the key, protected only by the safe it is kept in.\n"
        L"  verify-backup <backup> [--cert <root.cer>] [--out <root.cer>]\n"
        L"      Reload the private key from a backup and check it. --cert: the root it\n"
        L"      must belong to. --out: write the root certificate rebuilt from it.\n"
        L"  split <backup> --threshold <k> --count <n> [--out <folder>] [--cert <root.cer>]\n"
        L"        [--passphrases]\n"
        L"      Split the root key into n Shamir shares, one per custodian (text and\n"
        L"      printable SVG): any k of them rebuild it, fewer reveal nothing. With\n"
        L"      --passphrases each custodian protects their share with a passphrase.\n"
        L"  check-share --shares <file or image> [--cert <root.cer>]\n"
        L"      A custodian checks their share alone: it opens with their passphrase\n"
        L"      and belongs to the root (--cert); the key is not rebuilt.\n"
        L"  issue <backup> [--cert <root.cer>]\n"
        L"        (--drive <X:> [--overwrite] | --request <file.nkreq> --code <code> --out <file>)\n"
        L"        [--account <name>] [--hours <n>]\n"
        L"      Crisis: issue a certificate valid a few hours (default 8, at most 72)\n"
        L"      for a local account (default Administrator). With --drive, on an\n"
        L"      EIDVirtual card written to the USB key plugged in here, its key\n"
        L"      generated on the card. With --request, for the workstation that made\n"
        L"      the request; --code is the request code read out by the requester.\n"
        L"      A card request gets the card sealed for it (.nkcard); a key request\n"
        L"      (TPM or PIV card of the workstation) gets its certificate (.cer).\n"
        NK_USAGE_TRACE L"\n"
        L"<backup> is where the root key is reloaded from, one of (each holds the root\n"
        L"certificate too: --cert is only a check):\n"
        L"  --key-file <file.nkroot>   encrypted key file\n"
        L"  --qr-text <file>           text of the QR code\n"
        L"  --qr-image <image>         photo or scan of a QR code (PNG, JPEG, BMP...)\n"
        L"  --shares <file or folder>  Shamir shares: their text files or images\n"
        L"  --qr                       QR code or shares shown to the camera\n\n"
        L"Passphrases are asked on the console, or read from the standard\n"
        L"input when it is redirected (one line per prompt).\n"
        L"--log <file>, with any command: write the output to that file.\n");
#else
    NkPrint(NK_APP_NAME L" " NK_VERSION_STRING L" - break-glass access when Entra ID is unavailable\n\n"
        L"Without arguments, NeversKey opens its window. It works with the certificate\n"
        L"of the root (<root.cer>) and never with its key: that is NeversKey Vault.\n\n"
        L"  export-scripts --cert <root.cer> --out <folder> [--overwrite]\n"
        L"      Write the deployment script of a root (settings, root, acceptor\n"
        L"      certificate of each machine; run it once on each machine as SYSTEM).\n"
        L"  export-deploy --cert <root.cer> --out <file.reg>\n"
        L"      The deployment settings alone as a .reg (a GPO registry preference).\n"
        L"  check --cert <root.cer> [--account <name>]\n"
        L"      Check this machine as a target of crisis logons (read natively; default\n"
        L"      account: the built-in administrator, renamed or not).\n"
        L"  local-fix --fix <change> [--cert <root.cer> --root-thumbprint <hex>]\n"
        L"      [--account <name>] [--thumbprint <sha1>]\n"
        L"      Elevated, one change that makes this machine recoverable: root,\n"
        L"      idp, onlineid, restrictedadmin, rdp (with PowerShell remoting and the\n"
        L"      firewall rules of files, services and WMI), nla, account (enable it,\n"
        L"      add it to Administrators), acceptor (the enrolment script), remove (a\n"
        L"      certificate of Local Cert Issuer, by SHA-1), tokenfilter (a full token\n"
        L"      over the network for every local administrator).\n"
        L"  request --out <file.nkreq>\n"
        L"      Request a NeversKey on a USB key (EIDVirtual card). The request holds no\n"
        L"      information about this machine or its USB key; give its code by phone.\n"
        L"  install --response <file.nkcard> --cert <root.cer> --drive <X:> [--overwrite]\n"
        L"      On the same workstation and account: write the card of the response to\n"
        L"      the USB key plugged in on <X:>.\n"
        L"  token-status [--cert <root.cer>]\n"
        L"      The TPM of this PC and the PIV card inserted, and the NeversKey on them.\n"
        L"  token-generate (--tpm | --piv) [--admin-key <hex>]\n"
        L"      Step 1: a key generated on the TPM (not exportable) or in slot 9E of the\n"
        L"      PIV card (YubiKey), usable without PIN. --admin-key: the PIV management\n"
        L"      key, 48 hexadecimal digits, when it is not the default one.\n"
        L"  token-request (--tpm | --piv) --out <file.nkreq>\n"
        L"      Step 2: the request of its certificate, the public key only. Send it to\n"
        L"      NeversKey Vault and read the code out by phone.\n"
        L"  token-install (--tpm | --piv) --response <file.cer> --cert <root.cer> [--admin-key <hex>]\n"
        L"      Step 3: the certificate sent back, checked and bound to the key.\n"
        L"  token-end (--tpm | --piv) [--admin-key <hex>]\n"
        L"      End of crisis: the key and its certificate are deleted (TPM) or replaced\n"
        L"      (PIV slot 9E).\n"
        L"  connect --cert <root.cer> --target <host> [--winrm] [--no-mstsc] [trust options]\n"
        L"      Crisis: save the NeversKey (USB key in the EIDVirtual reader, PIV card,\n"
        L"      or TPM) as the credential for the target and start\n"
        L"      mstsc /restrictedadmin. A target not added yet is added when elevated\n"
        L"      (see retrieve-server-cert; --winrm: through WinRM only). --powershell:\n"
        L"      start PowerShell remoting to it (Enter-PSSession) instead of mstsc;\n"
        L"      --files: the Explorer on its C$; --manage: its Computer Management.\n"
        L"  connect --cert <root.cer> --machine-only [--root-thumbprint <hex>]\n"
        L"      [--powershell --target <host>]\n"
        L"      Elevated: the changes of this workstation (root, local identity provider,\n"
        L"      PKU2U online identities, WSMAN as service name of the WinRM client; with\n"
        L"      --powershell, the host in TrustedHosts of WinRM), no NeversKey needed.\n"
        L"  connect --cleanup\n"
        L"      Undo every change of connect on this workstation, except the service\n"
        L"      name of the WinRM client (WSMAN), which stays.\n"
        L"  retrieve-server-cert --cert <root.cer> --target <host> [--winrm] [--out <file.cer>]\n"
        L"      [trust options]\n"
        L"      Crisis, elevated, with the NeversKey: start a PKU2U logon to the target\n"
        L"      through Remote Desktop, else WinRM (--winrm: WinRM only), read the\n"
        L"      certificate its acceptor presents, check that it signed the reply, and\n"
        L"      pin it in Local Cert Issuer.\n"
        NK_USAGE_TRACE
        L"  Trust options: nothing becomes trusted by itself. The root (not in Local\n"
        L"  Cert Issuer yet) and the acceptor of a target are shown and must be\n"
        L"  accepted at the console, or validated beforehand:\n"
        L"      --root-thumbprint <hex>  the root, as printed on the backup page\n"
        L"      --thumbprint <hex>       the acceptor, as check lists it on the machine\n"
        L"                               (SHA-1 or SHA-256)\n"
        L"      --ask-window             ask in a window instead of the console\n\n"
        L"--log <file>, with any command: write the output to that file.\n");
#endif
}

// --- options ----------------------------------------------------------------------

// --name value style options
_Ret_maybenull_z_
static PCWSTR Option(_In_ int argc, _In_reads_(argc) PWSTR* argv, _In_z_ PCWSTR szName)
{
    PCWSTR szValue = NULL;

    for (int i = 2; i + 1 < argc; i++)
    {
        if (_wcsicmp(argv[i], szName) == 0)
        {
            szValue = argv[i + 1];
            break;
        }
    }
    return szValue;
}

// options without value
static const PCWSTR s_flags[] = { L"--overwrite", L"--local", L"--no-mstsc", L"--cleanup", L"--qr", L"--passphrases", L"--backup-files",
    L"--no-passphrase", L"--machine-only", L"--winrm", L"--tpm", L"--piv", L"--ask-window", L"--powershell", L"--files", L"--manage" };

static BOOL IsIn(_In_z_ PCWSTR szArg, _In_reads_(cNames) const PCWSTR* rgszNames, _In_ DWORD cNames)
{
    BOOL fIn = FALSE;

    for (DWORD i = 0; i < cNames; i++)
    {
        if (_wcsicmp(szArg, rgszNames[i]) == 0)
        {
            fIn = TRUE;
            break;
        }
    }
    return fIn;
}

static BOOL Flag(_In_ int argc, _In_reads_(argc) PWSTR* argv, _In_z_ PCWSTR szName)
{
    BOOL fFlag = FALSE;

    for (int i = 2; i < argc; i++)
    {
        if (_wcsicmp(argv[i], szName) == 0)
        {
            fFlag = TRUE;
            break;
        }
    }
    return fFlag;
}

// every option of the command is one of rgKnown, each option with a value has it
static BOOL OptionsAreKnown(_In_ int argc, _In_reads_(argc) PWSTR* argv, _In_reads_(cKnown) const PCWSTR* rgKnown, _In_ DWORD cKnown)
{
    BOOL fKnown = TRUE;

    for (int i = 2; i < argc; i += 2)
    {
        if (IsIn(argv[i], s_flags, ARRAYSIZE(s_flags)))
        {
            if (!IsIn(argv[i], rgKnown, cKnown))
            {
                NkPrint(L"Unknown option: %s\n", argv[i]);
                fKnown = FALSE;
                break;
            }
            // a flag takes no value
            i--;
            continue;
        }
        if (!IsIn(argv[i], rgKnown, cKnown) || i + 1 >= argc)
        {
            NkPrint(L"Unknown or incomplete option: %s\n", argv[i]);
            fKnown = FALSE;
            break;
        }
    }
    return fKnown;
}

// a whole number in decimal, nothing else (no sign, no space)
_Success_(return != FALSE)
static BOOL ReadNumber(_In_z_ PCWSTR szValue, _Out_ DWORD* pdw)
{
    PWSTR pszEnd = NULL;
    unsigned long ul = 0;
    BOOL fResult = FALSE;

    *pdw = 0;
    if (szValue[0] < L'0' || szValue[0] > L'9')
    {
        goto Cleanup;
    }
    errno = 0;
    ul = wcstoul(szValue, &pszEnd, 10);
    if (pszEnd == NULL || *pszEnd != L'\0' || errno == ERANGE)
    {
        goto Cleanup;
    }
    *pdw = ul;
    fResult = TRUE;

Cleanup:
    return fResult;
}

// the number given to an option, from dwMin to dwMax; else it is said
_Success_(return != FALSE)
static BOOL ParseNumber(_In_z_ PCWSTR szCommand, _In_z_ PCWSTR szOption, _In_z_ PCWSTR szValue, _In_ DWORD dwMin, _In_ DWORD dwMax,
    _Out_ DWORD* pdw)
{
    BOOL fResult = ReadNumber(szValue, pdw) && *pdw >= dwMin && *pdw <= dwMax;

    if (!fResult)
    {
        NkPrint(L"%s: %s must be a whole number from %lu to %lu (\"%s\" given).\n", szCommand, szOption, dwMin, dwMax, szValue);
        *pdw = 0;
    }
    return fResult;
}

// the folder of --out, else the current one; the exit code when it cannot be used
static int OutputFolder(_In_z_ PCWSTR szCommand, _In_opt_z_ PCWSTR szOut, _Out_writes_z_(cch) PWSTR szDir, _In_ DWORD cch)
{
    DWORD cchCurrent = 0;
    int ret = NK_EXIT_OK;

    szDir[0] = L'\0';
    if (szOut != NULL)
    {
        // a path cut would be another folder
        if (FAILED(StringCchCopyW(szDir, cch, szOut)))
        {
            szDir[0] = L'\0';
            NkPrint(L"%s: the folder of --out is too long (%lu characters at most).\n", szCommand, cch - 1);
            ret = NK_EXIT_USAGE;
        }
        goto Cleanup;
    }
    cchCurrent = GetCurrentDirectoryW(cch, szDir);
    if (cchCurrent == 0 || cchCurrent >= cch)
    {
        szDir[0] = L'\0';
        NkPrintError(szCommand, (cchCurrent == 0) ? NkHrLast() : HRESULT_FROM_WIN32(ERROR_FILENAME_EXCED_RANGE));
        ret = NK_EXIT_FAILED;
        goto Cleanup;
    }

Cleanup:
    return ret;
}

static VOID PrintLocalTime(_In_z_ PCWSTR szLabel, _In_ const FILETIME* pft)
{
    WCHAR szTime[32];

    NkFileTimeDisplay(pft, NK_TIME_LOCAL | NK_TIME_MINUTES, szTime, ARRAYSIZE(szTime));
    NkPrint(L"  %-12s %s (local time)\n", szLabel, szTime);
}

static VOID PrintCard(_In_ const NK_CARD_INFO* pCard)
{
    WCHAR szHex[65];

    NkHex(pCard->Thumbprint, sizeof(pCard->Thumbprint), szHex, ARRAYSIZE(szHex));
    NkPrint(L"Crisis card for the account \"%s\"\n", pCard->szAccount);
    PrintLocalTime(L"valid from", &pCard->NotBefore);
    PrintLocalTime(L"valid until", &pCard->NotAfter);
    NkPrint(L"  certificate  SHA-256 %s\n", szHex);
}

// --- trace ------------------------------------------------------------------------

static PCWSTR LevelName(_In_ UCHAR ucLevel)
{
    PCWSTR szName = L"LEVEL?";

    switch (ucLevel)
    {
    case TRACE_LEVEL_CRITICAL:
        szName = L"CRITICAL";
        break;
    case TRACE_LEVEL_ERROR:
        szName = L"ERROR";
        break;
    case TRACE_LEVEL_WARNING:
        szName = L"WARNING";
        break;
    case TRACE_LEVEL_INFORMATION:
        szName = L"INFO";
        break;
    case TRACE_LEVEL_VERBOSE:
        szName = L"VERBOSE";
        break;
    default:
        break;
    }
    return szName;
}

// pvContext: the FILETIME of --since, the events before it skipped
static VOID WINAPI PrintTraceEvent(_In_opt_ PVOID pvContext, _In_ const FILETIME* pftUtc, _In_ DWORD dwProcessId, _In_ DWORD dwThreadId,
    _In_ UCHAR ucLevel, _In_z_ PCWSTR szText)
{
    SYSTEMTIME st;
    WCHAR szTime[32];

    if (pvContext != NULL && CompareFileTime(pftUtc, (const FILETIME*)pvContext) < 0)
    {
        goto Cleanup;
    }
    if (FileTimeToSystemTime(pftUtc, &st))
    {
        // text shown to the user: the buffer fits the format
        (VOID)StringCchPrintfW(szTime, ARRAYSIZE(szTime), L"%04u-%02u-%02uT%02u:%02u:%02u.%03uZ", st.wYear, st.wMonth, st.wDay, st.wHour,
            st.wMinute, st.wSecond, st.wMilliseconds);
    }
    else
    {
        (VOID)StringCchCopyW(szTime, ARRAYSIZE(szTime), L"?");
    }
    NkPrint(L"%s\t%lu\t%lu\t%s\t%s\n", szTime, dwProcessId, dwThreadId, LevelName(ucLevel), szText);

Cleanup:
    return;
}

// "yyyy-mm-ddThh:mm:ss[.fff][Z]", UTC: the time trace show prints
_Success_(return != FALSE)
static BOOL ParseUtcTime(_In_z_ PCWSTR szText, _Out_ FILETIME* pft)
{
    SYSTEMTIME st = { 0 };
    unsigned int uYear = 0;
    unsigned int uMonth = 0;
    unsigned int uDay = 0;
    unsigned int uHour = 0;
    unsigned int uMinute = 0;
    unsigned int uSecond = 0;
    unsigned int uMilliseconds = 0;
    int cFields = 0;
    BOOL fResult = FALSE;

    ZeroMemory(pft, sizeof(*pft));
    cFields = swscanf_s(szText, L"%4u-%2u-%2uT%2u:%2u:%2u.%3u", &uYear, &uMonth, &uDay, &uHour, &uMinute, &uSecond, &uMilliseconds);
    if (cFields < 6)
    {
        goto Cleanup;
    }
    st.wYear = (WORD)uYear;
    st.wMonth = (WORD)uMonth;
    st.wDay = (WORD)uDay;
    st.wHour = (WORD)uHour;
    st.wMinute = (WORD)uMinute;
    st.wSecond = (WORD)uSecond;
    st.wMilliseconds = (WORD)((cFields == 7) ? uMilliseconds : 0);
    // refuses a date that does not exist (month 13, hour 25)
    fResult = SystemTimeToFileTime(&st, pft);

Cleanup:
    return fResult;
}

// trace alone: the state of the recording
static int TraceStatus(VOID)
{
    NK_TRACE_STATE state;
    HRESULT hr = S_OK;
    int ret = NK_EXIT_FAILED;

    hr = NkTraceQuery(&state);
    if (FAILED(hr))
    {
        NkPrintError(L"trace", hr);
        goto Cleanup;
    }
    if (!state.fAdded && !state.fRunning)
    {
        NkPrint(L"Trace not recorded (trace add, as an administrator, records it).\n");
    }
    else if (state.fRunning)
    {
        NkPrint(L"Trace recorded now to %s%s.\n", state.szFile, state.fAdded ? L", and at each boot" : L" (until the next restart)");
    }
    else if (state.fRunningUnknown)
    {
        NkPrint(L"Trace recorded at each boot (as a standard user, the running session cannot be queried).\n");
    }
    else
    {
        NkPrint(L"Trace added but not recorded now: trace add starts it again.\n");
    }
    if (state.fAdded && state.dwBootStatus != ERROR_SUCCESS)
    {
        NkPrint(L"At the last boot, the recording did not start: error %lu.\n", state.dwBootStatus);
    }
    ret = NK_EXIT_OK;

Cleanup:
    return ret;
}

// trace add, trace remove
static int TraceChange(_In_ BOOL fAdd)
{
    PCWSTR szCommand = fAdd ? L"trace add" : L"trace remove";
    HRESULT hr = S_OK;
    int ret = NK_EXIT_FAILED;

    hr = fAdd ? NkTraceAdd() : NkTraceRemove();
    if (hr == HRESULT_FROM_WIN32(ERROR_ACCESS_DENIED))
    {
        NkPrint(L"%s: administrator rights are needed; run it from an elevated command prompt.\n", szCommand);
        goto Cleanup;
    }
    if (FAILED(hr))
    {
        NkPrintError(szCommand, hr);
        goto Cleanup;
    }
    if (fAdd)
    {
        ret = TraceStatus();
        goto Cleanup;
    }
    NkPrint((hr == S_FALSE) ? L"Trace was not recorded: nothing to remove.\n" : L"Trace recording removed, with its files.\n");
    ret = NK_EXIT_OK;

Cleanup:
    return ret;
}

static int TraceShow(_In_ int argc, _In_reads_(argc) PWSTR* argv)
{
    FILETIME ftSince = { 0 };
    PFILETIME pftSince = NULL;
    PCWSTR szFile = NULL;
    HRESULT hr = S_OK;
    int ret = NK_EXIT_USAGE;

    for (int i = 3; i < argc; i++)
    {
        if (_wcsicmp(argv[i], L"--since") == 0 && i + 1 < argc && pftSince == NULL)
        {
            if (!ParseUtcTime(argv[i + 1], &ftSince))
            {
                NkPrint(L"trace show: --since takes a UTC time, yyyy-mm-ddThh:mm:ss[.fff]Z (\"%s\" given).\n", argv[i + 1]);
                goto Cleanup;
            }
            pftSince = &ftSince;
            i++;
        }
        else if (argv[i][0] != L'-' && szFile == NULL)
        {
            szFile = argv[i];
        }
        else
        {
            NkPrint(L"trace show [<file.etl>] [--since <yyyy-mm-ddThh:mm:ss[.fff]Z>]\n");
            goto Cleanup;
        }
    }
    hr = NkTraceDump(szFile, PrintTraceEvent, pftSince);
    if (hr == HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND) && szFile == NULL)
    {
        NkPrint(L"No recorded trace: trace add, as an administrator, records it.\n");
        ret = NK_EXIT_FAILED;
        goto Cleanup;
    }
    if (FAILED(hr))
    {
        NkPrintError(L"trace show", hr);
        ret = NK_EXIT_FAILED;
        goto Cleanup;
    }
    ret = NK_EXIT_OK;

Cleanup:
    return ret;
}

static int CmdTrace(_In_ int argc, _In_reads_(argc) PWSTR* argv)
{
    int ret = NK_EXIT_USAGE;

    if (argc == 2 || (argc == 3 && _wcsicmp(argv[2], L"status") == 0))
    {
        ret = TraceStatus();
    }
    else if (argc == 3 && _wcsicmp(argv[2], L"add") == 0)
    {
        ret = TraceChange(TRUE);
    }
    else if (argc == 3 && _wcsicmp(argv[2], L"remove") == 0)
    {
        ret = TraceChange(FALSE);
    }
    else if (argc >= 3 && _wcsicmp(argv[2], L"show") == 0)
    {
        ret = TraceShow(argc, argv);
    }
    else
    {
        NkPrint(L"trace [add | show [<file.etl>] [--since <yyyy-mm-ddThh:mm:ss[.fff]Z>] | remove]\n");
    }
    return ret;
}

#if defined(NK_APP_VAULT)

// --- where the root key is reloaded from ------------------------------------------

#define NK_SOURCE_OPTIONS L"--key-file", L"--qr-text", L"--qr-image", L"--shares", L"--qr"

typedef struct _NK_CLI_SOURCE {
    NK_ROOT_SOURCE Source;
    NK_COLLECTOR Collector;
    BOOL fCollector;
    WCHAR szPass[NK_MAX_PASSPHRASE + 1];
} NK_CLI_SOURCE;

// NkReadPassphrase, and why it failed: too long (never cut), or no passphrase
_Success_(return != FALSE)
static BOOL ReadPassphrase(_In_z_ PCWSTR szCommand, _In_z_ PCWSTR szPrompt, _Out_writes_z_(cch) PWSTR sz, _In_ DWORD cch)
{
    BOOL fResult = NkReadPassphrase(szPrompt, sz, cch);

    if (!fResult && GetLastError() == ERROR_INSUFFICIENT_BUFFER)
    {
        NkPrint(L"%s: the passphrase is too long (%lu characters at most).\n", szCommand, cch - 1);
    }
    else if (!fResult)
    {
        NkPrint(L"%s: no passphrase.\n", szCommand);
    }
    return fResult;
}

static BOOL WINAPI SharePassphrase(_In_opt_ PVOID pvContext, _In_ const NK_SHARE_INFO* pInfo, _Out_writes_(cch) PWSTR sz, _In_ DWORD cch)
{
    WCHAR szPrompt[96];

    UNREFERENCED_PARAMETER(pvContext);
    // text shown to the user: the buffer fits the format
    (VOID)StringCchPrintfW(szPrompt, ARRAYSIZE(szPrompt), L"Passphrase of the custodian of share %u of %u: ", pInfo->Index, pInfo->Count);
    return ReadPassphrase(L"share", szPrompt, sz, cch);
}

static VOID WINAPI CollectEvent(_In_opt_ PVOID pvContext, _In_opt_ const NK_SHARE_INFO* pInfo, _In_ HRESULT hr, _In_ DWORD cShares)
{
    WCHAR szMessage[256];

    UNREFERENCED_PARAMETER(pvContext);
    NkFormatError(hr, szMessage, ARRAYSIZE(szMessage));
    if (pInfo == NULL && SUCCEEDED(hr))
    {
        NkPrint(L"Root QR code read.\n");
    }
    else if (pInfo == NULL)
    {
        NkPrint(L"QR code ignored: %s\n", szMessage);
    }
    else if (hr == S_OK)
    {
        NkPrint(L"Share %u of %u read: %u of the %u needed.\n", pInfo->Index, pInfo->Count, cShares, pInfo->Threshold);
    }
    else if (FAILED(hr))
    {
        NkPrint(L"Share %u of %u refused: %s\n", pInfo->Index, pInfo->Count, szMessage);
    }
}

_Must_inspect_result_
static HRESULT CollectCamera(_Inout_ NK_COLLECTOR* pCollector)
{
    NK_CAMERA* pCamera = NULL;
    const BYTE* pbGray = NULL;
    int width = 0;
    int height = 0;
    HRESULT hr = S_OK;

    hr = NkCameraOpen(&pCamera);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    NkPrint(L"Show the QR code to the camera, or the shares one after the other (Ctrl+C to stop).\n");
    while (!NkCollectorDone(pCollector))
    {
        hr = NkCameraRead(pCamera, &pbGray, &width, &height);
        if (FAILED(hr))
        {
            goto Cleanup;
        }
        hr = NkQrDecodeFrame(pbGray, width, height, width, NkCollectText, pCollector, NULL);
        if (FAILED(hr))
        {
            goto Cleanup;
        }
    }

Cleanup:
    NkCameraClose(pCamera);
    return hr;
}

static VOID FreeSource(_Inout_ NK_CLI_SOURCE* pSource)
{
    if (pSource->fCollector)
    {
        NkCollectorFree(&pSource->Collector);
    }
    SecureZeroMemory(pSource, sizeof(*pSource));
}

// NK_EXIT_OK when the source is ready (FreeSource), else the exit code (freed)
static int ReadSource(_In_ int argc, _In_reads_(argc) PWSTR* argv, _In_z_ PCWSTR szCommand, _In_opt_z_ PCWSTR szCert,
    _Out_ NK_CLI_SOURCE* pSource)
{
    PCWSTR szKeyFile = Option(argc, argv, L"--key-file");
    PCWSTR szQrText = Option(argc, argv, L"--qr-text");
    PCWSTR szImage = Option(argc, argv, L"--qr-image");
    PCWSTR szShares = Option(argc, argv, L"--shares");
    PCWSTR szPath = (szImage != NULL) ? szImage : szShares;
    BOOL fCamera = Flag(argc, argv, L"--qr");
    HRESULT hr = S_OK;
    int ret = NK_EXIT_FAILED;

    ZeroMemory(pSource, sizeof(*pSource));
    if ((szKeyFile != NULL) + (szQrText != NULL) + (szImage != NULL) + (szShares != NULL) + (fCamera != FALSE) != 1)
    {
        NkPrint(L"%s: one backup is required: --key-file, --qr-text, --qr-image, --shares or --qr.\n", szCommand);
        ret = NK_EXIT_USAGE;
        goto Cleanup;
    }
    if (szKeyFile != NULL || szQrText != NULL)
    {
        pSource->Source.szKeyFile = szKeyFile;
        pSource->Source.szQrTextFile = szQrText;
    }
    else
    {
        hr = NkCollectorInit(&pSource->Collector, szCert, SharePassphrase, CollectEvent, NULL);
        if (FAILED(hr))
        {
            NkPrintError(szCommand, hr);
            goto Cleanup;
        }
        pSource->fCollector = TRUE;
        if (fCamera)
        {
            hr = CollectCamera(&pSource->Collector);
        }
        else
        {
            hr = NkCollectPath(&pSource->Collector, szPath);
        }
        if (FAILED(hr))
        {
            NkPrintError(szCommand, hr);
            goto Cleanup;
        }
        NkCollectorSource(&pSource->Collector, &pSource->Source);
        pSource->Source.szOrigin = szPath;
        // shares carry their own passphrases, asked as they were read
        if (pSource->Source.pShares != NULL)
        {
            ret = NK_EXIT_OK;
            goto Cleanup;
        }
    }
    if (!ReadPassphrase(szCommand, L"Ceremony passphrase: ", pSource->szPass, ARRAYSIZE(pSource->szPass)))
    {
        goto Cleanup;
    }
    pSource->Source.szPassphrase = pSource->szPass;
    ret = NK_EXIT_OK;

Cleanup:
    if (ret != NK_EXIT_OK)
    {
        FreeSource(pSource);
    }
    return ret;
}

// pvContext: the number of shares accepted, each opened with its passphrase
static VOID WINAPI CheckShareEvent(_In_opt_ PVOID pvContext, _In_opt_ const NK_SHARE_INFO* pInfo, _In_ HRESULT hr, _In_ DWORD cShares)
{
    CollectEvent(NULL, pInfo, hr, cShares);
    if (SUCCEEDED(hr) && hr != S_FALSE && pInfo != NULL && pvContext != NULL)
    {
        (*(DWORD*)pvContext)++;
    }
}

static int CmdCheckShare(_In_ int argc, _In_reads_(argc) PWSTR* argv)
{
    static const PCWSTR known[] = { L"--shares", L"--cert" };
    NK_COLLECTOR collector;
    PCWSTR szShares = Option(argc, argv, L"--shares");
    BOOL fCollector = FALSE;
    DWORD cAccepted = 0;
    HRESULT hr = S_OK;
    int ret = NK_EXIT_USAGE;

    if (!OptionsAreKnown(argc, argv, known, ARRAYSIZE(known)))
    {
        goto Cleanup;
    }
    if (szShares == NULL)
    {
        NkPrint(L"check-share: --shares is required.\n");
        goto Cleanup;
    }
    ret = NK_EXIT_FAILED;
    hr = NkCollectorInit(&collector, Option(argc, argv, L"--cert"), SharePassphrase, CheckShareEvent, &cAccepted);
    if (FAILED(hr))
    {
        NkPrintError(L"check-share", hr);
        goto Cleanup;
    }
    fCollector = TRUE;
    // alone, a share never rebuilds the key (NK_E_MISSING_SHARES): opening it with its passphrase is the test
    hr = NkCollectPath(&collector, szShares);
    if (cAccepted == 0)
    {
        if (FAILED(hr) && hr != NK_E_MISSING_SHARES && hr != NK_E_NO_QR)
        {
            NkPrintError(L"check-share", hr);
        }
        else
        {
            NkPrint(L"check-share: no share of this root opened.\n");
        }
        goto Cleanup;
    }
    NkPrint(L"OK: %u share(s) open with their custodian's passphrase.\n", cAccepted);
    ret = NK_EXIT_OK;

Cleanup:
    if (fCollector)
    {
        NkCollectorFree(&collector);
    }
    return ret;
}

// both passphrases of init, the same; empty only with --no-passphrase
static int InitPassphrase(_In_ BOOL fNoPassphrase, _Out_writes_z_(cch) PWSTR szPass, _Out_writes_z_(cch) PWSTR szConfirm, _In_ DWORD cch)
{
    int ret = NK_EXIT_FAILED;

    szPass[0] = L'\0';
    szConfirm[0] = L'\0';
    if (!fNoPassphrase && (!ReadPassphrase(L"init", L"Ceremony passphrase (12 characters or more): ", szPass, cch) ||
        !ReadPassphrase(L"init", L"Confirm the passphrase: ", szConfirm, cch)))
    {
        goto Cleanup;
    }
    if (wcscmp(szPass, szConfirm) != 0)
    {
        NkPrint(L"init: the passphrases differ.\n");
        goto Cleanup;
    }
    // no passphrase only when asked for: the printed page is then the key itself
    if (!fNoPassphrase && szPass[0] == L'\0')
    {
        NkPrint(L"init: empty passphrase; use --no-passphrase to create a root whose printed page alone is the key.\n");
        goto Cleanup;
    }
    ret = NK_EXIT_OK;

Cleanup:
    return ret;
}

static VOID PrintInitResult(_In_ const NK_INIT_RESULT* pResult, _In_ BOOL fBackupFiles)
{
    NkPrint(L"Root \"%s\" created, thumbprint %s\n"
        L"  QR to print  %s\n"
        L"  certificate  %s\n",
        pResult->szRootName, pResult->szThumbprint, pResult->szQrSvgFile, pResult->szCertFile);
    if (fBackupFiles)
    {
        NkPrint(L"  key file     %s\n"
            L"  QR text      %s\n", pResult->szKeyFile, pResult->szQrTextFile);
    }
    NkPrint(L"The QR code was reloaded alone and checked: printed, it is the whole backup\n"
        L"of the key and its certificate. Print the page, keep it in a safe, then\n"
        L"delete the file of the page%s.\n", fBackupFiles ? L"; move the key file and the QR text to offline media" : L"");
}

static int CmdInit(_In_ int argc, _In_reads_(argc) PWSTR* argv)
{
    static const PCWSTR known[] = { L"--name", L"--out", L"--bits", L"--years", L"--backup-files", L"--no-passphrase" };
    WCHAR szPass1[NK_MAX_PASSPHRASE + 1];
    WCHAR szPass2[NK_MAX_PASSPHRASE + 1];
    WCHAR szDir[MAX_PATH];
    NK_INIT_RESULT result = { 0 };
    PCWSTR szName = Option(argc, argv, L"--name");
    PCWSTR szBits = Option(argc, argv, L"--bits");
    PCWSTR szYears = Option(argc, argv, L"--years");
    BOOL fBackupFiles = Flag(argc, argv, L"--backup-files");
    DWORD dwBits = NK_DEFAULT_KEY_BITS;
    DWORD dwYears = NK_DEFAULT_ROOT_YEARS;
    HRESULT hr = S_OK;
    int ret = NK_EXIT_USAGE;

    szPass1[0] = L'\0';
    szPass2[0] = L'\0';
    if (!OptionsAreKnown(argc, argv, known, ARRAYSIZE(known)))
    {
        goto Cleanup;
    }
    if (szName == NULL)
    {
        NkPrint(L"init: --name is required.\n");
        goto Cleanup;
    }
    if (szBits != NULL && (!ReadNumber(szBits, &dwBits) || (dwBits != 3072 && dwBits != 4096)))
    {
        NkPrint(L"init: --bits must be 3072 or 4096 (\"%s\" given).\n", szBits);
        goto Cleanup;
    }
    if (szYears != NULL && !ParseNumber(L"init", L"--years", szYears, 1, 50, &dwYears))
    {
        goto Cleanup;
    }
    ret = OutputFolder(L"init", Option(argc, argv, L"--out"), szDir, ARRAYSIZE(szDir));
    if (ret != NK_EXIT_OK)
    {
        goto Cleanup;
    }
    ret = InitPassphrase(Flag(argc, argv, L"--no-passphrase"), szPass1, szPass2, ARRAYSIZE(szPass1));
    if (ret != NK_EXIT_OK)
    {
        goto Cleanup;
    }
    ret = NK_EXIT_FAILED;
    NkPrint(L"Generating the root key (RSA %u)...\n", dwBits);
    hr = NkRunInit(szDir, szName, dwBits, dwYears, szPass1, fBackupFiles, &result);
    if (FAILED(hr))
    {
        NkPrintError(L"init", hr);
        goto Cleanup;
    }
    PrintInitResult(&result, fBackupFiles);
    ret = NK_EXIT_OK;

Cleanup:
    NkFree(result.pszQrText);
    SecureZeroMemory(szPass1, sizeof(szPass1));
    SecureZeroMemory(szPass2, sizeof(szPass2));
    return ret;
}

static int CmdVerify(_In_ int argc, _In_reads_(argc) PWSTR* argv)
{
    static const PCWSTR known[] = { L"--cert", L"--out", NK_SOURCE_OPTIONS };
    NK_CLI_SOURCE source;
    WCHAR szName[NK_MAX_NAME + 1];
    WCHAR szThumbprint[41];
    NK_ROOT root = { 0 };
    PCWSTR szCert = Option(argc, argv, L"--cert");
    PCWSTR szOut = Option(argc, argv, L"--out");
    BOOL fSource = FALSE;
    HRESULT hr = S_OK;
    int ret = NK_EXIT_USAGE;

    if (!OptionsAreKnown(argc, argv, known, ARRAYSIZE(known)))
    {
        goto Cleanup;
    }
    ret = NK_EXIT_FAILED;
    if (szOut != NULL && NkFileExists(szOut))
    {
        NkPrintError(L"verify-backup", HRESULT_FROM_WIN32(ERROR_FILE_EXISTS));
        goto Cleanup;
    }
    ret = ReadSource(argc, argv, L"verify-backup", szCert, &source);
    if (ret != NK_EXIT_OK)
    {
        goto Cleanup;
    }
    fSource = TRUE;
    ret = NK_EXIT_FAILED;
    hr = NkRunVerify(szCert, &source.Source, &root);
    if (FAILED(hr))
    {
        NkPrintError(L"verify-backup", hr);
        goto Cleanup;
    }
    NkRootName(&root, szName, ARRAYSIZE(szName));
    NkRootThumbprint(&root, szThumbprint, ARRAYSIZE(szThumbprint));
    NkPrint(L"OK: the backup holds the private key of the root \"%s\", thumbprint %s.\n", szName, szThumbprint);
    if (szOut != NULL)
    {
        hr = NkWriteNewFile(szOut, root.pCert->pbCertEncoded, root.pCert->cbCertEncoded);
        if (FAILED(hr))
        {
            NkPrintError(L"verify-backup", hr);
            goto Cleanup;
        }
        NkPrint(L"Root certificate written to %s\n", szOut);
    }
    ret = NK_EXIT_OK;

Cleanup:
    if (fSource)
    {
        FreeSource(&source);
    }
    NkFreeRoot(&root);
    return ret;
}

// threshold and count of split: 2 <= threshold <= count <= NK_SHARE_MAX_COUNT
_Success_(return != FALSE)
static BOOL SplitCounts(_In_opt_z_ PCWSTR szThreshold, _In_opt_z_ PCWSTR szCount, _Out_ DWORD* pThreshold, _Out_ DWORD* pCount)
{
    BOOL fResult = FALSE;

    *pThreshold = 0;
    *pCount = 0;
    if ((szThreshold != NULL && !ReadNumber(szThreshold, pThreshold)) || (szCount != NULL && !ReadNumber(szCount, pCount)))
    {
        NkPrint(L"split: --threshold and --count take whole numbers (\"%s\", \"%s\" given).\n", (szThreshold != NULL) ? szThreshold : L"",
            (szCount != NULL) ? szCount : L"");
    }
    else
    {
        fResult = *pThreshold >= 2 && *pCount >= *pThreshold && *pCount <= NK_SHARE_MAX_COUNT;
    }
    if (!fResult)
    {
        NkPrint(L"split: a backup, --threshold and --count are required, 2 <= threshold <= count <= %u.\n", NK_SHARE_MAX_COUNT);
    }
    return fResult;
}

// one passphrase per custodian, each typed twice
static int CustodianPassphrases(_In_ DWORD count, _Out_writes_(count) PWSTR* rgszPass)
{
    WCHAR szPrompt[96];
    WCHAR szConfirm[NK_MAX_PASSPHRASE + 1];
    int ret = NK_EXIT_FAILED;

    szConfirm[0] = L'\0';
    for (DWORD i = 0; i < count; i++)
    {
        rgszPass[i] = NULL;
    }
    for (DWORD i = 0; i < count; i++)
    {
        rgszPass[i] = (PWSTR)NkSecureAlloc((NK_MAX_PASSPHRASE + 1) * sizeof(WCHAR));
        if (rgszPass[i] == NULL)
        {
            NkPrintError(L"split", NK_TRACE_HR(E_OUTOFMEMORY, L"NkSecureAlloc(passphrase)"));
            goto Cleanup;
        }
        // text shown to the user: the buffer fits the format
        (VOID)StringCchPrintfW(szPrompt, ARRAYSIZE(szPrompt), L"Passphrase of the custodian of share %lu (12 characters or more): ", i + 1);
        if (!ReadPassphrase(L"split", szPrompt, rgszPass[i], NK_MAX_PASSPHRASE + 1) ||
            !ReadPassphrase(L"split", L"Confirm the passphrase: ", szConfirm, ARRAYSIZE(szConfirm)))
        {
            goto Cleanup;
        }
        if (wcscmp(rgszPass[i], szConfirm) != 0)
        {
            NkPrint(L"split: the passphrases differ.\n");
            goto Cleanup;
        }
        if (FAILED(NkCheckPassphrase(rgszPass[i])))
        {
            NkPrintError(L"split", NK_E_WEAK_PASSPHRASE);
            goto Cleanup;
        }
    }
    ret = NK_EXIT_OK;

Cleanup:
    SecureZeroMemory(szConfirm, sizeof(szConfirm));
    return ret;
}

static int CmdSplit(_In_ int argc, _In_reads_(argc) PWSTR* argv)
{
    static const PCWSTR known[] = { L"--cert", L"--threshold", L"--count", L"--out", L"--passphrases", NK_SOURCE_OPTIONS };
    NK_CLI_SOURCE source;
    WCHAR szDir[MAX_PATH];
    PWSTR rgszPass[NK_SHARE_MAX_COUNT] = { 0 };
    NK_SPLIT_RESULT* pResult = NULL;
    PCWSTR szCert = Option(argc, argv, L"--cert");
    DWORD threshold = 0;
    DWORD count = 0;
    BOOL fSource = FALSE;
    HRESULT hr = S_OK;
    int ret = NK_EXIT_USAGE;

    if (!OptionsAreKnown(argc, argv, known, ARRAYSIZE(known)))
    {
        goto Cleanup;
    }
    if (!SplitCounts(Option(argc, argv, L"--threshold"), Option(argc, argv, L"--count"), &threshold, &count))
    {
        goto Cleanup;
    }
    ret = OutputFolder(L"split", Option(argc, argv, L"--out"), szDir, ARRAYSIZE(szDir));
    if (ret != NK_EXIT_OK)
    {
        goto Cleanup;
    }
    ret = ReadSource(argc, argv, L"split", szCert, &source);
    if (ret != NK_EXIT_OK)
    {
        goto Cleanup;
    }
    fSource = TRUE;
    ret = NK_EXIT_FAILED;
    pResult = (NK_SPLIT_RESULT*)NkAlloc(sizeof(NK_SPLIT_RESULT));
    if (pResult == NULL)
    {
        NkPrintError(L"split", NK_TRACE_HR(E_OUTOFMEMORY, L"NkAlloc(%Iu bytes)", sizeof(NK_SPLIT_RESULT)));
        goto Cleanup;
    }
    if (Flag(argc, argv, L"--passphrases"))
    {
        ret = CustodianPassphrases(count, rgszPass);
        if (ret != NK_EXIT_OK)
        {
            goto Cleanup;
        }
        ret = NK_EXIT_FAILED;
    }
    NkPrint(L"Reloading the root and writing %lu shares...\n", count);
    hr = NkRunSplit(szCert, &source.Source, szDir, (BYTE)threshold, (BYTE)count, (const PCWSTR*)rgszPass, pResult);
    if (FAILED(hr))
    {
        NkPrintError(L"split", hr);
        goto Cleanup;
    }
    NkPrint(L"%lu shares written, any %lu of them rebuild the root key:\n", count, threshold);
    for (DWORD i = 0; i < count; i++)
    {
        NkPrint(L"  share %-2lu %s\n           %s\n", i + 1, pResult->szSvgFile[i], pResult->szTextFile[i]);
    }
    NkPrint(L"The first %lu and the last %lu shares were combined and checked. Print each\n"
        L"share for its custodian, then move the text files to offline media.\n", threshold, threshold);
    ret = NK_EXIT_OK;

Cleanup:
    for (DWORD i = 0; i < NK_SHARE_MAX_COUNT; i++)
    {
        NkSecureFree(rgszPass[i], (NK_MAX_PASSPHRASE + 1) * sizeof(WCHAR));
    }
    if (pResult != NULL)
    {
        NkFreeSplitResult(pResult);
        NkFree(pResult);
    }
    if (fSource)
    {
        FreeSource(&source);
    }
    return ret;
}

static VOID PrintIssueResult(_In_ const NK_ISSUE_RESULT* pResult, _In_ BOOL fToRequest)
{
    PrintCard(&pResult->Card);
    NkPrint(L"               %s\n", pResult->szIssuedCertFile);
    if (fToRequest)
    {
        NkPrint(L"  request      %s\n"
            L"  %-12s %s\n"
            L"Send it to the requester.\n",
            pResult->szRequestCode, pResult->fKeyRequest ? L"certificate" : L"response", pResult->szOutputFile);
        goto Cleanup;
    }
    NkPrint(L"  USB key      %s\n"
        L"  card file    %s\n",
        pResult->szDevice, pResult->szOutputFile);
    if (pResult->fReaderLoaded)
    {
        NkPrint(L"The EIDVirtual reader of this machine has loaded the card.\n");
    }

Cleanup:
    return;
}

static int CmdIssue(_In_ int argc, _In_reads_(argc) PWSTR* argv)
{
    static const PCWSTR known[] = { L"--cert", L"--drive", L"--request", L"--code", L"--out", L"--account", L"--hours", L"--overwrite",
        NK_SOURCE_OPTIONS };
    NK_CLI_SOURCE source;
    NK_ISSUE_PARAMS params = { 0 };
    NK_ISSUE_RESULT result;
    PCWSTR szHours = Option(argc, argv, L"--hours");
    BOOL fToDrive = FALSE;
    BOOL fToRequest = FALSE;
    BOOL fSource = FALSE;
    HRESULT hr = S_OK;
    int ret = NK_EXIT_USAGE;

    if (!OptionsAreKnown(argc, argv, known, ARRAYSIZE(known)))
    {
        goto Cleanup;
    }
    params.szCertFile = Option(argc, argv, L"--cert");
    params.szDrive = Option(argc, argv, L"--drive");
    params.szRequestFile = Option(argc, argv, L"--request");
    params.szRequestCode = Option(argc, argv, L"--code");
    params.szResponseFile = Option(argc, argv, L"--out");
    params.szAccount = Option(argc, argv, L"--account");
    params.fOverwrite = Flag(argc, argv, L"--overwrite");
    params.dwHours = NK_DEFAULT_ISSUE_HOURS;
    if (params.szAccount == NULL)
    {
        params.szAccount = NK_DEFAULT_ACCOUNT;
    }
    fToDrive = params.szDrive != NULL && params.szRequestFile == NULL && params.szRequestCode == NULL && params.szResponseFile == NULL;
    fToRequest = params.szDrive == NULL && params.szRequestFile != NULL && params.szRequestCode != NULL && params.szResponseFile != NULL &&
        !params.fOverwrite;
    if (!fToDrive && !fToRequest)
    {
        NkPrint(L"issue: a backup, and either --drive or --request with --code and --out are required.\n");
        goto Cleanup;
    }
    if (szHours != NULL && !ParseNumber(L"issue", L"--hours", szHours, 1, NK_MAX_ISSUE_HOURS, &params.dwHours))
    {
        goto Cleanup;
    }
    ret = ReadSource(argc, argv, L"issue", params.szCertFile, &source);
    if (ret != NK_EXIT_OK)
    {
        goto Cleanup;
    }
    fSource = TRUE;
    ret = NK_EXIT_FAILED;
    params.Source = source.Source;
    NkPrint(L"Reloading the root and building the card...\n");
    hr = NkRunIssue(&params, &result);
    if (FAILED(hr))
    {
        NkPrintError(L"issue", hr);
        goto Cleanup;
    }
    PrintIssueResult(&result, fToRequest);
    ret = NK_EXIT_OK;

Cleanup:
    if (fSource)
    {
        FreeSource(&source);
    }
    return ret;
}

#else

static int CmdExportDeploy(_In_ int argc, _In_reads_(argc) PWSTR* argv)
{
    static const PCWSTR known[] = { L"--cert", L"--out" };
    PCWSTR szCert = Option(argc, argv, L"--cert");
    PCWSTR szOut = Option(argc, argv, L"--out");
    HRESULT hr = S_OK;
    int ret = NK_EXIT_USAGE;

    if (!OptionsAreKnown(argc, argv, known, ARRAYSIZE(known)))
    {
        goto Cleanup;
    }
    if (szCert == NULL || szOut == NULL)
    {
        NkPrint(L"export-deploy: --cert and --out are required.\n");
        goto Cleanup;
    }
    ret = NK_EXIT_FAILED;
    hr = NkRunExportDeploy(szCert, szOut);
    if (FAILED(hr))
    {
        NkPrintError(L"export-deploy", hr);
        goto Cleanup;
    }
    NkPrint(L"Deployment settings written to %s\n", szOut);
    ret = NK_EXIT_OK;

Cleanup:
    return ret;
}

// a thumbprint as typed: spaces, colons and dashes ignored, any case
static BOOL ThumbprintIs(_In_z_ PCWSTR szGiven, _In_z_ PCWSTR szHex)
{
    size_t j = 0;
    BOOL fSame = FALSE;

    for (PCWSTR p = szGiven; *p != L'\0'; p++)
    {
        if (*p == L' ' || *p == L':' || *p == L'-')
        {
            continue;
        }
        if (szHex[j] == L'\0' || towupper(*p) != towupper(szHex[j]))
        {
            goto Cleanup;
        }
        j++;
    }
    fSame = (j > 0 && szHex[j] == L'\0');

Cleanup:
    return fSame;
}

static PCWSTR FixDoneText(_In_ NK_LOCAL_FIX fix, _In_ HRESULT hr)
{
    static const PCWSTR s_done[NkFixCount] = {
        L"The root is in Local Cert Issuer (GPO physical store).",
        L"The built-in local identity provider is enabled.",
        L"PKU2U online identities are allowed.",
        L"Restricted Admin mode is enabled.",
        L"Remote Desktop and PowerShell remoting are on, with the firewall rules of files, services and WMI.",
        L"Network Level Authentication is required.",
        L"The local account is enabled and a member of Administrators.",
        L"The enrolment script ran: this machine has its acceptor certificate.",
        L"The certificate is removed from Local Cert Issuer.",
        L"Local administrators get a full token over the network (LocalAccountTokenFilterPolicy = 1).",
    };
    PCWSTR szText = L"Done.";

    if (fix == NkFixRdp && hr == S_FALSE)
    {
        szText = L"Remote Desktop and PowerShell remoting are on; the firewall rules could not be enabled.";
    }
    else if (fix >= 0 && fix < NkFixCount)
    {
        szText = s_done[fix];
    }
    return szText;
}

// the root of --cert, checked against the thumbprint validated beforehand
static int LoadValidatedRoot(_In_z_ PCWSTR szCert, _In_z_ PCWSTR szRootThumbprint, _Out_ NK_ROOT* pRoot)
{
    WCHAR szSha1[41];
    WCHAR szSha256[65];
    HRESULT hr = S_OK;
    int ret = NK_EXIT_FAILED;

    hr = NkLoadRootCertificateFile(szCert, pRoot);
    if (FAILED(hr))
    {
        NkPrintError(L"local-fix", hr);
        goto Cleanup;
    }
    NkRootThumbprint(pRoot, szSha1, ARRAYSIZE(szSha1));
    NkHex(pRoot->Thumbprint, sizeof(pRoot->Thumbprint), szSha256, ARRAYSIZE(szSha256));
    // the root becomes a logon CA here: only the one validated beforehand
    if (!ThumbprintIs(szRootThumbprint, szSha1) && !ThumbprintIs(szRootThumbprint, szSha256))
    {
        NkPrint(L"local-fix: the root does not have the thumbprint given (SHA-1 %s): nothing was changed.\n", szSha1);
        NkFreeRoot(pRoot);
        goto Cleanup;
    }
    ret = NK_EXIT_OK;

Cleanup:
    return ret;
}

static int CmdLocalFix(_In_ int argc, _In_reads_(argc) PWSTR* argv)
{
    static const PCWSTR known[] = { L"--fix", L"--cert", L"--root-thumbprint", L"--account", L"--thumbprint" };
    PCWSTR szFix = Option(argc, argv, L"--fix");
    PCWSTR szCert = Option(argc, argv, L"--cert");
    PCWSTR szRootThumbprint = Option(argc, argv, L"--root-thumbprint");
    PCWSTR szAccount = Option(argc, argv, L"--account");
    PCWSTR szThumbprint = Option(argc, argv, L"--thumbprint");
    NK_LOCAL_FIX fix = NkFixCount;
    NK_ROOT root = { 0 };
    BOOL fRoot = FALSE;
    HRESULT hr = S_OK;
    int ret = NK_EXIT_USAGE;

    if (!OptionsAreKnown(argc, argv, known, ARRAYSIZE(known)))
    {
        goto Cleanup;
    }
    if (szFix == NULL || !NkLocalFixFromName(szFix, &fix))
    {
        NkPrint(L"local-fix: --fix root|idp|onlineid|restrictedadmin|rdp|nla|account|acceptor|remove|tokenfilter is required.\n");
        goto Cleanup;
    }
    fRoot = (fix == NkFixRoot || fix == NkFixAcceptor);
    if ((fRoot && (szCert == NULL || szRootThumbprint == NULL)) || (fix == NkFixAccount && szAccount == NULL) ||
        (fix == NkFixRemoveCert && szThumbprint == NULL))
    {
        NkPrint(L"local-fix: root and acceptor need --cert and --root-thumbprint, account needs --account, remove needs --thumbprint.\n");
        goto Cleanup;
    }
    if (fRoot)
    {
        ret = LoadValidatedRoot(szCert, szRootThumbprint, &root);
        if (ret != NK_EXIT_OK)
        {
            goto Cleanup;
        }
    }
    ret = NK_EXIT_FAILED;
    hr = NkLocalFix(fix, fRoot ? &root : NULL, (fix == NkFixAccount) ? szAccount : szThumbprint);
    if (FAILED(hr))
    {
        NkPrintError(L"local-fix", hr);
        goto Cleanup;
    }
    NkPrint(L"%s\n", FixDoneText(fix, hr));
    ret = NK_EXIT_OK;

Cleanup:
    NkFreeRoot(&root);
    return ret;
}

static int CmdExportScripts(_In_ int argc, _In_reads_(argc) PWSTR* argv)
{
    static const PCWSTR known[] = { L"--cert", L"--out", L"--overwrite" };
    NK_SCRIPTS_RESULT result;
    PCWSTR szCert = Option(argc, argv, L"--cert");
    PCWSTR szOut = Option(argc, argv, L"--out");
    HRESULT hr = S_OK;
    int ret = NK_EXIT_USAGE;

    if (!OptionsAreKnown(argc, argv, known, ARRAYSIZE(known)))
    {
        goto Cleanup;
    }
    if (szCert == NULL || szOut == NULL)
    {
        NkPrint(L"export-scripts: --cert and --out are required.\n");
        goto Cleanup;
    }
    ret = NK_EXIT_FAILED;
    hr = NkRunExportScripts(szCert, szOut, Flag(argc, argv, L"--overwrite"), &result);
    if (FAILED(hr))
    {
        NkPrintError(L"export-scripts", hr);
        goto Cleanup;
    }
    NkPrint(L"Enrolment script  %s\n"
        L"  Run it once on each machine as SYSTEM: it creates and pins the acceptor certificate of the machine.\n", result.szEnrollFile);
    ret = NK_EXIT_OK;

Cleanup:
    return ret;
}

static VOID WINAPI PrintFinding(_In_ PVOID pvContext, _In_ NK_FINDING_LEVEL level, _In_z_ PCWSTR szText)
{
    static const PCWSTR s_levels[] = { L"info", L"warning", L"BLOCKING", L"SECURITY" };
    PCWSTR szLevel = L"?";

    UNREFERENCED_PARAMETER(pvContext);
    if (level >= 0 && (DWORD)level < ARRAYSIZE(s_levels))
    {
        szLevel = s_levels[level];
    }
    NkPrint(L"  %-8s %s\n", szLevel, szText);
}

static int CmdCheck(_In_ int argc, _In_reads_(argc) PWSTR* argv)
{
    static const PCWSTR known[] = { L"--cert", L"--account" };
    NK_LOCAL_AUDIT_RESULT* pLocal = NULL;
    PCWSTR szCert = Option(argc, argv, L"--cert");
    HRESULT hr = S_OK;
    int ret = NK_EXIT_USAGE;

    if (!OptionsAreKnown(argc, argv, known, ARRAYSIZE(known)))
    {
        goto Cleanup;
    }
    if (szCert == NULL)
    {
        NkPrint(L"check: --cert is required.\n");
        goto Cleanup;
    }
    ret = NK_EXIT_FAILED;
    // its report line is 4096 characters: on the heap
    pLocal = (NK_LOCAL_AUDIT_RESULT*)NkAlloc(sizeof(NK_LOCAL_AUDIT_RESULT));
    if (pLocal == NULL)
    {
        NkPrintError(L"check", NK_TRACE_HR(E_OUTOFMEMORY, L"NkAlloc(%Iu bytes)", sizeof(NK_LOCAL_AUDIT_RESULT)));
        goto Cleanup;
    }
    hr = NkRunAuditLocal(szCert, Option(argc, argv, L"--account"), PrintFinding, NULL, pLocal);
    if (FAILED(hr))
    {
        NkPrintError(L"check", hr);
        goto Cleanup;
    }
    NkPrint(L"%s: %s\n%s\n", pLocal->szHost, pLocal->fRecoverable ? L"recoverable" : L"NOT recoverable", pLocal->szLine);
    if (pLocal->fRecoverable && pLocal->cSecurity == 0)
    {
        ret = NK_EXIT_OK;
    }

Cleanup:
    NkFree(pLocal);
    return ret;
}

// the console asks a person (NK_TRUST pfnAsk)
static BOOL WINAPI AskTrustConsole(_In_opt_ PVOID pvContext, _Inout_ NK_TRUST_ASK* pAsk)
{
    WCHAR szSubject[256];
    WCHAR szSha1[64];
    WCHAR szSha256[96];
    WCHAR szAnswer[16];
    BOOL fTrust = FALSE;

    UNREFERENCED_PARAMETER(pvContext);
    // returns the characters written, never a failure (an empty name is one character)
    (VOID)CertGetNameStringW(pAsk->pCert, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, NULL, szSubject, ARRAYSIZE(szSubject));
    NkFormatThumbprint(pAsk->szSha1, szSha1, ARRAYSIZE(szSha1));
    NkFormatThumbprint(pAsk->szSha256, szSha256, ARRAYSIZE(szSha256));
    if (pAsk->Kind == NkTrustRoot)
    {
        NkPrint(L"\n  The root \"%s\" is not trusted on this PC yet. Trust it only if its thumbprint is the one\n"
            L"  printed on the backup page of the vault.\n", szSubject);
    }
    else
    {
        if (pAsk->szPrevious[0] != L'\0')
        {
            NkPrint(L"\n  The certificate of %s CHANGED: the one pinned before was %s.\n", pAsk->szHost, pAsk->szPrevious);
        }
        NkPrint(L"\n  %s presented this certificate, %s, and signed its reply with it, but nothing vouches\n"
            L"  for it: trust it only if its thumbprint is the one check lists on %s.\n", pAsk->szHost, szSubject, pAsk->szHost);
    }
    NkPrint(L"    SHA-1    %s\n    SHA-256  %s\n", szSha1, szSha256);
    // an answer too long is not yes
    if (NkReadLine(L"  Trust it? Type yes to trust it: ", szAnswer, ARRAYSIZE(szAnswer)))
    {
        fTrust = (_wcsicmp(szAnswer, L"yes") == 0);
    }
    return fTrust;
}

// the trust options of connect and retrieve-server-cert
static VOID TrustOptions(_In_ int argc, _In_reads_(argc) PWSTR* argv, _Out_ NK_TRUST* pTrust)
{
    ZeroMemory(pTrust, sizeof(*pTrust));
    pTrust->szRootThumbprint = Option(argc, argv, L"--root-thumbprint");
    pTrust->szThumbprint = Option(argc, argv, L"--thumbprint");
    if (Flag(argc, argv, L"--ask-window"))
    {
        pTrust->pfnAsk = NkUiAskTrust;
    }
    else if (NkConsoleCanAsk())
    {
        pTrust->pfnAsk = AskTrustConsole;
    }
}

// pvContext: BOOL set when a step failed, whose text then says why
static VOID WINAPI PrintStep(_In_ PVOID pvContext, _In_ NK_STEP_STATUS status, _In_z_ PCWSTR szText)
{
    static const PCWSTR s_status[] = { L"ok", L"warning", L"FAILED" };
    PCWSTR szStatus = L"?";

    if (status == NkStepFailed && pvContext != NULL)
    {
        *(BOOL*)pvContext = TRUE;
    }
    if (status >= 0 && (DWORD)status < ARRAYSIZE(s_status))
    {
        szStatus = s_status[status];
    }
    NkPrint(L"  %-8s %s\n", szStatus, szText);
}

// the exit code of a command whose steps were printed: their text already says why it failed
static int StepsResult(_In_z_ PCWSTR szCommand, _In_ HRESULT hr, _In_ BOOL fStepFailed)
{
    int ret = NK_EXIT_OK;

    if (FAILED(hr))
    {
        if (!fStepFailed)
        {
            NkPrintError(szCommand, hr);
        }
        ret = NK_EXIT_FAILED;
    }
    return ret;
}

static int ConnectCleanup(_In_opt_z_ PCWSTR szCert, _In_opt_z_ PCWSTR szTarget, _In_ BOOL fMachineOnly)
{
    BOOL fStepFailed = FALSE;
    HRESULT hr = S_OK;
    int ret = NK_EXIT_USAGE;

    if (szCert != NULL || szTarget != NULL || fMachineOnly)
    {
        NkPrint(L"connect --cleanup takes no other option.\n");
        goto Cleanup;
    }
    hr = NkRunConnectCleanup(FALSE, PrintStep, &fStepFailed);
    ret = StepsResult(L"connect --cleanup", hr, fStepFailed);

Cleanup:
    return ret;
}

static int CmdConnect(_In_ int argc, _In_reads_(argc) PWSTR* argv)
{
    static const PCWSTR known[] = { L"--cert", L"--target", L"--winrm", L"--no-mstsc", L"--machine-only", L"--cleanup",
        L"--root-thumbprint", L"--thumbprint", L"--ask-window", L"--powershell", L"--files", L"--manage" };
    PCWSTR szCert = Option(argc, argv, L"--cert");
    PCWSTR szTarget = Option(argc, argv, L"--target");
    BOOL fMachineOnly = Flag(argc, argv, L"--machine-only");
    BOOL fPowerShell = Flag(argc, argv, L"--powershell");
    BOOL fStepFailed = FALSE;
    DWORD dwFlags = 0;
    NK_TRUST trust;
    HRESULT hr = S_OK;
    int ret = NK_EXIT_USAGE;

    if (!OptionsAreKnown(argc, argv, known, ARRAYSIZE(known)))
    {
        goto Cleanup;
    }
    if (Flag(argc, argv, L"--cleanup"))
    {
        ret = ConnectCleanup(szCert, szTarget, fMachineOnly);
        goto Cleanup;
    }
    // --machine-only --powershell --target: the workstation part of PowerShell remoting to that host
    if (szCert == NULL || (szTarget == NULL && !fMachineOnly) || (szTarget != NULL && fMachineOnly && !fPowerShell))
    {
        NkPrint(L"connect: --cert, and --target or --machine-only, are required.\n");
        goto Cleanup;
    }
    if (fMachineOnly)
    {
        dwFlags |= NK_CONNECT_MACHINE_ONLY;
    }
    else if (!Flag(argc, argv, L"--no-mstsc"))
    {
        dwFlags |= NK_CONNECT_LAUNCH;
    }
    if (fPowerShell)
    {
        dwFlags |= NK_CONNECT_POWERSHELL;
    }
    if (Flag(argc, argv, L"--files"))
    {
        dwFlags |= NK_CONNECT_FILES;
    }
    if (Flag(argc, argv, L"--manage"))
    {
        dwFlags |= NK_CONNECT_MANAGE;
    }
    if (Flag(argc, argv, L"--winrm"))
    {
        dwFlags |= NK_CONNECT_WINRM;
    }
    TrustOptions(argc, argv, &trust);
    hr = NkRunConnect(szCert, szTarget, dwFlags, &trust, PrintStep, &fStepFailed);
    ret = StepsResult(L"connect", hr, fStepFailed);

Cleanup:
    return ret;
}

static int CmdRetrieveServerCert(_In_ int argc, _In_reads_(argc) PWSTR* argv)
{
    static const PCWSTR known[] = { L"--cert", L"--target", L"--winrm", L"--out", L"--root-thumbprint", L"--thumbprint",
        L"--ask-window" };
    PCWSTR szCert = Option(argc, argv, L"--cert");
    PCWSTR szTarget = Option(argc, argv, L"--target");
    BOOL fStepFailed = FALSE;
    NK_TRUST trust;
    HRESULT hr = S_OK;
    int ret = NK_EXIT_USAGE;

    if (!OptionsAreKnown(argc, argv, known, ARRAYSIZE(known)))
    {
        goto Cleanup;
    }
    if (szCert == NULL || szTarget == NULL)
    {
        NkPrint(L"retrieve-server-cert: --cert and --target are required.\n");
        goto Cleanup;
    }
    TrustOptions(argc, argv, &trust);
    hr = NkRunRetrieveServerCertificate(szCert, szTarget, Flag(argc, argv, L"--winrm"), Option(argc, argv, L"--out"), &trust, PrintStep,
        &fStepFailed);
    ret = StepsResult(L"retrieve-server-cert", hr, fStepFailed);

Cleanup:
    return ret;
}

static int CmdRequest(_In_ int argc, _In_reads_(argc) PWSTR* argv)
{
    static const PCWSTR known[] = { L"--out" };
    NK_REQUEST_RESULT result = { 0 };
    PCWSTR szOut = Option(argc, argv, L"--out");
    HRESULT hr = S_OK;
    int ret = NK_EXIT_USAGE;

    if (!OptionsAreKnown(argc, argv, known, ARRAYSIZE(known)))
    {
        goto Cleanup;
    }
    if (szOut == NULL)
    {
        NkPrint(L"request: --out is required.\n");
        goto Cleanup;
    }
    ret = NK_EXIT_FAILED;
    hr = NkRunRequest(szOut, &result);
    if (FAILED(hr))
    {
        NkPrintError(L"request", hr);
        goto Cleanup;
    }
    NkPrint(L"Request written to %s\n"
        L"  request code  %s\n"
        L"Send the request file to the ceremony, and read the code out by phone: the\n"
        L"ceremony checks it. Then install the response on this machine, as this user.\n",
        szOut, result.szCode);
    ret = NK_EXIT_OK;

Cleanup:
    NkFree(result.pszText);
    return ret;
}

static int CmdInstall(_In_ int argc, _In_reads_(argc) PWSTR* argv)
{
    static const PCWSTR known[] = { L"--response", L"--cert", L"--drive", L"--overwrite" };
    NK_INSTALL_RESULT result;
    PCWSTR szResponse = Option(argc, argv, L"--response");
    PCWSTR szCert = Option(argc, argv, L"--cert");
    PCWSTR szDrive = Option(argc, argv, L"--drive");
    HRESULT hr = S_OK;
    int ret = NK_EXIT_USAGE;

    if (!OptionsAreKnown(argc, argv, known, ARRAYSIZE(known)))
    {
        goto Cleanup;
    }
    if (szResponse == NULL || szCert == NULL || szDrive == NULL)
    {
        NkPrint(L"install: --response, --cert and --drive are required.\n");
        goto Cleanup;
    }
    ret = NK_EXIT_FAILED;
    hr = NkRunInstall(szResponse, szCert, szDrive, Flag(argc, argv, L"--overwrite"), &result);
    if (FAILED(hr))
    {
        NkPrintError(L"install", hr);
        goto Cleanup;
    }
    PrintCard(&result.Card);
    NkPrint(L"  USB key      %s\n"
        L"  card file    %s\n",
        result.szDevice, result.szContainerFile);
    if (result.fReaderLoaded)
    {
        NkPrint(L"The EIDVirtual reader of this machine has loaded the card.\n");
    }
    ret = NK_EXIT_OK;

Cleanup:
    return ret;
}

// --tpm or --piv; NkTokenNone, said, when neither or both
static NK_TOKEN_KIND TokenKind(_In_ int argc, _In_reads_(argc) PWSTR* argv, _In_z_ PCWSTR szCommand)
{
    BOOL fTpm = Flag(argc, argv, L"--tpm");
    BOOL fPiv = Flag(argc, argv, L"--piv");
    NK_TOKEN_KIND kind = NkTokenNone;

    if (fTpm == fPiv)
    {
        NkPrint(L"%s: --tpm or --piv is required.\n", szCommand);
    }
    else if (fTpm)
    {
        kind = NkTokenTpm;
    }
    else
    {
        kind = NkTokenPiv;
    }
    return kind;
}

static PCWSTR TokenName(_In_ NK_TOKEN_KIND kind)
{
    return (kind == NkTokenTpm) ? L"TPM" : L"PIV card";
}

// NK_EXIT_OK when the key is read (*pfKey) or not given, else the exit code;
// pbKey is zeroed when no key is given
static int AdminKey(_In_ int argc, _In_reads_(argc) PWSTR* argv, _In_z_ PCWSTR szCommand,
    _Out_writes_bytes_(NK_PIV_ADMIN_KEY_LEN) BYTE* pbKey, _Out_ BOOL* pfKey)
{
    PCWSTR szKey = Option(argc, argv, L"--admin-key");
    int ret = NK_EXIT_OK;

    SecureZeroMemory(pbKey, NK_PIV_ADMIN_KEY_LEN);
    *pfKey = FALSE;
    if (szKey == NULL)
    {
        goto Cleanup;
    }
    if (!NkParseManagementKey(szKey, pbKey))
    {
        SecureZeroMemory(pbKey, NK_PIV_ADMIN_KEY_LEN);
        NkPrint(L"%s: --admin-key takes the 24 bytes of the PIV management key in hexadecimal.\n", szCommand);
        ret = NK_EXIT_USAGE;
        goto Cleanup;
    }
    *pfKey = TRUE;

Cleanup:
    return ret;
}

static VOID PrintToken(_In_ const NK_TOKEN_INFO* pInfo)
{
    if (!pInfo->fPresent)
    {
        NkPrint(L"%s: none\n", TokenName(pInfo->Kind));
        goto Cleanup;
    }
    NkPrint(L"%s (%s)%s%s\n", pInfo->szName, pInfo->szDetail, (pInfo->szReader[0] != L'\0') ? L", reader " : L"", pInfo->szReader);
    if (pInfo->fCard)
    {
        PrintCard(&pInfo->Card);
        NkPrint(L"  state        %s\n", pInfo->fExpired ? L"expired" : L"valid");
    }
    else if (pInfo->fPending)
    {
        NkPrint(L"  state        request written, waiting for its certificate (code %s)\n", pInfo->szCode);
    }
    else if (pInfo->fKey)
    {
        NkPrint(L"  state        key generated (code of its request %s)\n", pInfo->szCode);
    }
    else
    {
        NkPrint(L"  state        no NeversKey\n");
    }

Cleanup:
    return;
}

// the state of one token; FALSE when it could not be read
static BOOL ProbeToken(_In_ NK_TOKEN_KIND kind, _In_opt_ const NK_ROOT* pRoot)
{
    NK_TOKEN_INFO info;
    WCHAR szContext[64];
    HRESULT hr = NkTokenProbe(kind, pRoot, &info);

    if (FAILED(hr))
    {
        // text shown to the user
        (VOID)StringCchPrintfW(szContext, ARRAYSIZE(szContext), L"token-status (%s)", TokenName(kind));
        NkPrintError(szContext, hr);
    }
    else
    {
        PrintToken(&info);
    }
    return SUCCEEDED(hr);
}

static int CmdTokenStatus(_In_ int argc, _In_reads_(argc) PWSTR* argv)
{
    static const PCWSTR known[] = { L"--cert" };
    NK_ROOT root = { 0 };
    PCWSTR szCert = Option(argc, argv, L"--cert");
    const NK_ROOT* pRoot = NULL;
    BOOL fTpm = FALSE;
    BOOL fPiv = FALSE;
    HRESULT hr = S_OK;
    int ret = NK_EXIT_USAGE;

    if (!OptionsAreKnown(argc, argv, known, ARRAYSIZE(known)))
    {
        goto Cleanup;
    }
    ret = NK_EXIT_FAILED;
    if (szCert != NULL)
    {
        hr = NkLoadRootCertificateFile(szCert, &root);
        if (FAILED(hr))
        {
            NkPrintError(L"token-status", hr);
            goto Cleanup;
        }
        pRoot = &root;
    }
    // each token said, even when the other one fails
    fTpm = ProbeToken(NkTokenTpm, pRoot);
    fPiv = ProbeToken(NkTokenPiv, pRoot);
    NkPrint(L"EIDVirtual reader: %s\n", NkEidvReaderInstalled() ? L"installed" : L"not installed");
    if (fTpm && fPiv)
    {
        ret = NK_EXIT_OK;
    }

Cleanup:
    NkFreeRoot(&root);
    return ret;
}

static int CmdTokenGenerate(_In_ int argc, _In_reads_(argc) PWSTR* argv)
{
    static const PCWSTR known[] = { L"--tpm", L"--piv", L"--admin-key" };
    BYTE key[NK_PIV_ADMIN_KEY_LEN] = { 0 };
    BOOL fKey = FALSE;
    NK_TOKEN_KIND kind = NkTokenNone;
    HRESULT hr = S_OK;
    int ret = NK_EXIT_USAGE;

    if (!OptionsAreKnown(argc, argv, known, ARRAYSIZE(known)))
    {
        goto Cleanup;
    }
    kind = TokenKind(argc, argv, L"token-generate");
    if (kind == NkTokenNone)
    {
        goto Cleanup;
    }
    ret = AdminKey(argc, argv, L"token-generate", key, &fKey);
    if (ret != NK_EXIT_OK)
    {
        goto Cleanup;
    }
    ret = NK_EXIT_FAILED;
    hr = NkTokenGenerate(kind, fKey ? key : NULL);
    if (FAILED(hr))
    {
        NkPrintError(L"token-generate", hr);
        goto Cleanup;
    }
    NkPrint(L"%s", (kind == NkTokenTpm) ? L"Key generated in the TPM, not exportable, usable without PIN.\n" :
        L"Key generated in slot 9E of the PIV card, PIN and touch policies never.\n");
    ret = NK_EXIT_OK;

Cleanup:
    SecureZeroMemory(key, sizeof(key));
    return ret;
}

static int CmdTokenRequest(_In_ int argc, _In_reads_(argc) PWSTR* argv)
{
    static const PCWSTR known[] = { L"--tpm", L"--piv", L"--out" };
    NK_REQUEST_RESULT result = { 0 };
    PCWSTR szOut = Option(argc, argv, L"--out");
    NK_TOKEN_KIND kind = NkTokenNone;
    HRESULT hr = S_OK;
    int ret = NK_EXIT_USAGE;

    if (!OptionsAreKnown(argc, argv, known, ARRAYSIZE(known)))
    {
        goto Cleanup;
    }
    kind = TokenKind(argc, argv, L"token-request");
    if (kind == NkTokenNone || szOut == NULL)
    {
        NkPrint(L"token-request: --tpm or --piv, and --out, are required.\n");
        goto Cleanup;
    }
    ret = NK_EXIT_FAILED;
    hr = NkTokenRequest(kind, szOut, &result);
    if (FAILED(hr))
    {
        NkPrintError(L"token-request", hr);
        goto Cleanup;
    }
    NkPrint(L"Request written to %s\n"
        L"  request code  %s\n"
        L"Send it to NeversKey Vault and read the code out by phone. Then install the\n"
        L"certificate it sends back.\n", szOut, result.szCode);
    ret = NK_EXIT_OK;

Cleanup:
    NkFree(result.pszText);
    return ret;
}

static int CmdTokenInstall(_In_ int argc, _In_reads_(argc) PWSTR* argv)
{
    static const PCWSTR known[] = { L"--tpm", L"--piv", L"--response", L"--cert", L"--admin-key" };
    BYTE key[NK_PIV_ADMIN_KEY_LEN] = { 0 };
    BOOL fKey = FALSE;
    NK_CARD_INFO card;
    PCWSTR szResponse = Option(argc, argv, L"--response");
    PCWSTR szCert = Option(argc, argv, L"--cert");
    NK_TOKEN_KIND kind = NkTokenNone;
    HRESULT hr = S_OK;
    int ret = NK_EXIT_USAGE;

    if (!OptionsAreKnown(argc, argv, known, ARRAYSIZE(known)))
    {
        goto Cleanup;
    }
    kind = TokenKind(argc, argv, L"token-install");
    if (kind == NkTokenNone || szResponse == NULL || szCert == NULL)
    {
        NkPrint(L"token-install: --tpm or --piv, --response and --cert are required.\n");
        goto Cleanup;
    }
    ret = AdminKey(argc, argv, L"token-install", key, &fKey);
    if (ret != NK_EXIT_OK)
    {
        goto Cleanup;
    }
    ret = NK_EXIT_FAILED;
    hr = NkTokenInstall(kind, szResponse, szCert, fKey ? key : NULL, &card);
    if (FAILED(hr))
    {
        NkPrintError(L"token-install", hr);
        goto Cleanup;
    }
    PrintCard(&card);
    NkPrint(L"Bound to the key of the %s.\n", TokenName(kind));
    ret = NK_EXIT_OK;

Cleanup:
    SecureZeroMemory(key, sizeof(key));
    return ret;
}

static int CmdTokenEnd(_In_ int argc, _In_reads_(argc) PWSTR* argv)
{
    static const PCWSTR known[] = { L"--tpm", L"--piv", L"--admin-key" };
    BYTE key[NK_PIV_ADMIN_KEY_LEN] = { 0 };
    BOOL fKey = FALSE;
    NK_TOKEN_KIND kind = NkTokenNone;
    HRESULT hr = S_OK;
    int ret = NK_EXIT_USAGE;

    if (!OptionsAreKnown(argc, argv, known, ARRAYSIZE(known)))
    {
        goto Cleanup;
    }
    kind = TokenKind(argc, argv, L"token-end");
    if (kind == NkTokenNone)
    {
        goto Cleanup;
    }
    ret = AdminKey(argc, argv, L"token-end", key, &fKey);
    if (ret != NK_EXIT_OK)
    {
        goto Cleanup;
    }
    ret = NK_EXIT_FAILED;
    hr = NkTokenEnd(kind, fKey ? key : NULL);
    if (FAILED(hr))
    {
        NkPrintError(L"token-end", hr);
        goto Cleanup;
    }
    NkPrint(L"%s", (kind == NkTokenTpm) ? L"The key of the TPM and its certificate are deleted.\n" :
        L"Slot 9E of the PIV card: certificate emptied, key replaced.\n");
    ret = NK_EXIT_OK;

Cleanup:
    SecureZeroMemory(key, sizeof(key));
    return ret;
}

#ifdef NK_TEST_HOOKS
// Test build only: a PIV card that is not hardened (PIN 123456, default
// management key) on a USB key, so that the EIDVirtual reader stands for a
// YubiKey (NEVERSKEY_TEST_PIV=1)
static int CmdPivTestCard(_In_ int argc, _In_reads_(argc) PWSTR* argv)
{
    static const PCWSTR known[] = { L"--drive", L"--overwrite" };
    WCHAR sz[8];
    PCWSTR szDrive = Option(argc, argv, L"--drive");
    HRESULT hr = S_OK;
    int ret = NK_EXIT_USAGE;

    if (GetEnvironmentVariableW(L"NEVERSKEY_TEST_PIV", sz, ARRAYSIZE(sz)) == 0)
    {
        Usage();
        goto Cleanup;
    }
    if (!OptionsAreKnown(argc, argv, known, ARRAYSIZE(known)) || szDrive == NULL)
    {
        NkPrint(L"piv-test-card: --drive is required.\n");
        goto Cleanup;
    }
    ret = NK_EXIT_FAILED;
    hr = NkWriteTestPivCard(szDrive, Flag(argc, argv, L"--overwrite"));
    if (FAILED(hr))
    {
        NkPrintError(L"piv-test-card", hr);
        goto Cleanup;
    }
    NkPrint(L"Test PIV card written: PIN 123456, default management key, slot 9E empty.\n");
    ret = NK_EXIT_OK;

Cleanup:
    return ret;
}
#endif // NK_TEST_HOOKS

#endif

typedef int (*PFN_NK_COMMAND)(_In_ int argc, _In_reads_(argc) PWSTR* argv);

typedef struct _NK_COMMAND {
    PCWSTR szName;
    PFN_NK_COMMAND pfn;
} NK_COMMAND;

static const NK_COMMAND s_commands[] = {
#if defined(NK_APP_VAULT)
    { L"init", CmdInit },
    { L"verify-backup", CmdVerify },
    { L"split", CmdSplit },
    { L"check-share", CmdCheckShare },
    { L"issue", CmdIssue },
#else
    { L"export-deploy", CmdExportDeploy },
    { L"export-scripts", CmdExportScripts },
    { L"check", CmdCheck },
    { L"local-fix", CmdLocalFix },
    { L"connect", CmdConnect },
    { L"retrieve-server-cert", CmdRetrieveServerCert },
    { L"request", CmdRequest },
    { L"install", CmdInstall },
    { L"token-status", CmdTokenStatus },
    { L"token-generate", CmdTokenGenerate },
    { L"token-request", CmdTokenRequest },
    { L"token-install", CmdTokenInstall },
    { L"token-end", CmdTokenEnd },
#ifdef NK_TEST_HOOKS
    { L"piv-test-card", CmdPivTestCard },
#endif
#endif
    { L"trace", CmdTrace },
};

// --log <file>: the output goes there (the window runs the elevated part of
// connect this way); taken out before the command reads its options
_Success_(return != FALSE)
static BOOL TakeLogOption(_Inout_ int* pArgc, _Inout_updates_(*pArgc) PWSTR* argv)
{
    int argc = *pArgc;
    BOOL fResult = TRUE;

    for (int i = 2; i + 1 < argc; i++)
    {
        if (_wcsicmp(argv[i], L"--log") != 0)
        {
            continue;
        }
        // NkConsoleToFile traced why
        fResult = SUCCEEDED(NkConsoleToFile(argv[i + 1]));
        if (fResult)
        {
            MoveMemory(&argv[i], &argv[i + 2], (SIZE_T)(argc - i - 2) * sizeof(PWSTR));
            *pArgc = argc - 2;
        }
        break;
    }
    return fResult;
}

#if !defined(NK_APP_VAULT)
// the commands of a crisis on this workstation: the window shows their result with the same vault
static BOOL IsWorkstationCommand(_In_z_ PCWSTR szCommand)
{
    static const PCWSTR rgszCommands[] = { L"connect", L"retrieve-server-cert", L"install", L"token-install" };
    for (DWORD i = 0; i < ARRAYSIZE(rgszCommands); i++)
    {
        if (_wcsicmp(szCommand, rgszCommands[i]) == 0)
        {
            return TRUE;
        }
    }
    return FALSE;
}
#endif

static BOOL IsHelp(_In_z_ PCWSTR szCommand)
{
    return _wcsicmp(szCommand, L"help") == 0 || _wcsicmp(szCommand, L"--help") == 0 || _wcsicmp(szCommand, L"-h") == 0 ||
        _wcsicmp(szCommand, L"/?") == 0;
}

int NkCliMain(_In_ int argc, _In_reads_(argc) PWSTR* argv)
{
    PCWSTR szCommand = NULL;
#if !defined(NK_APP_VAULT)
    PCWSTR szCert = NULL;
#endif
    int ret = NK_EXIT_USAGE;

    NkConsoleInit();
    if (argc < 2)
    {
        Usage();
        goto Cleanup;
    }
    if (!TakeLogOption(&argc, argv))
    {
        ret = NK_EXIT_FAILED;
        goto Cleanup;
    }
    szCommand = argv[1];
    for (DWORD i = 0; i < ARRAYSIZE(s_commands); i++)
    {
        if (_wcsicmp(szCommand, s_commands[i].szName) == 0)
        {
            ret = s_commands[i].pfn(argc, argv);
#if !defined(NK_APP_VAULT)
            szCert = Option(argc, argv, L"--cert");
            if (ret == NK_EXIT_OK && szCert != NULL && IsWorkstationCommand(szCommand))
            {
                NkStationRememberCertificate(szCert);
            }
#endif
            goto Cleanup;
        }
    }
    if (_wcsicmp(szCommand, L"--version") == 0)
    {
        NkPrint(NK_APP_NAME L" " NK_VERSION_STRING L"\n");
        ret = NK_EXIT_OK;
        goto Cleanup;
    }
    Usage();
    if (IsHelp(szCommand))
    {
        ret = NK_EXIT_OK;
    }

Cleanup:
    NK_TRACE(NkTraceInfo, L"command %s: exit %d", (szCommand != NULL) ? szCommand : L"(none)", ret);
    return ret;
}
