// NeversKey: the window of the administrator workstation. It never has the root
// key: it works with the certificate of the vault and with the NeversKey,
// carried by the TPM of this PC, a PIV card (YubiKey) or a USB key.
//
// The token is found by itself: a key inserted comes first, else the TPM.
//   USB key   the card comes sealed from the vault, for this account, once
//             (card_request.c); the EIDVirtual reader is needed.
//   TPM, PIV  the key is generated on the token and never leaves it (token.c):
//             generate, request the certificate, install it.
// Once valid: the machines added on this PC, Connect, End the crisis.

#include "gui.h"
#include "version.h"
#include <shellapi.h>
#include <shlwapi.h>
#include <shlobj.h>
#include <cryptuiapi.h>
#include <dbt.h>
#include <stdlib.h>
#include <strsafe.h>

#pragma comment(lib, "cryptui.lib")

#define NK_REG_STATION      L"Workstation"
#define NK_MAX_TOKENS       3       // a PIV card, a USB key, the TPM
#define NK_TIMER_PROBE      1

typedef enum _NK_STATE {
    NkStateBlank = 0,
    NkStateKeyed,
    NkStatePending,
    NkStateValid,
    NkStateExpired,
} NK_STATE;

typedef struct _NK_MACHINE_ROW {
    WCHAR szHost[NK_MAX_HOST + 1];
    WCHAR szSha1[48];
} NK_MACHINE_ROW;

#define NK_MAX_ROWS 5

static struct {
    WCHAR szCert[MAX_PATH];     // certificate of the vault
    NK_ROOT root;
    DWORD cChanges;             // changes of this PC that need elevation
    BOOL fElevated;
    NK_TOKEN_INFO Tpm;
    NK_TOKEN_INFO Piv;
    WCHAR usbLetter;
    WCHAR szUsb[160];
    BOOL fUsbCard;
    BOOL fUsbFromRoot;
    NK_CARD_INFO UsbCard;
    BOOL fEidv;
    DWORD cPending;             // card requests waiting for their response
    WCHAR szPendingCode[24];
    WCHAR szPendingRequest[MAX_PATH]; // the request written last, while it is there
    NK_TOKEN_KIND pick;         // chosen by the user among the tokens present
    NK_MACHINE_ROW rgRows[NK_MAX_ROWS];
    DWORD cRows;
    DWORD cMoreRows;
    WCHAR szStatus[400];
    BOOL fStatusError;
    BOOL fStatusSuccess;
} g_ws;

// what the run page does once shown
typedef VOID (*PFN_NK_RUN)(_In_ HWND hDlg);
static PFN_NK_RUN g_pfnRun = NULL;
static WCHAR g_szRunHost[NK_MAX_HOST + 1];
static WCHAR g_szAdded[NK_MAX_HOST + 1];    // the machine the add page just added

static VOID SetStatus(_In_z_ PCWSTR szText, _In_ BOOL fError)
{
    // a longer text is cut: it is only shown
    (VOID)StringCchCopyW(g_ws.szStatus, ARRAYSIZE(g_ws.szStatus), szText);
    g_ws.fStatusError = fError;
    g_ws.fStatusSuccess = !fError && szText[0] != L'\0';
}

// an action of the main window failed: said in a dialog with its code, also in
// the trace file; the status line unchanged
static VOID SetStatusError(_In_z_ PCWSTR szContext, _In_ HRESULT hr)
{
    WCHAR szMessage[300];
    WCHAR szContent[340];
    NkFormatError(hr, szMessage, ARRAYSIZE(szMessage));
    NK_TRACE_HR(hr, L"%s", szContext);
    (VOID)StringCchPrintfW(szContent, ARRAYSIZE(szContent), L"%s (0x%08X)", szMessage, (DWORD)hr);
    NkUiError(g_hSheet, szContext, szContent);
}

// --- what this PC remembers (HKCU\Software\NeversKey\Workstation) ----------------------

_Must_inspect_result_
static HRESULT RememberString(_In_z_ PCWSTR szValue, _In_z_ PCWSTR sz)
{
    HRESULT hr = NkGuiWriteSetting(NK_REG_STATION, szValue, sz);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"NkGuiWriteSetting(%s, %s)", NK_REG_STATION, szValue);
    }
    return hr;
}

// a value no longer true: a value already absent is no failure, one left behind
// is only shown until the next probe corrects it
static VOID ForgetString(_In_z_ PCWSTR szValue)
{
    HRESULT hr = NkGuiWriteSetting(NK_REG_STATION, szValue, NULL);
    if (FAILED(hr) && hr != HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND))
    {
        NK_TRACE(NkTraceWarning, L"NkGuiWriteSetting(%s, %s, delete) failed: 0x%08X", NK_REG_STATION, szValue, (DWORD)hr);
    }
}

// empty when nothing is remembered
static VOID RecallString(_In_z_ PCWSTR szValue, _Out_writes_z_(cch) PWSTR sz, _In_range_(1, MAXDWORD) DWORD cch)
{
    HRESULT hr = NkGuiReadSetting(NK_REG_STATION, szValue, sz, cch);
    if (FAILED(hr))
    {
        if (hr != HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND))
        {
            NK_TRACE(NkTraceWarning, L"NkGuiReadSetting(%s, %s) failed: 0x%08X", NK_REG_STATION, szValue, (DWORD)hr);
        }
        sz[0] = L'\0';
    }
    sz[cch - 1] = L'\0';
}

// a command line that worked with a certificate of the vault leaves it to the window,
// which would otherwise start without it while that command's changes are in place
VOID NkStationRememberCertificate(_In_z_ PCWSTR szPath)
{
    WCHAR szFull[MAX_PATH];
    DWORD cch = GetFullPathNameW(szPath, ARRAYSIZE(szFull), szFull, NULL);

    if (cch == 0 || cch >= ARRAYSIZE(szFull))
    {
        NK_TRACE(NkTraceWarning, L"GetFullPathNameW(%s) failed: %u", szPath, (cch == 0) ? GetLastError() : ERROR_INSUFFICIENT_BUFFER);
        return;
    }
    // RememberString traced a failure: the window then asks for the certificate
    (VOID)RememberString(L"Certificate", szFull);
}

// --- what this PC holds -------------------------------------------------------------

// the certificate of the vault this PC works with; S_FALSE: none (szPath empty)
_Must_inspect_result_
static HRESULT LoadCertificate(_In_z_ PCWSTR szPath)
{
    HRESULT hr = S_FALSE;

    NkFreeRoot(&g_ws.root);
    g_ws.szCert[0] = L'\0';
    if (szPath[0] == L'\0')
    {
        goto Cleanup;
    }
    hr = NkLoadRootCertificateFile(szPath, &g_ws.root);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    hr = StringCchCopyW(g_ws.szCert, ARRAYSIZE(g_ws.szCert), szPath);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"StringCchCopyW(%s)", szPath);
        NkFreeRoot(&g_ws.root);
        g_ws.szCert[0] = L'\0';
    }

Cleanup:
    return hr;
}

// back to the certificate loaded before a change that was refused
static VOID RestoreCertificate(_In_z_ PCWSTR szPrevious)
{
    HRESULT hr = LoadCertificate(szPrevious);
    if (FAILED(hr))
    {
        NK_TRACE(NkTraceWarning, L"previous certificate of the vault %s no longer loads: 0x%08X", szPrevious, (DWORD)hr);
    }
}

static BOOL HasCert(VOID)
{
    return g_ws.root.pCert != NULL;
}

// AB:CD:EF:...:12, the start and the end of a SHA-1 thumbprint; only shown
static VOID ShortSha1(_In_z_ PCWSTR szSha1, _Out_writes_z_(cch) PWSTR sz, _In_ DWORD cch)
{
    if (wcslen(szSha1) >= 40)
    {
        (VOID)StringCchPrintfW(sz, cch, L"%.2s:%.2s:%.2s:\x2026:%.2s", szSha1, szSha1 + 2, szSha1 + 4, szSha1 + 38);
    }
    else
    {
        (VOID)StringCchCopyW(sz, cch, szSha1);
    }
}

static VOID WINAPI AddMachineRow(_In_opt_ PVOID pvContext, _In_z_ PCWSTR szHost, _In_z_ PCWSTR szSha1, _In_ BOOL fPinned)
{
    UNREFERENCED_PARAMETER(pvContext);
    // only a machine whose certificate is pinned can be connected to
    if (fPinned)
    {
        if (g_ws.cRows >= NK_MAX_ROWS)
        {
            g_ws.cMoreRows++;
        }
        else if (FAILED(StringCchCopyW(g_ws.rgRows[g_ws.cRows].szHost, ARRAYSIZE(g_ws.rgRows[g_ws.cRows].szHost), szHost)))
        {
            // the name goes to Connect: a name cut would be another machine
            NK_TRACE(NkTraceWarning, L"machine name too long, not listed: %.80s", szHost);
        }
        else
        {
            ShortSha1(szSha1, g_ws.rgRows[g_ws.cRows].szSha1, ARRAYSIZE(g_ws.rgRows[g_ws.cRows].szSha1));
            g_ws.cRows++;
        }
    }
}

// a token that cannot be read is shown as absent
static VOID ProbeToken(_In_ NK_TOKEN_KIND kind, _In_opt_ const NK_ROOT* pRoot, _Out_ NK_TOKEN_INFO* pInfo)
{
    HRESULT hr = NkTokenProbe(kind, pRoot, pInfo);
    if (FAILED(hr))
    {
        NK_TRACE(NkTraceWarning, L"NkTokenProbe(%d) failed: 0x%08X", (int)kind, (DWORD)hr);
        ZeroMemory(pInfo, sizeof(*pInfo));
    }
}

// the USB key that can carry a card, and the card on it
static VOID ProbeUsb(_In_opt_ const NK_ROOT* pRoot)
{
    HRESULT hr = S_OK;

    g_ws.fUsbCard = FALSE;
    g_ws.fUsbFromRoot = FALSE;
    if (NkGuiFillDrives(NULL, &g_ws.usbLetter, g_ws.szUsb, ARRAYSIZE(g_ws.szUsb)) == 0)
    {
        g_ws.usbLetter = L'\0';
        g_ws.szUsb[0] = L'\0';
    }
    else
    {
        hr = NkUsbCardInfo(g_ws.usbLetter, pRoot, &g_ws.UsbCard, &g_ws.fUsbFromRoot);
        if (FAILED(hr))
        {
            // shown as a key without a card
            NK_TRACE(NkTraceWarning, L"NkUsbCardInfo(%c:) failed: 0x%08X", g_ws.usbLetter, (DWORD)hr);
            g_ws.fUsbFromRoot = FALSE;
        }
        g_ws.fUsbCard = (hr == S_OK);
    }
}

// the card requests of this account waiting for their response, with the code
// and the file of the last one
static VOID ProbePending(VOID)
{
    g_ws.cPending = NkPendingCardRequests(FALSE);
    if (g_ws.cPending == 0)
    {
        ForgetString(L"PendingCode");
        g_ws.szPendingCode[0] = L'\0';
    }
    else
    {
        RecallString(L"PendingCode", g_ws.szPendingCode, ARRAYSIZE(g_ws.szPendingCode));
    }
    RecallString(L"PendingRequest", g_ws.szPendingRequest, ARRAYSIZE(g_ws.szPendingRequest));
    if (g_ws.szPendingRequest[0] != L'\0' && !NkFileExists(g_ws.szPendingRequest))
    {
        g_ws.szPendingRequest[0] = L'\0';
    }
}

// what the window shows is read again; what cannot be read is shown as absent
static VOID Probe(VOID)
{
    const NK_ROOT* pRoot = HasCert() ? &g_ws.root : NULL;
    HRESULT hr = S_OK;

    g_ws.fElevated = NkIsElevated();
    g_ws.cChanges = 0;
    if (pRoot != NULL && !g_ws.fElevated)
    {
        hr = NkConnectMachineChanges(g_ws.szCert, NULL, NULL, &g_ws.cChanges);
        if (FAILED(hr))
        {
            // the band that offers them is not shown
            NK_TRACE(NkTraceWarning, L"NkConnectMachineChanges(%s) failed: 0x%08X", g_ws.szCert, (DWORD)hr);
            g_ws.cChanges = 0;
        }
    }
    ProbeToken(NkTokenTpm, pRoot, &g_ws.Tpm);
    ProbeToken(NkTokenPiv, pRoot, &g_ws.Piv);
    g_ws.fEidv = NkEidvReaderInstalled();
    ProbeUsb(pRoot);
    ProbePending();
    g_ws.cRows = 0;
    g_ws.cMoreRows = 0;
    hr = NkConnectListMachines(AddMachineRow, NULL);
    if (FAILED(hr))
    {
        // the list keeps the machines read before the failure
        NK_TRACE(NkTraceWarning, L"NkConnectListMachines failed: 0x%08X", (DWORD)hr);
    }
}

// the tokens present, a key inserted first, else the TPM
static DWORD TokensPresent(_Out_writes_to_(NK_MAX_TOKENS, return) NK_TOKEN_KIND* rgKind)
{
    DWORD c = 0;
    if (g_ws.Piv.fPresent)
    {
        rgKind[c++] = NkTokenPiv;
    }
    if (g_ws.usbLetter != L'\0')
    {
        rgKind[c++] = NkTokenUsb;
    }
    if (g_ws.Tpm.fPresent)
    {
        rgKind[c++] = NkTokenTpm;
    }
    return c;
}

// the token the window works with: the one the user picked while it is there,
// else the first one present
static NK_TOKEN_KIND CurrentToken(VOID)
{
    NK_TOKEN_KIND rgKind[NK_MAX_TOKENS];
    NK_TOKEN_KIND kind = NkTokenNone;
    DWORD c = TokensPresent(rgKind);
    if (c > 0)
    {
        kind = rgKind[0];
    }
    for (DWORD i = 0; i < c; i++)
    {
        if (rgKind[i] == g_ws.pick)
        {
            kind = g_ws.pick;
        }
    }
    return kind;
}

// what was probed of the TPM or of the PIV card; NULL for the other kinds
_Ret_maybenull_
static const NK_TOKEN_INFO* TokenInfoOf(_In_ NK_TOKEN_KIND kind)
{
    const NK_TOKEN_INFO* pInfo = NULL;
    if (kind == NkTokenTpm)
    {
        pInfo = &g_ws.Tpm;
    }
    else if (kind == NkTokenPiv)
    {
        pInfo = &g_ws.Piv;
    }
    return pInfo;
}

static NK_STATE StateOf(_In_ NK_TOKEN_KIND kind, _Outptr_result_maybenull_ const NK_CARD_INFO** ppCard)
{
    const NK_TOKEN_INFO* pInfo = TokenInfoOf(kind);
    NK_STATE state = NkStateBlank;
    FILETIME now;

    *ppCard = NULL;
    if (kind == NkTokenUsb && g_ws.fUsbCard && g_ws.fUsbFromRoot)
    {
        *ppCard = &g_ws.UsbCard;
        GetSystemTimeAsFileTime(&now);
        state = (CompareFileTime(&now, &g_ws.UsbCard.NotAfter) > 0) ? NkStateExpired : NkStateValid;
    }
    else if (kind == NkTokenUsb && g_ws.cPending > 0)
    {
        state = NkStatePending;
    }
    else if (pInfo != NULL && pInfo->fCard)
    {
        *ppCard = &pInfo->Card;
        state = pInfo->fExpired ? NkStateExpired : NkStateValid;
    }
    else if (pInfo != NULL && pInfo->fPending)
    {
        state = NkStatePending;
    }
    else if (pInfo != NULL && pInfo->fKey)
    {
        state = NkStateKeyed;
    }
    return state;
}

// "Administrator · 5 h 12 left"
static VOID TimeLeft(_In_ const NK_CARD_INFO* pCard, _Out_writes_z_(cch) PWSTR sz, _In_ DWORD cch)
{
    FILETIME now;
    ULARGE_INTEGER ulNow;
    ULARGE_INTEGER ulEnd;
    GetSystemTimeAsFileTime(&now);
    ulNow.LowPart = now.dwLowDateTime;
    ulNow.HighPart = now.dwHighDateTime;
    ulEnd.LowPart = pCard->NotAfter.dwLowDateTime;
    ulEnd.HighPart = pCard->NotAfter.dwHighDateTime;
    // in minutes, from 100 ns units
    LONGLONG left = ((LONGLONG)ulEnd.QuadPart - (LONGLONG)ulNow.QuadPart) / 600000000LL;
    if (left < 0)
    {
        (VOID)StringCchPrintfW(sz, cch, L"%s \x00B7 expired", pCard->szAccount);
    }
    else
    {
        (VOID)StringCchPrintfW(sz, cch, L"%s \x00B7 %lld h %02lld left", pCard->szAccount, left / 60, left % 60);
    }
}

// --- home ------------------------------------------------------------------------------

// the vault this PC works with, and the changes of this PC it still needs
static VOID RenderVault(_Inout_ NK_HOME* pHome)
{
    WCHAR szName[NK_MAX_NAME + 1];
    WCHAR szDate[16];
    if (HasCert())
    {
        NkRootName(&g_ws.root, szName, ARRAYSIZE(szName));
        NkFileTimeDisplay(&g_ws.root.pCert->pCertInfo->NotAfter, 0, szDate, ARRAYSIZE(szDate));
        (VOID)StringCchPrintfW(pHome->szTop, ARRAYSIZE(pHome->szTop), L"Vault %s, valid until %s", szName, szDate);
        NkGuiFormatThumbprintLink(g_ws.root.pCert, 0, pHome->szTopFingerprint, ARRAYSIZE(pHome->szTopFingerprint));
        pHome->pCert = g_ws.root.pCert;
        if (g_ws.cChanges > 0)
        {
            pHome->band = NkBandWarning;
            (VOID)StringCchCopyW(pHome->szBand, ARRAYSIZE(pHome->szBand), L"This PC is not set up for crisis connections yet.");
            NkGuiHomeSet(pHome, IDC_W_FIX, NK_ACT_SHIELD, NULL);
        }
    }
    else
    {
        (VOID)StringCchCopyW(pHome->szTop, ARRAYSIZE(pHome->szTop), L"No certificate of a vault loaded");
        NkGuiHomeSet(pHome, IDC_W_TOPLINK, 0, L"<a>Load a certificate\x2026</a>");
    }
}

// the radio button of a token on the home dialog, and its label
static VOID TokenSegment(_In_ NK_TOKEN_KIND kind, _Out_ int* pid, _Outptr_result_z_ PCWSTR* pszLabel)
{
    if (kind == NkTokenTpm)
    {
        *pid = IDC_W_SEG_TPM;
        *pszLabel = L"TPM";
    }
    else if (kind == NkTokenPiv)
    {
        *pid = IDC_W_SEG_PIV;
        *pszLabel = (StrStrIW(g_ws.Piv.szName, L"Yubi") != NULL) ? L"YubiKey" : L"PIV card";
    }
    else
    {
        *pid = IDC_W_SEG_USB;
        *pszLabel = L"USB key";
    }
}

// the code of the request waiting: that of the TPM or of the PIV card, else the
// one this PC remembers for the USB key
static PCWSTR PendingCodeOf(_In_ NK_TOKEN_KIND kind)
{
    const NK_TOKEN_INFO* pToken = TokenInfoOf(kind);
    return (pToken != NULL) ? pToken->szCode : g_ws.szPendingCode;
}

// what the state adds under the name of the token
static VOID RenderTokenMeta(_Inout_ NK_HOME* pHome, _In_ NK_TOKEN_KIND kind, _In_ NK_STATE state, _In_opt_ const NK_CARD_INFO* pCard)
{
    PCWSTR szCode = PendingCodeOf(kind);
    switch (state)
    {
    case NkStateKeyed:
        (VOID)StringCchCopyW(pHome->szMeta, ARRAYSIZE(pHome->szMeta), L"key generated, no PIN");
        break;
    case NkStatePending:
        if (szCode[0] != L'\0')
        {
            (VOID)StringCchPrintfW(pHome->szMeta, ARRAYSIZE(pHome->szMeta), L"request %s", szCode);
        }
        else
        {
            (VOID)StringCchCopyW(pHome->szMeta, ARRAYSIZE(pHome->szMeta), L"request waiting");
        }
        break;
    case NkStateValid:
    case NkStateExpired:
        if (pCard != NULL)
        {
            TimeLeft(pCard, pHome->szMeta, ARRAYSIZE(pHome->szMeta));
        }
        break;
    default:
        break;
    }
}

// the token: the radio buttons when there are several, its picture, name and state
static VOID RenderToken(_Inout_ NK_HOME* pHome, _In_ NK_TOKEN_KIND kind, _In_ NK_STATE state, _In_opt_ const NK_CARD_INFO* pCard)
{
    static const NK_BADGE s_badges[] = { NkBadgeNone, NkBadgeKey, NkBadgePending, NkBadgeValid, NkBadgeExpired };
    NK_TOKEN_KIND rgKind[NK_MAX_TOKENS];
    const NK_TOKEN_INFO* pToken = TokenInfoOf(kind);
    DWORD cTokens = TokensPresent(rgKind);

    if (cTokens > 1)
    {
        for (DWORD i = 0; i < cTokens; i++)
        {
            int id = 0;
            PCWSTR szLabel = NULL;
            TokenSegment(rgKind[i], &id, &szLabel);
            NkGuiHomeAddSegment(pHome, id, szLabel);
            if (rgKind[i] == kind)
            {
                pHome->idSegment = id;
            }
        }
    }
    pHome->badge = (kind != NkTokenNone) ? s_badges[state] : NkBadgeNone;
    if (kind == NkTokenNone)
    {
        pHome->art = NkArtTokenNone;
        (VOID)StringCchCopyW(pHome->szName, ARRAYSIZE(pHome->szName), L"No device found");
        (VOID)StringCchCopyW(pHome->szMeta, ARRAYSIZE(pHome->szMeta), L"TPM, YubiKey or USB key");
    }
    else if (kind == NkTokenUsb)
    {
        // the description of NkGuiFillDrives starts with the drive: "E:\ "
        pHome->art = NkArtUsb;
        (VOID)StringCchPrintfW(pHome->szName, ARRAYSIZE(pHome->szName), L"USB key %s", (wcslen(g_ws.szUsb) > 4) ? g_ws.szUsb + 4 : L"");
        (VOID)StringCchPrintfW(pHome->szMeta, ARRAYSIZE(pHome->szMeta), L"%c:", g_ws.usbLetter);
    }
    else if (pToken != NULL)
    {
        pHome->art = (kind == NkTokenTpm) ? NkArtTpm : NkArtPiv;
        (VOID)StringCchCopyW(pHome->szName, ARRAYSIZE(pHome->szName), pToken->szName);
        (VOID)StringCchCopyW(pHome->szMeta, ARRAYSIZE(pHome->szMeta), pToken->szDetail);
    }
    if (kind != NkTokenNone)
    {
        RenderTokenMeta(pHome, kind, state, pCard);
    }
}

// the request waiting: the file to bring to the vault and the code to read out
static VOID RenderPending(_Inout_ NK_HOME* pHome, _In_ NK_TOKEN_KIND kind)
{
    PCWSTR szCode = PendingCodeOf(kind);
    if (g_ws.szPendingRequest[0] != L'\0')
    {
        // the file name is long: its path is one click away (Copy the path of the request)
        (VOID)StringCchCopyW(pHome->szBox, ARRAYSIZE(pHome->szBox), L"1. Transfer the request file to the vault custodian.\n"
            L"2. Read them this code by phone:");
        (VOID)StringCchCopyW(pHome->szPath, ARRAYSIZE(pHome->szPath), g_ws.szPendingRequest);
    }
    else
    {
        NkGuiHomeSet(pHome, IDC_HOME_BOXLINK, NK_ACT_HIDDEN, NULL);
    }
    (VOID)StringCchCopyW(pHome->szCode, ARRAYSIZE(pHome->szCode), (szCode[0] != L'\0') ? szCode : L"\x2014");
    // B and D, C and E sound alike on the phone
    NkCodeSpelling(szCode, pHome->szCodeHint, ARRAYSIZE(pHome->szCodeHint));
}

// the machines added on this PC, and what can be done with each
static VOID RenderMachines(_Inout_ NK_HOME* pHome)
{
    if (g_ws.cRows == 0)
    {
        NkGuiHomeSet(pHome, IDC_HOME_LISTTITLE, 0, L"No machine added on this PC yet");
    }
    for (DWORD i = 0; i < g_ws.cRows; i++)
    {
        NkGuiHomeAddRow(pHome, g_ws.rgRows[i].szHost, g_ws.rgRows[i].szSha1);
    }
    pHome->rgidRowActions[0] = IDC_W_CONNECT;
    pHome->rgidRowActions[1] = IDC_W_PS;
    pHome->rgidRowActions[2] = IDC_W_FILES;
    pHome->rgidRowActions[3] = IDC_W_MANAGE;
    pHome->cRowActions = 4;
    NkGuiHomeSet(pHome, IDC_W_ADD, NK_ACT_SHIELD | ((g_ws.cRows == 0) ? NK_ACT_PRIMARY : 0), NULL);
}

// what it can do now: the page of the state (NeversKeyEmergencyAccess.rc, IDD_HOME_W_*)
static VOID RenderPage(_Inout_ NK_HOME* pHome, _In_ NK_TOKEN_KIND kind, _In_ NK_STATE state)
{
    BOOL fUsb = (kind == NkTokenUsb);
    pHome->iStep = (DWORD)state;
    if (kind == NkTokenNone)
    {
        pHome->idPage = IDD_HOME_W_NONE;
        if (g_ws.Tpm.fPresent)
        {
            NkGuiHomeSet(pHome, IDC_HOME_BOXTEXT, NK_ACT_HIDDEN, NULL);
        }
    }
    else if (state == NkStateValid)
    {
        pHome->idPage = IDD_HOME_W_VALID;
        RenderMachines(pHome);
    }
    else if (state == NkStateExpired)
    {
        pHome->idPage = IDD_HOME_W_EXPIRED;
        if (fUsb)
        {
            NkGuiHomeSet(pHome, IDC_W_AGAIN, 0, L"Request a new NeversKey");
        }
    }
    else if (fUsb && !g_ws.fEidv)
    {
        pHome->idPage = IDD_HOME_W_EIDV;
    }
    else if (state == NkStateBlank)
    {
        pHome->idPage = fUsb ? IDD_HOME_W_BLANK_USB : IDD_HOME_W_BLANK;
    }
    else if (state == NkStateKeyed)
    {
        pHome->idPage = IDD_HOME_W_KEYED;
    }
    else if (state == NkStatePending)
    {
        pHome->idPage = fUsb ? IDD_HOME_W_PENDING_USB : IDD_HOME_W_PENDING;
        RenderPending(pHome, kind);
    }
    // the certificate of the vault, asked for until the request
    if (HasCert() || !(kind == NkTokenNone || state == NkStateBlank))
    {
        NkGuiHomeSet(pHome, IDC_W_VAULT, NK_ACT_HIDDEN, NULL);
    }
    // this PC alone, which needs nothing; the deployment, which needs the certificate
    if (!HasCert())
    {
        NkGuiHomeSet(pHome, IDC_HOME_PREPTITLE2, 0, L"All your machines (needs the certificate of the vault)");
    }
}

// the title says where the crisis stands; with nothing to report, the status says what comes next
static VOID RenderTitle(_Inout_ NK_HOME* pHome, _In_ NK_TOKEN_KIND kind, _In_ NK_STATE state)
{
    BOOL fUsb = (kind == NkTokenUsb);
    PCWSTR szTitle = NULL;
    PCWSTR szNext = NULL;

    if (kind == NkTokenNone)
    {
        szTitle = L"Insert a YubiKey or a USB key";
        szNext = L"Next: insert the YubiKey or the USB key that will carry the NeversKey.";
    }
    else if (state == NkStateBlank && !fUsb)
    {
        szTitle = L"Step 1 of 3: prepare the key";
        szNext = L"Next: generate the key, then ask the vault for its certificate.";
    }
    else if (state == NkStateBlank)
    {
        // also the window of a machine prepared in peacetime: no crisis step until one is asked for
        szTitle = L"No NeversKey on this PC";
        szNext = g_ws.fEidv ? L"In a crisis: request a NeversKey from the vault. In peacetime: Check this PC prepares this machine to be recovered." :
            L"Next: install EIDVirtual, the reader a USB key needs to carry a NeversKey.";
    }
    else if (state == NkStateKeyed)
    {
        szTitle = L"Step 2 of 3: ask the vault";
        szNext = L"Next: request the certificate, transfer the request to the vault custodian and read them its code by phone.";
    }
    else if (state == NkStatePending)
    {
        szTitle = fUsb ? L"Request sent: install the response of the vault" : L"Step 3 of 3: install the answer of the vault";
        szNext = HasCert() ? L"Next: when the vault sends its response back, install it here; the request stays until then." :
            L"Next: load the certificate of the vault, then install its answer.";
    }
    else if (state == NkStateValid)
    {
        szTitle = L"NeversKey ready";
        szNext = (g_ws.cRows == 0) ? L"Next: add the machine to recover." : L"Next: connect to a machine. End the crisis once it is over.";
    }
    else
    {
        szTitle = L"NeversKey expired";
        szNext = fUsb ? L"Next: request a new NeversKey, or end the crisis." : L"Next: start again with a new key, or end the crisis.";
    }
    (VOID)StringCchCopyW(pHome->szStatus, ARRAYSIZE(pHome->szStatus), (g_ws.szStatus[0] != L'\0') ? g_ws.szStatus : szNext);
    pHome->fStatusError = g_ws.fStatusError;
    pHome->fStatusSuccess = g_ws.fStatusSuccess;
    (VOID)StringCchCopyW(pHome->szTitle, ARRAYSIZE(pHome->szTitle), szTitle);
}

static VOID Render(_In_ HWND hHome)
{
    NK_HOME* pHome = (NK_HOME*)NkAlloc(sizeof(NK_HOME));
    const NK_CARD_INFO* pCard = NULL;
    NK_TOKEN_KIND kind = CurrentToken();
    NK_STATE state = NkStateBlank;

    if (pHome == NULL)
    {
        NK_TRACE_HR(E_OUTOFMEMORY, L"NkAlloc(%Iu bytes, home page)", sizeof(NK_HOME));
        goto Cleanup;
    }
    if (kind != NkTokenNone)
    {
        state = StateOf(kind, &pCard);
    }
    RenderVault(pHome);
    RenderToken(pHome, kind, state, pCard);
    RenderPage(pHome, kind, state);
    RenderTitle(pHome, kind, state);
    NkGuiHomeShow(hHome, pHome);

Cleanup:
    NkFree(pHome);
}

// --- elevation -------------------------------------------------------------------------

// Runs NeversKey elevated with these arguments and puts its output in the log;
// szLast: its last line, empty when it wrote none. S_FALSE: the elevation was
// declined. The elevated process writes its output to an empty file created
// here (--log); it refuses a file that is a link (see NkConsoleToFile).
_Must_inspect_result_
static HRESULT RunElevatedEx(_In_opt_ HWND hLog, _In_z_ PCWSTR szArgs, _Always_(_Out_writes_z_(cchLast)) PWSTR szLast,
    _In_range_(1, MAXDWORD) DWORD cchLast)
{
    WCHAR szExe[MAX_PATH];
    WCHAR szTemp[MAX_PATH];
    WCHAR szLog[MAX_PATH];
    WCHAR szParams[4 * MAX_PATH];
    SHELLEXECUTEINFOW sei = { sizeof(sei) };
    PWSTR pszOutput = NULL;
    BOOL fLogCreated = FALSE;
    BOOL fPending = FALSE;
    DWORD dwExit = 1;
    HRESULT hr = S_OK;

    szLast[0] = L'\0';
    if (GetModuleFileNameW(NULL, szExe, ARRAYSIZE(szExe)) == 0)
    {
        hr = NK_TRACE_HR(NkHrLast(), L"GetModuleFileNameW");
        goto Cleanup;
    }
    if (GetTempPathW(ARRAYSIZE(szTemp), szTemp) == 0)
    {
        hr = NK_TRACE_HR(NkHrLast(), L"GetTempPathW");
        goto Cleanup;
    }
    if (GetTempFileNameW(szTemp, L"nk", 0, szLog) == 0)
    {
        hr = NK_TRACE_HR(NkHrLast(), L"GetTempFileNameW(%s)", szTemp);
        goto Cleanup;
    }
    fLogCreated = TRUE;
    hr = StringCchPrintfW(szParams, ARRAYSIZE(szParams), L"%s --log \"%s\"", szArgs, szLog);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"StringCchPrintfW(arguments of the elevated process: %s)", szArgs);
        goto Cleanup;
    }
    sei.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC;
    sei.hwnd = g_hSheet;
    sei.lpVerb = L"runas";
    // its trust window comes to the foreground
    if (!AllowSetForegroundWindow(ASFW_ANY))
    {
        NK_TRACE(NkTraceWarning, L"AllowSetForegroundWindow failed: %lu", GetLastError());
    }
    sei.lpFile = szExe;
    sei.lpParameters = szParams;
    sei.nShow = SW_HIDE;
    NK_TRACE(NkTraceInfo, L"elevated: %s", szParams);
    if (!ShellExecuteExW(&sei))
    {
        if (GetLastError() == ERROR_CANCELLED)
        {
            NK_TRACE(NkTraceInfo, L"elevation declined");
            hr = S_FALSE;
        }
        else
        {
            hr = NK_TRACE_HR(NkHrLast(), L"ShellExecuteExW(runas %s)", szExe);
        }
        goto Cleanup;
    }
    // the window keeps painting while the elevated part runs; its steps come once it has ended
    if (hLog != NULL)
    {
        NkGuiAddLog(hLog, L"Pending", L"Working with administrator rights\x2026", NULL);
        fPending = TRUE;
    }
    HCURSOR hOld = SetCursor(LoadCursorW(NULL, IDC_WAIT));
    for (;;)
    {
        DWORD dwWait = MsgWaitForMultipleObjects(1, &sei.hProcess, FALSE, INFINITE, QS_PAINT);
        if (dwWait != WAIT_OBJECT_0 + 1)
        {
            if (dwWait == WAIT_FAILED)
            {
                NK_TRACE_HR(NkHrLast(), L"MsgWaitForMultipleObjects(elevated process)");
            }
            break;
        }
        MSG msg;
        while (PeekMessageW(&msg, NULL, WM_PAINT, WM_PAINT, PM_REMOVE))
        {
            DispatchMessageW(&msg);
        }
    }
    SetCursor(hOld);
    if (!GetExitCodeProcess(sei.hProcess, &dwExit))
    {
        hr = NK_TRACE_HR(NkHrLast(), L"GetExitCodeProcess(elevated process)");
        dwExit = 1;
    }
    else
    {
        NK_TRACE(dwExit == 0 ? NkTraceInfo : NkTraceError, L"elevated process exit code %lu", dwExit);
    }

    // its output, also when it failed: the reason is there
    HRESULT hrRead = NkReadTextFile(szLog, &pszOutput);
    if (FAILED(hrRead))
    {
        NK_TRACE_HR(hrRead, L"NkReadTextFile(%s)", szLog);
    }
    else if (pszOutput != NULL)
    {
        PWSTR pContext = NULL;
        for (PWSTR pLine = wcstok_s(pszOutput, L"\r\n", &pContext); pLine != NULL; pLine = wcstok_s(NULL, L"\r\n", &pContext))
        {
            while (*pLine == L' ')
            {
                pLine++;
            }
            if (*pLine == L'\0')
            {
                continue;
            }
            if (hLog != NULL)
            {
                NkGuiAddLog(hLog, L"Elevated", pLine, NULL);
            }
            else
            {
                NK_TRACE(NkTraceInfo, L"elevated: %s", pLine);
            }
            // a longer line is cut: it is only shown
            (VOID)StringCchCopyW(szLast, cchLast, pLine);
        }
    }
    if (SUCCEEDED(hr) && dwExit != 0)
    {
        // the exit code of NeversKey is 1 on any failure, its reason is in its output
        hr = E_FAIL;
    }

Cleanup:
    if (sei.hProcess != NULL)
    {
        (VOID)CloseHandle(sei.hProcess);
    }
    if (fLogCreated && !DeleteFileW(szLog))
    {
        NK_TRACE_HR(NkHrLast(), L"DeleteFileW(%s)", szLog);
    }
    NkFree(pszOutput);
    if (fPending && hLog != NULL)
    {
        NkStepsEndPending(hLog);
    }
    return hr;
}

// the same, when its last line is not needed: the log shows every line
_Must_inspect_result_
static HRESULT RunElevated(_In_ HWND hLog, _In_z_ PCWSTR szArgs)
{
    WCHAR szLast[2];
    return RunElevatedEx(hLog, szArgs, szLast, ARRAYSIZE(szLast));
}

// --- the PIV management key, asked when the default one is refused ------------------

typedef struct _NK_ADMIN_KEY {
    BYTE Key[NK_PIV_ADMIN_KEY_LEN];
} NK_ADMIN_KEY;

// the key typed is checked here; never traced
static VOID OnAdminKey(_In_ HWND hDlg, _Inout_ NK_ADMIN_KEY* pData)
{
    WCHAR szKey[80];
    NkGuiTakePassphrase(hDlg, IDC_PASS1, szKey, ARRAYSIZE(szKey));
    if (NkParseManagementKey(szKey, pData->Key))
    {
        NkGuiEndPage(hDlg, IDOK);
    }
    else
    {
        NkUiSetStatus(hDlg, L"48 hexadecimal digits are expected.", TRUE);
    }
    SecureZeroMemory(szKey, sizeof(szKey));
}

static INT_PTR CALLBACK AdminKeyProc(_In_ HWND hDlg, _In_ UINT message, _In_ WPARAM wParam, _In_ LPARAM lParam)
{
    INT_PTR result = FALSE;
    NK_ADMIN_KEY* pData = (NK_ADMIN_KEY*)GetWindowLongPtrW(hDlg, DWLP_USER);
    if (!NkGuiPageDialogProc(hDlg, message, wParam, lParam, &result))
    {
        switch (message)
        {
        case WM_INITDIALOG:
            (VOID)SetWindowLongPtrW(hDlg, DWLP_USER, (LONG_PTR)((const PROPSHEETPAGEW*)lParam)->lParam);
            (VOID)SendDlgItemMessageW(hDlg, IDC_PASS1, EM_LIMITTEXT, 72, 0);
            result = TRUE;
            break;
        case WM_COMMAND:
            result = (LOWORD(wParam) == IDOK && pData != NULL);
            if (result)
            {
                OnAdminKey(hDlg, pData);
            }
            break;
        default:
            result = FALSE;
            break;
        }
    }
    return result;
}

typedef HRESULT (*PFN_NK_WITH_KEY)(_In_ NK_TOKEN_KIND kind, _In_opt_ const BYTE* pbKey, _In_opt_ PVOID pvContext);

// the operation with the default management key, then with the one the user
// types; S_FALSE: the user gave none
_Must_inspect_result_
static HRESULT WithAdminKey(_In_ NK_TOKEN_KIND kind, _In_ PFN_NK_WITH_KEY pfn, _In_opt_ PVOID pvContext)
{
    NK_ADMIN_KEY key;
    HRESULT hr = pfn(kind, NULL, pvContext);
    while (hr == NK_E_PIV_ADMIN && kind == NkTokenPiv)
    {
        if (NkGuiRunModalPage(IDD_ADMINKEY, (LPARAM)&key, L"Management key of the PIV card") != IDOK)
        {
            hr = S_FALSE;
            break;
        }
        hr = pfn(kind, key.Key, pvContext);
    }
    SecureZeroMemory(&key, sizeof(key));
    return hr;
}

_Must_inspect_result_
static HRESULT DoGenerate(_In_ NK_TOKEN_KIND kind, _In_opt_ const BYTE* pbKey, _In_opt_ PVOID pvContext)
{
    UNREFERENCED_PARAMETER(pvContext);
    return NkTokenGenerate(kind, pbKey);
}

_Must_inspect_result_
static HRESULT DoEnd(_In_ NK_TOKEN_KIND kind, _In_opt_ const BYTE* pbKey, _In_opt_ PVOID pvContext)
{
    UNREFERENCED_PARAMETER(pvContext);
    return NkTokenEnd(kind, pbKey);
}

typedef struct _NK_INSTALL_ARGS {
    PCWSTR szFile;
    NK_CARD_INFO Card;
} NK_INSTALL_ARGS;

// pvContext: the NK_INSTALL_ARGS of OnInstallKey
_Must_inspect_result_
static HRESULT DoInstall(_In_ NK_TOKEN_KIND kind, _In_opt_ const BYTE* pbKey, _In_opt_ PVOID pvContext)
{
    NK_INSTALL_ARGS* pArgs = (NK_INSTALL_ARGS*)pvContext;
    HRESULT hr = E_INVALIDARG;
    if (pArgs == NULL)
    {
        NK_TRACE_HR(hr, L"DoInstall without the certificate to install");
    }
    else
    {
        hr = NkTokenInstall(kind, pArgs->szFile, g_ws.szCert, pbKey, &pArgs->Card);
    }
    return hr;
}

// --- actions ------------------------------------------------------------------------------

// on the USB key, which goes to the vault; else in the default folder
_Must_inspect_result_
static HRESULT DefaultRequestPath(_Out_writes_z_(cch) PWSTR sz, _In_ DWORD cch)
{
    SYSTEMTIME st;
    WCHAR szDir[MAX_PATH];
    WCHAR szFile[64];
    HRESULT hr = S_OK;

    GetLocalTime(&st);
    if (g_ws.usbLetter != L'\0')
    {
        hr = StringCchPrintfW(szDir, ARRAYSIZE(szDir), L"%c:\\", g_ws.usbLetter);
    }
    else
    {
        NkUiDefaultFolder(szDir, ARRAYSIZE(szDir));
    }
    if (SUCCEEDED(hr))
    {
        hr = StringCchPrintfW(szFile, ARRAYSIZE(szFile), L"NeversKey-request-%04u%02u%02u-%02u%02u.nkreq", st.wYear, st.wMonth, st.wDay,
            st.wHour, st.wMinute);
    }
    if (SUCCEEDED(hr) && FAILED(NkPathCombine(sz, cch, szDir, szFile)))
    {
        // a name alone: the picker opens in the default folder
        hr = StringCchCopyW(sz, cch, szFile);
    }
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"path of the request");
        sz[0] = L'\0';
    }
    return hr;
}

static PCWSTR NextAfterInstall(VOID)
{
    return (g_ws.cRows == 0) ? L"Next: add the machine to recover." : L"Next: connect to a machine.";
}

static VOID OnRequest(_In_ NK_TOKEN_KIND kind)
{
    WCHAR szPath[MAX_PATH];
    WCHAR szText[MAX_PATH + 200];
    NK_REQUEST_RESULT result = { 0 };
    HRESULT hr = DefaultRequestPath(szPath, ARRAYSIZE(szPath));

    if (FAILED(hr))
    {
        SetStatusError(L"The request was not written", hr);
        goto Cleanup;
    }
    if (!NkUiPickFile(g_hSheet, TRUE, L"Request (*.nkreq)", L"*.nkreq", L"nkreq", szPath, ARRAYSIZE(szPath)))
    {
        goto Cleanup;
    }
    if (kind == NkTokenUsb)
    {
        hr = NkRunRequest(szPath, &result);
    }
    else
    {
        hr = NkTokenRequest(kind, szPath, &result);
    }
    if (FAILED(hr))
    {
        SetStatusError(L"The request was not written", hr);
        goto Cleanup;
    }
    // the home page shows the code to read out and the file, until the response is installed
    if (kind == NkTokenUsb)
    {
        hr = RememberString(L"PendingCode", result.szCode);
    }
    if (SUCCEEDED(hr))
    {
        hr = RememberString(L"PendingRequest", szPath);
    }
    if (FAILED(hr))
    {
        (VOID)StringCchPrintfW(szText, ARRAYSIZE(szText), L"Request written to %s, code %s, but this PC could not remember it: note the code "
            L"now, then transfer the request to the vault custodian.", szPath, result.szCode);
        SetStatus(szText, TRUE);
        goto Cleanup;
    }
    (VOID)StringCchPrintfW(szText, ARRAYSIZE(szText), L"Request written to %s. Transfer it to the vault custodian and read them the code by "
        L"phone; then install the response the custodian sends back.", szPath);
    SetStatus(szText, FALSE);

Cleanup:
    NkFree(result.pszText);
}

// the response the vault writes next to the request it answers: same name, .nkcard
_Success_(return != FALSE)
static BOOL ResponseOfPending(_Out_writes_z_(cch) PWSTR sz, _In_ DWORD cch)
{
    WCHAR szResponse[MAX_PATH];
    PWSTR pszName = NULL;
    PWSTR pszDot = NULL;
    BOOL fFound = FALSE;

    if (g_ws.szPendingRequest[0] == L'\0' || FAILED(StringCchCopyW(szResponse, ARRAYSIZE(szResponse), g_ws.szPendingRequest)))
    {
        goto Cleanup;
    }
    pszName = wcsrchr(szResponse, L'\\');
    pszDot = wcsrchr((pszName != NULL) ? pszName : szResponse, L'.');
    if (pszDot == NULL || FAILED(StringCchCopyW(pszDot, ARRAYSIZE(szResponse) - (size_t)(pszDot - szResponse), L".nkcard")))
    {
        NK_TRACE(NkTraceWarning, L"no response name for the request %s", g_ws.szPendingRequest);
        goto Cleanup;
    }
    if (!NkFileExists(szResponse))
    {
        goto Cleanup;
    }
    fFound = SUCCEEDED(StringCchCopyW(sz, cch, szResponse));

Cleanup:
    return fFound;
}

// MB_YESNO: the card on the USB key is lost once replaced
static BOOL ConfirmReplaceCard(_In_z_ PCWSTR szDrive)
{
    WCHAR szText[160];
    (VOID)StringCchPrintfW(szText, ARRAYSIZE(szText), L"The USB key %s already holds a card.\n\nReplace it? The card on it is lost.", szDrive);
    return MessageBoxW(g_hSheet, szText, NK_APP_NAME, MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2) == IDYES;
}

// refused before anything was written: the request is kept, another file can be picked
static VOID ShowResponseRefused(_In_ HRESULT hr)
{
    WCHAR szText[400];
    PCWSTR szCode = (g_ws.szPendingCode[0] != L'\0') ? g_ws.szPendingCode : L"(no code)";
    NK_TRACE_HR(hr, L"response refused, request %s", szCode);
    if (hr == NK_E_BAD_RESPONSE)
    {
        (VOID)StringCchPrintfW(szText, ARRAYSIZE(szText), L"This response was not made for the request %s of this PC, or it was altered on "
            L"its way. The request is kept: pick the response the vault made for it (the vault names the request code when it answers).",
            szCode);
    }
    else
    {
        (VOID)StringCchPrintfW(szText, ARRAYSIZE(szText), L"This response answers a request made on another PC or account, or one cancelled "
            L"since. The request %s of this PC is kept: pick the response the vault made for it.", szCode);
    }
    NkUiError(g_hSheet, L"Response verification failed", szText);
}

static VOID OnInstallUsb(VOID)
{
    WCHAR szPath[MAX_PATH] = L"";
    WCHAR szUntil[32];
    WCHAR szText[400];
    WCHAR szDrive[3] = { g_ws.usbLetter, L':', L'\0' };
    NK_INSTALL_RESULT result = { 0 };
    HCURSOR hOld = NULL;
    HRESULT hr = S_OK;

    // the vault names its response after the request: that one first, else the newest
    if (!ResponseOfPending(szPath, ARRAYSIZE(szPath)) && !NkGuiFindNewestFile(L"*.nkcard", szPath, ARRAYSIZE(szPath)))
    {
        szPath[0] = L'\0';
    }
    if (!NkUiPickFile(g_hSheet, FALSE, L"Response of the vault (*.nkcard)", L"*.nkcard", NULL, szPath, ARRAYSIZE(szPath)))
    {
        goto Cleanup;
    }
    hOld = SetCursor(LoadCursorW(NULL, IDC_WAIT));
    hr = NkRunInstall(szPath, g_ws.szCert, szDrive, FALSE, &result);
    (VOID)SetCursor(hOld);
    if (hr == HRESULT_FROM_WIN32(ERROR_FILE_EXISTS))
    {
        if (!ConfirmReplaceCard(szDrive))
        {
            SetStatus(L"Nothing was written.", FALSE);
            goto Cleanup;
        }
        hr = NkRunInstall(szPath, g_ws.szCert, szDrive, TRUE, &result);
    }
    if (hr == NK_E_BAD_RESPONSE || hr == NK_E_NO_REQUEST)
    {
        ShowResponseRefused(hr);
        goto Cleanup;
    }
    if (FAILED(hr))
    {
        SetStatusError(L"The NeversKey was not installed", hr);
        goto Cleanup;
    }
    // the request is used up
    ForgetString(L"PendingCode");
    NkFileTimeDisplay(&result.Card.NotAfter, NK_TIME_LOCAL | NK_TIME_MINUTES, szUntil, ARRAYSIZE(szUntil));
    // what to do with it at once
    (VOID)StringCchPrintfW(szText, ARRAYSIZE(szText), L"NeversKey of %s installed on %s, valid until %s.%s %s", result.Card.szAccount,
        result.szDevice, szUntil, result.fReaderLoaded ? L"" : L" Plug the USB key into the EIDVirtual reader.", NextAfterInstall());
    SetStatus(szText, FALSE);

Cleanup:
    return;
}

static VOID OnInstallKey(_In_ NK_TOKEN_KIND kind)
{
    WCHAR szPath[MAX_PATH] = L"";
    WCHAR szUntil[32];
    WCHAR szText[400];
    NK_INSTALL_ARGS args = { szPath };
    HRESULT hr = S_OK;

    if (!NkGuiFindNewestFile(L"*-certificate.cer", szPath, ARRAYSIZE(szPath)))
    {
        szPath[0] = L'\0';
    }
    if (!NkUiPickFile(g_hSheet, FALSE, L"Certificate from the vault (*.cer)", L"*.cer;*.crt", NULL, szPath, ARRAYSIZE(szPath)))
    {
        goto Cleanup;
    }
    hr = WithAdminKey(kind, DoInstall, &args);
    if (hr == S_FALSE)
    {
        SetStatus(L"Nothing was installed.", FALSE);
        goto Cleanup;
    }
    if (FAILED(hr))
    {
        SetStatusError(L"The certificate was not installed", hr);
        goto Cleanup;
    }
    NkFileTimeDisplay(&args.Card.NotAfter, NK_TIME_LOCAL | NK_TIME_MINUTES, szUntil, ARRAYSIZE(szUntil));
    (VOID)StringCchPrintfW(szText, ARRAYSIZE(szText), L"NeversKey of %s, valid until %s, bound to the key of the %s. %s", args.Card.szAccount,
        szUntil, (kind == NkTokenTpm) ? L"TPM" : L"PIV card", NextAfterInstall());
    SetStatus(szText, FALSE);

Cleanup:
    return;
}

static VOID OnInstall(_In_ NK_TOKEN_KIND kind)
{
    if (!HasCert())
    {
        SetStatus(L"Load the certificate of the vault first: the NeversKey is checked against it.", TRUE);
    }
    else if (kind == NkTokenUsb)
    {
        OnInstallUsb();
    }
    else
    {
        OnInstallKey(kind);
    }
}

static VOID OnGenerate(_In_ NK_TOKEN_KIND kind)
{
    HCURSOR hOld = SetCursor(LoadCursorW(NULL, IDC_WAIT));
    HRESULT hr = WithAdminKey(kind, DoGenerate, NULL);
    (VOID)SetCursor(hOld);
    if (hr == S_FALSE)
    {
        SetStatus(L"No key was generated.", FALSE);
    }
    else if (FAILED(hr))
    {
        SetStatusError(L"The key was not generated", hr);
    }
    else
    {
        SetStatus((kind == NkTokenTpm) ? L"Key generated in the TPM: not exportable, usable without PIN." :
            L"Key generated in slot 9E of the PIV card: no PIN, no touch.", FALSE);
    }
}

static VOID OnCancel(_In_ NK_TOKEN_KIND kind)
{
    HRESULT hr = S_OK;
    DWORD cCancelled = 0;

    if (kind == NkTokenUsb)
    {
        cCancelled = NkPendingCardRequests(TRUE);
        NK_TRACE(NkTraceInfo, L"%lu card request(s) cancelled", cCancelled);
        ForgetString(L"PendingCode");
        SetStatus(L"Request cancelled: its waiting key is erased, a response to it can no longer be installed.", FALSE);
    }
    else if (NkUiConfirm(g_hSheet, L"Erase the key and start over?", (kind == NkTokenTpm) ?
        L"The key of the TPM is deleted, with the request made for it: a certificate the vault issues for that request can no longer be "
        L"installed. Generate a new key, then request again." :
        L"The key of slot 9E of the PIV card is replaced, with the request made for it: a certificate the vault issues for that request "
        L"can no longer be installed. Generate a new key, then request again.", L"Erase the key"))
    {
        // S_FALSE: no management key given, nothing changed
        hr = WithAdminKey(kind, DoEnd, NULL);
        if (FAILED(hr))
        {
            SetStatusError(L"The key was not erased", hr);
        }
        else if (hr == S_OK)
        {
            SetStatus(L"Key erased, and the request with it. Next: generate a new key.", FALSE);
        }
    }
}

// the certificate of the vault comes from the offline machine: the vault never runs here
static VOID ShowWhereCertificate(_In_ HWND hOwner)
{
    NkUiInfo(hOwner, NK_APP_NAME, L"The certificate of the vault",
        L"It comes from NeversKey Vault, on the offline vault machine: open the vault there, choose Export the certificate, and bring "
        L"the .cer file here, on a USB key for instance. Then choose Load a certificate\x2026 at the top of this window.\n\n"
        L"It is public and holds no secret: this PC checks every NeversKey against it. Never run NeversKey Vault on a connected PC.",
        NULL);
}

static VOID OnChangeCertificate(VOID)
{
    WCHAR szPath[MAX_PATH];
    WCHAR szPrevious[MAX_PATH];
    WCHAR szPreviousSha1[41] = L"";
    WCHAR szName[NK_MAX_NAME + 1];
    WCHAR szText[200];
    NK_TRUST_ASK ask;
    HRESULT hr = StringCchCopyW(szPath, ARRAYSIZE(szPath), g_ws.szCert);

    if (SUCCEEDED(hr))
    {
        hr = StringCchCopyW(szPrevious, ARRAYSIZE(szPrevious), g_ws.szCert);
    }
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"StringCchCopyW(%s)", g_ws.szCert);
        SetStatusError(L"The certificate of the vault was not changed", hr);
        goto Cleanup;
    }
    if (HasCert())
    {
        NkRootThumbprint(&g_ws.root, szPreviousSha1, ARRAYSIZE(szPreviousSha1));
    }
    if (!NkUiPickFile(g_hSheet, FALSE, L"Certificate of the vault (*.cer)", L"*.cer;*.crt;*.pem", NULL, szPath, ARRAYSIZE(szPath)))
    {
        goto Cleanup;
    }
    hr = LoadCertificate(szPath);
    if (hr != S_OK)
    {
        RestoreCertificate(szPrevious);
        SetStatus(L"This file is not the certificate of a vault: nothing changed.", TRUE);
        goto Cleanup;
    }
    // trusted only once someone compared it with the backup page of the vault
    NkTrustAskInit(&ask, NkTrustRoot, NULL, g_ws.root.pCert);
    if (_wcsicmp(ask.szSha1, szPreviousSha1) != 0 && !NkUiAskTrust(g_hSheet, &ask))
    {
        RestoreCertificate(szPrevious);
        SetStatus(L"The certificate was not trusted: nothing changed.", FALSE);
        goto Cleanup;
    }
    NkRootName(&g_ws.root, szName, ARRAYSIZE(szName));
    hr = RememberString(L"Certificate", g_ws.szCert);
    if (FAILED(hr))
    {
        (VOID)StringCchPrintfW(szText, ARRAYSIZE(szText), L"Certificate of the vault %s loaded, but this PC could not remember it: load it "
            L"again at the next start.", szName);
        SetStatus(szText, TRUE);
        goto Cleanup;
    }
    (VOID)StringCchPrintfW(szText, ARRAYSIZE(szText), L"Certificate of the vault %s loaded.", szName);
    SetStatus(szText, FALSE);

Cleanup:
    return;
}

// --- the run page: what an action did, step by step ---------------------------------

// connect --machine-only, elevated: the root was validated when it was loaded here
_Must_inspect_result_
static HRESULT MachineOnlyArgs(_Out_writes_z_(cch) PWSTR sz, _In_ DWORD cch)
{
    WCHAR szSha1[41];
    HRESULT hr = S_OK;
    NkRootThumbprint(&g_ws.root, szSha1, ARRAYSIZE(szSha1));
    hr = StringCchPrintfW(sz, cch, L"connect --machine-only --cert \"%s\" --root-thumbprint %s --ask-window", g_ws.szCert, szSha1);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"StringCchPrintfW(connect --machine-only --cert %s)", g_ws.szCert);
    }
    return hr;
}

// in this process: the root validated when it was loaded, a new acceptor in a window
static VOID WindowTrust(_Out_ NK_TRUST* pTrust, _Out_writes_z_(41) PWSTR szRootSha1)
{
    ZeroMemory(pTrust, sizeof(*pTrust));
    NkRootThumbprint(&g_ws.root, szRootSha1, 41);
    szRootSha1[40] = L'\0';
    pTrust->szRootThumbprint = szRootSha1;
    pTrust->pfnAsk = NkUiAskTrust;
    pTrust->pvAsk = g_hSheet;
}

// the changes of this PC, elevated, straight from the home page: no window, a
// declined elevation changes nothing and says so on the status line
static VOID OnFixTrust(VOID)
{
    WCHAR szArgs[2 * MAX_PATH];
    WCHAR szLast[300] = L"";
    WCHAR szText[400];
    HRESULT hr = MachineOnlyArgs(szArgs, ARRAYSIZE(szArgs));

    if (FAILED(hr))
    {
        SetStatusError(L"This PC does not trust the vault yet", hr);
        goto Cleanup;
    }
    hr = RunElevatedEx(NULL, szArgs, szLast, ARRAYSIZE(szLast));
    if (hr == S_FALSE)
    {
        SetStatus(L"Elevation declined: nothing was changed.", FALSE);
    }
    else if (FAILED(hr))
    {
        (VOID)StringCchPrintfW(szText, ARRAYSIZE(szText), L"This PC does not trust the vault yet: %s", (szLast[0] != L'\0') ? szLast :
            L"the elevated part failed.");
        SetStatus(szText, TRUE);
    }
    else
    {
        SetStatus(L"This PC trusts the vault. A restart may be needed before the first crisis logon.", FALSE);
    }

Cleanup:
    return;
}

// The other ways in to the machine, as Connect prepares them: PowerShell
// (TrustedHosts of WinRM first, elevated, with the changes of this PC if any),
// Files (the Explorer on C$) and Manage (Computer Management). 0: Remote Desktop.
static DWORD g_dwRunWay = 0;

static PCWSTR WayName(_In_ DWORD dwWay)
{
    PCWSTR szWay = L"Remote Desktop";
    if (dwWay == NK_CONNECT_POWERSHELL)
    {
        szWay = L"PowerShell";
    }
    else if (dwWay == NK_CONNECT_FILES)
    {
        szWay = L"The Explorer";
    }
    else if (dwWay == NK_CONNECT_MANAGE)
    {
        szWay = L"Computer Management";
    }
    return szWay;
}

// the changes of this PC, elevated, before a way in; fPowerShell: the machine also
// goes to TrustedHosts of WinRM. S_OK: done; else the status of the page says why
_Must_inspect_result_
static HRESULT RunMachineChanges(_In_ HWND hDlg, _In_ BOOL fPowerShell)
{
    WCHAR szArgs[3 * MAX_PATH];
    HRESULT hr = MachineOnlyArgs(szArgs, ARRAYSIZE(szArgs));

    if (SUCCEEDED(hr) && fPowerShell)
    {
        hr = StringCchCatW(szArgs, ARRAYSIZE(szArgs), L" --powershell --target ");
        if (SUCCEEDED(hr))
        {
            hr = StringCchCatW(szArgs, ARRAYSIZE(szArgs), g_szRunHost);
        }
        if (FAILED(hr))
        {
            NK_TRACE_HR(hr, L"StringCchCatW(--powershell --target %s)", g_szRunHost);
        }
    }
    if (FAILED(hr))
    {
        NkGuiShowError(hDlg, L"The changes of this PC were not made", hr);
        goto Cleanup;
    }
    hr = RunElevated(GetDlgItem(hDlg, IDC_LOG), szArgs);
    if (hr == S_FALSE)
    {
        NkUiSetStatus(hDlg, fPowerShell ? L"Elevation declined: PowerShell remoting needs the machine in TrustedHosts of WinRM." :
            L"Elevation declined: this PC does not trust the vault yet.", FALSE);
    }
    else if (FAILED(hr))
    {
        NkUiSetStatus(hDlg, L"The changes of this PC failed: the failed step says why.", TRUE);
    }

Cleanup:
    return hr;
}

// the way in, in this process, the steps in the log of the page
_Must_inspect_result_
static HRESULT ConnectWay(_In_ HWND hDlg, _In_ DWORD dwWay)
{
    NK_TRUST trust;
    WCHAR szRootSha1[41];
    HCURSOR hOld = SetCursor(LoadCursorW(NULL, IDC_WAIT));
    WindowTrust(&trust, szRootSha1);
    HRESULT hr = NkRunConnect(g_ws.szCert, g_szRunHost, NK_CONNECT_LAUNCH | dwWay, &trust, NkGuiLogStep, GetDlgItem(hDlg, IDC_LOG));
    (VOID)SetCursor(hOld);
    return hr;
}

// a failed step of the log says why; else the error itself
static VOID ShowWayFailure(_In_ HWND hDlg, _In_z_ PCWSTR szFailure, _In_ HRESULT hr)
{
    WCHAR szText[128];
    if (NkGuiLogHasFailure(hDlg))
    {
        NK_TRACE_HR(hr, L"%s, %s", szFailure, g_szRunHost);
        (VOID)StringCchPrintfW(szText, ARRAYSIZE(szText), L"%s: the failed step says why.", szFailure);
        NkUiSetStatus(hDlg, szText, TRUE);
    }
    else
    {
        NkGuiShowError(hDlg, szFailure, hr);
    }
}

static VOID RunConnect(_In_ HWND hDlg)
{
    WCHAR szText[400];
    HRESULT hr = S_OK;

    // the changes of this PC first, elevated
    if (g_ws.cChanges > 0)
    {
        hr = RunMachineChanges(hDlg, FALSE);
        if (hr != S_OK)
        {
            goto Cleanup;
        }
    }
    hr = ConnectWay(hDlg, 0);
    if (FAILED(hr))
    {
        ShowWayFailure(hDlg, L"Not connected", hr);
        goto Cleanup;
    }
    // started, not yet logged on: the logon shows in the window of Remote Desktop
    (VOID)StringCchPrintfW(szText, ARRAYSIZE(szText), L"Remote Desktop started for %s in Restricted Admin mode, with the NeversKey: its "
        L"window shows the logon. End the crisis once it is over.", g_szRunHost);
    SetStatus(szText, FALSE);
    (VOID)NkGuiReportDone(hDlg, L"Remote Desktop started", szText, NULL);

Cleanup:
    return;
}

static VOID RunOtherWay(_In_ HWND hDlg)
{
    WCHAR szText[256];
    WCHAR szMain[64];
    BOOL fPowerShell = (g_dwRunWay == NK_CONNECT_POWERSHELL);
    PCWSTR szWhat = WayName(g_dwRunWay);
    HRESULT hr = S_OK;

    if (g_ws.cChanges > 0 || (fPowerShell && !NkConnectTrustsHost(g_szRunHost)))
    {
        hr = RunMachineChanges(hDlg, fPowerShell);
        if (hr != S_OK)
        {
            goto Cleanup;
        }
    }
    hr = ConnectWay(hDlg, g_dwRunWay);
    if (FAILED(hr))
    {
        (VOID)StringCchPrintfW(szMain, ARRAYSIZE(szMain), L"%s not started", szWhat);
        ShowWayFailure(hDlg, szMain, hr);
        goto Cleanup;
    }
    (VOID)StringCchPrintfW(szText, ARRAYSIZE(szText), L"%s started for %s with the NeversKey. End the crisis once it is over.", szWhat,
        g_szRunHost);
    SetStatus(szText, FALSE);
    (VOID)StringCchPrintfW(szMain, ARRAYSIZE(szMain), L"%s started", szWhat);
    (VOID)NkGuiReportDone(hDlg, szMain, szText, NULL);

Cleanup:
    return;
}

// the NeversKey of this PC deleted, its step in the log
_Must_inspect_result_
static HRESULT EndToken(_In_ HWND hLog, _In_ NK_TOKEN_KIND kind)
{
    HRESULT hr = S_OK;
    if (kind == NkTokenUsb && g_ws.fUsbCard)
    {
        hr = NkUsbCardDelete(g_ws.usbLetter);
        NkGuiAddLog(hLog, SUCCEEDED(hr) ? L"OK" : L"Failed", L"The card of the USB key is deleted.", NULL);
    }
    else if (kind == NkTokenTpm || kind == NkTokenPiv)
    {
        hr = WithAdminKey(kind, DoEnd, NULL);
        if (hr == S_FALSE)
        {
            // no management key given: the key is still on the card
            hr = HRESULT_FROM_WIN32(ERROR_CANCELLED);
        }
        NkGuiAddLog(hLog, SUCCEEDED(hr) ? L"OK" : L"Failed", (kind == NkTokenTpm) ? L"The key of the TPM and its certificate are deleted." :
            L"Slot 9E of the PIV card: certificate emptied, key replaced.", NULL);
    }
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"end of crisis, NeversKey of this PC (token %d)", (int)kind);
    }
    return hr;
}

static VOID RunEnd(_In_ HWND hDlg)
{
    HWND hLog = GetDlgItem(hDlg, IDC_LOG);
    BOOL fElevate = FALSE;
    BOOL fDeclined = FALSE;
    HRESULT hrCleanup = S_OK;
    HRESULT hr = EndToken(hLog, CurrentToken());

    // then every change of connect, the machine part elevated
    fElevate = !NkIsElevated() && NkConnectHasMachineState();
    hrCleanup = NkRunConnectCleanup(fElevate, NkGuiLogStep, hLog);
    if (SUCCEEDED(hrCleanup) && fElevate)
    {
        hrCleanup = RunElevated(hLog, L"connect --cleanup");
        fDeclined = (hrCleanup == S_FALSE);
    }
    if (FAILED(hr) || FAILED(hrCleanup))
    {
        NkUiSetStatus(hDlg, L"End of crisis incomplete: the failed step says why.", TRUE);
        goto Cleanup;
    }
    if (fDeclined)
    {
        NkUiSetStatus(hDlg, L"Elevation declined: the changes of this PC are kept. End the crisis again to undo them.", FALSE);
        goto Cleanup;
    }
    // only once each step succeeded (a failed one keeps the log open, above);
    // what was done here, on this PC: not the end of the incident
    SetStatus(L"Emergency access removed from this PC: its NeversKey is deleted and the changes made for the crisis connections are undone.",
        FALSE);
    (VOID)NkGuiReportDone(hDlg, L"Emergency access removed from this PC", L"Removed or undone:\n\x2022 the NeversKey of this PC\n\x2022 every change "
        L"NeversKey made here for the crisis connections\n\nKept:\n\x2022 the list of machines added\n\x2022 the certificate of the vault "
        L"loaded in this window\n\nImportant: Remote Desktop windows still open stay open. Close them yourself.", NULL);

Cleanup:
    return;
}

static VOID StartRun(_In_ PFN_NK_RUN pfn, _In_z_ PCWSTR szTitle)
{
    g_pfnRun = pfn;
    // the run page ends with a status, not with a result
    (VOID)NkGuiWizard(IDD_RUNLOG, 0, szTitle);
}

#define WM_NK_RUN (WM_APP + 20)

static INT_PTR CALLBACK RunLogProc(_In_ HWND hDlg, _In_ UINT message, _In_ WPARAM wParam, _In_ LPARAM lParam)
{
    INT_PTR result = FALSE;
    PFN_NK_RUN pfn = NULL;
    if (!NkGuiPageDialogProc(hDlg, message, wParam, lParam, &result))
    {
        switch (message)
        {
        case WM_NOTIFY:
            if (((LPNMHDR)lParam)->code == PSN_SETACTIVE && g_pfnRun != NULL)
            {
                NkGuiClearLog(hDlg);
                NkUiSetStatus(hDlg, L"", FALSE);
                // once the page is shown
                (VOID)PostMessageW(hDlg, WM_NK_RUN, 0, 0);
            }
            result = FALSE;
            break;
        case WM_NK_RUN:
            pfn = g_pfnRun;
            g_pfnRun = NULL;
            if (pfn != NULL)
            {
                pfn(hDlg);
            }
            result = TRUE;
            break;
        default:
            result = FALSE;
            break;
        }
    }
    return result;
}

// --- home page -------------------------------------------------------------------------

static VOID OnSaveScript(_In_ HWND hOwner);

static BOOL NeedsCertificate(_In_ int id)
{
    return id == IDC_W_SCRIPT || id == IDC_W_REG || id == IDC_W_FIX || id == IDC_W_ADD || id == IDC_W_CONNECT || id == IDC_W_PS ||
        id == IDC_W_FILES || id == IDC_W_MANAGE;
}

static VOID OpenEidvPage(_In_ HWND hDlg)
{
    INT_PTR iResult = (INT_PTR)ShellExecuteW(hDlg, L"open", NK_EIDVIRTUAL_URL, NULL, NULL, SW_SHOWNORMAL);
    // above 32: opened
    if (iResult <= 32)
    {
        NK_TRACE(NkTraceError, L"ShellExecuteW(%s) failed: %Id", NK_EIDVIRTUAL_URL, iResult);
        SetStatus(L"The browser did not open: install EIDVirtual from " NK_EIDVIRTUAL_URL L", then plug the USB key in again.", TRUE);
    }
    else
    {
        SetStatus(L"Install EIDVirtual (its installer asks for elevation), then plug the USB key in again.", FALSE);
    }
}

// the machine selected in the list: Remote Desktop, PowerShell, its files, Computer
// Management. FALSE: no machine selected, nothing started
static BOOL OnMachineAction(_In_ HWND hDlg, _In_ int id)
{
    static const struct {
        int id;
        DWORD dwWay;
        PCWSTR szTitle;
    } s_ways[] = {
        { IDC_W_CONNECT, 0, L"Connect to %s" },
        { IDC_W_PS, NK_CONNECT_POWERSHELL, L"PowerShell on %s" },
        { IDC_W_FILES, NK_CONNECT_FILES, L"Files of %s" },
        { IDC_W_MANAGE, NK_CONNECT_MANAGE, L"Manage %s" },
    };
    WCHAR szTitle[NK_MAX_HOST + 32];
    int iRow = NkGuiHomeSelectedRow(hDlg);
    BOOL fStarted = FALSE;

    if (iRow < 0 || iRow >= (int)g_ws.cRows)
    {
        goto Cleanup;
    }
    if (FAILED(StringCchCopyW(g_szRunHost, ARRAYSIZE(g_szRunHost), g_ws.rgRows[iRow].szHost)))
    {
        NK_TRACE(NkTraceError, L"machine name too long: %s", g_ws.rgRows[iRow].szHost);
        goto Cleanup;
    }
    for (DWORD w = 0; w < ARRAYSIZE(s_ways) && !fStarted; w++)
    {
        if (s_ways[w].id == id)
        {
            (VOID)StringCchPrintfW(szTitle, ARRAYSIZE(szTitle), s_ways[w].szTitle, g_szRunHost);
            g_dwRunWay = s_ways[w].dwWay;
            StartRun((id == IDC_W_CONNECT) ? RunConnect : RunOtherWay, szTitle);
            fStarted = TRUE;
        }
    }

Cleanup:
    return fStarted;
}

static BOOL ConfirmEndCrisis(_In_ HWND hDlg)
{
    return NkUiConfirm(hDlg, L"Remove emergency access from this PC?", L"Will be removed or undone:\n\x2022 the NeversKey of this PC\n"
        L"\x2022 certificate credentials and pinned machine certificates\n\x2022 the trust in the vault added for the crisis\n"
        L"\x2022 the logon settings changed for the crisis\n\nWill be kept:\n\x2022 the list of machines added\n\x2022 the certificate "
        L"of the vault loaded in this window\n\nImportant: Remote Desktop windows still open are not closed. Undoing the machine "
        L"changes asks for administrator rights; each change is listed as it is undone.", L"End the crisis");
}

// an expired NeversKey: a new request for a USB key; for the TPM or a PIV card,
// a new key in place of the old one
static VOID OnAgain(_In_ NK_TOKEN_KIND kind)
{
    HRESULT hr = S_OK;
    if (kind == NkTokenUsb)
    {
        OnRequest(kind);
    }
    else
    {
        // S_FALSE: no management key given, nothing changed
        hr = WithAdminKey(kind, DoEnd, NULL);
        if (FAILED(hr))
        {
            SetStatusError(L"The key was not erased", hr);
        }
        else if (hr == S_OK)
        {
            OnGenerate(kind);
        }
    }
}

// FALSE: nothing was done, the window stays as it is
static BOOL RunHomeCommand(_In_ HWND hDlg, _In_ int id)
{
    NK_TOKEN_KIND kind = CurrentToken();
    BOOL fDone = TRUE;

    switch (id)
    {
    case IDC_W_TOPLINK:
        OnChangeCertificate();
        break;
    case IDC_W_FIX:
        OnFixTrust();
        break;
    case IDC_W_SEG_TPM:
        g_ws.pick = NkTokenTpm;
        break;
    case IDC_W_SEG_PIV:
        g_ws.pick = NkTokenPiv;
        break;
    case IDC_W_SEG_USB:
        g_ws.pick = NkTokenUsb;
        break;
    case IDC_W_EIDV:
        OpenEidvPage(hDlg);
        break;
    case IDC_W_REQUEST:
        OnRequest(kind);
        break;
    case IDC_W_INSTALL:
        OnInstall(kind);
        break;
    case IDC_W_CANCEL:
        OnCancel(kind);
        break;
    case IDC_W_GENERATE:
        OnGenerate(kind);
        break;
    case IDC_W_AGAIN:
        OnAgain(kind);
        break;
    case IDC_W_ADD:
        (VOID)NkGuiWizard(IDD_ADDMACHINE, 0, NULL);
        break;
    case IDC_W_END:
        fDone = ConfirmEndCrisis(hDlg);
        if (fDone)
        {
            StartRun(RunEnd, L"End of crisis");
        }
        break;
    case IDC_W_VAULT:
        ShowWhereCertificate(hDlg);
        break;
    case IDC_W_SCRIPT:
        OnSaveScript(hDlg);
        break;
    case IDC_W_CHECK:
        (VOID)NkGuiWizard(IDD_CHECKLOCAL, 0, NULL);
        break;
    case IDC_W_REG:
        (VOID)NkGuiWizard(IDD_DEPLOY, 0, NULL);
        break;
    case IDC_W_CONNECT:
    case IDC_W_PS:
    case IDC_W_FILES:
    case IDC_W_MANAGE:
        fDone = OnMachineAction(hDlg, id);
        break;
    default:
        fDone = FALSE;
        break;
    }
    return fDone;
}

static VOID OnHomeCommand(_In_ HWND hDlg, _In_ int id)
{
    if (NeedsCertificate(id) && !HasCert())
    {
        SetStatus(L"Load the certificate of the vault first.", TRUE);
        Render(hDlg);
    }
    else if (RunHomeCommand(hDlg, id))
    {
        Probe();
        Render(hDlg);
    }
}

// the icon of each action of the main window
static const NK_HOME_GLYPH s_glyphs[] = {
    { IDC_W_EIDV, NK_GLYPH_PACKAGE },
    { IDC_W_VAULT, NK_GLYPH_HELP },
    { IDC_W_REQUEST, NK_GLYPH_SEND },
    { IDC_W_GENERATE, NK_GLYPH_KEY },
    { IDC_W_INSTALL, NK_GLYPH_DOWNLOAD },
    { IDC_W_CANCEL, NK_GLYPH_CANCEL },
    { IDC_W_ADD, NK_GLYPH_ADD },
    { IDC_W_END, NK_GLYPH_UNDO },
    { IDC_W_AGAIN, NK_GLYPH_SEND },
    { IDC_W_CHECK, NK_GLYPH_PC },
    { IDC_W_SCRIPT, NK_GLYPH_CODE },
};

static INT_PTR CALLBACK HomeProc(_In_ HWND hDlg, _In_ UINT message, _In_ WPARAM wParam, _In_ LPARAM lParam)
{
    INT_PTR result = FALSE;
    HCURSOR hOld = NULL;

    if (!NkGuiHomeDialogProc(hDlg, message, wParam, lParam, &result) && !NkUiDialogProc(hDlg, message, wParam, lParam, &result))
    {
        switch (message)
        {
        case WM_INITDIALOG:
            NkGuiHomeSetGlyphs(hDlg, s_glyphs, ARRAYSIZE(s_glyphs));
            // once the window is shown: probing the tokens takes a moment
            (VOID)PostMessageW(hDlg, WM_NK_UPDATE + 1, 0, 0);
            result = TRUE;
            break;
        case WM_NK_UPDATE + 1:
            hOld = SetCursor(LoadCursorW(NULL, IDC_WAIT));
            Probe();
            (VOID)SetCursor(hOld);
            Render(hDlg);
            result = TRUE;
            break;
        case WM_DEVICECHANGE:
            // a USB key or a card inserted or removed: once the device settles
            if ((wParam == DBT_DEVICEARRIVAL || wParam == DBT_DEVICEREMOVECOMPLETE || wParam == DBT_DEVNODES_CHANGED) &&
                SetTimer(hDlg, NK_TIMER_PROBE, 700, NULL) == 0)
            {
                NK_TRACE_HR(NkHrLast(), L"SetTimer(probe after a device change)");
            }
            result = FALSE;
            break;
        case WM_TIMER:
            (VOID)KillTimer(hDlg, NK_TIMER_PROBE);
            if (!NkGuiInWizard())
            {
                Probe();
                Render(hDlg);
            }
            result = TRUE;
            break;
        case WM_COMMAND:
            result = (LOWORD(wParam) >= IDC_HOME_FIRST && HIWORD(wParam) == BN_CLICKED);
            if (result)
            {
                OnHomeCommand(hDlg, LOWORD(wParam));
            }
            break;
        default:
            result = FALSE;
            break;
        }
    }
    return result;
}

// --- add a machine ------------------------------------------------------------------------

static VOID OnConnectAdded(_In_ HWND hDlg);

static VOID OnAddMachine(_In_ HWND hDlg)
{
    WCHAR szTarget[NK_MAX_HOST + 1];
    WCHAR szArgs[3 * MAX_PATH + NK_MAX_HOST];
    WCHAR szText[NK_MAX_HOST + 128];
    WCHAR szSha1[41];
    HRESULT hr = S_OK;

    NkGuiGetItemText(hDlg, IDC_TARGET, szTarget, ARRAYSIZE(szTarget));
    // refused before the elevation prompt: the machine is known by its name only
    if (NkHostIsIpAddress(szTarget))
    {
        NK_TRACE(NkTraceWarning, L"add a machine: %s is an IP address", szTarget);
        NkUiSetStatus(hDlg, L"This is an IP address: type the name of the machine, as Check this PC shows it on that machine.", TRUE);
        goto Cleanup;
    }
    NkRootThumbprint(&g_ws.root, szSha1, ARRAYSIZE(szSha1));
    // the certificate read is shown before it is pinned; Remote Desktop, else WinRM
    hr = StringCchPrintfW(szArgs, ARRAYSIZE(szArgs), L"retrieve-server-cert --cert \"%s\" --target %s --root-thumbprint %s --ask-window",
        g_ws.szCert, szTarget, szSha1);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"StringCchPrintfW(retrieve-server-cert --target %s)", szTarget);
        NkGuiShowError(hDlg, L"The machine was not added", hr);
        goto Cleanup;
    }
    NkGuiClearLog(hDlg);
    hr = RunElevated(GetDlgItem(hDlg, IDC_LOG), szArgs);
    if (hr == S_FALSE)
    {
        NkUiSetStatus(hDlg, L"Elevation declined: the machine was not added.", FALSE);
        goto Cleanup;
    }
    if (FAILED(hr))
    {
        NkUiSetStatus(hDlg, L"The machine was not added: the log says why.", TRUE);
        goto Cleanup;
    }
    (VOID)StringCchPrintfW(szText, ARRAYSIZE(szText), L"%s added: this PC now knows its certificate. Connect now, or later from the main "
        L"window.", szTarget);
    SetStatus(szText, FALSE);
    // the next step at hand: connect to it, in this same window (same size: cannot be cut)
    hr = StringCchCopyW(g_szAdded, ARRAYSIZE(g_szAdded), szTarget);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"StringCchCopyW(%s)", szTarget);
        g_szAdded[0] = L'\0';
    }
    (VOID)StringCchPrintfW(szText, ARRAYSIZE(szText), L"%s added", szTarget);
    if (NkGuiReportDone(hDlg, szText, L"This PC now knows its certificate. Connect now, or later from the main window.",
        (g_szAdded[0] != L'\0') ? L"Connect now" : NULL))
    {
        NkGuiShowWizard();
        OnConnectAdded(hDlg);
    }

Cleanup:
    return;
}

// the machine just added: Next connects to it, in this same window
static VOID OnConnectAdded(_In_ HWND hDlg)
{
    static HPROPSHEETPAGE s_hRun = NULL;
    WCHAR szTitle[NK_MAX_HOST + 16];
    HRESULT hr = StringCchCopyW(g_szRunHost, ARRAYSIZE(g_szRunHost), g_szAdded);

    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"StringCchCopyW(%s)", g_szAdded);
        NkGuiShowError(hDlg, L"Connect from the main window", hr);
        goto Cleanup;
    }
    (VOID)StringCchPrintfW(szTitle, ARRAYSIZE(szTitle), L"Connect to %s", g_szRunHost);
    if (s_hRun != NULL)
    {
        NkGuiRemovePage(s_hRun);
    }
    s_hRun = NkGuiAddPage(IDD_RUNLOG, 0, szTitle);
    if (s_hRun == NULL)
    {
        hr = NK_TRACE_HR(NkHrLast(), L"NkGuiAddPage(IDD_RUNLOG, %s)", szTitle);
        NkGuiShowError(hDlg, L"Connect from the main window", hr);
        goto Cleanup;
    }
    g_pfnRun = RunConnect;
    NkGuiGoToPage(hDlg, IDD_RUNLOG, TRUE);

Cleanup:
    return;
}

static HFONT s_hIpWarnFont = NULL;

// the control's text in the bold of the dialog's font; *phFont is created once and freed by the caller
static VOID SetBoldText(_In_ HWND hDlg, _In_ int id, _Inout_ HFONT* phFont)
{
    HWND hText = GetDlgItem(hDlg, id);
    HFONT hDialogFont = (HFONT)SendMessageW(hDlg, WM_GETFONT, 0, 0);
    LOGFONTW lf = { 0 };

    if (hText == NULL || hDialogFont == NULL)
    {
        NK_TRACE(NkTraceWarning, L"SetBoldText(%d): no control or no dialog font", id);
        goto Cleanup;
    }
    if (*phFont == NULL)
    {
        if (GetObjectW(hDialogFont, sizeof(lf), &lf) != sizeof(lf))
        {
            NK_TRACE(NkTraceWarning, L"GetObjectW(dialog font) failed");
            goto Cleanup;
        }
        lf.lfWeight = FW_BOLD;
        *phFont = CreateFontIndirectW(&lf);
        if (*phFont == NULL)
        {
            NK_TRACE(NkTraceWarning, L"CreateFontIndirectW(%s, bold) failed: 0x%08X", lf.lfFaceName, NkHrLast());
            goto Cleanup;
        }
    }
    (VOID)SendMessageW(hText, WM_SETFONT, (WPARAM)*phFont, FALSE);

Cleanup:
    return;
}

static BOOL ReadyAddMachine(_In_ HWND hDlg)
{
    return NkGuiHasText(hDlg, IDC_TARGET);
}

static INT_PTR CALLBACK AddMachineProc(_In_ HWND hDlg, _In_ UINT message, _In_ WPARAM wParam, _In_ LPARAM lParam)
{
    INT_PTR result = FALSE;
    if (!NkGuiPageDialogProc(hDlg, message, wParam, lParam, &result))
    {
        switch (message)
        {
        case WM_INITDIALOG:
            g_szAdded[0] = L'\0';
            (VOID)SendDlgItemMessageW(hDlg, IDC_TARGET, EM_LIMITTEXT, NK_MAX_HOST, 0);
            (VOID)SendDlgItemMessageW(hDlg, IDC_TARGET, EM_SETCUEBANNER, TRUE, (LPARAM)L"Machine name, for instance SRV-FILE01");
            NkUiSetStockIcon(hDlg, IDC_IPWARN_ICON, SIID_WARNING, 16);
            SetBoldText(hDlg, IDC_IPWARN, &s_hIpWarnFont);
            result = TRUE;
            break;
        case WM_DESTROY:
            if (s_hIpWarnFont != NULL)
            {
                (VOID)DeleteObject(s_hIpWarnFont);
                s_hIpWarnFont = NULL;
            }
            result = FALSE;
            break;
        case WM_NK_UPDATE:
            if (g_szAdded[0] != L'\0')
            {
                PropSheet_SetButtonText(g_hSheet, PSWIZB_NEXT, L"Connect now");
            }
            result = FALSE;
            break;
        case WM_COMMAND:
            if (LOWORD(wParam) == IDC_TARGET && HIWORD(wParam) == EN_CHANGE)
            {
                // another machine: Next adds it
                g_szAdded[0] = L'\0';
                result = FALSE;
            }
            else if (LOWORD(wParam) == IDOK && g_szAdded[0] != L'\0')
            {
                OnConnectAdded(hDlg);
                result = TRUE;
            }
            else if (LOWORD(wParam) == IDOK)
            {
                OnAddMachine(hDlg);
                result = TRUE;
            }
            else
            {
                result = FALSE;
            }
            break;
        default:
            result = FALSE;
            break;
        }
    }
    return result;
}

// --- deployment ------------------------------------------------------------------------

static WCHAR g_szScriptDir[MAX_PATH];   // where the script was saved last: the .reg goes there too

// The deployment script, saved where the person chooses: Save As, then what was
// written, or why not, in a message. It needs no account: the enrolment works
// with any local account the NeversKey names.
static VOID OnSaveScript(_In_ HWND hOwner)
{
    WCHAR szPath[MAX_PATH];
    WCHAR szText[MAX_PATH + 400];
    WCHAR szMessage[300];
    NK_TEXT text = { NULL, 0, 0, S_OK };
    HRESULT hr = S_OK;

    if (g_szScriptDir[0] == L'\0' || FAILED(NkPathCombine(szPath, ARRAYSIZE(szPath), g_szScriptDir, L"NeversKey-Enroll.ps1")))
    {
        NkUiDefaultPath(L"NeversKey-Enroll.ps1", szPath, ARRAYSIZE(szPath));
    }
    if (!NkUiPickFile(hOwner, TRUE, L"PowerShell script (*.ps1)", L"*.ps1", L"ps1", szPath, ARRAYSIZE(szPath)))
    {
        goto Cleanup;
    }
    // Save As asked before replacing a file
    hr = NkGetEnrollScript(&g_ws.root, &text);
    if (SUCCEEDED(hr))
    {
        hr = NkTextWrite(&text, szPath, TRUE, TRUE);
    }
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"deployment script %s", szPath);
        NkFormatError(hr, szMessage, ARRAYSIZE(szMessage));
        NkUiError(hOwner, L"The deployment script was not written", szMessage);
        goto Cleanup;
    }
    // the folder of the script, for the .reg (same size: cannot be cut)
    if (FAILED(StringCchCopyW(g_szScriptDir, ARRAYSIZE(g_szScriptDir), szPath)) || !PathRemoveFileSpecW(g_szScriptDir))
    {
        g_szScriptDir[0] = L'\0';
    }
    (VOID)StringCchPrintfW(szText, ARRAYSIZE(szText), L"%s\n\nRun it once on each machine, as SYSTEM (Intune, GPO startup script, "
        L"ConfigMgr): the machine trusts the vault, accepts PKU2U logons and gets its machine certificate. Nothing keeps running.", szPath);
    NkUiInfo(hOwner, NK_APP_NAME, L"Deployment script written", szText, NULL);

Cleanup:
    NkFree(text.psz);
}

// --- check this PC ----------------------------------------------------------------------
//
// This PC as a target, read natively: one row per element a crisis logon needs,
// each with the change that fixes it (elevated, one prompt each), and every
// certificate of Local Cert Issuer, the vault root or not. The log of the
// findings and the NKAUDIT: line stay behind "Advanced".

#define NK_CHECK_VIEW       (IDC_CHECK_FIRST + 100)
#define NK_CHECK_REMOVE     (IDC_CHECK_FIRST + 500)
#define NK_CHECK_MAX_CERTS  400

static const PCWSTR s_findingLevels[] = { L"Info", L"Warning", L"Blocking", L"Security" };

typedef struct _NK_CHECK_FINDINGS {
    BOOL rgFound[NkCheckCount];
    NK_FINDING_LEVEL rgLevel[NkCheckCount];
    WCHAR rgszText[NkCheckCount][320];
    HWND hLog;
} NK_CHECK_FINDINGS;

static NK_LOCAL_STATE* g_pCheck = NULL;     // the last check: what the buttons act on
static BOOL g_fCheckLog = FALSE;            // the log shown

// the account of the NeversKey of this PC: the one a crisis logon opens
_Success_(return != FALSE)
static BOOL CrisisAccount(_Out_writes_z_(cch) PWSTR sz, _In_ DWORD cch)
{
    const NK_CARD_INFO* pCard = NULL;
    NK_TOKEN_KIND kind = CurrentToken();
    BOOL fFound = FALSE;

    sz[0] = L'\0';
    if (kind != NkTokenNone)
    {
        (VOID)StateOf(kind, &pCard);
    }
    if (pCard != NULL && pCard->szAccount[0] != L'\0')
    {
        fFound = SUCCEEDED(StringCchCopyW(sz, cch, pCard->szAccount));
    }
    return fFound;
}

// the worst finding of each check, its text; every finding in the log
static VOID WINAPI KeepCheckFinding(_In_ PVOID pvContext, _In_ NK_CHECK check, _In_ NK_FINDING_LEVEL level, _In_z_ PCWSTR szText)
{
    NK_CHECK_FINDINGS* p = (NK_CHECK_FINDINGS*)pvContext;
    PCWSTR szLevel = ((DWORD)level < ARRAYSIZE(s_findingLevels)) ? s_findingLevels[level] : L"Finding";
    NkGuiAddLog(p->hLog, szLevel, szText, NULL);
    if (check >= 0 && check < NkCheckCount && (!p->rgFound[check] || level > p->rgLevel[check]))
    {
        p->rgFound[check] = TRUE;
        p->rgLevel[check] = level;
        (VOID)StringCchCopyW(p->rgszText[check], ARRAYSIZE(p->rgszText[check]), szText);
    }
}

static NK_MARK MarkOf(_In_ const NK_CHECK_FINDINGS* p, _In_ NK_CHECK check)
{
    static const NK_MARK s_marks[] = { NkMarkInfo, NkMarkWarning, NkMarkFailed, NkMarkSecurity };
    return p->rgFound[check] ? s_marks[p->rgLevel[check]] : NkMarkOk;
}

// a row of the crisis logon section, as the findings and the line make it
typedef struct _NK_CHECK_ROW {
    NK_MARK mark;
    BOOL fFix;                  // its fix button
    BOOL fToken;                // the Remote Desktop row: the full token button
    PCWSTR szButton;
    WCHAR szText[160];
    WCHAR szDetail[400];
} NK_CHECK_ROW;

typedef struct _NK_CHECK_ROW_INFO {
    NK_CHECK check;
    PCWSTR szOk;
    PCWSTR szBad;
    NK_LOCAL_FIX fix;
    PCWSTR szButton;
} NK_CHECK_ROW_INFO;

static const NK_CHECK_ROW_INFO s_checkRows[] = {
    // what it means first, the Windows name of the setting after
    { NkCheckRoot, L"Trusts the vault (root in Local Cert Issuer)", L"Does not trust the vault (root not in Local Cert Issuer)", NkFixRoot,
        L"Install vault certificate" },
    { NkCheckIdp, L"Accepts certificate logons (local identity provider)", L"Refuses certificate logons (local identity provider off)",
        NkFixIdp, L"Enable certificate logons" },
    { NkCheckOnlineId, L"Accepts PKU2U logons (online identities allowed)", L"Refuses PKU2U logons (online identities not allowed)",
        NkFixOnlineId, L"Allow PKU2U logons" },
    { NkCheckRestrictedAdmin, L"No credentials left behind (Restricted Admin mode on)", L"Restricted Admin mode off: the logon needs it",
        NkFixRestrictedAdmin, L"Enable Restricted Admin" },
    { NkCheckRdp, L"Remote access on: Remote Desktop, PowerShell, files, administration", L"Remote access partly off", NkFixRdp,
        L"Turn on remote access" },
    { NkCheckNla, L"Remote Desktop asks for a logon first (NLA)", L"Remote Desktop shows its logon screen to anyone (NLA off)", NkFixNla,
        L"Require NLA" },
    { NkCheckAccount, NULL, NULL, NkFixAccount, L"Enable the account" },
    { NkCheckAcceptor, L"Machine certificate, shown to the workstations", L"Machine certificate needs attention", NkFixAcceptor,
        L"Create machine certificate" },
};

static VOID InitCheckRow(_Out_ NK_CHECK_ROW* pRow, _In_ const NK_CHECK_ROW_INFO* pInfo, _In_ const NK_CHECK_FINDINGS* pFindings)
{
    PCWSTR szText = NULL;
    ZeroMemory(pRow, sizeof(*pRow));
    pRow->mark = MarkOf(pFindings, pInfo->check);
    pRow->fFix = (pRow->mark == NkMarkWarning || pRow->mark == NkMarkFailed || pRow->mark == NkMarkSecurity);
    pRow->szButton = pInfo->szButton;
    szText = (pRow->mark == NkMarkOk || pRow->mark == NkMarkInfo) ? pInfo->szOk : pInfo->szBad;
    (VOID)StringCchCopyW(pRow->szText, ARRAYSIZE(pRow->szText), (szText != NULL) ? szText : L"");
    if (pFindings->rgFound[pInfo->check])
    {
        (VOID)StringCchCopyW(pRow->szDetail, ARRAYSIZE(pRow->szDetail), pFindings->rgszText[pInfo->check]);
    }
}

static VOID RowOfRoot(_Inout_ NK_CHECK_ROW* pRow)
{
    if (!HasCert())
    {
        pRow->mark = NkMarkMuted;
        pRow->fFix = FALSE;
        (VOID)StringCchCopyW(pRow->szText, ARRAYSIZE(pRow->szText), L"Trust in the vault: no vault loaded");
        (VOID)StringCchCopyW(pRow->szDetail, ARRAYSIZE(pRow->szDetail), L"Load the certificate of a vault to check that its root is trusted here.");
    }
}

static VOID RowOfRemote(_Inout_ NK_CHECK_ROW* pRow, _In_ NK_CHECK check, _In_ const NK_LOCAL_STATE* pState)
{
    WCHAR szValue[64];
    WCHAR szBuiltin[NK_MAX_ACCOUNT + 1];
    WCHAR szFilter[16];
    BOOL fPolicy = pState->fNlaPolicy;

    // a policy that turns Remote Desktop off wins; one that allows it leaves PowerShell remoting to the button
    if (check == NkCheckRdp)
    {
        NkAuditField(pState->szLine, L"rdp", szValue, ARRAYSIZE(szValue));
        fPolicy = pState->fRdpPolicy && wcscmp(szValue, L"1") != 0;
    }
    if (pRow->fFix && fPolicy)
    {
        pRow->fFix = FALSE;
        (VOID)StringCchCatW(pRow->szDetail, ARRAYSIZE(pRow->szDetail), L" Set by a policy: change it there.");
    }
    if (check == NkCheckRdp)
    {
        // over the network, UAC remote restrictions give a full token to the built-in
        // administrator only: another local administrator gets a filtered token, which
        // PowerShell remoting, C$ and Computer Management refuse, unless
        // LocalAccountTokenFilterPolicy is 1
        NkAuditField(pState->szLine, L"builtinadmin", szBuiltin, ARRAYSIZE(szBuiltin));
        NkAuditField(pState->szLine, L"tokenfilter", szFilter, ARRAYSIZE(szFilter));
        pRow->fToken = szBuiltin[0] != L'\0' && _wcsicmp(szBuiltin, pState->szAccount) != 0 && wcscmp(szFilter, L"1") != 0;
    }
}

static VOID RowOfAccount(_Inout_ NK_CHECK_ROW* pRow, _In_ const NK_LOCAL_STATE* pState, _In_ BOOL fFromCard)
{
    WCHAR szValue[64];
    (VOID)StringCchPrintfW(pRow->szText, ARRAYSIZE(pRow->szText), L"Local account %s", pState->szAccount);
    NkAuditField(pState->szLine, L"accountstate", szValue, ARRAYSIZE(szValue));
    if (pRow->mark == NkMarkOk)
    {
        (VOID)StringCchPrintfW(pRow->szDetail, ARRAYSIZE(pRow->szDetail), L"Enabled, member of Administrators. %s", fFromCard ?
            L"The account of the NeversKey of this PC." : L"The built-in administrator: no NeversKey on this PC to name another one.");
    }
    else if (_wcsicmp(szValue, L"absent") == 0)
    {
        pRow->fFix = FALSE;
        (VOID)StringCchCatW(pRow->szDetail, ARRAYSIZE(pRow->szDetail), L" A NeversKey logs on to a local account of the machine, never to an "
            L"Entra ID one.");
    }
    else if (_wcsicmp(szValue, L"unknown") == 0)
    {
        pRow->fFix = FALSE;
    }
}

static VOID RowOfAcceptor(_Inout_ NK_CHECK_ROW* pRow, _In_ const NK_LOCAL_STATE* pState)
{
    WCHAR szValue[64];
    WCHAR szSha256[72];
    WCHAR szThumbprint[96];

    NkAuditField(pState->szLine, L"acceptorexpires", szValue, ARRAYSIZE(szValue));
    if (pRow->mark == NkMarkOk)
    {
        // the thumbprint a workstation shows when this machine is added: compared with this one
        NkAuditField(pState->szLine, L"acceptor", szSha256, ARRAYSIZE(szSha256));
        NkFormatThumbprint(szSha256, szThumbprint, ARRAYSIZE(szThumbprint));
        (VOID)StringCchPrintfW(pRow->szDetail, ARRAYSIZE(pRow->szDetail), L"Valid until %s, pinned in Local Cert Issuer: presented to the "
            L"workstations. Compare with what they show when they add this machine:\nSHA-256 %s", szValue, szThumbprint);
    }
    if (pRow->mark == NkMarkWarning)
    {
        pRow->szButton = L"Renew machine certificate";
    }
    if (pRow->fFix && !HasCert())
    {
        pRow->fFix = FALSE;
        (VOID)StringCchCatW(pRow->szDetail, ARRAYSIZE(pRow->szDetail), L" Load the certificate of the vault to create it here.");
    }
}

static VOID AddCheckRows(_Inout_ NK_LIST* pList, _In_ DWORD cMax, _In_ const NK_LOCAL_STATE* pState, _In_ const NK_CHECK_FINDINGS* pFindings,
    _In_ BOOL fFromCard)
{
    NK_CHECK_ROW row;
    NK_LIST_ROW* pRow = NULL;

    // the list is sized for every row (cMax): a row refused is only not shown
    (VOID)NkListAddRow(pList, cMax, NK_ROW_HEADER, NkMarkNone, L"Crisis logon on this PC", NULL);
    for (DWORD i = 0; i < ARRAYSIZE(s_checkRows); i++)
    {
        NK_CHECK check = s_checkRows[i].check;
        InitCheckRow(&row, &s_checkRows[i], pFindings);
        if (check == NkCheckRoot)
        {
            RowOfRoot(&row);
        }
        else if (check == NkCheckRdp || check == NkCheckNla)
        {
            RowOfRemote(&row, check, pState);
        }
        else if (check == NkCheckAccount)
        {
            RowOfAccount(&row, pState, fFromCard);
        }
        else if (check == NkCheckAcceptor)
        {
            RowOfAcceptor(&row, pState);
        }
        pRow = NkListAddRow(pList, cMax, 0, row.mark, row.szText, row.szDetail);
        if (pRow != NULL && row.fFix)
        {
            NkListAddButton(pRow, IDC_CHECK_FIRST + (int)s_checkRows[i].fix, NK_ACT_SHIELD, row.szButton);
        }
        if (pRow != NULL && row.fToken)
        {
            NkListAddButton(pRow, IDC_CHECK_FIRST + (int)NkFixTokenFilter, NK_ACT_SHIELD, L"Full token\x2026");
        }
    }
}

static VOID AddCertRows(_Inout_ NK_LIST* pList, _In_ DWORD cMax, _In_ const NK_LOCAL_STATE* pState)
{
    static const struct {
        NK_MARK mark;
        PCWSTR szBadge;
        PCWSTR szWhy;
        BOOL fRemove;
    } s_kinds[] = {
        { NkMarkOk, L"vault root", L"", FALSE },
        { NkMarkOk, L"acceptor of this PC", L"", FALSE },
        { NkMarkSecurity, L"other vault", L"The root of another NeversKey vault: a logon CA for every local account here. ", TRUE },
        { NkMarkSecurity, L"unknown CA", L"Any CA in this store is a logon CA for every local account. ", TRUE },
        { NkMarkWarning, L"no CA rights", L"Not used by NeversKey. ", TRUE },
    };
    WCHAR szText[64];
    WCHAR szDetail[400];
    WCHAR szShort[24];
    WCHAR szDate[16];
    NK_LIST_ROW* pRow = NULL;

    (VOID)StringCchPrintfW(szText, ARRAYSIZE(szText), L"Logon certificates here (Local Cert Issuer): %lu", pState->cCerts);
    (VOID)NkListAddRow(pList, cMax, NK_ROW_HEADER, NkMarkNone, szText, NULL);
    if (pState->cCerts == 0)
    {
        (VOID)NkListAddRow(pList, cMax, 0, NkMarkMuted, L"None: no certificate can issue logons here", NULL);
    }
    for (DWORD i = 0; i < pState->cCerts && i < NK_CHECK_MAX_CERTS; i++)
    {
        const NK_LOCAL_CERT* pCert = &pState->pCerts[i];
        DWORD iKind = (DWORD)pCert->Kind;
        if (iKind >= ARRAYSIZE(s_kinds))
        {
            NK_TRACE(NkTraceWarning, L"certificate %s of an unknown kind %lu", pCert->szSha1, iKind);
            continue;
        }
        ShortSha1(pCert->szSha1, szShort, ARRAYSIZE(szShort));
        NkFileTimeDisplay(&pCert->NotAfter, 0, szDate, ARRAYSIZE(szDate));
        (VOID)StringCchPrintfW(szDetail, ARRAYSIZE(szDetail), L"%sSHA-1 %s \x00B7 until %s%s", s_kinds[iKind].szWhy, szShort, szDate,
            pCert->fGpo ? L" \x00B7 GPO store: a policy may put it back" : L"");
        pRow = NkListAddRow(pList, cMax, NK_ROW_CERT, s_kinds[iKind].mark, (pCert->szName[0] != L'\0') ? pCert->szName : L"(no name)",
            szDetail);
        if (pRow == NULL)
        {
            break;
        }
        (VOID)StringCchCopyW(pRow->szBadge, ARRAYSIZE(pRow->szBadge), s_kinds[iKind].szBadge);
        pRow->badge = s_kinds[iKind].mark;
        NkListAddButton(pRow, NK_CHECK_VIEW + (int)i, 0, L"View");
        if (s_kinds[iKind].fRemove)
        {
            NkListAddButton(pRow, NK_CHECK_REMOVE + (int)i, NK_ACT_SHIELD | NK_ACT_DANGER, L"Remove");
        }
    }
}

// the summary of the list: what blocks a crisis logon, then what can wait
static VOID SummarizeCheck(_Inout_ NK_LIST* pList, _In_ const NK_LOCAL_STATE* pState, _In_ const NK_CHECK_FINDINGS* pFindings,
    _In_ BOOL fRecoverable, _In_ DWORD cSecurity)
{
    WCHAR szWarnings[40] = L"";
    DWORD cBlocking = 0;
    DWORD cWarnings = 0;

    // without a vault, neither its root nor the report made without it apply here
    for (int c = NkCheckReport; c < NkCheckCount; c++)
    {
        if (!pFindings->rgFound[c] || ((c == NkCheckRoot || c == NkCheckReport) && !HasCert()))
        {
            continue;
        }
        if (pFindings->rgLevel[c] == NkFindingBlocking)
        {
            cBlocking++;
        }
        else if (pFindings->rgLevel[c] == NkFindingWarning)
        {
            cWarnings++;
        }
    }
    // the verdict of the evaluation counts every check, the ones without a row too
    if (HasCert() && !fRecoverable && cBlocking == 0)
    {
        NK_TRACE(NkTraceWarning, L"not recoverable without a blocking row: %s", pState->szLine);
        cBlocking = 1;
    }
    if (cBlocking > 0)
    {
        pList->mark = NkMarkFailed;
        (VOID)StringCchPrintfW(pList->szSummary, ARRAYSIZE(pList->szSummary), L"%s is not recoverable", pState->szHost);
        // the count first: what must be fixed, then what can wait
        if (cWarnings > 0)
        {
            (VOID)StringCchPrintfW(szWarnings, ARRAYSIZE(szWarnings), L", %lu warning%s", cWarnings, (cWarnings > 1) ? L"s" : L"");
        }
        (VOID)StringCchPrintfW(pList->szSummaryDetail, ARRAYSIZE(pList->szSummaryDetail), L"%lu blocking point%s to fix%s%s. Each fix button "
            L"below asks for elevation.", cBlocking, (cBlocking > 1) ? L"s" : L"", szWarnings, (cSecurity > 0) ? L", and a security finding" : L"");
    }
    else if (cSecurity > 0)
    {
        pList->mark = NkMarkSecurity;
        (VOID)StringCchPrintfW(pList->szSummary, ARRAYSIZE(pList->szSummary), L"%s is recoverable, with a security finding", pState->szHost);
        (VOID)StringCchCopyW(pList->szSummaryDetail, ARRAYSIZE(pList->szSummaryDetail), L"A certificate in Local Cert Issuer can issue logons: "
            L"see below.");
    }
    else if (!HasCert())
    {
        pList->mark = NkMarkInfo;
        (VOID)StringCchPrintfW(pList->szSummary, ARRAYSIZE(pList->szSummary), L"%s: nothing blocks, without a vault", pState->szHost);
        (VOID)StringCchCopyW(pList->szSummaryDetail, ARRAYSIZE(pList->szSummaryDetail), L"Load the certificate of a vault to check its root and "
            L"create the acceptor certificate.");
    }
    else
    {
        pList->mark = NkMarkOk;
        (VOID)StringCchPrintfW(pList->szSummary, ARRAYSIZE(pList->szSummary), L"%s is recoverable", pState->szHost);
        if (cWarnings > 0)
        {
            (VOID)StringCchPrintfW(pList->szSummaryDetail, ARRAYSIZE(pList->szSummaryDetail), L"A crisis logon with a NeversKey can reach it; "
                L"%lu warning%s.", cWarnings, (cWarnings > 1) ? L"s" : L"");
        }
        else
        {
            (VOID)StringCchCopyW(pList->szSummaryDetail, ARRAYSIZE(pList->szSummaryDetail), L"A crisis logon with a NeversKey can reach it.");
        }
    }
}

static VOID RunCheck(_In_ HWND hDlg)
{
    WCHAR szAccount[NK_MAX_ACCOUNT + 1];
    NK_CHECK_FINDINGS* pFindings = NULL;
    NK_LIST list = { NkMarkNone };
    HCURSOR hOld = NULL;
    DWORD cSecurity = 0;
    DWORD cMax = 0;
    BOOL fFromCard = CrisisAccount(szAccount, ARRAYSIZE(szAccount));
    BOOL fRecoverable = FALSE;
    HRESULT hr = S_OK;

    if (g_pCheck == NULL)
    {
        g_pCheck = (NK_LOCAL_STATE*)NkAlloc(sizeof(NK_LOCAL_STATE));
    }
    pFindings = (NK_CHECK_FINDINGS*)NkAlloc(sizeof(NK_CHECK_FINDINGS));
    if (g_pCheck == NULL || pFindings == NULL)
    {
        hr = NK_TRACE_HR(E_OUTOFMEMORY, L"NkAlloc(check of this PC)");
        goto Cleanup;
    }
    NkLocalFree(g_pCheck);
    NkGuiClearLog(hDlg);
    hOld = SetCursor(LoadCursorW(NULL, IDC_WAIT));
    hr = NkLocalProbe(HasCert() ? &g_ws.root : NULL, fFromCard ? szAccount : NULL, g_pCheck);
    (VOID)SetCursor(hOld);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    pFindings->hLog = GetDlgItem(hDlg, IDC_LOG);
    fRecoverable = NkAuditEvaluateEx(g_pCheck->szLine, g_pCheck->szRootSha1, KeepCheckFinding, pFindings, &cSecurity);
    NK_TRACE(NkTraceInfo, L"check of this PC: crisis logon %s, %lu security finding(s)", fRecoverable ? L"possible" : L"blocked", cSecurity);
    NkGuiAddLog(pFindings->hLog, L"Line", L"NKAUDIT:", g_pCheck->szLine);
    cMax = 4 + NkCheckCount + min(g_pCheck->cCerts, NK_CHECK_MAX_CERTS);
    list.pRows = (NK_LIST_ROW*)NkAlloc((SIZE_T)cMax * sizeof(NK_LIST_ROW));
    if (list.pRows == NULL)
    {
        hr = NK_TRACE_HR(E_OUTOFMEMORY, L"NkAlloc(%lu rows)", cMax);
        goto Cleanup;
    }
    SummarizeCheck(&list, g_pCheck, pFindings, fRecoverable, cSecurity);
    AddCheckRows(&list, cMax, g_pCheck, pFindings, fFromCard);
    AddCertRows(&list, cMax, g_pCheck);
    NkListShow(GetDlgItem(hDlg, IDC_CHECKLIST), &list);

Cleanup:
    if (FAILED(hr))
    {
        NkGuiShowError(hDlg, L"Check failed", hr);
    }
    NkFree(list.pRows);
    NkFree(pFindings);
}

// the 20 bytes of a SHA-1 thumbprint written as 40 hexadecimal digits
_Must_inspect_result_
static HRESULT ParseSha1(_In_z_ PCWSTR szSha1, _Out_writes_bytes_(20) BYTE* pbSha1)
{
    HRESULT hr = S_OK;
    ZeroMemory(pbSha1, 20);
    if (wcslen(szSha1) != 40)
    {
        hr = NK_TRACE_HR(NK_E_BAD_FORMAT, L"SHA-1 thumbprint %s", szSha1);
    }
    for (DWORD i = 0; SUCCEEDED(hr) && i < 20; i++)
    {
        WCHAR szPair[3] = { szSha1[2 * i], szSha1[2 * i + 1], L'\0' };
        if (!iswxdigit(szPair[0]) || !iswxdigit(szPair[1]))
        {
            hr = NK_TRACE_HR(NK_E_BAD_FORMAT, L"SHA-1 thumbprint %s", szSha1);
        }
        else
        {
            pbSha1[i] = (BYTE)wcstoul(szPair, NULL, 16);
        }
    }
    return hr;
}

static VOID ViewCertificate(_In_ HWND hDlg, _In_z_ PCWSTR szSha1)
{
    BYTE rgbSha1[20];
    CRYPT_HASH_BLOB blob = { sizeof(rgbSha1), rgbSha1 };
    CRYPTUI_VIEWCERTIFICATE_STRUCTW view = { sizeof(view) };
    BOOL fChanged = FALSE;      // the store is opened read-only: nothing to reload
    HCERTSTORE hStore = NULL;
    PCCERT_CONTEXT pCert = NULL;
    HRESULT hr = ParseSha1(szSha1, rgbSha1);

    if (FAILED(hr))
    {
        goto Cleanup;
    }
    hStore = CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, 0,
        CERT_SYSTEM_STORE_LOCAL_MACHINE | CERT_STORE_READONLY_FLAG | CERT_STORE_OPEN_EXISTING_FLAG, L"Local Cert Issuer");
    if (hStore == NULL)
    {
        hr = NK_TRACE_HR(NkHrLast(), L"CertOpenStore(Local Cert Issuer)");
        goto Cleanup;
    }
    pCert = CertFindCertificateInStore(hStore, X509_ASN_ENCODING, 0, CERT_FIND_SHA1_HASH, &blob, NULL);
    if (pCert == NULL)
    {
        // removed since the check
        NK_TRACE(NkTraceWarning, L"certificate %s no longer in Local Cert Issuer", szSha1);
        NkUiSetStatus(hDlg, L"That certificate is no longer in Local Cert Issuer: check again.", TRUE);
        goto Cleanup;
    }
    view.hwndParent = hDlg;
    view.pCertContext = pCert;
    if (!CryptUIDlgViewCertificateW(&view, &fChanged))
    {
        hr = NK_TRACE_HR(NkHrLast(), L"CryptUIDlgViewCertificateW(%s)", szSha1);
    }

Cleanup:
    if (FAILED(hr))
    {
        NkGuiShowError(hDlg, L"The certificate was not shown", hr);
    }
    if (pCert != NULL)
    {
        (VOID)CertFreeCertificateContext(pCert);
    }
    if (hStore != NULL)
    {
        (VOID)CertCloseStore(hStore, 0);
    }
}

// the arguments of local-fix, elevated
_Must_inspect_result_
static HRESULT CheckFixArgs(_In_ NK_LOCAL_FIX fix, _In_opt_z_ PCWSTR szArg, _Out_writes_z_(cch) PWSTR szArgs, _In_ DWORD cch)
{
    WCHAR szSha1[41];
    PCWSTR szFix = NkLocalFixName(fix);
    HRESULT hr = S_OK;

    if (fix == NkFixRoot || fix == NkFixAcceptor)
    {
        NkRootThumbprint(&g_ws.root, szSha1, ARRAYSIZE(szSha1));
        hr = StringCchPrintfW(szArgs, cch, L"local-fix --fix %s --cert \"%s\" --root-thumbprint %s", szFix, g_ws.szCert, szSha1);
    }
    else if (fix == NkFixAccount && szArg != NULL)
    {
        hr = StringCchPrintfW(szArgs, cch, L"local-fix --fix %s --account \"%s\"", szFix, szArg);
    }
    else if (fix == NkFixRemoveCert && szArg != NULL)
    {
        hr = StringCchPrintfW(szArgs, cch, L"local-fix --fix %s --thumbprint %s", szFix, szArg);
    }
    else
    {
        hr = StringCchPrintfW(szArgs, cch, L"local-fix --fix %s", szFix);
    }
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"StringCchPrintfW(local-fix --fix %s)", szFix);
    }
    return hr;
}

// one change, elevated: one prompt, then the check again
static VOID RunCheckFix(_In_ HWND hDlg, _In_ NK_LOCAL_FIX fix, _In_opt_z_ PCWSTR szArg)
{
    WCHAR szArgs[3 * MAX_PATH];
    WCHAR szLast[300] = L"";
    WCHAR szText[400];
    HRESULT hr = CheckFixArgs(fix, szArg, szArgs, ARRAYSIZE(szArgs));

    if (FAILED(hr))
    {
        NkGuiShowError(hDlg, L"Not changed", hr);
        goto Cleanup;
    }
    NkUiSetStatus(hDlg, (fix == NkFixAcceptor) ? L"Running the enrolment script\x2026" : L"", FALSE);
    (VOID)UpdateWindow(hDlg);
    hr = RunElevatedEx(GetDlgItem(hDlg, IDC_LOG), szArgs, szLast, ARRAYSIZE(szLast));
    if (hr == S_FALSE)
    {
        NkUiSetStatus(hDlg, L"Elevation declined: nothing was changed.", FALSE);
        goto Cleanup;
    }
    RunCheck(hDlg);
    if (FAILED(hr))
    {
        (VOID)StringCchPrintfW(szText, ARRAYSIZE(szText), L"Not changed: %s", (szLast[0] != L'\0') ? szLast : L"the elevated part failed.");
        NkUiSetStatus(hDlg, szText, TRUE);
    }
    else
    {
        NkUiSetStatus(hDlg, (szLast[0] != L'\0') ? szLast : L"Done.", FALSE);
        SetStatus(szLast, FALSE);
    }

Cleanup:
    return;
}

static VOID OnRemoveButton(_In_ HWND hDlg, _In_ DWORD iCert)
{
    WCHAR szContent[768];
    WCHAR szShort[24];
    WCHAR szSha1[41];
    const NK_LOCAL_CERT* pCert = NULL;

    if (g_pCheck == NULL || iCert >= g_pCheck->cCerts)
    {
        goto Cleanup;
    }
    pCert = &g_pCheck->pCerts[iCert];
    ShortSha1(pCert->szSha1, szShort, ARRAYSIZE(szShort));
    (VOID)StringCchPrintfW(szContent, ARRAYSIZE(szContent), L"\"%s\" (SHA-1 %s) leaves Local Cert Issuer of this PC: it can no longer issue "
        L"logons here.%s", pCert->szName, szShort, pCert->fGpo ? L" A policy deployed it: it comes back at the next refresh unless the "
        L"policy changes." : L"");
    if (!NkUiConfirmElevated(hDlg, L"Remove this certificate?", szContent, L"Remove"))
    {
        goto Cleanup;
    }
    // the check runs again after the change: the list it points into is freed
    if (FAILED(StringCchCopyW(szSha1, ARRAYSIZE(szSha1), pCert->szSha1)))
    {
        NK_TRACE(NkTraceError, L"SHA-1 thumbprint too long: %s", pCert->szSha1);
        goto Cleanup;
    }
    RunCheckFix(hDlg, NkFixRemoveCert, szSha1);

Cleanup:
    return;
}

static VOID OnFixButton(_In_ HWND hDlg, _In_ NK_LOCAL_FIX fix)
{
    WCHAR szContent[768];
    WCHAR szAccount[NK_MAX_ACCOUNT + 1];

    if (g_pCheck == NULL)
    {
        goto Cleanup;
    }
    if (fix == NkFixTokenFilter)
    {
        (VOID)StringCchPrintfW(szContent, ARRAYSIZE(szContent), L"Over the network, Windows gives a full token only to the built-in "
            L"administrator: PowerShell, Files and Manage refuse %s (Access is denied). LocalAccountTokenFilterPolicy = 1 gives it to "
            L"every local administrator of this PC, which also helps an attacker who has the password of one of them. The better "
            L"way is the built-in Administrator (Windows LAPS) as crisis account.", g_pCheck->szAccount);
        if (!NkUiConfirmElevated(hDlg, L"A full token over the network for local administrators?", szContent, L"Allow"))
        {
            goto Cleanup;
        }
    }
    // the check runs again after the change: the state it points into is rewritten
    if (FAILED(StringCchCopyW(szAccount, ARRAYSIZE(szAccount), g_pCheck->szAccount)))
    {
        NK_TRACE(NkTraceError, L"account name too long: %s", g_pCheck->szAccount);
        goto Cleanup;
    }
    RunCheckFix(hDlg, fix, szAccount);

Cleanup:
    return;
}

static VOID OnCheckButton(_In_ HWND hDlg, _In_ int id)
{
    if (id >= NK_CHECK_REMOVE && id < NK_CHECK_REMOVE + NK_CHECK_MAX_CERTS)
    {
        OnRemoveButton(hDlg, (DWORD)(id - NK_CHECK_REMOVE));
    }
    else if (id >= NK_CHECK_VIEW && id < NK_CHECK_VIEW + NK_CHECK_MAX_CERTS)
    {
        if (g_pCheck != NULL && (DWORD)(id - NK_CHECK_VIEW) < g_pCheck->cCerts)
        {
            ViewCertificate(hDlg, g_pCheck->pCerts[id - NK_CHECK_VIEW].szSha1);
        }
    }
    else if (id >= IDC_CHECK_FIRST && id < IDC_CHECK_FIRST + NkFixCount)
    {
        OnFixButton(hDlg, (NK_LOCAL_FIX)(id - IDC_CHECK_FIRST));
    }
}

// the list over the whole page, or above the log
static VOID PlaceCheckList(_In_ HWND hDlg)
{
    RECT rc;
    RECT rcLog;
    HWND hList = GetDlgItem(hDlg, IDC_CHECKLIST);

    if (!GetWindowRect(GetDlgItem(hDlg, IDC_CHECKAREA), &rc))
    {
        NK_TRACE_HR(NkHrLast(), L"GetWindowRect(IDC_CHECKAREA)");
        goto Cleanup;
    }
    (VOID)MapWindowPoints(NULL, hDlg, (LPPOINT)&rc, 2);
    if (g_fCheckLog && GetWindowRect(GetDlgItem(hDlg, IDC_LOG), &rcLog))
    {
        (VOID)MapWindowPoints(NULL, hDlg, (LPPOINT)&rcLog, 2);
        rc.bottom = rcLog.top - MulDiv(6, (int)GetDpiForWindow(hDlg), 96);
    }
    NkGuiShowControl(hDlg, IDC_LOG, g_fCheckLog);
    (VOID)SetDlgItemTextW(hDlg, IDC_LOG_LINK, g_fCheckLog ? L"<a>Advanced: hide the log</a>" : L"<a>Advanced: show the log</a>");
    if (hList == NULL)
    {
        if (NkListCreate(hDlg, IDC_CHECKLIST, &rc) == NULL)
        {
            NK_TRACE_HR(NkHrLast(), L"NkListCreate(IDC_CHECKLIST)");
        }
    }
    else
    {
        (VOID)SetWindowPos(hList, NULL, rc.left, rc.top, rc.right - rc.left, rc.bottom - rc.top, SWP_NOZORDER | SWP_NOACTIVATE);
    }

Cleanup:
    return;
}

#define WM_NK_CHECK (WM_APP + 21)

static INT_PTR CALLBACK CheckLocalProc(_In_ HWND hDlg, _In_ UINT message, _In_ WPARAM wParam, _In_ LPARAM lParam)
{
    INT_PTR result = FALSE;
    if (!NkGuiPageDialogProc(hDlg, message, wParam, lParam, &result))
    {
        switch (message)
        {
        case WM_INITDIALOG:
            g_fCheckLog = FALSE;
            PlaceCheckList(hDlg);
            result = TRUE;
            break;
        case WM_NOTIFY:
            result = FALSE;
            if (((LPNMHDR)lParam)->code == PSN_SETACTIVE)
            {
                NkUiSetStatus(hDlg, L"", FALSE);
                // once the page is shown
                (VOID)PostMessageW(hDlg, WM_NK_CHECK, 0, 0);
            }
            else if (NkGuiIsLinkClick(lParam, IDC_LOG_LINK))
            {
                g_fCheckLog = !g_fCheckLog;
                PlaceCheckList(hDlg);
                result = TRUE;
            }
            break;
        case WM_NK_CHECK:
            RunCheck(hDlg);
            result = TRUE;
            break;
        case WM_COMMAND:
            result = TRUE;
            if (LOWORD(wParam) == IDOK)
            {
                NkUiSetStatus(hDlg, L"", FALSE);
                RunCheck(hDlg);
            }
            else if (LOWORD(wParam) >= IDC_CHECK_FIRST && LOWORD(wParam) < IDC_CHECK_FIRST + 1000 && HIWORD(wParam) == BN_CLICKED)
            {
                OnCheckButton(hDlg, LOWORD(wParam));
            }
            else
            {
                result = FALSE;
            }
            break;
        case WM_DESTROY:
            if (g_pCheck != NULL)
            {
                NkLocalFree(g_pCheck);
                NkFree(g_pCheck);
                g_pCheck = NULL;
            }
            result = FALSE;
            break;
        default:
            result = FALSE;
            break;
        }
    }
    return result;
}

static VOID OnExportDeploy(_In_ HWND hDlg)
{
    WCHAR szOut[MAX_PATH];
    WCHAR szText[MAX_PATH + 64];
    HRESULT hr = S_OK;

    NkGuiGetItemText(hDlg, IDC_OUTFILE, szOut, ARRAYSIZE(szOut));
    hr = NkRunExportDeploy(g_ws.szCert, szOut);
    if (FAILED(hr))
    {
        NkGuiShowError(hDlg, L"Export failed", hr);
    }
    else
    {
        (VOID)StringCchPrintfW(szText, ARRAYSIZE(szText), L"Written to %s", szOut);
        NkUiSetStatus(hDlg, szText, FALSE);
    }
}

static BOOL ReadyDeploy(_In_ HWND hDlg)
{
    return NkGuiHasText(hDlg, IDC_OUTFILE);
}

static VOID InitDeploy(_In_ HWND hDlg)
{
    WCHAR szPath[MAX_PATH];
    NkUiSetStockIcon(hDlg, IDC_INFO_ICON, SIID_INFO, 16);
    // next to the script saved last, else in the default folder
    if (g_szScriptDir[0] == L'\0' || FAILED(NkPathCombine(szPath, ARRAYSIZE(szPath), g_szScriptDir, L"NeversKey-deploy.reg")))
    {
        NkUiDefaultPath(L"NeversKey-deploy.reg", szPath, ARRAYSIZE(szPath));
    }
    (VOID)SetDlgItemTextW(hDlg, IDC_OUTFILE, szPath);
}

static VOID OnBrowseDeploy(_In_ HWND hDlg)
{
    WCHAR szPath[MAX_PATH];
    NkGuiGetItemText(hDlg, IDC_OUTFILE, szPath, ARRAYSIZE(szPath));
    if (NkUiPickFile(hDlg, TRUE, L"Registry file (*.reg)", L"*.reg", L"reg", szPath, ARRAYSIZE(szPath)))
    {
        (VOID)SetDlgItemTextW(hDlg, IDC_OUTFILE, szPath);
    }
}

static INT_PTR CALLBACK DeployProc(_In_ HWND hDlg, _In_ UINT message, _In_ WPARAM wParam, _In_ LPARAM lParam)
{
    INT_PTR result = FALSE;
    if (!NkGuiPageDialogProc(hDlg, message, wParam, lParam, &result))
    {
        switch (message)
        {
        case WM_INITDIALOG:
            InitDeploy(hDlg);
            result = TRUE;
            break;
        case WM_NOTIFY:
            result = NkGuiIsLinkClick(lParam, IDC_PKU2U_LINK);
            if (result)
            {
                NkGuiShowPku2uInfo(hDlg);
            }
            break;
        case WM_COMMAND:
            result = TRUE;
            if (LOWORD(wParam) == IDC_BROWSE_OUT)
            {
                OnBrowseDeploy(hDlg);
            }
            else if (LOWORD(wParam) == IDOK)
            {
                OnExportDeploy(hDlg);
            }
            else
            {
                result = FALSE;
            }
            break;
        default:
            result = FALSE;
            break;
        }
    }
    return result;
}

// --- the window -------------------------------------------------------------------------

static const NK_PAGE_INFO s_pages[] = {
    { IDD_HOME, HomeProc, NK_APP_NAME, NULL, NULL, FALSE },
    { IDD_RUNLOG, RunLogProc, NK_APP_NAME, NULL, NULL, FALSE },
    { IDD_ADDMACHINE, AddMachineProc, L"Add a machine", L"Add", ReadyAddMachine, FALSE },
    { IDD_CHECKLOCAL, CheckLocalProc, L"Check this PC", L"Check again", NULL, FALSE },
    { IDD_DEPLOY, DeployProc, L"Deployment settings as .reg", L"Export", ReadyDeploy, FALSE },
    { IDD_ADMINKEY, AdminKeyProc, L"Management key of the PIV card", L"OK", NULL, TRUE },
};

int NkGuiMain(_In_ HINSTANCE hInstance)
{
    WCHAR szPath[MAX_PATH];
    HRESULT hr = S_OK;
    int iResult = 0;

    RecallString(L"Certificate", szPath, ARRAYSIZE(szPath));
    hr = LoadCertificate(szPath);
    if (FAILED(hr))
    {
        // moved or deleted since: the window asks for it again
        NK_TRACE(NkTraceWarning, L"certificate of the vault %s not loaded: 0x%08X", szPath, (DWORD)hr);
    }
    iResult = NkGuiRun(hInstance, s_pages, ARRAYSIZE(s_pages), NK_APP_NAME, NULL);
    NkFreeRoot(&g_ws.root);
    return iResult;
}
