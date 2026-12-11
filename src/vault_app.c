// NeversKey Vault: the window of the offline ceremony machine.
//
// The screen is the vault, and its state decides what can be done:
//   none     no vault on this machine: create one, open one (paper, shares,
//            file), or a custodian checks their share;
//   fresh    created, the root key only in memory ("!"): back it up first;
//   open     the key in memory: issue NeversKeys, answer requests, back up
//            again, close; it closes by itself when left alone;
//   closed   only the certificate: open it again, test the backups.
// The certificate is remembered (HKCU\Software\NeversKey\Vault), never the key.

#include "gui.h"
#include "card_internal.h"
#include "version.h"
#include <commdlg.h>
#include <shellapi.h>
#include <shlobj.h>
#include <dbt.h>
#include <stdlib.h>
#include <strsafe.h>

#define NK_REG_VAULT        L"Vault"
#define NK_AUTO_CLOSE_S     300
#define NK_TIMER_CLOSE      1
#define NK_CAMERA_STOP_MS   5000    // a camera read returns within a frame; a driver that hangs does not

typedef enum _NK_VAULT_STATE {
    NkVaultNone = 0,
    NkVaultFresh,
    NkVaultOpen,
    NkVaultClosed,
} NK_VAULT_STATE;

static struct {
    NK_VAULT_STATE state;
    NK_ROOT root;               // certificate; and the key when open or fresh
    WCHAR szFolder[MAX_PATH];   // the backups and the issuance log
    DWORD dwLeft;               // seconds before it closes by itself
    WCHAR szStatus[400];
    BOOL fStatusError;
    BOOL fStatusSuccess;
    BOOL fTest;                 // the open page only tests a backup
    BOOL fAnswer;               // the issue page answers a request
    BOOL fUnprinted;            // a backup page closed without printing, in this session
    WCHAR szInitLog[256];       // the creation of the vault, for the log of its first backup
} g_vault;

static VOID SetStatus(_In_z_ PCWSTR szText, _In_ BOOL fError)
{
    // a longer text is cut: it is only shown
    (VOID)StringCchCopyW(g_vault.szStatus, ARRAYSIZE(g_vault.szStatus), szText);
    g_vault.fStatusError = fError;
    g_vault.fStatusSuccess = !fError && szText[0] != L'\0';
}

// an action of the main window failed: said in a dialog with its code, the status line unchanged
static VOID SetStatusError(_In_z_ PCWSTR szContext, _In_ HRESULT hr)
{
    WCHAR szMessage[300];
    WCHAR szContent[340];
    NkFormatError(hr, szMessage, ARRAYSIZE(szMessage));
    NK_TRACE_HR(hr, L"%s", szContext);
    (VOID)StringCchPrintfW(szContent, ARRAYSIZE(szContent), L"%s (0x%08X)", szMessage, (DWORD)hr);
    NkUiError(g_hSheet, szContext, szContent);
}

// --- what is remembered ------------------------------------------------------------

// a value deleted: one already absent is no failure
_Must_inspect_result_
static HRESULT ForgetValue(_In_z_ PCWSTR szValue)
{
    HRESULT hr = NkGuiWriteSetting(NK_REG_VAULT, szValue, NULL);
    if (hr == HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND))
    {
        hr = S_OK;
    }
    else if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"NkGuiWriteSetting(%s, %s, delete)", NK_REG_VAULT, szValue);
    }
    return hr;
}

// the certificate of the vault and its folder, for the next start
_Must_inspect_result_
static HRESULT SaveVault(VOID)
{
    HRESULT hr = S_OK;
    if (g_vault.root.pCert != NULL)
    {
        hr = NkGuiWriteSettingBytes(NK_REG_VAULT, L"Certificate", g_vault.root.pCert->pbCertEncoded, g_vault.root.pCert->cbCertEncoded);
        if (FAILED(hr))
        {
            NK_TRACE_HR(hr, L"NkGuiWriteSettingBytes(%s, Certificate)", NK_REG_VAULT);
            goto Cleanup;
        }
    }
    if (g_vault.szFolder[0] == L'\0')
    {
        hr = ForgetValue(L"Folder");
    }
    else
    {
        hr = NkGuiWriteSetting(NK_REG_VAULT, L"Folder", g_vault.szFolder);
        if (FAILED(hr))
        {
            NK_TRACE_HR(hr, L"NkGuiWriteSetting(%s, Folder)", NK_REG_VAULT);
        }
    }

Cleanup:
    return hr;
}

// saved, then szDone on the status line; else what the next start misses
static VOID RememberVault(_In_z_ PCWSTR szDone)
{
    WCHAR szText[ARRAYSIZE(g_vault.szStatus)];
    if (FAILED(SaveVault()))
    {
        (VOID)StringCchPrintfW(szText, ARRAYSIZE(szText), L"%s This application could not remember the vault: at the next start, "
            L"open it again from one of its backups.", szDone);
        SetStatus(szText, TRUE);
    }
    else
    {
        SetStatus(szDone, FALSE);
    }
}

static VOID LoadVault(VOID)
{
    PBYTE pb = NULL;
    DWORD cb = 0;
    HRESULT hr = NkGuiReadSettingBytes(NK_REG_VAULT, L"Certificate", &pb, &cb);

    if (hr == HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND))
    {
        // no vault remembered
        goto Cleanup;
    }
    if (FAILED(hr))
    {
        NK_TRACE(NkTraceWarning, L"NkGuiReadSettingBytes(%s, Certificate) failed: 0x%08X", NK_REG_VAULT, (DWORD)hr);
        goto Cleanup;
    }
    hr = NkLoadRootCertificate(pb, cb, &g_vault.root);
    if (FAILED(hr))
    {
        // shown as no vault: it opens again from a backup
        NK_TRACE(NkTraceWarning, L"certificate of the vault remembered no longer loads: 0x%08X", (DWORD)hr);
        goto Cleanup;
    }
    g_vault.state = NkVaultClosed;
    hr = NkGuiReadSetting(NK_REG_VAULT, L"Folder", g_vault.szFolder, ARRAYSIZE(g_vault.szFolder));
    if (FAILED(hr))
    {
        if (hr != HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND))
        {
            NK_TRACE(NkTraceWarning, L"NkGuiReadSetting(%s, Folder) failed: 0x%08X", NK_REG_VAULT, (DWORD)hr);
        }
        g_vault.szFolder[0] = L'\0';
    }

Cleanup:
    NkFree(pb);
}

// out of memory and out of the registry; a value left behind is traced: the vault comes back at the next start
_Must_inspect_result_
static HRESULT ForgetVault(VOID)
{
    HRESULT hr = S_OK;
    HRESULT hrFolder = S_OK;

    NkFreeRoot(&g_vault.root);
    g_vault.state = NkVaultNone;
    g_vault.szFolder[0] = L'\0';
    g_vault.szInitLog[0] = L'\0';
    hr = NkGuiWriteSettingBytes(NK_REG_VAULT, L"Certificate", NULL, 0);
    if (hr == HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND))
    {
        hr = S_OK;
    }
    else if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"NkGuiWriteSettingBytes(%s, Certificate, delete)", NK_REG_VAULT);
    }
    hrFolder = ForgetValue(L"Folder");
    if (FAILED(hrFolder) && SUCCEEDED(hr))
    {
        hr = hrFolder;
    }
    return hr;
}

// the key leaves memory, the certificate stays
static VOID CloseVault(VOID)
{
    if (g_vault.root.hKey != 0)
    {
        (VOID)NCryptFreeObject(g_vault.root.hKey);
        g_vault.root.hKey = 0;
    }
    g_vault.state = (g_vault.root.pCert != NULL) ? NkVaultClosed : NkVaultNone;
}

static BOOL IsOpen(VOID)
{
    return g_vault.state == NkVaultOpen || g_vault.state == NkVaultFresh;
}

// a root rebuilt from a backup, or created: the vault is open with it. The
// creation line of a vault replaced is not for the log of this one.
static VOID TakeRoot(_Inout_ NK_ROOT* pRoot, _In_ NK_VAULT_STATE state)
{
    NkFreeRoot(&g_vault.root);
    g_vault.root = *pRoot;
    ZeroMemory(pRoot, sizeof(*pRoot));
    g_vault.state = state;
    g_vault.dwLeft = NK_AUTO_CLOSE_S;
    g_vault.szInitLog[0] = L'\0';
}

static VOID VaultName(_Out_writes_z_(cch) PWSTR sz, _In_range_(1, MAXDWORD) DWORD cch)
{
    sz[0] = L'\0';
    if (g_vault.root.pCert != NULL)
    {
        NkRootName(&g_vault.root, sz, cch);
    }
    sz[cch - 1] = L'\0';
}

// --- home -----------------------------------------------------------------------------

// the page, the picture and the title of the state
static VOID RenderState(_Inout_ NK_HOME* pHome)
{
    switch (g_vault.state)
    {
    case NkVaultNone:
        pHome->idPage = IDD_HOME_V_NONE;
        pHome->art = NkArtVaultNone;
        (VOID)StringCchCopyW(pHome->szName, ARRAYSIZE(pHome->szName), L"No vault");
        (VOID)StringCchCopyW(pHome->szMeta, ARRAYSIZE(pHome->szMeta), L"The vault keeps the root key of NeversKey");
        (VOID)StringCchCopyW(pHome->szTitle, ARRAYSIZE(pHome->szTitle), L"No vault on this machine yet");
        break;
    case NkVaultFresh:
        pHome->idPage = IDD_HOME_V_FRESH;
        pHome->art = NkArtVaultOpen;
        pHome->badge = NkBadgeAlert;
        pHome->band = NkBandDanger;
        (VOID)StringCchCopyW(pHome->szBand, ARRAYSIZE(pHome->szBand), L"The root key exists only in memory. Back it up before closing the vault.");
        (VOID)StringCchCopyW(pHome->szTitle, ARRAYSIZE(pHome->szTitle), L"Vault created: back it up");
        break;
    case NkVaultOpen:
        pHome->idPage = IDD_HOME_V_OPEN;
        pHome->art = NkArtVaultOpen;
        // a backup not on paper yet outranks the open vault: it stays said until a page is printed
        pHome->band = g_vault.fUnprinted ? NkBandDanger : NkBandWarning;
        (VOID)StringCchCopyW(pHome->szBand, ARRAYSIZE(pHome->szBand), g_vault.fUnprinted ?
            L"Backup not printed: its only copy is in files on this machine. Print it." : L"Vault open: the root key is in memory");
        (VOID)StringCchPrintfW(pHome->szBandRight, ARRAYSIZE(pHome->szBandRight), L"closes in %u:%02u", g_vault.dwLeft / 60,
            g_vault.dwLeft % 60);
        (VOID)StringCchCopyW(pHome->szTitle, ARRAYSIZE(pHome->szTitle), L"Vault open");
        break;
    default:
        pHome->idPage = IDD_HOME_V_CLOSED;
        pHome->art = NkArtVaultClosed;
        (VOID)StringCchCopyW(pHome->szTitle, ARRAYSIZE(pHome->szTitle), L"Vault closed");
        break;
    }
}

// with nothing to report, what comes next
static PCWSTR NextStep(VOID)
{
    PCWSTR szNext = L"Ready. Keep this machine offline.";
    if (g_vault.state == NkVaultNone)
    {
        szNext = L"Next: create the vault, or open it from one of its backups. Keep this machine offline.";
    }
    else if (g_vault.state == NkVaultFresh)
    {
        szNext = L"Next: back up the vault, before anything else.";
    }
    return szNext;
}

static VOID Render(_In_ HWND hHome)
{
    NK_HOME* pHome = (NK_HOME*)NkAlloc(sizeof(NK_HOME));
    WCHAR szName[NK_MAX_NAME + 1];
    WCHAR szDate[16];

    if (pHome == NULL)
    {
        NK_TRACE_HR(E_OUTOFMEMORY, L"NkAlloc(%Iu bytes, home page)", sizeof(NK_HOME));
        goto Cleanup;
    }
    RenderState(pHome);
    if (g_vault.root.pCert != NULL)
    {
        VaultName(szName, ARRAYSIZE(szName));
        (VOID)StringCchPrintfW(pHome->szName, ARRAYSIZE(pHome->szName), L"Vault %s", szName);
        NkFileTimeDisplay(&g_vault.root.pCert->pCertInfo->NotAfter, 0, szDate, ARRAYSIZE(szDate));
        (VOID)StringCchPrintfW(pHome->szMeta, ARRAYSIZE(pHome->szMeta), L"valid until %s", szDate);
        // the whole thumbprint, a link to the certificate
        NkGuiFormatThumbprintLink(g_vault.root.pCert, 5, pHome->szFoot, ARRAYSIZE(pHome->szFoot));
        pHome->pCert = g_vault.root.pCert;
    }
    (VOID)StringCchCopyW(pHome->szStatus, ARRAYSIZE(pHome->szStatus), (g_vault.szStatus[0] != L'\0') ? g_vault.szStatus : NextStep());
    pHome->fStatusError = g_vault.fStatusError;
    pHome->fStatusSuccess = g_vault.fStatusSuccess;
    NkGuiHomeShow(hHome, pHome);

Cleanup:
    NkFree(pHome);
}

static VOID OnExportCertificate(VOID)
{
    WCHAR szName[NK_MAX_NAME + 1];
    WCHAR szPath[MAX_PATH];
    WCHAR szText[MAX_PATH + 96];
    HRESULT hr = S_OK;

    if (g_vault.root.pCert == NULL)
    {
        goto Cleanup;
    }
    VaultName(szName, ARRAYSIZE(szName));
    // next to the backup of the vault, else a name alone: the picker opens in the default folder
    if (g_vault.szFolder[0] == L'\0' || FAILED(StringCchPrintfW(szPath, ARRAYSIZE(szPath), L"%s\\%s.cer", g_vault.szFolder, szName)))
    {
        hr = StringCchPrintfW(szPath, ARRAYSIZE(szPath), L"%s.cer", szName);
        if (FAILED(hr))
        {
            NK_TRACE_HR(hr, L"StringCchPrintfW(%s.cer)", szName);
            szPath[0] = L'\0';
        }
    }
    if (!NkUiPickFile(g_hSheet, TRUE, L"Root certificate (*.cer)", L"*.cer", L"cer", szPath, ARRAYSIZE(szPath)))
    {
        goto Cleanup;
    }
    hr = NkWriteFileReplace(szPath, g_vault.root.pCert->pbCertEncoded, g_vault.root.pCert->cbCertEncoded);
    if (FAILED(hr))
    {
        SetStatusError(L"The certificate was not written", hr);
        goto Cleanup;
    }
    (VOID)StringCchPrintfW(szText, ARRAYSIZE(szText), L"%s written: NeversKey works with it on the administrator workstations.", szPath);
    SetStatus(szText, FALSE);

Cleanup:
    return;
}

// the title of the open page: a test, the vault remembered, or any vault
static PCWSTR OpenTitle(VOID)
{
    PCWSTR szTitle = L"Open a vault";
    if (g_vault.fTest)
    {
        szTitle = L"Test the backups";
    }
    else if (g_vault.state == NkVaultClosed)
    {
        szTitle = L"Open the vault";
    }
    return szTitle;
}

// a vault never backed up is discarded: nothing depends on it yet. FALSE: kept
static BOOL OnCloseVault(_In_ HWND hDlg)
{
    BOOL fDone = TRUE;
    if (g_vault.state != NkVaultFresh)
    {
        CloseVault();
        SetStatus(L"Vault closed: the root key is erased from memory.", FALSE);
    }
    else if (!NkUiConfirm(hDlg, L"Discard this vault?", L"Its root key exists only in memory and was never backed up: it is erased, "
        L"and the vault with it. Nothing was prepared for it yet.", L"Discard"))
    {
        fDone = FALSE;
    }
    else if (FAILED(ForgetVault()))
    {
        SetStatus(L"Vault discarded: its root key is erased. Its certificate is still remembered here: forget it again.", TRUE);
    }
    else
    {
        SetStatus(L"Vault discarded: its root key is erased.", FALSE);
    }
    return fDone;
}

// FALSE: kept
static BOOL OnForgetVault(_In_ HWND hDlg)
{
    BOOL fDone = NkUiConfirm(hDlg, L"Forget this vault?", L"Its certificate is removed from this application. The backups are not "
        L"touched: open the vault again from one of them.", L"Forget");
    if (!fDone)
    {
        // nothing changed
    }
    else if (FAILED(ForgetVault()))
    {
        SetStatus(L"The vault is closed, but its certificate is still remembered here: forget it again.", TRUE);
    }
    else
    {
        SetStatus(L"Vault forgotten. The backups are not touched.", FALSE);
    }
    return fDone;
}

// FALSE: nothing was done, the window stays as it is
static BOOL RunHomeCommand(_In_ HWND hDlg, _In_ int id)
{
    BOOL fDone = TRUE;
    switch (id)
    {
    case IDC_V_CREATE:
        (VOID)NkGuiWizard(IDD_CREATE, 0, NULL);
        break;
    case IDC_V_OPEN:
    case IDC_V_TEST:
        g_vault.fTest = (id == IDC_V_TEST);
        (VOID)NkGuiWizard(IDD_OPEN, 0, OpenTitle());
        break;
    case IDC_V_CHECKSHARE:
        (VOID)NkGuiWizard(IDD_CHECKSHARE, 0, NULL);
        break;
    case IDC_V_BACKUP:
        (VOID)NkGuiWizard(IDD_BACKUP, 0, (g_vault.state == NkVaultFresh) ? NULL : L"Back up the vault again");
        break;
    case IDC_V_ISSUE:
    case IDC_V_ANSWER:
        if (g_vault.state == NkVaultFresh)
        {
            SetStatus(L"Back up the vault first.", TRUE);
        }
        else
        {
            // the destination of the issue page: a USB key here, or a request
            g_vault.fAnswer = (id == IDC_V_ANSWER);
            (VOID)NkGuiWizard(IDD_ISSUE, 0, g_vault.fAnswer ? L"Answer a request" : NULL);
        }
        break;
    case IDC_V_EXPORT:
        OnExportCertificate();
        break;
    case IDC_V_CLOSE:
        fDone = OnCloseVault(hDlg);
        break;
    case IDC_V_FORGET:
        fDone = OnForgetVault(hDlg);
        break;
    default:
        fDone = FALSE;
        break;
    }
    return fDone;
}

static VOID OnHomeCommand(_In_ HWND hDlg, _In_ int id)
{
    g_vault.dwLeft = NK_AUTO_CLOSE_S;
    if (RunHomeCommand(hDlg, id))
    {
        Render(hDlg);
    }
}

// the icon of each action of the main window
static const NK_HOME_GLYPH s_glyphs[] = {
    { IDC_V_CREATE, NK_GLYPH_ADD },
    { IDC_V_OPEN, NK_GLYPH_UNLOCK },
    { IDC_V_CHECKSHARE, NK_GLYPH_PEOPLE },
    { IDC_V_BACKUP, NK_GLYPH_SAVE },
    { IDC_V_ISSUE, NK_GLYPH_KEY },
    { IDC_V_ANSWER, NK_GLYPH_CERT },
    { IDC_V_EXPORT, NK_GLYPH_SHARE },
    { IDC_V_CLOSE, NK_GLYPH_LOCK },
    { IDC_V_TEST, NK_GLYPH_CHECK },
    { IDC_V_FORGET, NK_GLYPH_CANCEL },
};

// once a second: no countdown while an action of the vault is in use
static VOID OnCloseTimer(_In_ HWND hDlg)
{
    if (NkGuiInWizard())
    {
        g_vault.dwLeft = NK_AUTO_CLOSE_S;
    }
    else if (g_vault.state == NkVaultOpen)
    {
        if (g_vault.dwLeft > 0)
        {
            g_vault.dwLeft--;
        }
        if (g_vault.dwLeft == 0)
        {
            CloseVault();
            SetStatus(L"Vault closed by itself after 5 minutes without use: the root key is erased from memory.", FALSE);
        }
        Render(hDlg);
    }
}

static INT_PTR CALLBACK HomeProc(_In_ HWND hDlg, _In_ UINT message, _In_ WPARAM wParam, _In_ LPARAM lParam)
{
    INT_PTR result = FALSE;
    if (!NkGuiHomeDialogProc(hDlg, message, wParam, lParam, &result) && !NkUiDialogProc(hDlg, message, wParam, lParam, &result))
    {
        switch (message)
        {
        case WM_INITDIALOG:
            NkGuiHomeSetGlyphs(hDlg, s_glyphs, ARRAYSIZE(s_glyphs));
            g_vault.dwLeft = NK_AUTO_CLOSE_S;
            if (SetTimer(hDlg, NK_TIMER_CLOSE, 1000, NULL) == 0)
            {
                // the vault then stays open until closed by hand
                NK_TRACE_HR(NkHrLast(), L"SetTimer(automatic close of the vault)");
            }
            Render(hDlg);
            // the focus is on the main action of the page
            result = FALSE;
            break;
        case WM_TIMER:
            if (wParam == NK_TIMER_CLOSE)
            {
                OnCloseTimer(hDlg);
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
        case WM_DESTROY:
            (VOID)KillTimer(hDlg, NK_TIMER_CLOSE);
            result = FALSE;
            break;
        default:
            result = FALSE;
            break;
        }
    }
    return result;
}

static BOOL QueryClose(VOID)
{
    BOOL fClose = TRUE;
    if (g_vault.state == NkVaultFresh)
    {
        fClose = NkUiConfirm(g_hSheet, L"Close without a backup?", L"The root key of this vault exists only in memory: it is lost once the "
            L"window is closed, and so is every machine prepared for it.", L"Close and lose the key");
    }
    return fClose;
}

// --- create ------------------------------------------------------------------------------

static VOID OnCreate(_In_ HWND hDlg)
{
    WCHAR szName[NK_MAX_NAME + 1];
    WCHAR szYears[8];
    WCHAR szHex[65];
    WCHAR szText[160];
    NK_ROOT root = { 0 };
    HCURSOR hOld = NULL;
    DWORD dwBits = 3072;
    DWORD dwYears = 0;
    HRESULT hr = S_OK;

    NkGuiGetItemText(hDlg, IDC_NAME, szName, ARRAYSIZE(szName));
    NkGuiGetItemText(hDlg, IDC_YEARS, szYears, ARRAYSIZE(szYears));
    if (SendDlgItemMessageW(hDlg, IDC_BITS, CB_GETCURSEL, 0, 0) == 1)
    {
        dwBits = 4096;
    }
    dwYears = (DWORD)_wtoi(szYears);
    if (dwYears < 1 || dwYears > 50)
    {
        NkUiSetStatus(hDlg, L"The validity must be between 1 and 50 years.", TRUE);
        goto Cleanup;
    }
    if ((IsOpen() || g_vault.state == NkVaultClosed) && !NkUiConfirm(hDlg, L"Replace the vault of this application?", L"A new vault has "
        L"its own root key: machines prepared for the current one do not trust it. The backups of the current vault are not touched.",
        L"Create a new vault"))
    {
        goto Cleanup;
    }
    NkUiSetStatus(hDlg, L"Generating the root key\x2026", FALSE);
    (VOID)UpdateWindow(hDlg);
    hOld = SetCursor(LoadCursorW(NULL, IDC_WAIT));
    hr = NkCreateRoot(szName, dwBits, dwYears, &root);
    (VOID)SetCursor(hOld);
    if (FAILED(hr))
    {
        NkGuiShowError(hDlg, L"The vault was not created", hr);
        goto Cleanup;
    }
    TakeRoot(&root, NkVaultFresh);
    g_vault.szFolder[0] = L'\0';
    // the log goes with the first backup: it is written there before the backup
    NkHex(g_vault.root.Thumbprint, sizeof(g_vault.root.Thumbprint), szHex, ARRAYSIZE(szHex));
    hr = StringCchPrintfW(g_vault.szInitLog, ARRAYSIZE(g_vault.szInitLog), L"init root=\"%s\" sha256=%s rsa=%u years=%u", szName, szHex,
        dwBits, dwYears);
    if (FAILED(hr))
    {
        // the backups and the vault stay right: only the line that dates its creation is missing
        NK_TRACE_HR(hr, L"StringCchPrintfW(creation line of the vault %s)", szName);
        g_vault.szInitLog[0] = L'\0';
    }
    (VOID)StringCchPrintfW(szText, ARRAYSIZE(szText), L"Root key generated (RSA %u). Back it up now.", dwBits);
    RememberVault(szText);
    NkUiSetStatus(hDlg, L"", FALSE);
    NkGuiCloseWizard(hDlg);

Cleanup:
    return;
}

static BOOL ReadyCreate(_In_ HWND hDlg)
{
    return NkGuiHasText(hDlg, IDC_NAME);
}

static INT_PTR CALLBACK CreateProc(_In_ HWND hDlg, _In_ UINT message, _In_ WPARAM wParam, _In_ LPARAM lParam)
{
    INT_PTR result = FALSE;
    if (!NkGuiPageDialogProc(hDlg, message, wParam, lParam, &result))
    {
        switch (message)
        {
        case WM_INITDIALOG:
            (VOID)SendDlgItemMessageW(hDlg, IDC_BITS, CB_ADDSTRING, 0, (LPARAM)L"RSA 3072");
            (VOID)SendDlgItemMessageW(hDlg, IDC_BITS, CB_ADDSTRING, 0, (LPARAM)L"RSA 4096");
            (VOID)SendDlgItemMessageW(hDlg, IDC_BITS, CB_SETCURSEL, 0, 0);
            (VOID)SetDlgItemInt(hDlg, IDC_YEARS, NK_DEFAULT_ROOT_YEARS, FALSE);
            (VOID)SendDlgItemMessageW(hDlg, IDC_NAME, EM_LIMITTEXT, NK_MAX_NAME, 0);
            (VOID)SendDlgItemMessageW(hDlg, IDC_NAME, EM_SETCUEBANNER, TRUE, (LPARAM)L"Your organization, for instance contoso");
            result = TRUE;
            break;
        case WM_COMMAND:
            result = (LOWORD(wParam) == IDOK);
            if (result)
            {
                OnCreate(hDlg);
            }
            break;
        default:
            result = FALSE;
            break;
        }
    }
    return result;
}

// --- back up ------------------------------------------------------------------------------

typedef struct _NK_QR_DIALOG {
    NK_INIT_RESULT Result;      // pszQrText already freed
    BYTE qr[NK_QR_BUFFER_LEN];
    BOOL fPrinted;              // sent to a printer: what is known of the paper copy
} NK_QR_DIALOG;

_Ret_maybenull_
static HFONT CreatePrinterFont(_In_ HDC hdc, _In_ int points, _In_z_ PCWSTR szFace)
{
    LOGFONTW lf = { 0 };
    HFONT hFont = NULL;
    HRESULT hr = StringCchCopyW(lf.lfFaceName, ARRAYSIZE(lf.lfFaceName), szFace);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"font name %s", szFace);
        goto Cleanup;
    }
    lf.lfHeight = -MulDiv(points, GetDeviceCaps(hdc, LOGPIXELSY), 72);
    lf.lfCharSet = DEFAULT_CHARSET;
    hFont = CreateFontIndirectW(&lf);
    if (hFont == NULL)
    {
        NK_TRACE_HR(NkHrLast(), L"CreateFontIndirectW(%s, %d pt)", szFace, points);
    }

Cleanup:
    return hFont;
}

// the text of a printed page, under its QR code
typedef struct _NK_QR_PAGE {
    PCWSTR szTitle;
    PCWSTR szMono;              // the thumbprint, in a monospace font
    PCWSTR szText1;
    PCWSTR szText2;
} NK_QR_PAGE;

// the title, the QR code 120 mm wide, a monospace line, two lines of text
static VOID DrawQrPage(_In_ HDC hdc, _In_ const NK_QR_PAGE* pPage, _In_reads_bytes_(NK_QR_BUFFER_LEN) const BYTE* pbQr, _In_ HFONT hTitle,
    _In_ HFONT hText, _In_ HFONT hMono)
{
    int width = GetDeviceCaps(hdc, HORZRES);
    int dpiX = GetDeviceCaps(hdc, LOGPIXELSX);
    int dpiY = GetDeviceCaps(hdc, LOGPIXELSY);
    // QR code 120 mm wide, centred, 30 mm from the top
    int side = MulDiv(120, dpiX * 10, 254);
    int top = MulDiv(30, dpiY * 10, 254);
    RECT rcText = { 0, top / 2, width, top };
    RECT rcQr = { (width - side) / 2, top, (width + side) / 2, top + side };
    RECT rcInfo = { 0, rcQr.bottom + dpiY / 4, width, rcQr.bottom + dpiY / 2 };
    HGDIOBJ hOld = SelectObject(hdc, hTitle);

    (VOID)SetBkMode(hdc, TRANSPARENT);
    (VOID)DrawTextW(hdc, pPage->szTitle, -1, &rcText, DT_CENTER | DT_SINGLELINE | DT_NOPREFIX);
    NkGuiDrawQr(hdc, &rcQr, pbQr);
    (VOID)SelectObject(hdc, hMono);
    (VOID)DrawTextW(hdc, pPage->szMono, -1, &rcInfo, DT_CENTER | DT_SINGLELINE | DT_NOPREFIX);
    (VOID)SelectObject(hdc, hText);
    (VOID)OffsetRect(&rcInfo, 0, dpiY / 4);
    (VOID)DrawTextW(hdc, pPage->szText1, -1, &rcInfo, DT_CENTER | DT_SINGLELINE | DT_NOPREFIX);
    (VOID)OffsetRect(&rcInfo, 0, dpiY / 4);
    (VOID)DrawTextW(hdc, pPage->szText2, -1, &rcInfo, DT_CENTER | DT_SINGLELINE | DT_NOPREFIX);
    (VOID)SelectObject(hdc, hOld);
}

// one printed page
_Must_inspect_result_
static HRESULT PrintQrPage(_In_ HDC hdc, _In_ const NK_QR_PAGE* pPage, _In_reads_bytes_(NK_QR_BUFFER_LEN) const BYTE* pbQr)
{
    HFONT hTitle = NULL;
    HFONT hText = NULL;
    HFONT hMono = NULL;
    BOOL fPage = FALSE;
    HRESULT hr = S_OK;

    hTitle = CreatePrinterFont(hdc, 16, L"Segoe UI");
    hText = CreatePrinterFont(hdc, 9, L"Segoe UI");
    hMono = CreatePrinterFont(hdc, 9, L"Consolas");
    if (hTitle == NULL || hText == NULL || hMono == NULL)
    {
        hr = E_FAIL;
        goto Cleanup;
    }
    if (StartPage(hdc) <= 0)
    {
        hr = NK_TRACE_HR(NkHrLast(), L"StartPage(%s)", pPage->szTitle);
        goto Cleanup;
    }
    fPage = TRUE;
    DrawQrPage(hdc, pPage, pbQr, hTitle, hText, hMono);

Cleanup:
    if (fPage && EndPage(hdc) <= 0)
    {
        hr = NK_TRACE_HR(NkHrLast(), L"EndPage(%s)", pPage->szTitle);
    }
    if (hTitle != NULL)
    {
        (VOID)DeleteObject(hTitle);
    }
    if (hText != NULL)
    {
        (VOID)DeleteObject(hText);
    }
    if (hMono != NULL)
    {
        (VOID)DeleteObject(hMono);
    }
    return hr;
}

// the printer chosen, its document started; S_FALSE and NULL: cancelled
_Must_inspect_result_
static HRESULT StartPrint(_In_z_ PCWSTR szDocument, _Outptr_result_maybenull_ HDC* phdc)
{
    PRINTDLGW pd = { sizeof(pd) };
    DOCINFOW di = { sizeof(di), szDocument };
    DWORD dwError = 0;
    HRESULT hr = S_OK;

    *phdc = NULL;
    pd.hwndOwner = g_hSheet;
    pd.Flags = PD_RETURNDC | PD_NOPAGENUMS | PD_NOSELECTION | PD_HIDEPRINTTOFILE;
    if (!PrintDlgW(&pd))
    {
        // 0: the user cancelled
        dwError = CommDlgExtendedError();
        hr = S_FALSE;
        if (dwError != 0)
        {
            hr = E_FAIL;
            NK_TRACE_HR(hr, L"PrintDlgW: common dialog error 0x%04X", dwError);
        }
        goto Cleanup;
    }
    if (pd.hDC == NULL)
    {
        hr = NK_TRACE_HR(E_FAIL, L"PrintDlgW returned no printer");
        goto Cleanup;
    }
    if (StartDocW(pd.hDC, &di) <= 0)
    {
        hr = NK_TRACE_HR(NkHrLast(), L"StartDocW(%s)", szDocument);
        (VOID)DeleteDC(pd.hDC);
        goto Cleanup;
    }
    *phdc = pd.hDC;

Cleanup:
    if (pd.hDevMode != NULL)
    {
        (VOID)GlobalFree(pd.hDevMode);
    }
    if (pd.hDevNames != NULL)
    {
        (VOID)GlobalFree(pd.hDevNames);
    }
    return hr;
}

// the document ended, or abandoned after a page failed
_Must_inspect_result_
static HRESULT EndPrint(_In_ HDC hdc, _In_ HRESULT hrPages)
{
    HRESULT hr = hrPages;
    if (FAILED(hr))
    {
        (VOID)AbortDoc(hdc);
    }
    else if (EndDoc(hdc) <= 0)
    {
        hr = NK_TRACE_HR(NkHrLast(), L"EndDoc");
    }
    (VOID)DeleteDC(hdc);
    return hr;
}

// S_OK once sent to the printer; S_FALSE: cancelled
_Must_inspect_result_
static HRESULT PrintQr(_In_ const NK_INIT_RESULT* pResult, _In_reads_bytes_(NK_QR_BUFFER_LEN) const BYTE* pbQr)
{
    WCHAR szTitle[NK_MAX_NAME + 64];
    WCHAR szMono[64];
    NK_QR_PAGE page = { szTitle, szMono, L"This page alone restores the root key and its certificate, with the ceremony passphrase.",
        L"Keep it in a safe. Never photograph it or scan it on a connected device." };
    HDC hdc = NULL;
    HRESULT hr = StartPrint(L"NeversKey root key backup", &hdc);

    if (hr != S_OK || hdc == NULL)
    {
        goto Cleanup;
    }
    (VOID)StringCchPrintfW(szTitle, ARRAYSIZE(szTitle), L"NeversKey root key backup - %s", pResult->szRootName);
    (VOID)StringCchPrintfW(szMono, ARRAYSIZE(szMono), L"Thumbprint %s", pResult->szThumbprint);
    hr = PrintQrPage(hdc, &page, pbQr);
    hr = EndPrint(hdc, hr);

Cleanup:
    return hr;
}

// the shares just written, as QR codes, until the backup page closes: printed one per page
typedef struct _NK_SHARE_PRINT {
    DWORD count;
    DWORD threshold;
    WCHAR szRootName[NK_MAX_NAME + 1];
    WCHAR szThumbprint[41];
    BYTE rgQr[NK_SHARE_MAX_COUNT][NK_QR_BUFFER_LEN];
} NK_SHARE_PRINT;

#define NK_SHARE_PRINT_PROP L"NkSharePrint"

static VOID FreeSharePrint(_In_ HWND hDlg)
{
    NK_SHARE_PRINT* p = (NK_SHARE_PRINT*)RemovePropW(hDlg, NK_SHARE_PRINT_PROP);
    if (p != NULL)
    {
        NkSecureFree(p, sizeof(*p));
    }
}

// S_OK once sent to the printer; S_FALSE: cancelled, or nothing to print
_Must_inspect_result_
static HRESULT PrintShares(_In_ HWND hDlg)
{
    const NK_SHARE_PRINT* p = (const NK_SHARE_PRINT*)GetPropW(hDlg, NK_SHARE_PRINT_PROP);
    WCHAR szTitle[NK_MAX_NAME + 64];
    WCHAR szMono[64];
    WCHAR szText[160];
    NK_QR_PAGE page = { szTitle, szMono, szText, L"Keep it in a safe. Never photograph it or scan it on a connected device." };
    HDC hdc = NULL;
    HRESULT hr = S_FALSE;

    if (p == NULL)
    {
        goto Cleanup;
    }
    hr = StartPrint(L"NeversKey shares", &hdc);
    if (hr != S_OK || hdc == NULL)
    {
        goto Cleanup;
    }
    (VOID)StringCchPrintfW(szMono, ARRAYSIZE(szMono), L"Thumbprint %s", p->szThumbprint);
    (VOID)StringCchPrintfW(szText, ARRAYSIZE(szText), L"Any %u of the %u shares rebuild the root key of the vault. Custodian: "
        L"______________________", p->threshold, p->count);
    for (DWORD i = 0; i < p->count && i < NK_SHARE_MAX_COUNT && SUCCEEDED(hr); i++)
    {
        (VOID)StringCchPrintfW(szTitle, ARRAYSIZE(szTitle), L"NeversKey share %u of %u - %s", i + 1, p->count, p->szRootName);
        hr = PrintQrPage(hdc, &page, p->rgQr[i]);
    }
    hr = EndPrint(hdc, hr);

Cleanup:
    return hr;
}

// closed before the page was printed: the file is the only copy so far, said on
// the main window (the backup itself is written and was read back). TRUE: the
// page stays open
static BOOL KeepUnprintedPage(_In_ HWND hDlg, _In_ const NK_QR_DIALOG* pData)
{
    WCHAR szInfo[1024];
    BOOL fKeep = FALSE;

    (VOID)StringCchPrintfW(szInfo, ARRAYSIZE(szInfo), L"The backup is written and was read back, but its only copy is the file %s on this "
        L"machine until the page is printed.", pData->Result.szQrSvgFile);
    if (!NkUiConfirm(hDlg, L"Close without printing the page?", szInfo, L"Close without printing"))
    {
        (VOID)SetWindowLongPtrW(hDlg, DWLP_MSGRESULT, TRUE);
        fKeep = TRUE;
    }
    else
    {
        (VOID)StringCchPrintfW(szInfo, ARRAYSIZE(szInfo), L"Backup page not printed: print %s, then keep the page in a safe, apart from "
            L"its passphrase.", pData->Result.szQrSvgFile);
        g_vault.fUnprinted = TRUE;
        SetStatus(szInfo, TRUE);
    }
    return fKeep;
}

static VOID InitQrPage(_In_ HWND hDlg, _In_ const NK_QR_DIALOG* pData)
{
    WCHAR szInfo[1024];
    (VOID)StringCchPrintfW(szInfo, ARRAYSIZE(szInfo),
        L"The backup of vault \"%s\" is written and was read back. This QR code, printed, is the whole backup of the key and its "
        L"certificate. Until it is printed, the only copy is a file on this machine: print it, check the page, then keep it in a safe, "
        L"apart from its passphrase.\n\nThumbprint %s",
        pData->Result.szRootName, pData->Result.szThumbprint);
    (VOID)SetDlgItemTextW(hDlg, IDC_QRINFO, szInfo);
}

// sent to the printer: whether the page came out right is for the custodian to see
static VOID OnPrintQr(_In_ HWND hDlg, _Inout_ NK_QR_DIALOG* pData)
{
    HRESULT hr = PrintQr(&pData->Result, pData->qr);
    if (FAILED(hr))
    {
        NkGuiShowError(hDlg, L"The page was not printed", hr);
    }
    else if (hr == S_OK)
    {
        pData->fPrinted = TRUE;
        g_vault.fUnprinted = FALSE;
        SetStatus(L"Backup page sent to the printer. Check that it printed whole, then keep it in a safe, apart from its passphrase.",
            FALSE);
        (VOID)NkGuiReportDone(hDlg, L"Page sent to the printer", L"Check that the page printed whole and that its QR code is sharp. Keep it in a "
            L"safe, apart from its passphrase. Never photograph it or scan it on a connected device.", NULL);
    }
}

static INT_PTR CALLBACK QrProc(_In_ HWND hDlg, _In_ UINT message, _In_ WPARAM wParam, _In_ LPARAM lParam)
{
    INT_PTR result = FALSE;
    NK_QR_DIALOG* pData = (NK_QR_DIALOG*)GetWindowLongPtrW(hDlg, DWLP_USER);

    if (message == WM_NOTIFY && ((LPNMHDR)lParam)->code == PSN_QUERYCANCEL && pData != NULL && !pData->fPrinted &&
        KeepUnprintedPage(hDlg, pData))
    {
        result = TRUE;
    }
    else if (!NkGuiPageDialogProc(hDlg, message, wParam, lParam, &result))
    {
        switch (message)
        {
        case WM_INITDIALOG:
            pData = (NK_QR_DIALOG*)((const PROPSHEETPAGEW*)lParam)->lParam;
            (VOID)SetWindowLongPtrW(hDlg, DWLP_USER, (LONG_PTR)pData);
            if (pData != NULL)
            {
                InitQrPage(hDlg, pData);
            }
            result = TRUE;
            break;
        case WM_NK_UPDATE:
            // the backup is written: nothing left to cancel
            PropSheet_SetButtonText(g_hSheet, PSWIZB_CANCEL, L"Close");
            result = FALSE;
            break;
        case WM_NOTIFY:
            result = (NkGuiIsLinkClick(lParam, IDC_OPENFOLDER) && pData != NULL);
            if (result)
            {
                NkGuiOpenFolderOf(pData->Result.szQrSvgFile);
            }
            break;
        case WM_DESTROY:
            if (pData != NULL)
            {
                SecureZeroMemory(pData, sizeof(*pData));
                NkFree(pData);
                (VOID)SetWindowLongPtrW(hDlg, DWLP_USER, 0);
            }
            result = FALSE;
            break;
        case WM_DRAWITEM:
            result = (wParam == IDC_QR && pData != NULL);
            if (result)
            {
                NkGuiDrawQr(((LPDRAWITEMSTRUCT)lParam)->hDC, &((LPDRAWITEMSTRUCT)lParam)->rcItem, pData->qr);
            }
            break;
        case WM_COMMAND:
            result = (LOWORD(wParam) == IDOK);
            if (result && pData != NULL)
            {
                OnPrintQr(hDlg, pData);
            }
            break;
        default:
            result = FALSE;
            break;
        }
    }
    return result;
}

// passphrase of one share: typed by its custodian when the share is read, or
// chosen (and confirmed) when the shares are written
typedef struct _NK_PASS_DIALOG {
    DWORD dwIndex;
    DWORD dwCount;
    BOOL fConfirm;
    PWSTR sz;
    DWORD cch;
} NK_PASS_DIALOG;

static VOID InitSharePass(_In_ HWND hDlg, _In_ const NK_PASS_DIALOG* pData)
{
    WCHAR szInfo[256];
    if (pData->fConfirm)
    {
        (VOID)StringCchPrintfW(szInfo, ARRAYSIZE(szInfo), L"Hand the keyboard to custodian %u of %u; the others look away. They choose the "
            L"passphrase of their share, 12 characters or more: it is needed with the share to open the vault.", pData->dwIndex,
            pData->dwCount);
    }
    else
    {
        (VOID)StringCchPrintfW(szInfo, ARRAYSIZE(szInfo), L"Hand the keyboard to the custodian of share %u of %u; the others look away. "
            L"They type the passphrase of their share.", pData->dwIndex, pData->dwCount);
    }
    (VOID)SetDlgItemTextW(hDlg, IDC_QRINFO, szInfo);
    (VOID)SendDlgItemMessageW(hDlg, IDC_PASS1, EM_LIMITTEXT, NK_MAX_PASSPHRASE, 0);
    (VOID)SendDlgItemMessageW(hDlg, IDC_PASS2, EM_LIMITTEXT, NK_MAX_PASSPHRASE, 0);
    if (!pData->fConfirm)
    {
        (VOID)ShowWindow(GetDlgItem(hDlg, IDC_PASS2), SW_HIDE);
        (VOID)ShowWindow(GetDlgItem(hDlg, IDC_PASSLABEL), SW_HIDE);
    }
}

// the passphrases typed are checked, then given to pData; never traced
static VOID OnSharePass(_In_ HWND hDlg, _Inout_ NK_PASS_DIALOG* pData)
{
    WCHAR szPass1[NK_MAX_PASSPHRASE + 1];
    WCHAR szPass2[NK_MAX_PASSPHRASE + 1];
    HRESULT hr = S_OK;

    NkGuiTakePassphrase(hDlg, IDC_PASS1, szPass1, ARRAYSIZE(szPass1));
    NkGuiTakePassphrase(hDlg, IDC_PASS2, szPass2, ARRAYSIZE(szPass2));
    if (pData->fConfirm && wcscmp(szPass1, szPass2) != 0)
    {
        NkUiSetStatus(hDlg, L"The passphrases differ.", TRUE);
        goto Cleanup;
    }
    if (pData->fConfirm && FAILED(NkCheckPassphrase(szPass1)))
    {
        NkUiSetStatus(hDlg, L"The passphrase must have at least 12 characters.", TRUE);
        goto Cleanup;
    }
    hr = StringCchCopyW(pData->sz, pData->cch, szPass1);
    if (FAILED(hr))
    {
        // a passphrase cut would not open the share: refused
        NK_TRACE_HR(hr, L"passphrase of share %lu longer than its buffer (%lu characters)", pData->dwIndex, pData->cch);
        SecureZeroMemory(pData->sz, (SIZE_T)pData->cch * sizeof(WCHAR));
        NkGuiShowError(hDlg, L"The passphrase was not taken", hr);
        goto Cleanup;
    }
    NkGuiEndPage(hDlg, IDOK);

Cleanup:
    SecureZeroMemory(szPass1, sizeof(szPass1));
    SecureZeroMemory(szPass2, sizeof(szPass2));
}

static INT_PTR CALLBACK SharePassProc(_In_ HWND hDlg, _In_ UINT message, _In_ WPARAM wParam, _In_ LPARAM lParam)
{
    INT_PTR result = FALSE;
    NK_PASS_DIALOG* pData = (NK_PASS_DIALOG*)GetWindowLongPtrW(hDlg, DWLP_USER);

    if (!NkGuiPageDialogProc(hDlg, message, wParam, lParam, &result))
    {
        switch (message)
        {
        case WM_INITDIALOG:
            pData = (NK_PASS_DIALOG*)((const PROPSHEETPAGEW*)lParam)->lParam;
            (VOID)SetWindowLongPtrW(hDlg, DWLP_USER, (LONG_PTR)pData);
            if (pData != NULL)
            {
                InitSharePass(hDlg, pData);
            }
            result = TRUE;
            break;
        case WM_COMMAND:
            result = (LOWORD(wParam) == IDOK);
            if (result && pData != NULL)
            {
                OnSharePass(hDlg, pData);
            }
            break;
        default:
            result = FALSE;
            break;
        }
    }
    return result;
}

static BOOL RunSharePass(_In_ NK_PASS_DIALOG* pData)
{
    WCHAR szTitle[32];
    (VOID)StringCchPrintfW(szTitle, ARRAYSIZE(szTitle), L"Custodian %u of %u", pData->dwIndex, pData->dwCount);
    return NkGuiRunModalPage(IDD_SHAREPASS, (LPARAM)pData, szTitle) == IDOK;
}

static BOOL IsSharesBackup(_In_ HWND hDlg)
{
    return SendDlgItemMessageW(hDlg, IDC_KIND, CB_GETCURSEL, 0, 0) == 1;
}

static VOID UpdateBackupKind(_In_ HWND hDlg)
{
    static const int rgPaper[] = { IDC_PASS1LABEL, IDC_PASS1, IDC_PASS2LABEL, IDC_PASS2, IDC_BACKUPFILES };
    static const int rgShares[] = { IDC_THRESHOLDLABEL, IDC_THRESHOLD, IDC_OFLABEL, IDC_COUNT, IDC_COUNTLABEL, IDC_PROTECT };
    BOOL fShares = IsSharesBackup(hDlg);
    for (DWORD i = 0; i < ARRAYSIZE(rgPaper); i++)
    {
        NkGuiShowControl(hDlg, rgPaper[i], !fShares);
    }
    for (DWORD i = 0; i < ARRAYSIZE(rgShares); i++)
    {
        NkGuiShowControl(hDlg, rgShares[i], fShares);
    }
}

// The creation of the vault goes to the log of its first backup, before the
// backup itself; kept for the next try when it cannot be written. S_OK also
// when there is nothing to write.
_Must_inspect_result_
static HRESULT LogInit(_In_z_ PCWSTR szDir)
{
    HRESULT hr = S_OK;
    if (g_vault.szInitLog[0] != L'\0')
    {
        hr = NkAppendLog(szDir, g_vault.szInitLog);
        if (SUCCEEDED(hr))
        {
            g_vault.szInitLog[0] = L'\0';
        }
    }
    return hr;
}

// a backup written: the vault is saved; its folder keeps the backups and the log
static VOID Saved(_In_z_ PCWSTR szDir, _In_z_ PCWSTR szDone)
{
    HRESULT hr = StringCchCopyW(g_vault.szFolder, ARRAYSIZE(g_vault.szFolder), szDir);
    if (FAILED(hr))
    {
        // the folder is then asked again at the next backup
        NK_TRACE_HR(hr, L"StringCchCopyW(folder of the vault %s)", szDir);
        g_vault.szFolder[0] = L'\0';
    }
    g_vault.state = NkVaultOpen;
    g_vault.dwLeft = NK_AUTO_CLOSE_S;
    RememberVault(szDone);
}

// the passphrases of the page typed match and are acceptable; never traced
static BOOL CheckPaperPassphrase(_In_ HWND hDlg, _In_z_ PCWSTR szPass1, _In_z_ PCWSTR szPass2)
{
    BOOL fOk = FALSE;
    if (wcscmp(szPass1, szPass2) != 0)
    {
        NkUiSetStatus(hDlg, L"The passphrases differ.", TRUE);
    }
    else if (FAILED(NkCheckPassphrase(szPass1)))
    {
        NkUiSetStatus(hDlg, L"The passphrase must have at least 12 characters, or be left empty.", TRUE);
    }
    else if (szPass1[0] == L'\0' && !NkUiConfirm(hDlg, L"Print the key without a passphrase?",
        L"The printed page will be the root key itself: whoever reads or photographs it can issue NeversKeys. Only the safe protects it.\n\n"
        L"With Shamir shares, each custodian can still protect their share.", L"Print without a passphrase"))
    {
        NkUiSetStatus(hDlg, L"Nothing was written.", FALSE);
    }
    else
    {
        fOk = TRUE;
    }
    return fOk;
}

// the page to print, on the next page of the wizard; FALSE: it cannot be shown
static BOOL ShowQrPage(_In_ HWND hDlg, _In_ const NK_INIT_RESULT* pResult)
{
    static HPROPSHEETPAGE s_hQrPage = NULL;
    NK_QR_DIALOG* pQr = NULL;
    BOOL fShown = FALSE;

    if (pResult->pszQrText == NULL)
    {
        NK_TRACE(NkTraceError, L"backup written without the text of its QR code");
        goto Cleanup;
    }
    pQr = (NK_QR_DIALOG*)NkAlloc(sizeof(NK_QR_DIALOG));
    if (pQr == NULL)
    {
        NK_TRACE_HR(E_OUTOFMEMORY, L"NkAlloc(%Iu bytes, backup page)", sizeof(NK_QR_DIALOG));
        goto Cleanup;
    }
    if (!NkQrEncode(pResult->pszQrText, pQr->qr))
    {
        NK_TRACE(NkTraceError, L"NkQrEncode(backup page) failed");
        goto Cleanup;
    }
    pQr->Result = *pResult;
    pQr->Result.pszQrText = NULL;
    if (s_hQrPage != NULL)
    {
        NkGuiRemovePage(s_hQrPage);
    }
    s_hQrPage = NkGuiAddPage(IDD_QR, (LPARAM)pQr, NULL);
    if (s_hQrPage == NULL)
    {
        NK_TRACE_HR(NkHrLast(), L"NkGuiAddPage(IDD_QR)");
        goto Cleanup;
    }
    // the page frees it
    pQr = NULL;
    NkGuiGoToPage(hDlg, IDD_QR, FALSE);
    fShown = TRUE;

Cleanup:
    if (pQr != NULL)
    {
        SecureZeroMemory(pQr, sizeof(*pQr));
        NkFree(pQr);
    }
    return fShown;
}

static VOID OnBackupPaper(_In_ HWND hDlg, _In_z_ PCWSTR szDir)
{
    WCHAR szPass1[NK_MAX_PASSPHRASE + 1];
    WCHAR szPass2[NK_MAX_PASSPHRASE + 1];
    NK_INIT_RESULT result = { 0 };
    HCURSOR hOld = NULL;
    HRESULT hr = S_OK;

    NkGuiTakePassphrase(hDlg, IDC_PASS1, szPass1, ARRAYSIZE(szPass1));
    NkGuiTakePassphrase(hDlg, IDC_PASS2, szPass2, ARRAYSIZE(szPass2));
    if (!CheckPaperPassphrase(hDlg, szPass1, szPass2))
    {
        goto Cleanup;
    }
    hr = LogInit(szDir);
    if (FAILED(hr))
    {
        NkGuiShowError(hDlg, L"The creation of the vault was not written to the issuance log: nothing was backed up", hr);
        goto Cleanup;
    }
    NkUiSetStatus(hDlg, L"Writing the backup and reading it back\x2026", FALSE);
    (VOID)UpdateWindow(hDlg);
    hOld = SetCursor(LoadCursorW(NULL, IDC_WAIT));
    hr = NkRunBackup(&g_vault.root, szDir, szPass1, IsDlgButtonChecked(hDlg, IDC_BACKUPFILES) == BST_CHECKED, &result);
    (VOID)SetCursor(hOld);
    if (hr == HRESULT_FROM_WIN32(ERROR_FILE_EXISTS))
    {
        NkGuiShowError(hDlg, L"This folder already holds a backup of this vault, choose another one", hr);
        goto Cleanup;
    }
    if (FAILED(hr))
    {
        NkGuiShowError(hDlg, L"The backup was not written", hr);
        goto Cleanup;
    }
    Saved(szDir, L"Backup written and read back, not printed yet.");
    NkUiSetStatus(hDlg, L"", FALSE);
    if (!ShowQrPage(hDlg, &result))
    {
        SetStatus(L"Backup written, but its QR code cannot be shown: print the .svg file of the folder.", TRUE);
        NkGuiCloseWizard(hDlg);
    }

Cleanup:
    NkFree(result.pszQrText);
    SecureZeroMemory(szPass1, sizeof(szPass1));
    SecureZeroMemory(szPass2, sizeof(szPass2));
}

// how many custodians, how many needed; FALSE: refused, said on the page
_Success_(return != FALSE)
static BOOL ReadShareCount(_In_ HWND hDlg, _Out_ UINT* pThreshold, _Out_ UINT* pCount)
{
    WCHAR szText[160];
    BOOL fOk = TRUE;
    *pThreshold = GetDlgItemInt(hDlg, IDC_THRESHOLD, NULL, FALSE);
    *pCount = GetDlgItemInt(hDlg, IDC_COUNT, NULL, FALSE);
    if (*pThreshold < 2 || *pCount < *pThreshold || *pCount > NK_SHARE_MAX_COUNT)
    {
        (VOID)StringCchPrintfW(szText, ARRAYSIZE(szText), L"Choose 2 to %u custodians, and need at most that many to open the vault (for "
            L"instance 3 of 5).", NK_SHARE_MAX_COUNT);
        NkUiSetStatus(hDlg, szText, TRUE);
        fOk = FALSE;
    }
    return fOk;
}

// each custodian chooses the passphrase of their share; S_FALSE: one of them cancelled
_Must_inspect_result_
static HRESULT AskSharePassphrases(_In_range_(2, NK_SHARE_MAX_COUNT) UINT count, _Out_writes_(NK_SHARE_MAX_COUNT) PWSTR* rgszPass)
{
    HRESULT hr = S_OK;
    ZeroMemory(rgszPass, NK_SHARE_MAX_COUNT * sizeof(PWSTR));
    for (UINT i = 0; i < count && hr == S_OK; i++)
    {
        rgszPass[i] = (PWSTR)NkSecureAlloc((NK_MAX_PASSPHRASE + 1) * sizeof(WCHAR));
        if (rgszPass[i] == NULL)
        {
            hr = NK_TRACE_HR(E_OUTOFMEMORY, L"NkSecureAlloc(passphrase of share %u)", i + 1);
        }
        else
        {
            NK_PASS_DIALOG data = { i + 1, count, TRUE, rgszPass[i], NK_MAX_PASSPHRASE + 1 };
            hr = RunSharePass(&data) ? S_OK : S_FALSE;
        }
    }
    return hr;
}

// the shares to print, kept while this page is open; FALSE: they cannot be printed from here
static BOOL KeepSharePrint(_In_ HWND hDlg, _In_ const NK_SPLIT_RESULT* pResult, _In_range_(2, NK_SHARE_MAX_COUNT) UINT count,
    _In_ UINT threshold)
{
    NK_SHARE_PRINT* pPrint = (NK_SHARE_PRINT*)NkSecureAlloc(sizeof(NK_SHARE_PRINT));
    BOOL fPrint = (pPrint != NULL);

    FreeSharePrint(hDlg);
    if (pPrint == NULL)
    {
        NK_TRACE_HR(E_OUTOFMEMORY, L"NkSecureAlloc(%Iu bytes, shares to print)", sizeof(NK_SHARE_PRINT));
        goto Cleanup;
    }
    for (UINT i = 0; fPrint && i < count; i++)
    {
        fPrint = (pResult->rgpszText[i] != NULL && NkQrEncode(pResult->rgpszText[i], pPrint->rgQr[i]));
    }
    if (!fPrint)
    {
        NK_TRACE(NkTraceError, L"NkQrEncode(shares) failed");
        goto Cleanup;
    }
    pPrint->count = count;
    pPrint->threshold = threshold;
    VaultName(pPrint->szRootName, ARRAYSIZE(pPrint->szRootName));
    // a thumbprint cut is only a line printed short
    (VOID)StringCchCopyW(pPrint->szThumbprint, ARRAYSIZE(pPrint->szThumbprint), pResult->szThumbprint);
    if (!SetPropW(hDlg, NK_SHARE_PRINT_PROP, pPrint))
    {
        NK_TRACE_HR(NkHrLast(), L"SetPropW(%s)", NK_SHARE_PRINT_PROP);
        fPrint = FALSE;
        goto Cleanup;
    }
    pPrint = NULL;

Cleanup:
    if (pPrint != NULL)
    {
        NkSecureFree(pPrint, sizeof(NK_SHARE_PRINT));
    }
    return fPrint;
}

// the next step: the shares printed, one page per custodian, as often as needed;
// not on paper until printed: said on the main window, as for the backup page
static VOID OfferSharePrint(_In_ HWND hDlg, _In_z_ PCWSTR szDir, _In_ UINT count, _In_ UINT threshold, _In_ BOOL fPrint)
{
    WCHAR szMain[96];
    WCHAR szText[256 + MAX_PATH];
    BOOL fPrinted = FALSE;
    HRESULT hr = S_OK;

    (VOID)StringCchPrintfW(szMain, ARRAYSIZE(szMain), L"%u shares written and read back", count);
    if (fPrint)
    {
        (VOID)StringCchPrintfW(szText, ARRAYSIZE(szText), L"Any %u of them rebuild the root key. Print them now, one page per custodian; "
            L"their files are in %s.", threshold, szDir);
    }
    else
    {
        (VOID)StringCchPrintfW(szText, ARRAYSIZE(szText), L"Any %u of them rebuild the root key. Print each .svg file of %s for its "
            L"custodian.", threshold, szDir);
    }
    while (NkGuiReportDone(hDlg, szMain, szText, fPrint ? L"Print the shares" : NULL))
    {
        hr = PrintShares(hDlg);
        if (FAILED(hr))
        {
            NkGuiShowError(hDlg, L"The shares were not printed", hr);
        }
        else if (hr == S_OK)
        {
            fPrinted = TRUE;
            (VOID)StringCchCopyW(szMain, ARRAYSIZE(szMain), L"Shares sent to the printer");
            (VOID)StringCchCopyW(szText, ARRAYSIZE(szText), L"Hand each page to its custodian, and write their name on it.");
        }
    }
    g_vault.fUnprinted = !fPrinted;
    if (!fPrinted)
    {
        (VOID)StringCchPrintfW(szText, ARRAYSIZE(szText), L"Shares not printed: print each .svg file of %s for its custodian, then hand it "
            L"over.", szDir);
        SetStatus(szText, TRUE);
    }
}

static VOID OnBackupShares(_In_ HWND hDlg, _In_z_ PCWSTR szDir)
{
    WCHAR szText[160];
    WCHAR szCert[MAX_PATH];
    PWSTR rgszPass[NK_SHARE_MAX_COUNT] = { 0 };
    NK_SPLIT_RESULT* pResult = NULL;
    HCURSOR hOld = NULL;
    UINT threshold = 0;
    UINT count = 0;
    BOOL fPrint = FALSE;
    HRESULT hr = S_OK;

    if (!ReadShareCount(hDlg, &threshold, &count))
    {
        goto Cleanup;
    }
    pResult = (NK_SPLIT_RESULT*)NkAlloc(sizeof(NK_SPLIT_RESULT));
    if (pResult == NULL)
    {
        hr = NK_TRACE_HR(E_OUTOFMEMORY, L"NkAlloc(%Iu bytes, shares)", sizeof(NK_SPLIT_RESULT));
        NkGuiShowError(hDlg, L"The shares were not written", hr);
        goto Cleanup;
    }
    if (IsDlgButtonChecked(hDlg, IDC_PROTECT) == BST_CHECKED)
    {
        hr = AskSharePassphrases(count, rgszPass);
        if (hr == S_FALSE)
        {
            NkUiSetStatus(hDlg, L"Nothing was written.", FALSE);
            goto Cleanup;
        }
        if (FAILED(hr))
        {
            NkGuiShowError(hDlg, L"The shares were not written", hr);
            goto Cleanup;
        }
    }
    hr = LogInit(szDir);
    if (FAILED(hr))
    {
        NkGuiShowError(hDlg, L"The creation of the vault was not written to the issuance log: nothing was backed up", hr);
        goto Cleanup;
    }
    NkUiSetStatus(hDlg, L"Writing the shares and reading them back\x2026", FALSE);
    (VOID)UpdateWindow(hDlg);
    hOld = SetCursor(LoadCursorW(NULL, IDC_WAIT));
    hr = NkSplitRoot(&g_vault.root, szDir, (BYTE)threshold, (BYTE)count, (const PCWSTR*)rgszPass, pResult);
    if (SUCCEEDED(hr))
    {
        hr = NkSaveRootCertificate(szDir, &g_vault.root, szCert);
    }
    (VOID)SetCursor(hOld);
    if (FAILED(hr))
    {
        NkGuiShowError(hDlg, L"The shares were not written", hr);
        goto Cleanup;
    }
    fPrint = KeepSharePrint(hDlg, pResult, count, threshold);
    (VOID)StringCchPrintfW(szText, ARRAYSIZE(szText), L"%u shares written and read back: any %u of them rebuild the root key.", count,
        threshold);
    Saved(szDir, szText);
    OfferSharePrint(hDlg, szDir, count, threshold, fPrint);

Cleanup:
    for (UINT i = 0; i < NK_SHARE_MAX_COUNT; i++)
    {
        NkSecureFree(rgszPass[i], (NK_MAX_PASSPHRASE + 1) * sizeof(WCHAR));
    }
    if (pResult != NULL)
    {
        NkFreeSplitResult(pResult);
        NkFree(pResult);
    }
}

static BOOL ReadyBackup(_In_ HWND hDlg)
{
    return NkGuiHasText(hDlg, IDC_OUTDIR) && IsOpen();
}

// what the backup page says, and the folder of the vault, else the default one
static VOID ActivateBackup(_In_ HWND hDlg)
{
    WCHAR szDir[MAX_PATH];
    (VOID)SetDlgItemTextW(hDlg, IDC_NOTE, (g_vault.state == NkVaultFresh) ?
        L"The root key exists only in memory. The page to print is the whole backup of the key and its certificate; the shares "
        L"split it among custodians. Keep the page and its passphrase in different places." :
        L"The earlier backups stay valid: this one is one more copy to keep safe. Only a new vault makes them useless.");
    if (!NkGuiHasText(hDlg, IDC_OUTDIR))
    {
        if (g_vault.szFolder[0] != L'\0')
        {
            (VOID)SetDlgItemTextW(hDlg, IDC_OUTDIR, g_vault.szFolder);
        }
        else
        {
            NkUiDefaultFolder(szDir, ARRAYSIZE(szDir));
            (VOID)SetDlgItemTextW(hDlg, IDC_OUTDIR, szDir);
        }
    }
}

static VOID InitBackup(_In_ HWND hDlg)
{
    (VOID)SendDlgItemMessageW(hDlg, IDC_KIND, CB_ADDSTRING, 0, (LPARAM)L"A page to print (QR code)");
    (VOID)SendDlgItemMessageW(hDlg, IDC_KIND, CB_ADDSTRING, 0, (LPARAM)L"Shares among custodians");
    (VOID)SendDlgItemMessageW(hDlg, IDC_KIND, CB_SETCURSEL, 0, 0);
    (VOID)SendDlgItemMessageW(hDlg, IDC_PASS1, EM_LIMITTEXT, NK_MAX_PASSPHRASE, 0);
    (VOID)SendDlgItemMessageW(hDlg, IDC_PASS2, EM_LIMITTEXT, NK_MAX_PASSPHRASE, 0);
    (VOID)SendDlgItemMessageW(hDlg, IDC_PASS1, EM_SETCUEBANNER, TRUE, (LPARAM)L"12 characters or more, or none");
    (VOID)SetDlgItemInt(hDlg, IDC_THRESHOLD, 3, FALSE);
    (VOID)SetDlgItemInt(hDlg, IDC_COUNT, 5, FALSE);
    (VOID)SendDlgItemMessageW(hDlg, IDC_THRESHOLD, EM_LIMITTEXT, 2, 0);
    (VOID)SendDlgItemMessageW(hDlg, IDC_COUNT, EM_LIMITTEXT, 2, 0);
    UpdateBackupKind(hDlg);
}

// the folder created when needed, then the backup of the kind chosen
static VOID OnBackup(_In_ HWND hDlg)
{
    WCHAR szDir[MAX_PATH];
    int iError = ERROR_SUCCESS;
    HRESULT hr = S_OK;

    NkGuiGetItemText(hDlg, IDC_OUTDIR, szDir, ARRAYSIZE(szDir));
    iError = SHCreateDirectoryExW(NULL, szDir, NULL);
    if (iError != ERROR_SUCCESS && iError != ERROR_ALREADY_EXISTS && iError != ERROR_FILE_EXISTS)
    {
        hr = NK_TRACE_WIN32((DWORD)iError, L"SHCreateDirectoryExW(%s)", szDir);
        NkGuiShowError(hDlg, L"The backup folder was not created", hr);
    }
    else if (IsSharesBackup(hDlg))
    {
        OnBackupShares(hDlg, szDir);
    }
    else
    {
        OnBackupPaper(hDlg, szDir);
    }
}

static VOID OnBrowseBackup(_In_ HWND hDlg)
{
    WCHAR szDir[MAX_PATH];
    NkGuiGetItemText(hDlg, IDC_OUTDIR, szDir, ARRAYSIZE(szDir));
    if (NkUiPickFolder(hDlg, szDir, ARRAYSIZE(szDir)))
    {
        (VOID)SetDlgItemTextW(hDlg, IDC_OUTDIR, szDir);
    }
}

static INT_PTR CALLBACK BackupProc(_In_ HWND hDlg, _In_ UINT message, _In_ WPARAM wParam, _In_ LPARAM lParam)
{
    INT_PTR result = FALSE;
    if (!NkGuiPageDialogProc(hDlg, message, wParam, lParam, &result))
    {
        switch (message)
        {
        case WM_INITDIALOG:
            InitBackup(hDlg);
            result = TRUE;
            break;
        case WM_NOTIFY:
            if (((LPNMHDR)lParam)->code == PSN_SETACTIVE)
            {
                ActivateBackup(hDlg);
            }
            result = FALSE;
            break;
        case WM_COMMAND:
            result = TRUE;
            if (LOWORD(wParam) == IDC_KIND && HIWORD(wParam) == CBN_SELCHANGE)
            {
                UpdateBackupKind(hDlg);
            }
            else if (LOWORD(wParam) == IDC_BROWSE_DIR)
            {
                OnBrowseBackup(hDlg);
            }
            else if (LOWORD(wParam) == IDOK)
            {
                OnBackup(hDlg);
            }
            else if (LOWORD(wParam) != IDC_KIND)
            {
                result = FALSE;
            }
            break;
        case WM_DESTROY:
            FreeSharePrint(hDlg);
            result = FALSE;
            break;
        default:
            result = FALSE;
            break;
        }
    }
    return result;
}

// --- backups: where the root key is reloaded from ------------------------------------

enum {
    NK_KIND_IMAGE = 0,          // photo or scan of the page, or of shares
    NK_KIND_CAMERA = 1,
    NK_KIND_SHARES = 2,         // folder of shares
    NK_KIND_KEY_FILE = 3,
    NK_KIND_QR_TEXT = 4,
    NK_KIND_SHARE_FILE = 5,     // one share: a text file or an image
};

// the command links of the pages that read a backup: the kind each one reads,
// its glyph and its note
typedef struct _NK_KIND_LINK {
    int id;
    int kind;
    WCHAR glyph;
    PCWSTR szNote;
} NK_KIND_LINK;

static const NK_KIND_LINK s_openLinks[] = {
    { IDC_FROM_IMAGE, NK_KIND_IMAGE, 0xE91B, L"Saved photos or scans (.png, .jpg) of the printed page, or of the shares: one file or several." },
    { IDC_FROM_CAMERA, NK_KIND_CAMERA, 0xE722, L"The printed page, or the shares one after the other." },
    { IDC_FROM_SHARES, NK_KIND_SHARES, 0xE8B7, L"Their text files or images, read together." },
    { IDC_FROM_KEYFILE, NK_KIND_KEY_FILE, 0xE8D7, L"Written by Back up with \"keep it as files\", next to the page, encrypted." },
    { IDC_FROM_QRTEXT, NK_KIND_QR_TEXT, 0xE8A5, L"Written by Back up with \"keep it as files\": the text of the printed QR code." },
};

static const NK_KIND_LINK s_checkLinks[] = {
    { IDC_FROM_SHAREFILE, NK_KIND_SHARE_FILE, 0xE8A5, L"A saved photo or scan of the share (.png, .jpg), or its text file." },
    { IDC_FROM_CAMERA, NK_KIND_CAMERA, 0xE722, L"Hold the printed share in front of the camera." },
};

// the status line follows the last link when they grew past it
static VOID PlaceStatusBelow(_In_ HWND hDlg, _In_ int y)
{
    RECT rc;
    HWND hStatus = GetDlgItem(hDlg, IDC_STATUS);
    if (hStatus == NULL)
    {
        // a page without a status line
    }
    else if (!GetWindowRect(hStatus, &rc))
    {
        NK_TRACE_HR(NkHrLast(), L"GetWindowRect(IDC_STATUS)");
    }
    else
    {
        (VOID)MapWindowPoints(NULL, hDlg, (LPPOINT)&rc, 2);
        if (y > rc.top)
        {
            (VOID)SetWindowPos(hStatus, NULL, rc.left, y, rc.right - rc.left, rc.bottom - rc.top, SWP_NOZORDER | SWP_NOACTIVATE);
        }
    }
}

// a note on two lines makes its link taller: the links are stacked again at the
// height each one needs, from the top of the first one, and the status line
// follows the last one
static VOID InitKindLinks(_In_ HWND hDlg, _In_reads_(cLinks) const NK_KIND_LINK* rgLinks, _In_ DWORD cLinks)
{
    RECT rcGap = { 0, 0, 0, 2 };
    RECT rc;
    SIZE size;
    int y = -1;
    int cy = 0;

    if (!MapDialogRect(hDlg, &rcGap))
    {
        NK_TRACE(NkTraceWarning, L"MapDialogRect failed: %lu", GetLastError());
        rcGap.bottom = 0;
    }
    for (DWORD i = 0; i < cLinks; i++)
    {
        HWND hLink = GetDlgItem(hDlg, rgLinks[i].id);
        (VOID)SendMessageW(hLink, BCM_SETNOTE, 0, (LPARAM)rgLinks[i].szNote);
        NkUiSetGlyphIcon(hDlg, rgLinks[i].id, rgLinks[i].glyph, 24);
        if (!GetWindowRect(hLink, &rc))
        {
            NK_TRACE_HR(NkHrLast(), L"GetWindowRect(link %d)", rgLinks[i].id);
            continue;
        }
        (VOID)MapWindowPoints(NULL, hDlg, (LPPOINT)&rc, 2);
        if (y < 0)
        {
            y = rc.top;
        }
        size.cx = rc.right - rc.left;
        size.cy = 0;
        cy = rc.bottom - rc.top;
        if (SendMessageW(hLink, BCM_GETIDEALSIZE, 0, (LPARAM)&size) && size.cy > cy)
        {
            cy = size.cy;
        }
        (VOID)SetWindowPos(hLink, NULL, rc.left, y, rc.right - rc.left, cy, SWP_NOZORDER | SWP_NOACTIVATE);
        y += cy + rcGap.bottom;
    }
    if (y >= 0)
    {
        PlaceStatusBelow(hDlg, y + rcGap.bottom);
    }
}

// the kind of the command link clicked, -1 if id is not one of them
static int KindOfLink(_In_ int id, _In_reads_(cLinks) const NK_KIND_LINK* rgLinks, _In_ DWORD cLinks)
{
    int kind = -1;
    for (DWORD i = 0; i < cLinks && kind < 0; i++)
    {
        if (rgLinks[i].id == id)
        {
            kind = rgLinks[i].kind;
        }
    }
    return kind;
}

typedef struct _NK_GUI_SOURCE {
    NK_ROOT_SOURCE Source;
    NK_COLLECTOR Collector;
    BOOL fCollector;
    BOOL fOneShare;             // a custodian's check: one share opened is enough
    DWORD cAccepted;            // shares opened with their passphrase
    HWND hLog;                  // camera page, share check: what was read
    int kind;                   // NK_KIND_*
    WCHAR szPath[MAX_PATH];     // file or folder picked (the first image when several)
    PWSTR pszFiles;             // images picked: paths, then an empty string (NkFree)
    WCHAR szProblem[256];       // last code refused, for the status of the page
    HRESULT hrProblem;          // and why
    WCHAR szPass[NK_MAX_PASSPHRASE + 1];
} NK_GUI_SOURCE;

static BOOL WINAPI GuiSharePassphrase(_In_opt_ PVOID pvContext, _In_ const NK_SHARE_INFO* pInfo, _Out_writes_(cch) PWSTR sz, _In_ DWORD cch)
{
    NK_PASS_DIALOG data = { pInfo->Index, pInfo->Count, FALSE, sz, cch };
    UNREFERENCED_PARAMETER(pvContext);
    if (cch > 0)
    {
        sz[0] = L'\0';
    }
    return RunSharePass(&data);
}

// a code read: in the log of the page
static VOID LogCodeRead(_Inout_ NK_GUI_SOURCE* pSource, _In_opt_ const NK_SHARE_INFO* pInfo, _In_ DWORD cShares)
{
    WCHAR szWhat[64];
    WCHAR szDetail[64];
    if (pInfo != NULL)
    {
        pSource->cAccepted++;
        (VOID)StringCchPrintfW(szWhat, ARRAYSIZE(szWhat), L"Share %u of %u", pInfo->Index, pInfo->Count);
        (VOID)StringCchPrintfW(szDetail, ARRAYSIZE(szDetail), L"read, %u of the %u needed", cShares, pInfo->Threshold);
    }
    else
    {
        (VOID)StringCchCopyW(szWhat, ARRAYSIZE(szWhat), L"Root QR code");
        (VOID)StringCchCopyW(szDetail, ARRAYSIZE(szDetail), L"read");
    }
    if (pSource->hLog != NULL)
    {
        NkGuiAddLog(pSource->hLog, szWhat, szDetail, NULL);
    }
}

// a code refused: in the log, and the last one for the status of the page
static VOID LogCodeRefused(_Inout_ NK_GUI_SOURCE* pSource, _In_opt_ const NK_SHARE_INFO* pInfo, _In_ HRESULT hr)
{
    WCHAR szMessage[256];
    WCHAR szWhat[64];
    NkFormatError(hr, szMessage, ARRAYSIZE(szMessage));
    if (pInfo != NULL)
    {
        (VOID)StringCchPrintfW(szWhat, ARRAYSIZE(szWhat), L"Share %u of %u", pInfo->Index, pInfo->Count);
    }
    else
    {
        (VOID)StringCchCopyW(szWhat, ARRAYSIZE(szWhat), L"QR code");
    }
    NK_TRACE(NkTraceWarning, L"%s refused: 0x%08X", szWhat, (DWORD)hr);
    if (pSource->hLog != NULL)
    {
        NkGuiAddLog(pSource->hLog, szWhat, L"refused", szMessage);
    }
    (VOID)StringCchPrintfW(pSource->szProblem, ARRAYSIZE(pSource->szProblem), L"%s refused: %s", szWhat, szMessage);
    pSource->hrProblem = hr;
}

static VOID WINAPI GuiCollectEvent(_In_opt_ PVOID pvContext, _In_opt_ const NK_SHARE_INFO* pInfo, _In_ HRESULT hr, _In_ DWORD cShares)
{
    NK_GUI_SOURCE* pSource = (NK_GUI_SOURCE*)pvContext;
    // S_FALSE: a code already read
    if (hr == S_FALSE || pSource == NULL)
    {
        // nothing to say
    }
    else if (SUCCEEDED(hr))
    {
        LogCodeRead(pSource, pInfo, cShares);
    }
    else
    {
        LogCodeRefused(pSource, pInfo, hr);
    }
}

// the layout of the keyboard, as Windows names it ("French", "US"): an offline
// machine just installed often has another one than the custodian expects
static VOID KeyboardName(_Out_writes_z_(cch) PWSTR sz, _In_range_(1, MAXDWORD) DWORD cch)
{
    WCHAR szId[KL_NAMELENGTH];
    WCHAR szKey[96];
    DWORD cb = cch * sizeof(WCHAR);
    LSTATUS status = ERROR_SUCCESS;

    sz[0] = L'\0';
    if (!GetKeyboardLayoutNameW(szId))
    {
        NK_TRACE_HR(NkHrLast(), L"GetKeyboardLayoutNameW");
        goto Cleanup;
    }
    // the identifier itself when the name cannot be read
    (VOID)StringCchCopyW(sz, cch, szId);
    if (FAILED(StringCchPrintfW(szKey, ARRAYSIZE(szKey), L"SYSTEM\\CurrentControlSet\\Control\\Keyboard Layouts\\%s", szId)))
    {
        NK_TRACE(NkTraceWarning, L"registry key of the keyboard layout %s too long", szId);
        goto Cleanup;
    }
    status = RegGetValueW(HKEY_LOCAL_MACHINE, szKey, L"Layout Text", RRF_RT_REG_SZ, NULL, sz, &cb);
    if (status != ERROR_SUCCESS)
    {
        NK_TRACE(NkTraceWarning, L"RegGetValueW(%s, Layout Text) failed: %ld", szKey, status);
        (VOID)StringCchCopyW(sz, cch, szId);
    }

Cleanup:
    sz[cch - 1] = L'\0';
}

#define WM_NK_FRAME         (WM_APP + 1)
#define WM_NK_QR            (WM_APP + 2)
#define WM_NK_CAMERA_ERROR  (WM_APP + 3)
#define NK_OUTLINE_MS       700

typedef struct _NK_CAMERA_DIALOG {
    NK_GUI_SOURCE* pSource;
    HWND hDlg;
    HANDLE hThread;
    volatile LONG fStop;
    volatile LONG fFramePending;
    BOOL fFirstFrame;
    CRITICAL_SECTION cs;
    PBYTE pbFrame;              // last frame, under cs
    int width;
    int height;
    POINT rgCorners[4];         // last code found, in frame pixels
    ULONGLONG ullCornersTick;
} NK_CAMERA_DIALOG;

static BOOL WINAPI CameraFound(_In_opt_ PVOID pvContext, _In_z_ PCSTR szText, _In_reads_(4) const POINT* rgCorners)
{
    NK_CAMERA_DIALOG* pData = (NK_CAMERA_DIALOG*)pvContext;
    BOOL fMore = FALSE;
    if (pData != NULL)
    {
        EnterCriticalSection(&pData->cs);
        CopyMemory(pData->rgCorners, rgCorners, sizeof(pData->rgCorners));
        pData->ullCornersTick = GetTickCount64();
        LeaveCriticalSection(&pData->cs);
        // the collector runs on the window thread: it may ask a custodian's passphrase
        fMore = SendMessageW(pData->hDlg, WM_NK_QR, 0, (LPARAM)szText) != 0 && !pData->fStop;
    }
    return fMore;
}

// the frame for the preview, copied under the lock; the window is told once per frame drawn
static VOID KeepFrame(_Inout_ NK_CAMERA_DIALOG* pData, _In_reads_bytes_((SIZE_T)width * height) const BYTE* pbGray, _In_ int width,
    _In_ int height)
{
    EnterCriticalSection(&pData->cs);
    if (pData->width != width || pData->height != height)
    {
        NkFree(pData->pbFrame);
        pData->pbFrame = (PBYTE)NkAlloc((SIZE_T)width * height);
        if (pData->pbFrame == NULL)
        {
            // no preview, the codes are still read
            NK_TRACE_HR(E_OUTOFMEMORY, L"NkAlloc(camera frame %dx%d)", width, height);
        }
        pData->width = (pData->pbFrame != NULL) ? width : 0;
        pData->height = (pData->pbFrame != NULL) ? height : 0;
    }
    if (pData->pbFrame != NULL)
    {
        CopyMemory(pData->pbFrame, pbGray, (SIZE_T)width * height);
    }
    LeaveCriticalSection(&pData->cs);
    if (InterlockedExchange(&pData->fFramePending, 1) == 0 && !PostMessageW(pData->hDlg, WM_NK_FRAME, 0, 0))
    {
        // the next frame tries again
        NK_TRACE(NkTraceWarning, L"PostMessageW(camera frame) failed: %lu", GetLastError());
        (VOID)InterlockedExchange(&pData->fFramePending, 0);
    }
}

static DWORD WINAPI CameraThread(_In_ PVOID pvContext)
{
    NK_CAMERA_DIALOG* pData = (NK_CAMERA_DIALOG*)pvContext;
    NK_CAMERA* pCamera = NULL;
    const BYTE* pbGray = NULL;
    int width = 0;
    int height = 0;
    HRESULT hrDecode = S_OK;
    HRESULT hr = NkCameraOpen(&pCamera);

    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"NkCameraOpen");
    }
    while (SUCCEEDED(hr) && !pData->fStop)
    {
        hr = NkCameraRead(pCamera, &pbGray, &width, &height);
        if (FAILED(hr))
        {
            NK_TRACE_HR(hr, L"NkCameraRead");
            break;
        }
        KeepFrame(pData, pbGray, width, height);
        // a frame that cannot be decoded is only one frame: the next one is read
        hrDecode = NkQrDecodeFrame(pbGray, width, height, width, CameraFound, pData, NULL);
        if (FAILED(hrDecode))
        {
            NK_TRACE(NkTraceVerbose, L"NkQrDecodeFrame(%dx%d) failed: 0x%08X", width, height, (DWORD)hrDecode);
        }
    }
    NkCameraClose(pCamera);
    if (FAILED(hr) && !pData->fStop && !PostMessageW(pData->hDlg, WM_NK_CAMERA_ERROR, (WPARAM)hr, 0))
    {
        NK_TRACE(NkTraceWarning, L"PostMessageW(camera error) failed: %lu", GetLastError());
    }
    return 0;
}

// the grey levels of an 8-bit frame
static VOID InitGrayPalette(_Out_writes_(256) RGBQUAD* rgPalette)
{
    for (int i = 0; i < 256; i++)
    {
        rgPalette[i].rgbRed = (BYTE)i;
        rgPalette[i].rgbGreen = (BYTE)i;
        rgPalette[i].rgbBlue = (BYTE)i;
        rgPalette[i].rgbReserved = 0;
    }
}

// the outline of the code just found, for a moment
static VOID DrawCodeOutline(_In_ HDC hdc, _In_ const NK_CAMERA_DIALOG* pData, _In_ int x0, _In_ int y0, _In_ int w, _In_ int h)
{
    POINT rgPoint[5];
    HPEN hPen = CreatePen(PS_SOLID, 3, RGB(0, 200, 80));
    HGDIOBJ hOld = NULL;

    if (hPen == NULL)
    {
        NK_TRACE_HR(NkHrLast(), L"CreatePen");
        goto Cleanup;
    }
    for (int i = 0; i < 5; i++)
    {
        rgPoint[i].x = x0 + MulDiv(pData->rgCorners[i % 4].x, w, pData->width);
        rgPoint[i].y = y0 + MulDiv(pData->rgCorners[i % 4].y, h, pData->height);
    }
    hOld = SelectObject(hdc, hPen);
    (VOID)Polyline(hdc, rgPoint, 5);
    (VOID)SelectObject(hdc, hOld);

Cleanup:
    if (hPen != NULL)
    {
        (VOID)DeleteObject(hPen);
    }
}

static VOID DrawPreview(_In_ NK_CAMERA_DIALOG* pData, _In_ const DRAWITEMSTRUCT* pDraw)
{
    struct {
        BITMAPINFOHEADER header;
        RGBQUAD palette[256];
    } bmi;
    const RECT* prc = &pDraw->rcItem;
    int cx = prc->right - prc->left;
    int cy = prc->bottom - prc->top;
    int w = cx;
    int h = 0;
    int x0 = 0;
    int y0 = 0;

    (VOID)FillRect(pDraw->hDC, prc, (HBRUSH)GetStockObject(BLACK_BRUSH));
    EnterCriticalSection(&pData->cs);
    if (pData->pbFrame != NULL && pData->width > 0 && pData->height > 0)
    {
        // keep the proportions of the frame
        h = MulDiv(cx, pData->height, pData->width);
        if (h > cy)
        {
            h = cy;
            w = MulDiv(cy, pData->width, pData->height);
        }
        x0 = prc->left + (cx - w) / 2;
        y0 = prc->top + (cy - h) / 2;
        ZeroMemory(&bmi, sizeof(bmi));
        bmi.header.biSize = sizeof(bmi.header);
        bmi.header.biWidth = pData->width;
        bmi.header.biHeight = -pData->height;
        bmi.header.biPlanes = 1;
        bmi.header.biBitCount = 8;
        bmi.header.biCompression = BI_RGB;
        bmi.header.biClrUsed = 256;
        InitGrayPalette(bmi.palette);
        // DWORD aligned rows: true for the usual camera widths
        (VOID)SetStretchBltMode(pDraw->hDC, HALFTONE);
        (VOID)StretchDIBits(pDraw->hDC, x0, y0, w, h, 0, 0, pData->width, pData->height, pData->pbFrame, (BITMAPINFO*)&bmi, DIB_RGB_COLORS,
            SRCCOPY);
        if (GetTickCount64() - pData->ullCornersTick < NK_OUTLINE_MS)
        {
            DrawCodeOutline(pDraw->hDC, pData, x0, y0, w, h);
        }
    }
    LeaveCriticalSection(&pData->cs);
}

static VOID InitCamera(_In_ HWND hDlg, _Inout_ NK_CAMERA_DIALOG* pData)
{
    HRESULT hr = S_OK;
    pData->hDlg = hDlg;
    pData->pSource->hLog = GetDlgItem(hDlg, IDC_LOG);
    NkUiSetStatus(hDlg, L"Starting the camera\x2026", FALSE);
    pData->hThread = CreateThread(NULL, 0, CameraThread, pData, 0, NULL);
    if (pData->hThread == NULL)
    {
        hr = NK_TRACE_HR(NkHrLast(), L"CreateThread(camera)");
        NkGuiShowError(hDlg, L"The camera did not start", hr);
    }
}

// a code read by the camera thread, given to the collector on this thread: the
// page ends once the key can be rebuilt, or once one share opened for a check
static VOID OnCameraCode(_In_ HWND hDlg, _Inout_ NK_CAMERA_DIALOG* pData, _In_z_ PCSTR szText)
{
    BOOL fMore = NkCollectText(&pData->pSource->Collector, szText, NULL);
    if (NkCollectorDone(&pData->pSource->Collector) || (pData->pSource->fOneShare && pData->pSource->cAccepted > 0))
    {
        (VOID)InterlockedExchange(&pData->fStop, 1);
        NkGuiEndPage(hDlg, IDOK);
        fMore = FALSE;
    }
    (VOID)SetWindowLongPtrW(hDlg, DWLP_MSGRESULT, fMore);
}

static VOID OnCameraFrame(_In_ HWND hDlg, _Inout_ NK_CAMERA_DIALOG* pData)
{
    (VOID)InterlockedExchange(&pData->fFramePending, 0);
    if (!pData->fFirstFrame)
    {
        pData->fFirstFrame = TRUE;
        NkUiSetStatus(hDlg, L"Hold the page flat, filling about half of the picture.", FALSE);
    }
    (VOID)InvalidateRect(GetDlgItem(hDlg, IDC_PREVIEW), NULL, FALSE);
}

static INT_PTR CALLBACK CameraProc(_In_ HWND hDlg, _In_ UINT message, _In_ WPARAM wParam, _In_ LPARAM lParam)
{
    INT_PTR result = FALSE;
    NK_CAMERA_DIALOG* pData = (NK_CAMERA_DIALOG*)GetWindowLongPtrW(hDlg, DWLP_USER);

    if (!NkGuiPageDialogProc(hDlg, message, wParam, lParam, &result))
    {
        switch (message)
        {
        case WM_INITDIALOG:
            pData = (NK_CAMERA_DIALOG*)((const PROPSHEETPAGEW*)lParam)->lParam;
            (VOID)SetWindowLongPtrW(hDlg, DWLP_USER, (LONG_PTR)pData);
            if (pData != NULL)
            {
                InitCamera(hDlg, pData);
            }
            result = TRUE;
            break;
        case WM_NK_FRAME:
            if (pData != NULL)
            {
                OnCameraFrame(hDlg, pData);
            }
            result = TRUE;
            break;
        case WM_NK_QR:
            if (pData != NULL)
            {
                OnCameraCode(hDlg, pData, (PCSTR)lParam);
            }
            result = TRUE;
            break;
        case WM_NK_CAMERA_ERROR:
            NkGuiShowError(hDlg, L"No picture from the camera", (HRESULT)wParam);
            result = TRUE;
            break;
        case WM_DRAWITEM:
            result = (wParam == IDC_PREVIEW && pData != NULL);
            if (result)
            {
                DrawPreview(pData, (const DRAWITEMSTRUCT*)lParam);
            }
            break;
        default:
            result = FALSE;
            break;
        }
    }
    return result;
}

// the camera thread ended; FALSE: still running, its data must be left to it
static BOOL StopCamera(_Inout_ NK_CAMERA_DIALOG* pData)
{
    BOOL fStopped = TRUE;
    DWORD dwWait = WAIT_OBJECT_0;

    (VOID)InterlockedExchange(&pData->fStop, 1);
    if (pData->hThread != NULL)
    {
        // the window is gone: a message the thread sends now returns at once; a
        // camera read returns within a frame, unless the driver hangs
        dwWait = WaitForSingleObject(pData->hThread, NK_CAMERA_STOP_MS);
        if (dwWait == WAIT_TIMEOUT)
        {
            NK_TRACE(NkTraceError, L"camera thread still running %lu ms after the page closed: its frame memory is left to it", NK_CAMERA_STOP_MS);
            fStopped = FALSE;
        }
        else if (dwWait != WAIT_OBJECT_0)
        {
            NK_TRACE_HR(NkHrLast(), L"WaitForSingleObject(camera thread)");
            fStopped = FALSE;
        }
        (VOID)CloseHandle(pData->hThread);
        pData->hThread = NULL;
    }
    return fStopped;
}

// S_FALSE: the camera page was closed before the backup was read
_Must_inspect_result_
static HRESULT RunCamera(_Inout_ NK_GUI_SOURCE* pSource)
{
    HWND hLog = pSource->hLog;
    NK_CAMERA_DIALOG* pData = (NK_CAMERA_DIALOG*)NkAlloc(sizeof(NK_CAMERA_DIALOG));
    INT_PTR ret = 0;
    HRESULT hr = S_OK;

    if (pData == NULL)
    {
        hr = NK_TRACE_HR(E_OUTOFMEMORY, L"NkAlloc(%Iu bytes, camera page)", sizeof(NK_CAMERA_DIALOG));
        goto Cleanup;
    }
    pData->pSource = pSource;
    InitializeCriticalSection(&pData->cs);
    ret = NkGuiRunModalPage(IDD_CAMERA, (LPARAM)pData, NULL);
    hr = (ret == IDOK) ? S_OK : S_FALSE;
    if (!StopCamera(pData))
    {
        // a thread that never ends keeps its data: freed, it would write into freed memory
        pData = NULL;
        goto Cleanup;
    }
    DeleteCriticalSection(&pData->cs);
    if (pData->pbFrame != NULL)
    {
        SecureZeroMemory(pData->pbFrame, (SIZE_T)pData->width * pData->height);
        NkFree(pData->pbFrame);
    }

Cleanup:
    NkFree(pData);
    pSource->hLog = hLog;
    return hr;
}

static VOID FreeSource(_Inout_ NK_GUI_SOURCE* pSource)
{
    if (pSource->fCollector)
    {
        NkCollectorFree(&pSource->Collector);
    }
    NkFree(pSource->pszFiles);
    SecureZeroMemory(pSource, sizeof(*pSource));
}

// several images: the first one names them, for the origin of the backup and the passphrase page
static BOOL PickImages(_In_ HWND hDlg, _Inout_ NK_GUI_SOURCE* pSource)
{
    HRESULT hr = S_OK;
    BOOL fPicked = NkUiPickFiles(hDlg, L"Images (*.png, *.jpg, *.bmp, *.tif)", L"*.png;*.jpg;*.jpeg;*.bmp;*.gif;*.tif;*.tiff",
        &pSource->pszFiles);
    if (fPicked && pSource->pszFiles != NULL)
    {
        hr = StringCchCopyW(pSource->szPath, ARRAYSIZE(pSource->szPath), pSource->pszFiles);
        if (FAILED(hr))
        {
            NK_TRACE_HR(hr, L"path of the image too long: %.80s", pSource->pszFiles);
            NkGuiShowError(hDlg, L"This image cannot be read", hr);
            fPicked = FALSE;
        }
    }
    return fPicked;
}

// the standard Windows dialog for the kind of backup: FALSE when cancelled. The
// camera needs none.
static BOOL PickSource(_In_ HWND hDlg, _Inout_ NK_GUI_SOURCE* pSource)
{
    BOOL fPicked = FALSE;
    switch (pSource->kind)
    {
    case NK_KIND_CAMERA:
        fPicked = TRUE;
        break;
    case NK_KIND_IMAGE:
        fPicked = PickImages(hDlg, pSource);
        break;
    case NK_KIND_SHARES:
        fPicked = NkUiPickFolder(hDlg, pSource->szPath, ARRAYSIZE(pSource->szPath));
        break;
    case NK_KIND_KEY_FILE:
        fPicked = NkUiPickFile(hDlg, FALSE, L"NeversKey key file (*.nkroot)", L"*.nkroot", NULL, pSource->szPath, ARRAYSIZE(pSource->szPath));
        break;
    case NK_KIND_QR_TEXT:
        fPicked = NkUiPickFile(hDlg, FALSE, L"QR code text (*.txt)", L"*.txt", NULL, pSource->szPath, ARRAYSIZE(pSource->szPath));
        break;
    case NK_KIND_SHARE_FILE:
        fPicked = NkUiPickFile(hDlg, FALSE, L"Share (*.txt, *.png, *.jpg, *.svg)", L"*.txt;*.png;*.jpg;*.jpeg;*.bmp;*.svg", NULL,
            pSource->szPath, ARRAYSIZE(pSource->szPath));
        break;
    default:
        fPicked = FALSE;
        break;
    }
    return fPicked;
}

// The images one after the other, until the key can be rebuilt. An image that
// is not enough alone (one share of several) still adds to the collector: the
// result is that of the last image read, S_OK once the key can be rebuilt.
_Must_inspect_result_
static HRESULT CollectImages(_Inout_ NK_GUI_SOURCE* pSource)
{
    HRESULT hr = NK_E_NO_QR;

    for (PCWSTR sz = pSource->pszFiles; *sz != L'\0' && !NkCollectorDone(&pSource->Collector); sz += wcslen(sz) + 1)
    {
        hr = NkCollectPath(&pSource->Collector, sz);
        if (FAILED(hr))
        {
            NK_TRACE(NkTraceVerbose, L"%s: 0x%08X, the next image is read", sz, (DWORD)hr);
        }
    }
    if (NkCollectorDone(&pSource->Collector))
    {
        hr = S_OK;
    }
    return hr;
}

// the codes of the backup: from the camera, the images or the files picked
_Must_inspect_result_
static HRESULT CollectSource(_Inout_ NK_GUI_SOURCE* pSource)
{
    HCURSOR hOld = NULL;
    HRESULT hr = S_OK;
    if (pSource->kind == NK_KIND_CAMERA)
    {
        hr = RunCamera(pSource);
    }
    else
    {
        hOld = SetCursor(LoadCursorW(NULL, IDC_WAIT));
        if (pSource->kind == NK_KIND_IMAGE && pSource->pszFiles != NULL)
        {
            hr = CollectImages(pSource);
        }
        else
        {
            hr = NkCollectPath(&pSource->Collector, pSource->szPath);
        }
        (VOID)SetCursor(hOld);
    }
    return hr;
}

// reads the backup picked (PickSource); S_FALSE: the camera page was closed
_Must_inspect_result_
static HRESULT ReadSource(_Inout_ NK_GUI_SOURCE* pSource)
{
    HRESULT hrExpected = S_OK;
    HRESULT hr = S_OK;

    pSource->Source.szPassphrase = pSource->szPass;
    if (pSource->kind == NK_KIND_KEY_FILE || pSource->kind == NK_KIND_QR_TEXT)
    {
        pSource->Source.szKeyFile = (pSource->kind == NK_KIND_KEY_FILE) ? pSource->szPath : NULL;
        pSource->Source.szQrTextFile = (pSource->kind == NK_KIND_QR_TEXT) ? pSource->szPath : NULL;
        goto Cleanup;
    }
    hr = NkCollectorInit(&pSource->Collector, NULL, GuiSharePassphrase, GuiCollectEvent, pSource);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"NkCollectorInit");
        goto Cleanup;
    }
    pSource->fCollector = TRUE;
    // the shares must be this vault's; the key rebuilt is compared with it anyway
    if (g_vault.root.pCert != NULL)
    {
        hrExpected = NkLoadRootCertificate(g_vault.root.pCert->pbCertEncoded, g_vault.root.pCert->cbCertEncoded, &pSource->Collector.Expected);
        if (FAILED(hrExpected))
        {
            NK_TRACE(NkTraceWarning, L"shares read without the certificate of the vault: 0x%08X", (DWORD)hrExpected);
        }
        pSource->Collector.fExpected = SUCCEEDED(hrExpected);
    }
    hr = CollectSource(pSource);
    if (hr == S_OK)
    {
        NkCollectorSource(&pSource->Collector, &pSource->Source);
        pSource->Source.szPassphrase = pSource->szPass;
        pSource->Source.szOrigin = (pSource->kind != NK_KIND_CAMERA) ? pSource->szPath : NULL;
    }

Cleanup:
    return hr;
}

static VOID ShowSourceError(_In_ HWND hDlg, _In_z_ PCWSTR szContext, _In_ HRESULT hr, _In_ const NK_GUI_SOURCE* pSource)
{
    WCHAR szMessage[256];
    WCHAR szText[640];
    WCHAR szKeyboard[64];
    WCHAR szHint[256];

    if (hr == NK_E_USAGE)
    {
        NkUiSetStatus(hDlg, L"Choose the backup to open first.", TRUE);
        goto Cleanup;
    }
    NK_TRACE_HR(hr, L"%s", szContext);
    NkFormatError(hr, szMessage, ARRAYSIZE(szMessage));
    (VOID)StringCchPrintfW(szText, ARRAYSIZE(szText), L"%s: %s%s%s", szContext, szMessage, (pSource->szProblem[0] != L'\0') ? L" " : L"",
        pSource->szProblem);
    // a passphrase refused: what to check before trying another backup
    if (hr == NK_E_BAD_PASSPHRASE || pSource->hrProblem == NK_E_BAD_PASSPHRASE)
    {
        KeyboardName(szKeyboard, ARRAYSIZE(szKeyboard));
        (VOID)StringCchPrintfW(szHint, ARRAYSIZE(szHint), L" Check Caps Lock and the keyboard (here: %s), show the passphrase to see what "
            L"was typed, and try again. If it still fails, try another backup.", szKeyboard);
        (VOID)StringCchCatW(szText, ARRAYSIZE(szText), szHint);
    }
    NkUiSetStatus(hDlg, szText, TRUE);

Cleanup:
    return;
}

// --- open the vault, test a backup ---------------------------------------------------------
//
// The page lists the backups as command links: each one opens the standard dialog
// for its files (none for the camera), and the backup is read at once. A backup
// without passphrase is encrypted with the empty passphrase (the format has no flag
// for it): that one is tried first, and only a backup it does not open goes to the
// passphrase page. A try that fails is not written to the issuance log.

static NK_GUI_SOURCE* s_pOpen = NULL;           // read, waiting for its passphrase
static HPROPSHEETPAGE s_hPassPage = NULL;       // the passphrase page of the wizard
static HWND s_hPassSheet = NULL;                // that wizard

static VOID FreeOpen(VOID)
{
    if (s_pOpen != NULL)
    {
        FreeSource(s_pOpen);
        NkFree(s_pOpen);
        s_pOpen = NULL;
    }
}

static PCWSTR OpenFailure(VOID)
{
    return g_vault.fTest ? L"The backup does not open" : L"The vault was not opened";
}

// the vault opened with the root rebuilt, and its log folder remembered
static VOID OpenWith(_Inout_ NK_ROOT* pRoot, _In_z_ PCWSTR szDir, _In_z_ PCWSTR szName)
{
    WCHAR szText[NK_MAX_NAME + 64];
    HRESULT hr = S_OK;

    if (g_vault.root.pCert != NULL)
    {
        (VOID)StringCchPrintfW(szText, ARRAYSIZE(szText), L"Vault %s open: it matches the certificate.", szName);
    }
    else
    {
        (VOID)StringCchPrintfW(szText, ARRAYSIZE(szText), L"Vault %s open.", szName);
    }
    TakeRoot(pRoot, NkVaultOpen);
    hr = StringCchCopyW(g_vault.szFolder, ARRAYSIZE(g_vault.szFolder), szDir);
    if (FAILED(hr))
    {
        // the folder is then asked again at the next backup
        NK_TRACE_HR(hr, L"StringCchCopyW(folder of the vault %s)", szDir);
        g_vault.szFolder[0] = L'\0';
    }
    RememberVault(szText);
}

// the root key rebuilt from the backup read: the vault opened (or the backup
// tested) and the wizard closed; the error otherwise, the page unchanged
_Must_inspect_result_
static HRESULT TryOpen(_In_ HWND hDlg, _Inout_ NK_GUI_SOURCE* pSource)
{
    WCHAR szDir[MAX_PATH];
    WCHAR szName[NK_MAX_NAME + 1];
    WCHAR szText[256 + MAX_PATH];
    NK_ROOT root = { 0 };
    HCURSOR hOld = NULL;
    HRESULT hr = S_OK;

    // the log of the vault, else next to the backup read (same size: cannot be cut)
    if (g_vault.szFolder[0] == L'\0' || FAILED(StringCchCopyW(szDir, ARRAYSIZE(szDir), g_vault.szFolder)))
    {
        NkBackupFolder(NULL, &pSource->Source, szDir, ARRAYSIZE(szDir));
    }
    NkUiSetStatus(hDlg, L"Rebuilding the root key\x2026", FALSE);
    (VOID)UpdateWindow(hDlg);
    hOld = SetCursor(LoadCursorW(NULL, IDC_WAIT));
    hr = NkRunVerifyEx((g_vault.root.pCert != NULL) ? &g_vault.root : NULL, szDir, &pSource->Source, &root);
    (VOID)SetCursor(hOld);
    if (FAILED(hr))
    {
        NkUiSetStatus(hDlg, L"", FALSE);
        goto Cleanup;
    }
    NkRootName(&root, szName, ARRAYSIZE(szName));
    NkUiSetStatus(hDlg, L"", FALSE);
    if (g_vault.fTest)
    {
        // a test changes nothing on the main window: its result is said
        (VOID)StringCchPrintfW(szText, ARRAYSIZE(szText), L"Backup tested: it opens the vault %s. Written to the issuance log.", szName);
        NkFreeRoot(&root);
        if (g_vault.state == NkVaultNone)
        {
            g_vault.szFolder[0] = L'\0';
        }
        SetStatus(szText, FALSE);
        (VOID)NkGuiReportDone(hDlg, L"Backup tested", szText, NULL);
    }
    else
    {
        OpenWith(&root, szDir, szName);
        NkGuiCloseWizard(hDlg);
    }

Cleanup:
    return hr;
}

// protected: its passphrase on a page of its own, Back comes back here. FALSE: no such page
static BOOL GoToPassPage(_In_ HWND hDlg)
{
    BOOL fShown = FALSE;
    if (s_hPassPage == NULL || s_hPassSheet != g_hSheet)
    {
        s_hPassPage = NkGuiAddPage(IDD_OPENPASS, 0, NULL);
        if (s_hPassPage == NULL)
        {
            NK_TRACE_HR(NkHrLast(), L"NkGuiAddPage(IDD_OPENPASS)");
        }
        s_hPassSheet = (s_hPassPage != NULL) ? g_hSheet : NULL;
    }
    if (s_hPassPage != NULL)
    {
        NkGuiGoToPage(hDlg, IDD_OPENPASS, TRUE);
        fShown = TRUE;
    }
    return fShown;
}

static VOID OnOpenKind(_In_ HWND hDlg, _In_ int kind)
{
    NK_GUI_SOURCE* pSource = NULL;
    HRESULT hr = S_OK;

    FreeOpen();
    NkUiSetStatus(hDlg, L"", FALSE);
    pSource = (NK_GUI_SOURCE*)NkAlloc(sizeof(NK_GUI_SOURCE));
    if (pSource == NULL)
    {
        hr = NK_TRACE_HR(E_OUTOFMEMORY, L"NkAlloc(%Iu bytes, backup)", sizeof(NK_GUI_SOURCE));
        NkGuiShowError(hDlg, OpenFailure(), hr);
        goto Cleanup;
    }
    pSource->kind = kind;
    // cancelled: the list stays as it was
    if (!PickSource(hDlg, pSource))
    {
        goto Cleanup;
    }
    hr = ReadSource(pSource);
    if (hr == S_FALSE)
    {
        NkUiSetStatus(hDlg, L"Nothing was read.", FALSE);
        goto Cleanup;
    }
    if (FAILED(hr))
    {
        ShowSourceError(hDlg, OpenFailure(), hr, pSource);
        goto Cleanup;
    }
    // without passphrase first
    pSource->szPass[0] = L'\0';
    hr = TryOpen(hDlg, pSource);
    if (SUCCEEDED(hr))
    {
        goto Cleanup;
    }
    if (hr == NK_E_BAD_PASSPHRASE && pSource->Source.pShares == NULL)
    {
        s_pOpen = pSource;
        if (GoToPassPage(hDlg))
        {
            // the passphrase page owns it now
            pSource = NULL;
            goto Cleanup;
        }
        s_pOpen = NULL;
    }
    ShowSourceError(hDlg, OpenFailure(), hr, pSource);

Cleanup:
    if (pSource != NULL)
    {
        FreeSource(pSource);
        NkFree(pSource);
    }
}

// back from the passphrase page: what was read is erased
static VOID ActivateOpen(_In_ HWND hDlg)
{
    PCWSTR szNote = L"The vault opens with one of its backups: the printed page, enough shares, or the key file.";
    FreeOpen();
    if (g_vault.fTest)
    {
        szNote = L"A backup is opened to check it still rebuilds the root key, then the key is erased again. The test is written to the "
            L"issuance log.";
    }
    else if (g_vault.root.pCert != NULL)
    {
        szNote = L"The vault opens with one of its backups: the printed page, enough shares, or the key file. It must be this vault's.";
    }
    (VOID)SetDlgItemTextW(hDlg, IDC_NOTE, szNote);
}

static INT_PTR CALLBACK OpenProc(_In_ HWND hDlg, _In_ UINT message, _In_ WPARAM wParam, _In_ LPARAM lParam)
{
    INT_PTR result = FALSE;
    int kind = -1;
    if (!NkGuiPageDialogProc(hDlg, message, wParam, lParam, &result))
    {
        switch (message)
        {
        case WM_INITDIALOG:
            InitKindLinks(hDlg, s_openLinks, ARRAYSIZE(s_openLinks));
            result = TRUE;
            break;
        case WM_NOTIFY:
            if (((LPNMHDR)lParam)->code == PSN_SETACTIVE)
            {
                ActivateOpen(hDlg);
            }
            result = FALSE;
            break;
        case WM_COMMAND:
            kind = KindOfLink(LOWORD(wParam), s_openLinks, ARRAYSIZE(s_openLinks));
            result = (kind >= 0 && HIWORD(wParam) == BN_CLICKED);
            if (result)
            {
                OnOpenKind(hDlg, kind);
            }
            break;
        case WM_DESTROY:
            FreeOpen();
            result = FALSE;
            break;
        default:
            result = FALSE;
            break;
        }
    }
    return result;
}

// --- the passphrase of the backup read ------------------------------------------------------

static VOID OnOpenPass(_In_ HWND hDlg)
{
    HRESULT hr = S_OK;
    if (s_pOpen == NULL)
    {
        goto Cleanup;
    }
    NkGuiTakePassphrase(hDlg, IDC_PASS1, s_pOpen->szPass, ARRAYSIZE(s_pOpen->szPass));
    hr = TryOpen(hDlg, s_pOpen);
    SecureZeroMemory(s_pOpen->szPass, sizeof(s_pOpen->szPass));
    if (FAILED(hr))
    {
        // under the passphrase, which is typed again
        ShowSourceError(hDlg, OpenFailure(), hr, s_pOpen);
        (VOID)SetFocus(GetDlgItem(hDlg, IDC_PASS1));
        goto Cleanup;
    }
    FreeOpen();

Cleanup:
    return;
}

static BOOL ReadyOpenPass(_In_ HWND hDlg)
{
    return NkGuiHasText(hDlg, IDC_PASS1);
}

// what is protected by the passphrase asked
static VOID ActivateOpenPass(_In_ HWND hDlg, _In_ const NK_GUI_SOURCE* pSource)
{
    WCHAR szNote[MAX_PATH + 128];
    PCWSTR szFile = wcsrchr(pSource->szPath, L'\\');
    szFile = (szFile != NULL) ? szFile + 1 : pSource->szPath;
    if (pSource->kind == NK_KIND_KEY_FILE)
    {
        (VOID)StringCchPrintfW(szNote, ARRAYSIZE(szNote), L"The key file %s is protected by a passphrase.", szFile);
    }
    else if (pSource->kind == NK_KIND_QR_TEXT)
    {
        (VOID)StringCchPrintfW(szNote, ARRAYSIZE(szNote), L"The text of the QR code %s is protected by a passphrase.", szFile);
    }
    else
    {
        (VOID)StringCchCopyW(szNote, ARRAYSIZE(szNote), L"The printed page is protected by the passphrase chosen when the vault was backed up.");
    }
    (VOID)SetDlgItemTextW(hDlg, IDC_NOTE, szNote);
    (VOID)SetDlgItemTextW(hDlg, IDC_PASS1, L"");
    NkUiSetStatus(hDlg, L"", FALSE);
    (VOID)SetFocus(GetDlgItem(hDlg, IDC_PASS1));
}

static INT_PTR CALLBACK OpenPassProc(_In_ HWND hDlg, _In_ UINT message, _In_ WPARAM wParam, _In_ LPARAM lParam)
{
    INT_PTR result = FALSE;
    if (!NkGuiPageDialogProc(hDlg, message, wParam, lParam, &result))
    {
        switch (message)
        {
        case WM_INITDIALOG:
            (VOID)SendDlgItemMessageW(hDlg, IDC_PASS1, EM_LIMITTEXT, NK_MAX_PASSPHRASE, 0);
            result = TRUE;
            break;
        case WM_NOTIFY:
            if (((LPNMHDR)lParam)->code == PSN_SETACTIVE && s_pOpen != NULL)
            {
                ActivateOpenPass(hDlg, s_pOpen);
            }
            result = FALSE;
            break;
        case WM_NK_UPDATE:
            PropSheet_SetButtonText(g_hSheet, PSWIZB_NEXT, g_vault.fTest ? L"Test" : L"Open");
            result = FALSE;
            break;
        case WM_COMMAND:
            result = (LOWORD(wParam) == IDOK);
            if (result)
            {
                OnOpenPass(hDlg);
            }
            break;
        default:
            result = FALSE;
            break;
        }
    }
    return result;
}

// --- check my share --------------------------------------------------------------------

static VOID OnCheckKind(_In_ HWND hDlg, _In_ int kind)
{
    WCHAR szText[256 + MAX_PATH];
    NK_GUI_SOURCE* pSource = (NK_GUI_SOURCE*)NkAlloc(sizeof(NK_GUI_SOURCE));
    HRESULT hr = S_OK;

    if (pSource == NULL)
    {
        hr = NK_TRACE_HR(E_OUTOFMEMORY, L"NkAlloc(%Iu bytes, share)", sizeof(NK_GUI_SOURCE));
        NkGuiShowError(hDlg, L"The share does not open", hr);
        goto Cleanup;
    }
    pSource->kind = kind;
    // cancelled: the page stays as it was
    if (!PickSource(hDlg, pSource))
    {
        goto Cleanup;
    }
    NkGuiClearLog(hDlg);
    NkUiSetStatus(hDlg, L"", FALSE);
    // alone, a share never rebuilds the key: opening it with its passphrase is the test
    pSource->fOneShare = TRUE;
    pSource->hLog = GetDlgItem(hDlg, IDC_LOG);
    hr = ReadSource(pSource);
    if (FAILED(hr) && pSource->cAccepted == 0)
    {
        ShowSourceError(hDlg, L"The share does not open", hr, pSource);
    }
    else if (pSource->cAccepted > 0)
    {
        (VOID)StringCchPrintfW(szText, ARRAYSIZE(szText), L"The share opens with its custodian's passphrase%s. Keep it where it was.",
            (g_vault.root.pCert != NULL) ? L" and belongs to this vault" : L"");
        SetStatus(szText, FALSE);
        (VOID)NkGuiReportDone(hDlg, L"Share checked", szText, NULL);
    }
    else if (hr == S_FALSE)
    {
        NkUiSetStatus(hDlg, L"Nothing was read.", FALSE);
    }
    else
    {
        ShowSourceError(hDlg, L"The share does not open", NK_E_MISSING_SHARES, pSource);
    }

Cleanup:
    if (pSource != NULL)
    {
        FreeSource(pSource);
        NkFree(pSource);
    }
}

static INT_PTR CALLBACK CheckShareProc(_In_ HWND hDlg, _In_ UINT message, _In_ WPARAM wParam, _In_ LPARAM lParam)
{
    INT_PTR result = FALSE;
    int kind = -1;
    if (!NkGuiPageDialogProc(hDlg, message, wParam, lParam, &result))
    {
        switch (message)
        {
        case WM_INITDIALOG:
            InitKindLinks(hDlg, s_checkLinks, ARRAYSIZE(s_checkLinks));
            result = TRUE;
            break;
        case WM_COMMAND:
            kind = KindOfLink(LOWORD(wParam), s_checkLinks, ARRAYSIZE(s_checkLinks));
            result = (kind >= 0 && HIWORD(wParam) == BN_CLICKED);
            if (result)
            {
                OnCheckKind(hDlg, kind);
            }
            break;
        default:
            result = FALSE;
            break;
        }
    }
    return result;
}

// --- issue a NeversKey ---------------------------------------------------------------------

static BOOL IsRequestDestination(_In_ HWND hDlg)
{
    return IsDlgButtonChecked(hDlg, IDC_DEST_REQUEST) == BST_CHECKED;
}

// the two destinations, each an option with its fields under it: those of the
// other one are disabled
static VOID SetDestination(_In_ HWND hDlg, _In_ BOOL fRequest)
{
    static const int rgUsb[] = { IDC_DRIVELABEL, IDC_DRIVE, IDC_REFRESH };
    static const int rgRequest[] = { IDC_REQUESTLABEL, IDC_REQUEST, IDC_BROWSE_REQUEST, IDC_CODELABEL, IDC_CODE };
    (VOID)CheckRadioButton(hDlg, IDC_DEST_USB, IDC_DEST_REQUEST, fRequest ? IDC_DEST_REQUEST : IDC_DEST_USB);
    // a request: the role of the code, checked as it is typed
    (VOID)SetDlgItemTextW(hDlg, IDC_NOTE, fRequest ?
        L"Type the code the requester reads out from their NeversKey window. It must match the request file: a file swapped on its way "
        L"has another code, and nothing is issued for it." :
        L"A NeversKey is a certificate of this vault for a local account of the machines, valid a few hours. Every one issued is "
        L"written to the issuance log.");
    for (DWORD i = 0; i < ARRAYSIZE(rgUsb); i++)
    {
        (VOID)EnableWindow(GetDlgItem(hDlg, rgUsb[i]), !fRequest);
    }
    for (DWORD i = 0; i < ARRAYSIZE(rgRequest); i++)
    {
        (VOID)EnableWindow(GetDlgItem(hDlg, rgRequest[i]), fRequest);
    }
}

// the response goes next to the request: same name, .nkcard for a card, .cer for a key
_Must_inspect_result_
static HRESULT ResponsePathOf(_In_z_ PCWSTR szRequest, _In_ BOOL fKey, _Out_writes_z_(cch) PWSTR sz, _In_ DWORD cch)
{
    PWSTR pszName = NULL;
    PWSTR pszDot = NULL;
    HRESULT hr = StringCchCopyW(sz, cch, szRequest);
    if (SUCCEEDED(hr))
    {
        pszName = wcsrchr(sz, L'\\');
        pszDot = wcsrchr((pszName != NULL) ? pszName : sz, L'.');
        if (pszDot != NULL)
        {
            *pszDot = L'\0';
        }
        hr = StringCchCatW(sz, cch, fKey ? L"-certificate.cer" : L".nkcard");
    }
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"path of the response to %s", szRequest);
        sz[0] = L'\0';
    }
    return hr;
}

// what to issue, from the page; FALSE: something is missing, said on the page
typedef struct _NK_ISSUE_FORM {
    WCHAR szAccount[NK_MAX_ACCOUNT + 1];
    WCHAR szDrive[3];
    WCHAR szRequest[MAX_PATH];
    WCHAR szResponse[MAX_PATH];
    WCHAR szCode[24];
    BOOL fRequest;
    NK_ISSUE_PARAMS params;
} NK_ISSUE_FORM;

// the request, its code and where its response goes; FALSE: said on the page
static BOOL ReadRequestDestination(_In_ HWND hDlg, _Inout_ NK_ISSUE_FORM* pForm)
{
    NK_KEY_REQUEST keyRequest;
    BOOL fKey = FALSE;
    BOOL fOk = FALSE;
    HRESULT hr = S_OK;

    NkGuiGetItemText(hDlg, IDC_REQUEST, pForm->szRequest, ARRAYSIZE(pForm->szRequest));
    NkGuiGetItemText(hDlg, IDC_CODE, pForm->szCode, ARRAYSIZE(pForm->szCode));
    if (pForm->szRequest[0] == L'\0' || pForm->szCode[0] == L'\0')
    {
        NkUiSetStatus(hDlg, L"The request and the code read out by the requester are required.", TRUE);
        goto Cleanup;
    }
    // a key request is answered with a certificate; a card request otherwise
    fKey = SUCCEEDED(NkReadKeyRequest(pForm->szRequest, &keyRequest));
    hr = ResponsePathOf(pForm->szRequest, fKey, pForm->szResponse, ARRAYSIZE(pForm->szResponse));
    if (FAILED(hr))
    {
        NkGuiShowError(hDlg, L"No NeversKey was issued", hr);
        goto Cleanup;
    }
    pForm->params.szRequestFile = pForm->szRequest;
    pForm->params.szRequestCode = pForm->szCode;
    pForm->params.szResponseFile = pForm->szResponse;
    fOk = TRUE;

Cleanup:
    return fOk;
}

static BOOL ReadIssueForm(_In_ HWND hDlg, _Out_ NK_ISSUE_FORM* pForm)
{
    WCHAR szHours[8];
    WCHAR szText[80];
    LRESULT drive = CB_ERR;
    BOOL fOk = FALSE;

    ZeroMemory(pForm, sizeof(*pForm));
    pForm->szDrive[0] = L'?';
    pForm->szDrive[1] = L':';
    NkGuiGetItemText(hDlg, IDC_ACCOUNT, pForm->szAccount, ARRAYSIZE(pForm->szAccount));
    NkGuiGetItemText(hDlg, IDC_HOURS, szHours, ARRAYSIZE(szHours));
    pForm->fRequest = IsRequestDestination(hDlg);
    if (pForm->fRequest)
    {
        if (!ReadRequestDestination(hDlg, pForm))
        {
            goto Cleanup;
        }
    }
    else
    {
        drive = SendDlgItemMessageW(hDlg, IDC_DRIVE, CB_GETCURSEL, 0, 0);
        if (drive == CB_ERR)
        {
            NkUiSetStatus(hDlg, L"Plug in the USB key that will carry the NeversKey.", TRUE);
            goto Cleanup;
        }
        pForm->szDrive[0] = (WCHAR)SendDlgItemMessageW(hDlg, IDC_DRIVE, CB_GETITEMDATA, (WPARAM)drive, 0);
        pForm->params.szDrive = pForm->szDrive;
    }
    pForm->params.szAccount = pForm->szAccount;
    pForm->params.dwHours = (DWORD)_wtoi(szHours);
    if (pForm->params.dwHours < 1 || pForm->params.dwHours > NK_MAX_ISSUE_HOURS)
    {
        (VOID)StringCchPrintfW(szText, ARRAYSIZE(szText), L"The validity must be between 1 and %u hours.", NK_MAX_ISSUE_HOURS);
        NkUiSetStatus(hDlg, szText, TRUE);
        goto Cleanup;
    }
    fOk = TRUE;

Cleanup:
    return fOk;
}

// issued with the root in memory; a card already on the USB key is replaced only once confirmed
_Must_inspect_result_
static HRESULT IssueForm(_Inout_ NK_ISSUE_FORM* pForm, _Out_ NK_ISSUE_RESULT* pResult)
{
    WCHAR szText[160];
    PCWSTR szLogDir = (g_vault.szFolder[0] != L'\0') ? g_vault.szFolder : L".";
    HCURSOR hOld = SetCursor(LoadCursorW(NULL, IDC_WAIT));
    HRESULT hr = NkIssueWithRoot(&g_vault.root, &pForm->params, szLogDir, pResult);

    (VOID)SetCursor(hOld);
    if (hr == HRESULT_FROM_WIN32(ERROR_FILE_EXISTS) && !pForm->fRequest)
    {
        (VOID)StringCchPrintfW(szText, ARRAYSIZE(szText), L"The USB key %s already holds a card.\n\nReplace it? The card on it is lost.",
            pForm->szDrive);
        if (MessageBoxW(g_hSheet, szText, NK_APP_NAME, MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2) != IDYES)
        {
            hr = S_FALSE;
            goto Cleanup;
        }
        hOld = SetCursor(LoadCursorW(NULL, IDC_WAIT));
        pForm->params.fOverwrite = TRUE;
        hr = NkIssueWithRoot(&g_vault.root, &pForm->params, szLogDir, pResult);
        (VOID)SetCursor(hOld);
    }

Cleanup:
    return hr;
}

// what was issued, and where: on the page, one line of it on the main window
static VOID ShowIssued(_In_ HWND hDlg, _In_ const NK_ISSUE_RESULT* pResult, _In_ BOOL fRequest)
{
    WCHAR szUntil[32];
    WCHAR szText[640];
    WCHAR szStatus[MAX_PATH + 160];
    BOOL fSendBack = (pResult->fKeyRequest || fRequest);

    // the end of validity is that of the certificate issued
    NkFileTimeDisplay(&pResult->Card.NotAfter, NK_TIME_LOCAL | NK_TIME_MINUTES, szUntil, ARRAYSIZE(szUntil));
    if (fSendBack)
    {
        (VOID)StringCchPrintfW(szText, ARRAYSIZE(szText), L"NeversKey of %s, valid until %s, %s request %s. Send this file back to the "
            L"requester:\n\n%s\n\nIt is useless anywhere else: only the workstation that made the request can install it.",
            pResult->Card.szAccount, szUntil, pResult->fKeyRequest ? L"its certificate for" : L"sealed for", pResult->szRequestCode,
            pResult->szOutputFile);
        (VOID)StringCchPrintfW(szStatus, ARRAYSIZE(szStatus), L"NeversKey of %s until %s: send %s back to the requester.",
            pResult->Card.szAccount, szUntil, pResult->szOutputFile);
    }
    else
    {
        (VOID)StringCchPrintfW(szText, ARRAYSIZE(szText), L"NeversKey of %s, valid until %s, written to the USB key %s.%s\n\nNext: plug the "
            L"USB key into the administration workstation. The vault can be closed: the NeversKey stays valid until then.",
            pResult->Card.szAccount, szUntil, pResult->szOutputFile,
            pResult->fReaderLoaded ? L" The EIDVirtual reader of this machine has loaded it." : L"");
        (VOID)StringCchPrintfW(szStatus, ARRAYSIZE(szStatus), L"NeversKey of %s until %s, written to %s.", pResult->Card.szAccount, szUntil,
            pResult->szOutputFile);
    }
    SetStatus(szStatus, FALSE);
    // the file to send back: its path a click away
    if (NkGuiReportDone(hDlg, L"NeversKey issued", szText, fSendBack ? L"Copy the path" : NULL))
    {
        NkGuiCopyText(hDlg, pResult->szOutputFile);
        NkGuiCloseWizard(hDlg);
    }
}

static VOID OnIssue(_In_ HWND hDlg)
{
    NK_ISSUE_FORM* pForm = NULL;
    NK_ISSUE_RESULT result;
    HRESULT hr = S_OK;

    if (!IsOpen())
    {
        NkUiSetStatus(hDlg, L"The vault closed meanwhile: open it again.", TRUE);
        goto Cleanup;
    }
    pForm = (NK_ISSUE_FORM*)NkAlloc(sizeof(NK_ISSUE_FORM));
    if (pForm == NULL)
    {
        hr = NK_TRACE_HR(E_OUTOFMEMORY, L"NkAlloc(%Iu bytes, issue)", sizeof(NK_ISSUE_FORM));
        NkGuiShowError(hDlg, L"No NeversKey was issued", hr);
        goto Cleanup;
    }
    if (!ReadIssueForm(hDlg, pForm))
    {
        goto Cleanup;
    }
    NkUiSetStatus(hDlg, L"Issuing\x2026", FALSE);
    (VOID)UpdateWindow(hDlg);
    hr = IssueForm(pForm, &result);
    if (hr == S_FALSE)
    {
        NkUiSetStatus(hDlg, L"Nothing was written.", FALSE);
        goto Cleanup;
    }
    if (FAILED(hr))
    {
        NkGuiShowError(hDlg, L"No NeversKey was issued", hr);
        goto Cleanup;
    }
    ShowIssued(hDlg, &result, pForm->fRequest);

Cleanup:
    NkFree(pForm);
}

// the code the request carries, empty when the file is not a request
static VOID ExpectedCode(_In_z_ PCWSTR szRequest, _Out_writes_z_(cch) PWSTR sz, _In_ DWORD cch)
{
    NK_KEY_REQUEST keyRequest;
    NK_REQUEST request;
    sz[0] = L'\0';
    if (szRequest[0] == L'\0')
    {
        // no request yet
    }
    else if (SUCCEEDED(NkReadKeyRequest(szRequest, &keyRequest)))
    {
        (VOID)StringCchCopyW(sz, cch, keyRequest.szCode);
    }
    else if (SUCCEEDED(NkReadRequest(szRequest, &request)))
    {
        (VOID)StringCchCopyW(sz, cch, request.szCode);
    }
}

// The code read out by phone, as it is typed: written in groups of four, and
// compared with the request as soon as it is whole: a request replaced on its
// way is seen before anything is issued.
static VOID OnCodeChange(_In_ HWND hDlg)
{
    static BOOL s_fFormatting = FALSE;
    WCHAR szTyped[32];
    WCHAR szCode[20];
    WCHAR szRequest[MAX_PATH];
    WCHAR szExpected[20];
    BOOL fWhole = FALSE;

    if (s_fFormatting)
    {
        goto Cleanup;
    }
    (VOID)GetDlgItemTextW(hDlg, IDC_CODE, szTyped, ARRAYSIZE(szTyped));
    fWhole = NkNormalizeCode(szTyped, szCode);
    if (wcscmp(szTyped, szCode) != 0)
    {
        s_fFormatting = TRUE;
        (VOID)SetDlgItemTextW(hDlg, IDC_CODE, szCode);
        (VOID)SendDlgItemMessageW(hDlg, IDC_CODE, EM_SETSEL, wcslen(szCode), wcslen(szCode));
        s_fFormatting = FALSE;
    }
    if (!fWhole)
    {
        NkUiSetStatus(hDlg, L"", FALSE);
        goto Cleanup;
    }
    NkGuiGetItemText(hDlg, IDC_REQUEST, szRequest, ARRAYSIZE(szRequest));
    ExpectedCode(szRequest, szExpected, ARRAYSIZE(szExpected));
    if (szExpected[0] == L'\0')
    {
        // no request to compare with yet
    }
    else if (NkSameCode(szCode, szExpected))
    {
        NkUiSetStatus(hDlg, L"The code matches this request: it was not replaced on its way.", FALSE);
    }
    else
    {
        NkUiSetStatus(hDlg, L"The code differs from this request. Ask the requester to read it again from their NeversKey window; if it "
            L"still differs, do not issue: the request file may have been swapped.", TRUE);
    }

Cleanup:
    return;
}

static BOOL ReadyIssue(_In_ HWND hDlg)
{
    BOOL fReady = FALSE;
    if (IsRequestDestination(hDlg))
    {
        fReady = NkGuiHasText(hDlg, IDC_REQUEST) && NkGuiHasText(hDlg, IDC_CODE);
    }
    else
    {
        fReady = NkGuiHasSelection(hDlg, IDC_DRIVE);
    }
    return fReady;
}

static VOID FillIssueDrives(_In_ HWND hDlg)
{
    // the count is not needed: the list shows the drives found
    (VOID)NkGuiFillDrives(GetDlgItem(hDlg, IDC_DRIVE), NULL, NULL, 0);
}

static VOID InitIssue(_In_ HWND hDlg)
{
    (VOID)SendDlgItemMessageW(hDlg, IDC_ACCOUNT, EM_LIMITTEXT, NK_MAX_ACCOUNT, 0);
    (VOID)SendDlgItemMessageW(hDlg, IDC_HOURS, EM_LIMITTEXT, 2, 0);
    (VOID)SendDlgItemMessageW(hDlg, IDC_CODE, EM_LIMITTEXT, 19, 0);
    (VOID)SendDlgItemMessageW(hDlg, IDC_CODE, EM_SETCUEBANNER, TRUE, (LPARAM)L"16 characters, as read out");
    (VOID)SetDlgItemTextW(hDlg, IDC_ACCOUNT, NK_DEFAULT_ACCOUNT);
    (VOID)SetDlgItemInt(hDlg, IDC_HOURS, NK_DEFAULT_ISSUE_HOURS, FALSE);
    FillIssueDrives(hDlg);
    SetDestination(hDlg, FALSE);
}

static VOID ActivateIssue(_In_ HWND hDlg)
{
    WCHAR szPath[MAX_PATH];
    FillIssueDrives(hDlg);
    // the request brought on a USB key: the newest one
    if (!NkGuiHasText(hDlg, IDC_REQUEST) && NkGuiFindNewestFile(L"*.nkreq", szPath, ARRAYSIZE(szPath)))
    {
        (VOID)SetDlgItemTextW(hDlg, IDC_REQUEST, szPath);
    }
    SetDestination(hDlg, g_vault.fAnswer);
    NkUiSetStatus(hDlg, L"", FALSE);
}

static VOID OnBrowseRequest(_In_ HWND hDlg)
{
    WCHAR szPath[MAX_PATH];
    NkGuiGetItemText(hDlg, IDC_REQUEST, szPath, ARRAYSIZE(szPath));
    if (NkUiPickFile(hDlg, FALSE, L"Request (*.nkreq)", L"*.nkreq;*.txt", NULL, szPath, ARRAYSIZE(szPath)))
    {
        (VOID)SetDlgItemTextW(hDlg, IDC_REQUEST, szPath);
    }
}

static INT_PTR OnIssueCommand(_In_ HWND hDlg, _In_ WPARAM wParam)
{
    INT_PTR result = TRUE;
    switch (LOWORD(wParam))
    {
    case IDC_DEST_USB:
    case IDC_DEST_REQUEST:
        if (HIWORD(wParam) == BN_CLICKED)
        {
            SetDestination(hDlg, LOWORD(wParam) == IDC_DEST_REQUEST);
        }
        break;
    case IDC_BROWSE_REQUEST:
        OnBrowseRequest(hDlg);
        break;
    case IDC_REFRESH:
        FillIssueDrives(hDlg);
        break;
    case IDC_CODE:
    case IDC_REQUEST:
        if (HIWORD(wParam) == EN_CHANGE)
        {
            OnCodeChange(hDlg);
        }
        result = FALSE;
        break;
    case IDOK:
        OnIssue(hDlg);
        break;
    default:
        result = FALSE;
        break;
    }
    return result;
}

static INT_PTR CALLBACK IssueProc(_In_ HWND hDlg, _In_ UINT message, _In_ WPARAM wParam, _In_ LPARAM lParam)
{
    INT_PTR result = FALSE;
    if (!NkGuiPageDialogProc(hDlg, message, wParam, lParam, &result))
    {
        switch (message)
        {
        case WM_INITDIALOG:
            InitIssue(hDlg);
            result = TRUE;
            break;
        case WM_NOTIFY:
            if (((LPNMHDR)lParam)->code == PSN_SETACTIVE)
            {
                ActivateIssue(hDlg);
            }
            result = FALSE;
            break;
        case WM_COMMAND:
            result = OnIssueCommand(hDlg, wParam);
            break;
        case WM_DEVICECHANGE:
            // a USB key plugged in or removed
            if (wParam == DBT_DEVICEARRIVAL || wParam == DBT_DEVICEREMOVECOMPLETE)
            {
                FillIssueDrives(hDlg);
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

// --- the window -------------------------------------------------------------------------

static const NK_PAGE_INFO s_pages[] = {
    { IDD_HOME, HomeProc, NK_APP_NAME, NULL, NULL, FALSE },
    { IDD_CREATE, CreateProc, L"Create a vault", L"Create", ReadyCreate, FALSE },
    { IDD_BACKUP, BackupProc, L"Back up the vault", L"Back up", ReadyBackup, FALSE },
    { IDD_OPEN, OpenProc, L"Open the vault", NULL, NULL, FALSE },
    { IDD_OPENPASS, OpenPassProc, L"Passphrase of the backup", L"Open", ReadyOpenPass, TRUE },
    { IDD_CHECKSHARE, CheckShareProc, L"Check my share", NULL, NULL, FALSE },
    { IDD_ISSUE, IssueProc, L"Issue a NeversKey", L"Issue", ReadyIssue, FALSE },
    { IDD_QR, QrProc, L"Print the page", L"Print\x2026", NULL, TRUE },
    { IDD_CAMERA, CameraProc, L"Show the backup to the camera", NULL, NULL, TRUE },
    { IDD_SHAREPASS, SharePassProc, L"Custodian passphrase", L"OK", NULL, TRUE },
};

int NkGuiMain(_In_ HINSTANCE hInstance)
{
    int iResult = 0;
    LoadVault();
    iResult = NkGuiRun(hInstance, s_pages, ARRAYSIZE(s_pages), NK_APP_NAME, QueryClose);
    NkFreeRoot(&g_vault.root);
    return iResult;
}
