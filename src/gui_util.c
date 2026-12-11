// Helpers of the window code: dialog fields, errors, thumbprints, the
// drives that can carry a card, the clipboard, the About dialog, the settings in
// the registry (HKCU\Software\NeversKey).

#include "gui_internal.h"
#include "version.h"
#include <shellapi.h>
#include <strsafe.h>

#define NK_WIDE2(x) L##x
#define NK_WIDE(x) NK_WIDE2(x)

// --- windows ------------------------------------------------------------------------

VOID NkGuiClientRect(_In_ HWND hWnd, _Out_ RECT* prc)
{
    if (!GetClientRect(hWnd, prc))
    {
        NK_TRACE(NkTraceWarning, L"GetClientRect failed: 0x%08X", NkHrLast());
        SetRectEmpty(prc);
    }
}

VOID NkGuiChildRect(_In_ HWND hChild, _In_ HWND hParent, _Out_ RECT* prc)
{
    if (!GetWindowRect(hChild, prc))
    {
        NK_TRACE(NkTraceWarning, L"GetWindowRect failed: 0x%08X", NkHrLast());
        SetRectEmpty(prc);
        goto Cleanup;
    }
    // the result is an offset, 0 being a valid one: the error is only in the last error
    SetLastError(ERROR_SUCCESS);
    if (MapWindowPoints(NULL, hParent, (LPPOINT)prc, 2) == 0 && GetLastError() != ERROR_SUCCESS)
    {
        NK_TRACE(NkTraceWarning, L"MapWindowPoints failed: 0x%08X", NkHrLast());
        goto Cleanup;
    }

Cleanup:
    return;
}

// ShellExecuteW reports its errors as a value of 32 or less, mostly Win32 codes
static HRESULT ShellExecuteResult(_In_ HINSTANCE hResult)
{
    INT_PTR iResult = (INT_PTR)hResult;
    HRESULT hr = S_OK;

    if (iResult > 32)
    {
        goto Cleanup;
    }
    switch (iResult)
    {
    case 0:
        hr = E_OUTOFMEMORY;
        break;
    case SE_ERR_NOASSOC:
    case SE_ERR_ASSOCINCOMPLETE:
        hr = HRESULT_FROM_WIN32(ERROR_NO_ASSOCIATION);
        break;
    case SE_ERR_DDETIMEOUT:
    case SE_ERR_DDEFAIL:
    case SE_ERR_DDEBUSY:
        hr = HRESULT_FROM_WIN32(ERROR_DDE_FAIL);
        break;
    case SE_ERR_SHARE:
        hr = HRESULT_FROM_WIN32(ERROR_SHARING_VIOLATION);
        break;
    case SE_ERR_DLLNOTFOUND:
        hr = HRESULT_FROM_WIN32(ERROR_DLL_NOT_FOUND);
        break;
    default:
        // ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND, ERROR_ACCESS_DENIED, ERROR_NOT_ENOUGH_MEMORY, ERROR_BAD_FORMAT
        hr = HRESULT_FROM_WIN32((DWORD)iResult);
        break;
    }

Cleanup:
    return hr;
}

HRESULT NkGuiShellOpen(_In_opt_ HWND hOwner, _In_z_ PCWSTR szFile, _In_opt_z_ PCWSTR szParameters)
{
    HRESULT hr = ShellExecuteResult(ShellExecuteW(hOwner, L"open", szFile, szParameters, NULL, SW_SHOWNORMAL));

    if (FAILED(hr))
    {
        hr = NK_TRACE_HR(hr, L"ShellExecuteW(open, %s, %s)", szFile, (szParameters != NULL) ? szParameters : L"");
    }
    return hr;
}

// --- dialog fields ------------------------------------------------------------------

VOID NkGuiGetItemText(_In_ HWND hDlg, _In_ int id, _Out_writes_z_(cch) PWSTR sz, _In_range_(>, 0) DWORD cch)
{
    size_t cchText = 0;
    size_t iStart = 0;

    sz[0] = L'\0';
    (VOID)GetDlgItemTextW(hDlg, id, sz, (int)cch);
    sz[cch - 1] = L'\0';
    // the spaces around paths and names are not part of them
    cchText = wcslen(sz);
    while (cchText > 0 && sz[cchText - 1] == L' ')
    {
        sz[--cchText] = L'\0';
    }
    while (sz[iStart] == L' ')
    {
        iStart++;
    }
    if (iStart > 0)
    {
        MoveMemory(sz, sz + iStart, (cchText - iStart + 1) * sizeof(WCHAR));
    }
}

VOID NkGuiTakePassphrase(_In_ HWND hDlg, _In_ int id, _Out_writes_z_(cch) PWSTR sz, _In_range_(>, 0) DWORD cch)
{
    sz[0] = L'\0';
    (VOID)GetDlgItemTextW(hDlg, id, sz, (int)cch);
    sz[cch - 1] = L'\0';
    (VOID)SetDlgItemTextW(hDlg, id, L"");
    NkUiHidePassphrases(hDlg);
}

BOOL NkGuiHasText(_In_ HWND hDlg, _In_ int id)
{
    return GetWindowTextLengthW(GetDlgItem(hDlg, id)) > 0;
}

BOOL NkGuiHasSelection(_In_ HWND hDlg, _In_ int id)
{
    return SendDlgItemMessageW(hDlg, id, CB_GETCURSEL, 0, 0) != CB_ERR;
}

VOID NkGuiShowControl(_In_ HWND hDlg, _In_ int id, _In_ BOOL fShow)
{
    HWND h = GetDlgItem(hDlg, id);

    // the log of a page with steps: the steps show instead
    if (id == IDC_LOG && NkGuiStepsShow(hDlg, fShow))
    {
        goto Cleanup;
    }
    if (h != NULL)
    {
        (VOID)ShowWindow(h, fShow ? SW_SHOW : SW_HIDE);
        (VOID)EnableWindow(h, fShow);
    }

Cleanup:
    return;
}

BOOL NkGuiIsLinkClick(_In_ LPARAM lParam, _In_ int id)
{
    LPNMHDR pHeader = (LPNMHDR)lParam;

    return (int)pHeader->idFrom == id && (pHeader->code == NM_CLICK || pHeader->code == NM_RETURN);
}

VOID NkGuiShowError(_In_ HWND hDlg, _In_z_ PCWSTR szContext, _In_ HRESULT hr)
{
    WCHAR szMessage[512];
    WCHAR szText[640];

    NkFormatError(hr, szMessage, ARRAYSIZE(szMessage));
    (VOID)NK_TRACE_HR(hr, L"%s", szContext);
    // the code is shown too: the help desk finds it in the trace file
    (VOID)StringCchPrintfW(szText, ARRAYSIZE(szText), L"%s: %s (0x%08X)", szContext, szMessage, (DWORD)hr);
    NkUiSetStatus(hDlg, szText, TRUE);
}

VOID NkGuiOpenFolderOf(_In_z_ PCWSTR szFile)
{
    WCHAR szArgs[MAX_PATH + 16];
    HRESULT hr = StringCchPrintfW(szArgs, ARRAYSIZE(szArgs), L"/select,\"%s\"", szFile);

    if (FAILED(hr))
    {
        (VOID)NK_TRACE_HR(hr, L"StringCchPrintfW(/select, %s)", szFile);
        goto Cleanup;
    }
    // the error is traced; the file is still where the page said
    (VOID)NkGuiShellOpen(NULL, L"explorer.exe", szArgs);

Cleanup:
    return;
}

VOID NkGuiCopyText(_In_ HWND hOwner, _In_z_ PCWSTR szCopy)
{
    SIZE_T cb = (wcslen(szCopy) + 1) * sizeof(WCHAR);
    HGLOBAL hMem = NULL;
    PVOID pvMem = NULL;
    BOOL fOpen = FALSE;

    hMem = GlobalAlloc(GMEM_MOVEABLE, cb);
    if (hMem == NULL)
    {
        (VOID)NK_TRACE_HR(NkHrLast(), L"GlobalAlloc(%Iu bytes)", cb);
        goto Cleanup;
    }
    pvMem = GlobalLock(hMem);
    if (pvMem == NULL)
    {
        (VOID)NK_TRACE_HR(NkHrLast(), L"GlobalLock");
        goto Cleanup;
    }
    CopyMemory(pvMem, szCopy, cb);
    // the lock count reaches 0: FALSE with no error
    (VOID)GlobalUnlock(hMem);
    if (!OpenClipboard(hOwner))
    {
        (VOID)NK_TRACE_HR(NkHrLast(), L"OpenClipboard");
        goto Cleanup;
    }
    fOpen = TRUE;
    if (!EmptyClipboard())
    {
        (VOID)NK_TRACE_HR(NkHrLast(), L"EmptyClipboard");
        goto Cleanup;
    }
    if (SetClipboardData(CF_UNICODETEXT, hMem) == NULL)
    {
        (VOID)NK_TRACE_HR(NkHrLast(), L"SetClipboardData(CF_UNICODETEXT)");
        goto Cleanup;
    }
    // the clipboard owns the memory now
    hMem = NULL;

Cleanup:
    if (fOpen)
    {
        (VOID)CloseClipboard();
    }
    if (hMem != NULL)
    {
        (VOID)GlobalFree(hMem);
    }
}

// --- information dialogs ----------------------------------------------------------

static INT_PTR CALLBACK AboutProc(_In_ HWND hDlg, _In_ UINT message, _In_ WPARAM wParam, _In_ LPARAM lParam)
{
    INT_PTR result = FALSE;

    if (NkUiDialogProc(hDlg, message, wParam, lParam, &result))
    {
        goto Cleanup;
    }
    result = FALSE;
    switch (message)
    {
    case WM_INITDIALOG:
        (VOID)SetDlgItemTextW(hDlg, IDC_ABOUT_TEXT,
            L"In Le Bossu, Paul F\x00E9val's novel of 1857, the Duke of Nevers has a secret sword thrust that nobody can parry: "
            L"the \"botte de Nevers\". It is the move kept for the end, when everything else has failed.\n\n"
            L"NeversKey is that move for Windows machines: a key prepared in peacetime and locked in a safe, which still opens "
            L"the machines when Entra ID cannot. And it is the key you hope to never use: Nevers, never.");
        (VOID)SetDlgItemTextW(hDlg, IDC_ABOUT_COPYRIGHT, NK_APP_NAME L" " NK_VERSION_STRING L", " NK_WIDE(NK_COPYRIGHT_A));
        NkUiSetAppIcon(hDlg, IDC_ABOUT_ICON, 32);
        result = TRUE;
        break;
    case WM_NOTIFY:
        if (NkGuiIsLinkClick(lParam, IDC_ABOUT_LINK))
        {
            // the error is traced; the link shows its address
            (VOID)NkGuiShellOpen(hDlg, ((PNMLINK)lParam)->item.szUrl, NULL);
            result = TRUE;
        }
        break;
    case WM_COMMAND:
        if (LOWORD(wParam) == IDCANCEL || LOWORD(wParam) == IDOK)
        {
            (VOID)EndDialog(hDlg, IDCANCEL);
            result = TRUE;
        }
        break;
    default:
        break;
    }

Cleanup:
    return result;
}

// the name and the version; the copyright on the line of the Close button
VOID NkGuiShowNameStory(_In_ HWND hOwner)
{
    if (DialogBoxParamW(g_hInstance, MAKEINTRESOURCEW(IDD_ABOUT), GetAncestor(hOwner, GA_ROOT), AboutProc, 0) == -1)
    {
        (VOID)NK_TRACE_HR(NkHrLast(), L"DialogBoxParamW(IDD_ABOUT)");
    }
}

VOID NkGuiShowPku2uInfo(_In_ HWND hOwner)
{
    NkUiInfo(hOwner, NK_APP_NAME, L"PKU2U online identities must be allowed",
        L"The deployment settings set the policy \"Network security: Allow PKU2U authentication requests to this computer to use "
        L"online identities\" to Enabled (AllowOnlineID = 1), on the machines and on the administrator workstation: the crisis "
        L"logon is a PKU2U logon.\n\n"
        L"Microsoft's guidance for this policy: Disabled for on-premises only environments, Enabled for hybrid and Entra joined "
        L"environments, where remote connections to Entra joined devices need it. It is enabled by default on Windows clients "
        L"since Windows 10 1607, disabled on servers.\n\n"
        L"The DISA STIG (Windows 11: WN11-SO-000185) asks for Disabled. Its rationale is about domain-joined systems, \"authentication "
        L"will be centrally managed with Windows user accounts\", but its check has no exception for Entra joined machines. To "
        L"stay compliant, some turn off Network Level Authentication for Remote Desktop instead, which is far worse: every "
        L"machine then opens a session and shows its logon screen to anyone on the network, before any authentication.\n\n"
        L"What it opens with NeversKey: a PKU2U logon is accepted only with a certificate whose chain ends in the machine's own "
        L"Local Cert Issuer store. NeversKey puts there its offline root, kept on paper in a safe, and the machine's own "
        L"certificate, which cannot issue logons. A NeversKey is valid a few hours, and every logon is a 4624 event "
        L"(package Pku2u) to alert on. Check this PC flags any other certificate found in that store.",
        L"Record the exception in your compliance tool: it is a deliberate, audited break-glass path.");
}

// --- thumbprints --------------------------------------------------------------------

// before group i of the thumbprint: nothing, a new line or a space
static PCWSTR GroupSeparator(_In_ DWORD i, _In_ DWORD cPerLine)
{
    PCWSTR szSeparator = L" ";

    if (i == 0)
    {
        szSeparator = L"";
    }
    else if (cPerLine > 0 && i % cPerLine == 0)
    {
        szSeparator = L"\n";
    }
    return szSeparator;
}

VOID NkGuiFormatThumbprintLink(_In_opt_ PCCERT_CONTEXT pCert, _In_ DWORD cPerLine, _Out_writes_z_(cch) PWSTR sz, _In_range_(>, 0) DWORD cch)
{
    WCHAR szSha1[NK_SHA1_HEX_CCH];
    WCHAR szGroup[8];

    sz[0] = L'\0';
    // without the thumbprint (failure traced at its origin) the link is left out
    if (pCert == NULL || FAILED(NkCertSha1Text(pCert, szSha1)))
    {
        goto Cleanup;
    }
    // shown to the user: the buffers of the callers hold the whole link
    (VOID)StringCchCopyW(sz, cch, L"<a>");
    for (DWORD i = 0; i < (NK_SHA1_HEX_CCH - 1) / 4; i++)
    {
        (VOID)StringCchPrintfW(szGroup, ARRAYSIZE(szGroup), L"%s%.4s", GroupSeparator(i, cPerLine), szSha1 + (SIZE_T)i * 4);
        (VOID)StringCchCatW(sz, cch, szGroup);
    }
    (VOID)StringCchCatW(sz, cch, L"</a>");

Cleanup:
    return;
}

// --- drives -------------------------------------------------------------------------

static WCHAR SystemDriveLetter(VOID)
{
    WCHAR szWindows[MAX_PATH];
    WCHAR letter = L'C';

    if (GetWindowsDirectoryW(szWindows, ARRAYSIZE(szWindows)) == 0)
    {
        NK_TRACE(NkTraceWarning, L"GetWindowsDirectoryW failed, C: taken as the system drive: 0x%08X", NkHrLast());
    }
    else
    {
        letter = (WCHAR)towupper(szWindows[0]);
    }
    return letter;
}

static DWORD LogicalDrives(VOID)
{
    DWORD dwDrives = GetLogicalDrives();

    if (dwDrives == 0)
    {
        NK_TRACE(NkTraceWarning, L"GetLogicalDrives failed: 0x%08X", NkHrLast());
    }
    return dwDrives;
}

// Drives that can carry a card: removable, or fixed but not the system drive
// (USB disks often report fixed). DRIVE_REMOVABLE or DRIVE_FIXED for them,
// DRIVE_UNKNOWN for the others.
static UINT CarrierDriveType(_In_ DWORD dwDrives, _In_ WCHAR letter, _In_ WCHAR system)
{
    WCHAR szRoot[4] = L"A:\\";
    UINT uType = DRIVE_UNKNOWN;

    if (letter < L'A' || letter > L'Z' || (dwDrives & (1u << (letter - L'A'))) == 0 || letter == system)
    {
        goto Cleanup;
    }
    szRoot[0] = letter;
    uType = GetDriveTypeW(szRoot);
    if (uType != DRIVE_REMOVABLE && uType != DRIVE_FIXED)
    {
        uType = DRIVE_UNKNOWN;
    }

Cleanup:
    return uType;
}

// sz: the newest file of szPattern found so far, written *pftNewest
static VOID KeepNewest(_In_z_ PCWSTR szDir, _In_z_ PCWSTR szPattern, _Inout_ FILETIME* pftNewest, _Inout_updates_z_(cch) PWSTR sz,
    _In_ DWORD cch)
{
    WCHAR szFind[MAX_PATH];
    WCHAR szFound[MAX_PATH];
    WIN32_FIND_DATAW data;
    DWORD dwError = ERROR_SUCCESS;
    HANDLE hFind = INVALID_HANDLE_VALUE;
    HRESULT hr = NkPathCombine(szFind, ARRAYSIZE(szFind), szDir, szPattern);

    if (FAILED(hr))
    {
        NK_TRACE(NkTraceWarning, L"NkPathCombine(%s, %s) failed: 0x%08X", szDir, szPattern, hr);
        goto Cleanup;
    }
    hFind = FindFirstFileExW(szFind, FindExInfoBasic, &data, FindExSearchNameMatch, NULL, 0);
    if (hFind == INVALID_HANDLE_VALUE)
    {
        dwError = GetLastError();
        // nothing there, or a drive without a medium: not an error
        if (dwError != ERROR_FILE_NOT_FOUND && dwError != ERROR_PATH_NOT_FOUND && dwError != ERROR_NOT_READY)
        {
            NK_TRACE(NkTraceWarning, L"FindFirstFileExW(%s) failed: 0x%08X", szFind, HRESULT_FROM_WIN32(dwError));
        }
        goto Cleanup;
    }
    do
    {
        if ((data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0 || CompareFileTime(&data.ftLastWriteTime, pftNewest) <= 0)
        {
            continue;
        }
        hr = NkPathCombine(szFound, ARRAYSIZE(szFound), szDir, data.cFileName);
        if (SUCCEEDED(hr))
        {
            hr = StringCchCopyW(sz, cch, szFound);
        }
        if (SUCCEEDED(hr))
        {
            *pftNewest = data.ftLastWriteTime;
        }
        else
        {
            NK_TRACE(NkTraceWarning, L"path of %s in %s too long: 0x%08X", data.cFileName, szDir, hr);
        }
    } while (FindNextFileW(hFind, &data));
    dwError = GetLastError();
    if (dwError != ERROR_NO_MORE_FILES)
    {
        NK_TRACE(NkTraceWarning, L"FindNextFileW(%s) failed: 0x%08X", szFind, HRESULT_FROM_WIN32(dwError));
    }

Cleanup:
    if (hFind != INVALID_HANDLE_VALUE)
    {
        (VOID)FindClose(hFind);
    }
}

_Success_(return != FALSE)
BOOL NkGuiFindNewestFile(_In_z_ PCWSTR szPattern, _Always_(_Out_writes_z_(cch)) PWSTR sz, _In_range_(>, 0) DWORD cch)
{
    FILETIME ftNewest = { 0 };
    WCHAR szDir[MAX_PATH];
    WCHAR szRoot[4] = L"A:\\";
    DWORD dwDrives = LogicalDrives();
    WCHAR system = SystemDriveLetter();

    sz[0] = L'\0';
    for (WCHAR letter = L'A'; letter <= L'Z'; letter++)
    {
        if (CarrierDriveType(dwDrives, letter, system) != DRIVE_UNKNOWN)
        {
            szRoot[0] = letter;
            KeepNewest(szRoot, szPattern, &ftNewest, sz, cch);
        }
    }
    szDir[0] = L'\0';
    NkUiDefaultFolder(szDir, ARRAYSIZE(szDir));
    szDir[ARRAYSIZE(szDir) - 1] = L'\0';
    if (szDir[0] != L'\0')
    {
        KeepNewest(szDir, szPattern, &ftNewest, sz, cch);
    }
    return sz[0] != L'\0';
}

// the drive added to the combo box, selected when removable or the first one
static VOID AddDriveItem(_In_ HWND hCombo, _In_ WCHAR letter, _In_ UINT uType, _Inout_updates_z_(cchItem) PWSTR szItem, _In_ DWORD cchItem)
{
    LRESULT lIndex = 0;

    if (uType == DRIVE_REMOVABLE)
    {
        // shown to the user: a long name is cut
        (VOID)StringCchCatW(szItem, cchItem, L" (removable)");
    }
    lIndex = SendMessageW(hCombo, CB_ADDSTRING, 0, (LPARAM)szItem);
    if (lIndex == CB_ERR || lIndex == CB_ERRSPACE)
    {
        NK_TRACE(NkTraceWarning, L"CB_ADDSTRING(%s) failed: %Id", szItem, lIndex);
        goto Cleanup;
    }
    (VOID)SendMessageW(hCombo, CB_SETITEMDATA, (WPARAM)lIndex, (LPARAM)letter);
    if (uType == DRIVE_REMOVABLE || SendMessageW(hCombo, CB_GETCURSEL, 0, 0) == CB_ERR)
    {
        (VOID)SendMessageW(hCombo, CB_SETCURSEL, (WPARAM)lIndex, 0);
    }

Cleanup:
    return;
}

DWORD NkGuiFillDrives(_In_opt_ HWND hCombo, _Out_opt_ WCHAR* pLetter, _Out_writes_opt_z_(cchDescription) PWSTR szDescription,
    _In_ DWORD cchDescription)
{
    WCHAR szItem[160];
    DWORD dwDrives = LogicalDrives();
    WCHAR system = SystemDriveLetter();
    DWORD cDrives = 0;
    // the drive chosen: one holding a card (2) before a removable one (1), before any other (0)
    int iChosenRank = -1;

    if (pLetter != NULL)
    {
        *pLetter = L'\0';
    }
    if (szDescription != NULL && cchDescription > 0)
    {
        szDescription[0] = L'\0';
    }
    if (hCombo != NULL)
    {
        (VOID)SendMessageW(hCombo, CB_RESETCONTENT, 0, 0);
    }
    for (WCHAR letter = L'A'; letter <= L'Z'; letter++)
    {
        UINT uType = CarrierDriveType(dwDrives, letter, system);
        // a drive that cannot name its device is left out: the card is written to a device the person recognizes
        if (uType == DRIVE_UNKNOWN || FAILED(NkDescribeDrive(letter, szItem, ARRAYSIZE(szItem))))
        {
            continue;
        }
        cDrives++;
        if (pLetter != NULL)
        {
            int iRank = NkDriveHoldsCard(letter) ? 2 : ((uType == DRIVE_REMOVABLE) ? 1 : 0);
            if (iRank > iChosenRank)
            {
                iChosenRank = iRank;
                *pLetter = letter;
                if (szDescription != NULL && cchDescription > 0)
                {
                    // shown to the user: a long name is cut
                    (VOID)StringCchCopyW(szDescription, cchDescription, szItem);
                }
            }
        }
        if (hCombo != NULL)
        {
            AddDriveItem(hCombo, letter, uType, szItem, ARRAYSIZE(szItem));
        }
    }
    return cDrives;
}

// --- registry: HKCU\Software\NeversKey\<szKey> --------------------------------------

// a value or a key not written yet is not an error: traced as a detail only
static HRESULT RegistryResult(_In_ LSTATUS status, _In_z_ PCWSTR szApi, _In_z_ PCWSTR szKey, _In_z_ PCWSTR szValue)
{
    HRESULT hr = HRESULT_FROM_WIN32(status);

    if (status == ERROR_FILE_NOT_FOUND)
    {
        NK_TRACE(NkTraceVerbose, L"%s(%s, %s): not found", szApi, szKey, szValue);
    }
    else if (status != ERROR_SUCCESS)
    {
        hr = NK_TRACE_HR(hr, L"%s(HKCU\\Software\\NeversKey\\%s, %s)", szApi, szKey, szValue);
    }
    return hr;
}

_Must_inspect_result_
static HRESULT AppKeyPath(_In_z_ PCWSTR szKey, _Out_writes_z_(cch) PWSTR szPath, _In_ DWORD cch)
{
    HRESULT hr = StringCchPrintfW(szPath, cch, L"Software\\NeversKey\\%s", szKey);

    if (FAILED(hr))
    {
        hr = NK_TRACE_HR(hr, L"StringCchPrintfW(Software\\NeversKey\\%s)", szKey);
    }
    return hr;
}

_Must_inspect_result_
static HRESULT OpenAppKey(_In_z_ PCWSTR szKey, _In_ BOOL fWrite, _Outptr_ HKEY* phKey)
{
    WCHAR szPath[128];
    LSTATUS status = ERROR_SUCCESS;
    HRESULT hr = S_OK;

    *phKey = NULL;
    hr = AppKeyPath(szKey, szPath, ARRAYSIZE(szPath));
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    if (fWrite)
    {
        status = RegCreateKeyExW(HKEY_CURRENT_USER, szPath, 0, NULL, 0, KEY_SET_VALUE, NULL, phKey, NULL);
        hr = RegistryResult(status, L"RegCreateKeyExW", szKey, L"");
    }
    else
    {
        status = RegOpenKeyExW(HKEY_CURRENT_USER, szPath, 0, KEY_QUERY_VALUE, phKey);
        hr = RegistryResult(status, L"RegOpenKeyExW", szKey, L"");
    }

Cleanup:
    if (FAILED(hr))
    {
        *phKey = NULL;
    }
    return hr;
}

_Must_inspect_result_
HRESULT NkGuiReadSetting(_In_z_ PCWSTR szKey, _In_z_ PCWSTR szValue, _Out_writes_z_(cch) PWSTR sz, _In_range_(>, 0) DWORD cch)
{
    WCHAR szPath[128];
    DWORD cb = (DWORD)(cch * sizeof(WCHAR));
    LSTATUS status = ERROR_SUCCESS;
    HRESULT hr = S_OK;

    sz[0] = L'\0';
    hr = AppKeyPath(szKey, szPath, ARRAYSIZE(szPath));
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    // RRF_RT_REG_SZ: RegGetValueW terminates the string, or fails with ERROR_MORE_DATA
    status = RegGetValueW(HKEY_CURRENT_USER, szPath, szValue, RRF_RT_REG_SZ, NULL, sz, &cb);
    hr = RegistryResult(status, L"RegGetValueW", szKey, szValue);
    if (FAILED(hr))
    {
        goto Cleanup;
    }

Cleanup:
    if (FAILED(hr))
    {
        sz[0] = L'\0';
    }
    return hr;
}

_Must_inspect_result_
HRESULT NkGuiWriteSetting(_In_z_ PCWSTR szKey, _In_z_ PCWSTR szValue, _In_opt_z_ PCWSTR sz)
{
    HKEY hKey = NULL;
    LSTATUS status = ERROR_SUCCESS;
    HRESULT hr = OpenAppKey(szKey, TRUE, &hKey);

    if (FAILED(hr))
    {
        goto Cleanup;
    }
    if (sz != NULL)
    {
        status = RegSetValueExW(hKey, szValue, 0, REG_SZ, (const BYTE*)sz, (DWORD)((wcslen(sz) + 1) * sizeof(WCHAR)));
        hr = RegistryResult(status, L"RegSetValueExW", szKey, szValue);
    }
    else
    {
        status = RegDeleteValueW(hKey, szValue);
        hr = RegistryResult(status, L"RegDeleteValueW", szKey, szValue);
    }

Cleanup:
    if (hKey != NULL)
    {
        (VOID)RegCloseKey(hKey);
    }
    return hr;
}

_Must_inspect_result_
HRESULT NkGuiReadSettingBytes(_In_z_ PCWSTR szKey, _In_z_ PCWSTR szValue, _Outptr_result_bytebuffer_(*pcb) PBYTE* ppb, _Out_ DWORD* pcb)
{
    HKEY hKey = NULL;
    PBYTE pb = NULL;
    DWORD cb = 0;
    LSTATUS status = ERROR_SUCCESS;
    HRESULT hr = S_OK;

    *ppb = NULL;
    *pcb = 0;
    hr = OpenAppKey(szKey, FALSE, &hKey);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    status = RegQueryValueExW(hKey, szValue, NULL, NULL, NULL, &cb);
    hr = RegistryResult(status, L"RegQueryValueExW(size)", szKey, szValue);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    // the values of the application are certificates: one beyond 64 KB was not written by it
    if (cb == 0 || cb >= 64 * 1024)
    {
        hr = NK_TRACE_HR(NK_E_BAD_FORMAT, L"RegQueryValueExW(%s, %s): %lu bytes", szKey, szValue, cb);
        goto Cleanup;
    }
    pb = (PBYTE)NkAlloc(cb);
    if (pb == NULL)
    {
        hr = NK_TRACE_HR(E_OUTOFMEMORY, L"NkAlloc(%lu bytes)", cb);
        goto Cleanup;
    }
    status = RegQueryValueExW(hKey, szValue, NULL, NULL, pb, &cb);
    hr = RegistryResult(status, L"RegQueryValueExW", szKey, szValue);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    *ppb = pb;
    *pcb = cb;
    pb = NULL;

Cleanup:
    NkFree(pb);
    if (hKey != NULL)
    {
        (VOID)RegCloseKey(hKey);
    }
    return hr;
}

_Must_inspect_result_
HRESULT NkGuiWriteSettingBytes(_In_z_ PCWSTR szKey, _In_z_ PCWSTR szValue, _In_reads_bytes_opt_(cb) const BYTE* pb, _In_ DWORD cb)
{
    HKEY hKey = NULL;
    LSTATUS status = ERROR_SUCCESS;
    HRESULT hr = OpenAppKey(szKey, TRUE, &hKey);

    if (FAILED(hr))
    {
        goto Cleanup;
    }
    if (pb != NULL)
    {
        status = RegSetValueExW(hKey, szValue, 0, REG_BINARY, pb, cb);
        hr = RegistryResult(status, L"RegSetValueExW", szKey, szValue);
    }
    else
    {
        status = RegDeleteValueW(hKey, szValue);
        hr = RegistryResult(status, L"RegDeleteValueW", szKey, szValue);
    }

Cleanup:
    if (hKey != NULL)
    {
        (VOID)RegCloseKey(hKey);
    }
    return hr;
}
