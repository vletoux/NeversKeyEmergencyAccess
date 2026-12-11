// File and folder pickers of the windows (IFileDialog), and the folder they
// start from.
//
// Fields and pickers start from the folder picked last by this application
// (HKCU\Software\NeversKey\Paths, a value named after the executable), else
// from Documents\NeversKey, created then.

#include "nk.h"
#include "ui.h"
#include <strsafe.h>
#define COBJMACROS
#include <shobjidl.h>
#include <shlobj.h>

#define NK_PATHS_KEY L"Software\\NeversKey\\Paths"

// "LastFolder <executable>": NeversKey and NeversKey Vault remember their own
_Must_inspect_result_
static HRESULT LastFolderValue(_Out_writes_z_(cch) PWSTR sz, _In_ DWORD cch)
{
    WCHAR szExe[MAX_PATH];
    DWORD cchExe = GetModuleFileNameW(NULL, szExe, ARRAYSIZE(szExe));
    PWSTR pszName = NULL;
    PWSTR pszDot = NULL;
    HRESULT hr = S_OK;

    sz[0] = L'\0';
    if (cchExe == 0 || cchExe >= ARRAYSIZE(szExe))
    {
        hr = NK_TRACE_HR(NkHrLast(), L"GetModuleFileNameW");
        goto Cleanup;
    }
    pszName = wcsrchr(szExe, L'\\');
    pszName = (pszName != NULL) ? pszName + 1 : szExe;
    pszDot = wcsrchr(pszName, L'.');
    if (pszDot != NULL)
    {
        *pszDot = L'\0';
    }
    hr = StringCchPrintfW(sz, cch, L"LastFolder %s", pszName);
    if (FAILED(hr))
    {
        sz[0] = L'\0';
        hr = NK_TRACE_HR(hr, L"registry value LastFolder %s", pszName);
        goto Cleanup;
    }

Cleanup:
    return hr;
}

// best effort: a folder not remembered only changes where the next picker opens
static VOID RememberFolder(_In_z_ PCWSTR szPath, _In_ BOOL fFolder)
{
    WCHAR szDir[MAX_PATH];
    WCHAR szValue[MAX_PATH];
    PWSTR pszSlash = NULL;
    LSTATUS status = ERROR_SUCCESS;

    if (FAILED(StringCchCopyW(szDir, ARRAYSIZE(szDir), szPath)))
    {
        goto Cleanup;
    }
    if (!fFolder)
    {
        pszSlash = wcsrchr(szDir, L'\\');
        if (pszSlash == NULL)
        {
            goto Cleanup;
        }
        // "C:\file": the root keeps its backslash
        if (pszSlash == szDir + 2)
        {
            pszSlash++;
        }
        *pszSlash = L'\0';
    }
    if (FAILED(LastFolderValue(szValue, ARRAYSIZE(szValue))))
    {
        goto Cleanup;
    }
    status = RegSetKeyValueW(HKEY_CURRENT_USER, NK_PATHS_KEY, szValue, REG_SZ, szDir, (DWORD)((wcslen(szDir) + 1) * sizeof(WCHAR)));
    if (status != ERROR_SUCCESS)
    {
        NK_TRACE_WIN32(status, L"RegSetKeyValueW(%s, %s)", NK_PATHS_KEY, szValue);
    }

Cleanup:
    return;
}

static BOOL IsFolder(_In_z_ PCWSTR szPath)
{
    DWORD dwAttributes = GetFileAttributesW(szPath);
    return dwAttributes != INVALID_FILE_ATTRIBUTES && (dwAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
}

// the folder remembered, if it still exists
_Success_(return != FALSE)
static BOOL RememberedFolder(_Out_writes_z_(cch) PWSTR sz, _In_ DWORD cch)
{
    WCHAR szValue[MAX_PATH];
    DWORD cb = cch * sizeof(WCHAR);
    BOOL fResult = FALSE;

    sz[0] = L'\0';
    if (FAILED(LastFolderValue(szValue, ARRAYSIZE(szValue))))
    {
        goto Cleanup;
    }
    // none yet is the normal case of a first run
    if (RegGetValueW(HKEY_CURRENT_USER, NK_PATHS_KEY, szValue, RRF_RT_REG_SZ, NULL, sz, &cb) != ERROR_SUCCESS)
    {
        sz[0] = L'\0';
        goto Cleanup;
    }
    fResult = IsFolder(sz);

Cleanup:
    if (!fResult)
    {
        sz[0] = L'\0';
    }
    return fResult;
}

VOID NkUiDefaultFolder(_Out_writes_z_(cch) PWSTR sz, _In_ DWORD cch)
{
    PWSTR pszDocuments = NULL;
    DWORD cchCurrent = 0;
    HRESULT hr = S_OK;

    if (cch == 0 || RememberedFolder(sz, cch))
    {
        goto Cleanup;
    }
    hr = SHGetKnownFolderPath(&FOLDERID_Documents, KF_FLAG_DEFAULT, NULL, &pszDocuments);
    if (SUCCEEDED(hr))
    {
        hr = StringCchPrintfW(sz, cch, L"%s\\NeversKey", pszDocuments);
    }
    if (SUCCEEDED(hr))
    {
        if (!CreateDirectoryW(sz, NULL) && GetLastError() != ERROR_ALREADY_EXISTS)
        {
            // the picker then opens in its nearest existing parent
            NK_TRACE_HR(NkHrLast(), L"CreateDirectoryW(%s)", sz);
        }
        goto Cleanup;
    }
    NK_TRACE_HR(hr, L"Documents\\NeversKey");
    cchCurrent = GetCurrentDirectoryW(cch, sz);
    if (cchCurrent == 0 || cchCurrent >= cch)
    {
        NK_TRACE_HR(NkHrLast(), L"GetCurrentDirectoryW");
        sz[0] = L'\0';
    }

Cleanup:
    CoTaskMemFree(pszDocuments);
}

VOID NkUiDefaultPath(_In_z_ PCWSTR szName, _Out_writes_z_(cch) PWSTR sz, _In_ DWORD cch)
{
    WCHAR szDir[MAX_PATH];
    HRESULT hr = S_OK;

    if (cch == 0)
    {
        goto Cleanup;
    }
    NkUiDefaultFolder(szDir, ARRAYSIZE(szDir));
    if (szDir[0] != L'\0')
    {
        hr = StringCchPrintfW(sz, cch, L"%s\\%s", szDir, szName);
        if (SUCCEEDED(hr))
        {
            goto Cleanup;
        }
        NK_TRACE_HR(hr, L"path %s\\%s", szDir, szName);
    }
    // the name alone: a path cut would be another file
    hr = StringCchCopyW(sz, cch, szName);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"name %s", szName);
        sz[0] = L'\0';
    }

Cleanup:
    return;
}

// the folder of szPath that exists, nearest first; empty when none
static VOID NearestFolder(_Inout_z_ PWSTR szDir)
{
    PWSTR pszSlash = NULL;

    while (!IsFolder(szDir))
    {
        pszSlash = wcsrchr(szDir, L'\\');
        if (pszSlash == NULL || pszSlash <= szDir + 2)
        {
            szDir[0] = L'\0';
            break;
        }
        *pszSlash = L'\0';
    }
}

// The dialog opens where szPath is: a folder, or a file whose name is proposed.
// A folder that does not exist yet is replaced by its nearest existing parent.
// Best effort: the dialog opens anyway, where Windows chooses.
static VOID StartAt(_In_ IFileDialog* pDialog, _In_ BOOL fFolder, _In_z_ PCWSTR szPath)
{
    WCHAR szDir[MAX_PATH];
    PCWSTR szName = NULL;
    PWSTR pszSlash = NULL;
    IShellItem* pFolder = NULL;
    HRESULT hr = S_OK;

    if (szPath[0] == L'\0' || FAILED(StringCchCopyW(szDir, ARRAYSIZE(szDir), szPath)))
    {
        goto Cleanup;
    }
    if (!fFolder && !IsFolder(szDir))
    {
        // a file: its folder, and its name proposed
        pszSlash = wcsrchr(szDir, L'\\');
        if (pszSlash == NULL)
        {
            szName = szPath;
            szDir[0] = L'\0';
        }
        else
        {
            szName = szPath + (pszSlash - szDir) + 1;
            *pszSlash = L'\0';
            // "C:": the root of the drive, not its current folder
            if (pszSlash == szDir + 2 && szDir[1] == L':')
            {
                szDir[2] = L'\\';
                szDir[3] = L'\0';
            }
        }
    }
    if (szDir[0] != L'\0')
    {
        NearestFolder(szDir);
    }
    if (szDir[0] != L'\0')
    {
        hr = SHCreateItemFromParsingName(szDir, NULL, &IID_IShellItem, (void**)&pFolder);
        if (FAILED(hr))
        {
            NK_TRACE_HR(hr, L"SHCreateItemFromParsingName(%s)", szDir);
        }
        else
        {
            hr = IFileDialog_SetFolder(pDialog, pFolder);
            if (FAILED(hr))
            {
                NK_TRACE_HR(hr, L"IFileDialog::SetFolder(%s)", szDir);
            }
        }
    }
    if (szName != NULL && szName[0] != L'\0')
    {
        hr = IFileDialog_SetFileName(pDialog, szName);
        if (FAILED(hr))
        {
            NK_TRACE_HR(hr, L"IFileDialog::SetFileName(%s)", szName);
        }
    }

Cleanup:
    if (pFolder != NULL)
    {
        (VOID)IShellItem_Release(pFolder);
    }
}

// the options, the filters and the folder of a dialog
_Must_inspect_result_
static HRESULT SetUpDialog(_In_ IFileDialog* pDialog, _In_ FILEOPENDIALOGOPTIONS addOptions, _In_opt_z_ PCWSTR szFilterName,
    _In_opt_z_ PCWSTR szFilterSpec, _In_opt_z_ PCWSTR szDefaultExt)
{
    FILEOPENDIALOGOPTIONS options = 0;
    HRESULT hr = S_OK;

    hr = IFileDialog_GetOptions(pDialog, &options);
    if (FAILED(hr))
    {
        hr = NK_TRACE_HR(hr, L"IFileDialog::GetOptions");
        goto Cleanup;
    }
    hr = IFileDialog_SetOptions(pDialog, options | FOS_FORCEFILESYSTEM | addOptions);
    if (FAILED(hr))
    {
        hr = NK_TRACE_HR(hr, L"IFileDialog::SetOptions(0x%lX)", options | FOS_FORCEFILESYSTEM | addOptions);
        goto Cleanup;
    }
    if (szFilterName != NULL && szFilterSpec != NULL)
    {
        COMDLG_FILTERSPEC filters[2] = { { szFilterName, szFilterSpec }, { L"All files", L"*.*" } };
        hr = IFileDialog_SetFileTypes(pDialog, ARRAYSIZE(filters), filters);
        if (FAILED(hr))
        {
            hr = NK_TRACE_HR(hr, L"IFileDialog::SetFileTypes(%s)", szFilterSpec);
            goto Cleanup;
        }
    }
    if (szDefaultExt != NULL)
    {
        hr = IFileDialog_SetDefaultExtension(pDialog, szDefaultExt);
        if (FAILED(hr))
        {
            hr = NK_TRACE_HR(hr, L"IFileDialog::SetDefaultExtension(%s)", szDefaultExt);
            goto Cleanup;
        }
    }

Cleanup:
    return hr;
}

// the dialog shown; S_FALSE when the person cancelled it
_Must_inspect_result_
static HRESULT ShowDialog(_In_ IFileDialog* pDialog, _In_ HWND hOwner)
{
    HRESULT hr = IFileDialog_Show(pDialog, GetAncestor(hOwner, GA_ROOT));

    if (hr == HRESULT_FROM_WIN32(ERROR_CANCELLED))
    {
        hr = S_FALSE;
    }
    else if (FAILED(hr))
    {
        hr = NK_TRACE_HR(hr, L"IFileDialog::Show");
    }
    return hr;
}

// COM for the dialog on this thread; *pfUninit: CoUninitialize is owed
_Must_inspect_result_
static HRESULT InitCom(_Out_ BOOL* pfUninit)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE);

    *pfUninit = SUCCEEDED(hr);
    // already initialized in another model: the dialog works in it
    if (hr == RPC_E_CHANGED_MODE)
    {
        hr = S_OK;
    }
    else if (FAILED(hr))
    {
        hr = NK_TRACE_HR(hr, L"CoInitializeEx");
    }
    return hr;
}

_Success_(return != FALSE)
static BOOL Pick(_In_ HWND hOwner, _In_ BOOL fSave, _In_ BOOL fFolder, _In_opt_z_ PCWSTR szFilterName, _In_opt_z_ PCWSTR szFilterSpec,
    _In_opt_z_ PCWSTR szDefaultExt, _Inout_updates_z_(cch) PWSTR szPath, _In_ DWORD cch)
{
    WCHAR szStart[MAX_PATH];
    IFileDialog* pDialog = NULL;
    IShellItem* pItem = NULL;
    PWSTR pszResult = NULL;
    BOOL fUninit = FALSE;
    BOOL fOk = FALSE;
    HRESULT hr = S_OK;

    hr = InitCom(&fUninit);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    hr = CoCreateInstance(fSave ? &CLSID_FileSaveDialog : &CLSID_FileOpenDialog, NULL, CLSCTX_INPROC_SERVER, &IID_IFileDialog,
        (void**)&pDialog);
    if (FAILED(hr))
    {
        hr = NK_TRACE_HR(hr, L"CoCreateInstance(file dialog)");
        goto Cleanup;
    }
    hr = SetUpDialog(pDialog, fFolder ? FOS_PICKFOLDERS : 0, szFilterName, szFilterSpec, szDefaultExt);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    if (szPath[0] == L'\0' || wcschr(szPath, L'\\') == NULL)
    {
        // a name alone, or nothing: in the default folder
        NkUiDefaultPath(szPath, szStart, ARRAYSIZE(szStart));
        StartAt(pDialog, fFolder || szPath[0] == L'\0', szStart);
    }
    else
    {
        StartAt(pDialog, fFolder, szPath);
    }
    hr = ShowDialog(pDialog, hOwner);
    if (hr != S_OK)
    {
        goto Cleanup;
    }
    hr = IFileDialog_GetResult(pDialog, &pItem);
    if (FAILED(hr))
    {
        hr = NK_TRACE_HR(hr, L"IFileDialog::GetResult");
        goto Cleanup;
    }
    hr = IShellItem_GetDisplayName(pItem, SIGDN_FILESYSPATH, &pszResult);
    if (FAILED(hr))
    {
        hr = NK_TRACE_HR(hr, L"IShellItem::GetDisplayName(SIGDN_FILESYSPATH)");
        goto Cleanup;
    }
    hr = StringCchCopyW(szPath, cch, pszResult);
    if (FAILED(hr))
    {
        // a path cut would be another file: the field keeps what it had
        hr = NK_TRACE_HR(hr, L"path picked %s", pszResult);
        goto Cleanup;
    }
    RememberFolder(szPath, fFolder);
    fOk = TRUE;

Cleanup:
    CoTaskMemFree(pszResult);
    if (pItem != NULL)
    {
        (VOID)IShellItem_Release(pItem);
    }
    if (pDialog != NULL)
    {
        (VOID)IFileDialog_Release(pDialog);
    }
    if (fUninit)
    {
        CoUninitialize();
    }
    return fOk;
}

_Success_(return != FALSE)
BOOL NkUiPickFolder(_In_ HWND hOwner, _Inout_updates_z_(cch) PWSTR szPath, _In_ DWORD cch)
{
    return Pick(hOwner, FALSE, TRUE, NULL, NULL, NULL, szPath, cch);
}

_Success_(return != FALSE)
BOOL NkUiPickFile(_In_ HWND hOwner, _In_ BOOL fSave, _In_z_ PCWSTR szFilterName, _In_z_ PCWSTR szFilterSpec, _In_opt_z_ PCWSTR szDefaultExt,
    _Inout_updates_z_(cch) PWSTR szPath, _In_ DWORD cch)
{
    return Pick(hOwner, fSave, FALSE, szFilterName, szFilterSpec, szDefaultExt, szPath, cch);
}

// the path of item i (CoTaskMemFree)
_Must_inspect_result_
static HRESULT ItemPath(_In_ IShellItemArray* pItems, _In_ DWORD i, _Outptr_result_z_ PWSTR* ppszPath)
{
    IShellItem* pItem = NULL;
    HRESULT hr = S_OK;

    *ppszPath = NULL;
    hr = IShellItemArray_GetItemAt(pItems, i, &pItem);
    if (FAILED(hr))
    {
        hr = NK_TRACE_HR(hr, L"IShellItemArray::GetItemAt(%lu)", i);
        goto Cleanup;
    }
    hr = IShellItem_GetDisplayName(pItem, SIGDN_FILESYSPATH, ppszPath);
    if (FAILED(hr))
    {
        *ppszPath = NULL;
        hr = NK_TRACE_HR(hr, L"IShellItem::GetDisplayName(%lu)", i);
        goto Cleanup;
    }

Cleanup:
    if (pItem != NULL)
    {
        (VOID)IShellItem_Release(pItem);
    }
    return hr;
}

// the paths of the items one after the other, each ended by a zero, then an
// empty string (NkFree)
_Must_inspect_result_
static HRESULT ItemList(_In_ IShellItemArray* pItems, _In_ DWORD cItems, _Outptr_result_z_ PWSTR* ppszList)
{
    PWSTR pszPath = NULL;
    PWSTR pszList = NULL;
    SIZE_T cchList = 1;
    SIZE_T cchUsed = 0;
    SIZE_T cch = 0;
    HRESULT hr = S_OK;

    *ppszList = NULL;
    // two passes: the size of the list, then the list
    for (DWORD i = 0; i < cItems; i++)
    {
        hr = ItemPath(pItems, i, &pszPath);
        if (FAILED(hr))
        {
            goto Cleanup;
        }
        cchList += wcslen(pszPath) + 1;
        CoTaskMemFree(pszPath);
        pszPath = NULL;
    }
    pszList = (PWSTR)NkAlloc(cchList * sizeof(WCHAR));
    if (pszList == NULL)
    {
        hr = NK_TRACE_HR(E_OUTOFMEMORY, L"NkAlloc(%Iu characters)", cchList);
        goto Cleanup;
    }
    for (DWORD i = 0; i < cItems; i++)
    {
        hr = ItemPath(pItems, i, &pszPath);
        if (FAILED(hr))
        {
            goto Cleanup;
        }
        cch = wcslen(pszPath) + 1;
        // the items do not change between the passes; a longer one is refused all the same
        if (cchUsed + cch >= cchList)
        {
            hr = NK_TRACE_HR(E_UNEXPECTED, L"path %s longer than at the first pass", pszPath);
            goto Cleanup;
        }
        CopyMemory(pszList + cchUsed, pszPath, cch * sizeof(WCHAR));
        cchUsed += cch;
        CoTaskMemFree(pszPath);
        pszPath = NULL;
    }
    pszList[cchUsed] = L'\0';
    *ppszList = pszList;
    pszList = NULL;

Cleanup:
    CoTaskMemFree(pszPath);
    NkFree(pszList);
    return hr;
}

_Success_(return != FALSE)
BOOL NkUiPickFiles(_In_ HWND hOwner, _In_z_ PCWSTR szFilterName, _In_z_ PCWSTR szFilterSpec, _Outptr_result_maybenull_z_ PWSTR* ppszList)
{
    WCHAR szStart[MAX_PATH];
    IFileOpenDialog* pDialog = NULL;
    IShellItemArray* pItems = NULL;
    DWORD cItems = 0;
    BOOL fUninit = FALSE;
    BOOL fOk = FALSE;
    HRESULT hr = S_OK;

    *ppszList = NULL;
    hr = InitCom(&fUninit);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    hr = CoCreateInstance(&CLSID_FileOpenDialog, NULL, CLSCTX_INPROC_SERVER, &IID_IFileOpenDialog, (void**)&pDialog);
    if (FAILED(hr))
    {
        hr = NK_TRACE_HR(hr, L"CoCreateInstance(CLSID_FileOpenDialog)");
        goto Cleanup;
    }
    hr = SetUpDialog((IFileDialog*)pDialog, FOS_ALLOWMULTISELECT | FOS_FILEMUSTEXIST, szFilterName, szFilterSpec, NULL);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    NkUiDefaultPath(L"", szStart, ARRAYSIZE(szStart));
    StartAt((IFileDialog*)pDialog, TRUE, szStart);
    hr = ShowDialog((IFileDialog*)pDialog, hOwner);
    if (hr != S_OK)
    {
        goto Cleanup;
    }
    hr = IFileOpenDialog_GetResults(pDialog, &pItems);
    if (FAILED(hr))
    {
        hr = NK_TRACE_HR(hr, L"IFileOpenDialog::GetResults");
        goto Cleanup;
    }
    hr = IShellItemArray_GetCount(pItems, &cItems);
    if (FAILED(hr))
    {
        hr = NK_TRACE_HR(hr, L"IShellItemArray::GetCount");
        goto Cleanup;
    }
    if (cItems == 0)
    {
        goto Cleanup;
    }
    hr = ItemList(pItems, cItems, ppszList);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    RememberFolder(*ppszList, FALSE);
    fOk = TRUE;

Cleanup:
    if (pItems != NULL)
    {
        (VOID)IShellItemArray_Release(pItems);
    }
    if (pDialog != NULL)
    {
        (VOID)IFileOpenDialog_Release(pDialog);
    }
    if (fUninit)
    {
        CoUninitialize();
    }
    return fOk;
}
