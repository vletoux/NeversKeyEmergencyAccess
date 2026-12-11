// Ceremonies shared by the GUI and the command line: a new root and its backups,
// the test of a backup, the split into shares, and the issuance log that records
// each of them on the ceremony medium.

#include "nk.h"
#include <strsafe.h>

#define NK_LOG_FILE L"NeversKey-log.txt"
#define NK_QR_FOOTER L"This page alone restores the root key, with the ceremony passphrase. Keep it in a safe; never scan it on a connected device."
#define NK_QR_FOOTER_CLEAR L"No passphrase: this page alone is the root key. Keep it in a safe; never scan it on a connected device."

// file names are derived from the root name: keep letters, digits, '-' and '_'
_Must_inspect_result_
static HRESULT BaseName(_In_z_ PCWSTR szName, _Out_writes_z_(cch) PWSTR sz, _In_range_(>, 0) DWORD cch)
{
    DWORD cchOut = 0;
    HRESULT hr = S_OK;

    for (DWORD i = 0; szName[i] != L'\0' && cchOut + 1 < cch; i++)
    {
        WCHAR c = szName[i];
        if ((c >= L'a' && c <= L'z') || (c >= L'A' && c <= L'Z') || (c >= L'0' && c <= L'9') || c == L'-' || c == L'_')
        {
            sz[cchOut++] = c;
        }
        else if (cchOut > 0 && sz[cchOut - 1] != L'-')
        {
            sz[cchOut++] = L'-';
        }
    }
    while (cchOut > 0 && sz[cchOut - 1] == L'-')
    {
        cchOut--;
    }
    sz[cchOut] = L'\0';
    if (cchOut == 0)
    {
        hr = StringCchCopyW(sz, cch, L"NeversKey-root");
        if (FAILED(hr))
        {
            NK_TRACE_HR(hr, L"StringCchCopyW(default file name)");
        }
    }
    return hr;
}

_Must_inspect_result_
static HRESULT CheckFolder(_In_z_ PCWSTR szDir)
{
    HRESULT hr = S_OK;
    DWORD dwAttributes = GetFileAttributesW(szDir);
    if (dwAttributes == INVALID_FILE_ATTRIBUTES)
    {
        hr = NK_TRACE_WIN32(ERROR_PATH_NOT_FOUND, L"folder %s: GetFileAttributesW 0x%08X", szDir, (DWORD)NkHrLast());
    }
    else if ((dwAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0)
    {
        hr = NK_TRACE_WIN32(ERROR_PATH_NOT_FOUND, L"%s is a file, not a folder", szDir);
    }
    return hr;
}

// szDir\<szBase><szSuffix>, which must not exist yet: a backup never replaces a file
_Must_inspect_result_
static HRESULT NewFilePath(_In_z_ PCWSTR szDir, _In_z_ PCWSTR szBase, _In_z_ PCWSTR szSuffix, _Out_writes_z_(cch) PWSTR szPath,
    _In_range_(>, 0) DWORD cch)
{
    WCHAR szFile[MAX_PATH];
    HRESULT hr = S_OK;

    szPath[0] = L'\0';
    hr = StringCchPrintfW(szFile, ARRAYSIZE(szFile), L"%s%s", szBase, szSuffix);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"StringCchPrintfW(file name %s%s)", szBase, szSuffix);
        goto Cleanup;
    }
    hr = NkPathCombine(szPath, cch, szDir, szFile);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"NkPathCombine(%s, %s)", szDir, szFile);
        goto Cleanup;
    }
    if (NkFileExists(szPath))
    {
        hr = NK_TRACE_WIN32(ERROR_FILE_EXISTS, L"%s already exists", szPath);
        goto Cleanup;
    }

Cleanup:
    return hr;
}

// Append-only issuance log next to the backups. The line is flushed to the
// medium before returning: an issuance only lets the certificate out after this.
_Must_inspect_result_
HRESULT NkAppendLog(_In_z_ PCWSTR szDir, _In_z_ PCWSTR szLine)
{
    WCHAR szPath[MAX_PATH];
    WCHAR szUser[257];
    WCHAR szFull[2048];
    DWORD cchUser = ARRAYSIZE(szUser);
    SYSTEMTIME st;
    PSTR pszUtf8 = NULL;
    DWORD cbUtf8 = 0;
    DWORD cbWritten = 0;
    HANDLE hFile = INVALID_HANDLE_VALUE;
    HRESULT hr = S_OK;

    hr = NkPathCombine(szPath, ARRAYSIZE(szPath), szDir, NK_LOG_FILE);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"issuance log in %s", szDir);
        goto Cleanup;
    }
    if (!GetUserNameW(szUser, &cchUser))
    {
        // the line is still written: the operator is only one of its fields
        NK_TRACE(NkTraceWarning, L"GetUserNameW failed: 0x%08X, operator written as ?", (DWORD)NkHrLast());
        szUser[0] = L'?';
        szUser[1] = L'\0';
    }
    GetSystemTime(&st);
    hr = StringCchPrintfW(szFull, ARRAYSIZE(szFull), L"%04u-%02u-%02uT%02u:%02u:%02uZ operator=%s %s\r\n", st.wYear, st.wMonth, st.wDay,
        st.wHour, st.wMinute, st.wSecond, szUser, szLine);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"StringCchPrintfW(issuance log line: %s)", szLine);
        goto Cleanup;
    }
    hr = NkUtf8FromWide(szFull, &pszUtf8, &cbUtf8, FALSE);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"NkUtf8FromWide(issuance log line)");
        goto Cleanup;
    }
    hFile = CreateFileW(szPath, FILE_APPEND_DATA, FILE_SHARE_READ, NULL, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hFile == INVALID_HANDLE_VALUE)
    {
        hr = NK_TRACE_HR(NkHrLast(), L"CreateFileW(%s)", szPath);
        goto Cleanup;
    }
    if (!WriteFile(hFile, pszUtf8, cbUtf8, &cbWritten, NULL))
    {
        hr = NK_TRACE_HR(NkHrLast(), L"WriteFile(%s)", szPath);
        goto Cleanup;
    }
    if (cbWritten != cbUtf8)
    {
        hr = NK_TRACE_WIN32(ERROR_WRITE_FAULT, L"WriteFile(%s): %lu of %lu bytes", szPath, cbWritten, cbUtf8);
        goto Cleanup;
    }
    if (!FlushFileBuffers(hFile))
    {
        hr = NK_TRACE_HR(NkHrLast(), L"FlushFileBuffers(%s)", szPath);
        goto Cleanup;
    }
    NK_TRACE(NkTraceInfo, L"issuance log %s: %s", szPath, szLine);

Cleanup:
    if (hFile != INVALID_HANDLE_VALUE)
    {
        (VOID)CloseHandle(hFile);
    }
    NkFree(pszUtf8);
    return hr;
}

_Must_inspect_result_
HRESULT NkSaveRootCertificate(_In_z_ PCWSTR szDir, _In_ const NK_ROOT* pRoot, _Out_writes_z_(MAX_PATH) PWSTR szCertFile)
{
    WCHAR szName[NK_MAX_NAME + 1];
    WCHAR szBase[NK_MAX_NAME + 1];
    WCHAR szFile[MAX_PATH];
    PBYTE pb = NULL;
    DWORD cb = 0;
    HRESULT hr = S_OK;

    szCertFile[0] = L'\0';
    NkRootName(pRoot, szName, ARRAYSIZE(szName));
    hr = BaseName(szName, szBase, ARRAYSIZE(szBase));
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    hr = StringCchPrintfW(szFile, ARRAYSIZE(szFile), L"%s.cer", szBase);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"StringCchPrintfW(%s.cer)", szBase);
        goto Cleanup;
    }
    hr = NkPathCombine(szCertFile, MAX_PATH, szDir, szFile);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"NkPathCombine(%s, %s)", szDir, szFile);
        goto Cleanup;
    }
    if (!NkFileExists(szCertFile))
    {
        hr = NkWriteNewFile(szCertFile, pRoot->pCert->pbCertEncoded, pRoot->pCert->cbCertEncoded);
        if (FAILED(hr))
        {
            NK_TRACE_HR(hr, L"root certificate %s", szCertFile);
        }
        goto Cleanup;
    }
    // the certificate of this root already there: kept
    hr = NkReadFile(szCertFile, &pb, &cb);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"root certificate %s", szCertFile);
        goto Cleanup;
    }
    if (cb != pRoot->pCert->cbCertEncoded || memcmp(pb, pRoot->pCert->pbCertEncoded, cb) != 0)
    {
        hr = NK_TRACE_WIN32(ERROR_FILE_EXISTS, L"%s: the certificate of another root", szCertFile);
        goto Cleanup;
    }

Cleanup:
    NkFree(pb);
    return hr;
}

// the files of a backup: every one must be new (the certificate may already be
// there). The page to print is the backup; the key file and the QR text are copies on request.
_Must_inspect_result_
static HRESULT BackupFilePaths(_In_z_ PCWSTR szDir, _In_z_ PCWSTR szBase, _In_ BOOL fBackupFiles, _Inout_ NK_INIT_RESULT* pResult)
{
    HRESULT hr = NewFilePath(szDir, szBase, L"-qr.svg", pResult->szQrSvgFile, ARRAYSIZE(pResult->szQrSvgFile));
    if (FAILED(hr) || !fBackupFiles)
    {
        goto Cleanup;
    }
    hr = NewFilePath(szDir, szBase, L".nkroot", pResult->szKeyFile, ARRAYSIZE(pResult->szKeyFile));
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    hr = NewFilePath(szDir, szBase, L"-qr.txt", pResult->szQrTextFile, ARRAYSIZE(pResult->szQrTextFile));
    if (FAILED(hr))
    {
        goto Cleanup;
    }

Cleanup:
    return hr;
}

// the printed page: the QR code, the thumbprint, the date and the validity
_Must_inspect_result_
static HRESULT WriteBackupPage(_In_ const NK_ROOT* pRoot, _In_ const NK_INIT_RESULT* pResult, _In_ DWORD cbPrime, _In_z_ PCWSTR szPassphrase)
{
    NK_ROOT_PARAMS params;
    SYSTEMTIME st;
    SYSTEMTIME stUntil;
    WCHAR szTitle[160];
    WCHAR szLine1[160];
    WCHAR szLine2[160];
    HRESULT hr = S_OK;

    hr = NkGetRootParams(pRoot, &params);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    GetSystemTime(&st);
    if (!FileTimeToSystemTime(&params.NotAfter, &stUntil))
    {
        hr = NK_TRACE_HR(NkHrLast(), L"FileTimeToSystemTime(end of validity of the root)");
        goto Cleanup;
    }
    hr = StringCchPrintfW(szTitle, ARRAYSIZE(szTitle), L"NeversKey root key backup - %s", pResult->szRootName);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"StringCchPrintfW(title of the backup page)");
        goto Cleanup;
    }
    hr = StringCchPrintfW(szLine1, ARRAYSIZE(szLine1), L"Thumbprint %s", pResult->szThumbprint);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"StringCchPrintfW(thumbprint line of the backup page)");
        goto Cleanup;
    }
    hr = StringCchPrintfW(szLine2, ARRAYSIZE(szLine2), L"Printed %04u-%02u-%02u, RSA %lu, valid until %04u-%02u-%02u.", st.wYear, st.wMonth,
        st.wDay, cbPrime * 16, stUntil.wYear, stUntil.wMonth, stUntil.wDay);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"StringCchPrintfW(date line of the backup page)");
        goto Cleanup;
    }
    hr = NkWriteQrSvg(pResult->szQrSvgFile, pResult->pszQrText, szTitle, szLine1, szLine2,
        szPassphrase[0] != L'\0' ? NK_QR_FOOTER : NK_QR_FOOTER_CLEAR);
    if (FAILED(hr))
    {
        goto Cleanup;
    }

Cleanup:
    return hr;
}

// the copies on request: the encrypted key file and the text of the QR code,
// the key file read back with the passphrase
_Must_inspect_result_
static HRESULT WriteBackupFiles(_In_ const NK_ROOT* pRoot, _In_ const NK_INIT_RESULT* pResult, _In_reads_bytes_(cbPrime) const BYTE* pbP,
    _In_ DWORD cbPrime, _In_z_ PCWSTR szPassphrase)
{
    NK_ROOT check = { 0 };
    size_t cchQrText = strlen(pResult->pszQrText);
    HRESULT hr = S_OK;

    hr = NkWriteKeyFile(pResult->szKeyFile, pRoot, pbP, cbPrime, szPassphrase);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    hr = NkWriteNewFile(pResult->szQrTextFile, (const BYTE*)pResult->pszQrText, (DWORD)cchQrText);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"QR text file %s", pResult->szQrTextFile);
        goto Cleanup;
    }
    hr = NkReadKeyFile(pResult->szKeyFile, szPassphrase, &check);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"key file %s read back", pResult->szKeyFile);
        goto Cleanup;
    }

Cleanup:
    NkFreeRoot(&check);
    return hr;
}

_Must_inspect_result_
HRESULT NkRunBackup(_In_ const NK_ROOT* pRoot, _In_z_ PCWSTR szDir, _In_z_ PCWSTR szPassphrase, _In_ BOOL fBackupFiles,
    _Out_ NK_INIT_RESULT* pResult)
{
    NK_ROOT check = { 0 };
    PBYTE pbPQ = NULL;
    DWORD cbPrime = 0;
    WCHAR szBase[NK_MAX_NAME + 1];
    WCHAR szHex[65];
    WCHAR szLog[512];
    HRESULT hr = S_OK;

    ZeroMemory(pResult, sizeof(*pResult));
    if (pRoot->pCert == NULL || pRoot->hKey == 0)
    {
        hr = NK_TRACE_HR(NK_E_USAGE, L"backup: the root key is not loaded");
        goto Cleanup;
    }
    hr = NkCheckPassphrase(szPassphrase);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"backup: passphrase refused");
        goto Cleanup;
    }
    hr = CheckFolder(szDir);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    NkRootName(pRoot, pResult->szRootName, ARRAYSIZE(pResult->szRootName));
    hr = BaseName(pResult->szRootName, szBase, ARRAYSIZE(szBase));
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    CopyMemory(pResult->Thumbprint, pRoot->Thumbprint, sizeof(pRoot->Thumbprint));
    NkRootThumbprint(pRoot, pResult->szThumbprint, ARRAYSIZE(pResult->szThumbprint));
    hr = BackupFilePaths(szDir, szBase, fBackupFiles, pResult);
    if (FAILED(hr))
    {
        goto Cleanup;
    }

    // p || q: the printed code holds both, the key file p
    hr = NkExportPrimes(pRoot->hKey, &pbPQ, &cbPrime);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    hr = NkBuildQrText(pRoot, pbPQ, cbPrime, szPassphrase, &pResult->pszQrText);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    // before anything is written, the code alone, as in a crisis: the key and
    // the certificate rebuilt from it must be this root's
    hr = NkReadQrText(pResult->pszQrText, szPassphrase, pRoot, &check);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"backup: the QR code does not give the root back");
        goto Cleanup;
    }
    hr = NkSaveRootCertificate(szDir, pRoot, pResult->szCertFile);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    hr = WriteBackupPage(pRoot, pResult, cbPrime, szPassphrase);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    if (fBackupFiles)
    {
        hr = WriteBackupFiles(pRoot, pResult, pbPQ, cbPrime, szPassphrase);
        if (FAILED(hr))
        {
            goto Cleanup;
        }
    }
    NkHex(pRoot->Thumbprint, sizeof(pRoot->Thumbprint), szHex, ARRAYSIZE(szHex));
    hr = StringCchPrintfW(szLog, ARRAYSIZE(szLog), L"backup root=\"%s\" sha256=%s backups=%s", pResult->szRootName, szHex,
        fBackupFiles ? L"qr,file" : L"qr");
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"StringCchPrintfW(backup log line)");
        goto Cleanup;
    }
    hr = NkAppendLog(szDir, szLog);
    if (FAILED(hr))
    {
        goto Cleanup;
    }

Cleanup:
    NkSecureFree(pbPQ, (SIZE_T)2 * cbPrime);
    NkFreeRoot(&check);
    if (FAILED(hr) && pResult->pszQrText != NULL)
    {
        // a root QR code is the key itself when the passphrase is empty
        SecureZeroMemory(pResult->pszQrText, strlen(pResult->pszQrText));
        NkFree(pResult->pszQrText);
        pResult->pszQrText = NULL;
    }
    return hr;
}

_Must_inspect_result_
HRESULT NkRunInit(_In_z_ PCWSTR szDir, _In_z_ PCWSTR szName, _In_ DWORD dwKeyBits, _In_ DWORD dwYears, _In_z_ PCWSTR szPassphrase,
    _In_ BOOL fBackupFiles, _Out_ NK_INIT_RESULT* pResult)
{
    static const PCWSTR rgszSuffix[] = { L".cer", L"-qr.svg", L".nkroot", L"-qr.txt" };
    NK_ROOT root = { 0 };
    WCHAR szBase[NK_MAX_NAME + 1];
    WCHAR szPath[MAX_PATH];
    WCHAR szHex[65];
    WCHAR szLog[512];
    HRESULT hr = S_OK;

    ZeroMemory(pResult, sizeof(*pResult));
    if (szName[0] == L'\0' || wcslen(szName) > NK_MAX_NAME || (dwKeyBits != 3072 && dwKeyBits != 4096) || dwYears < 1 || dwYears > 50)
    {
        hr = NK_TRACE_HR(NK_E_USAGE, L"init: name of %Iu characters, RSA %lu, %lu years", wcslen(szName), dwKeyBits, dwYears);
        goto Cleanup;
    }
    hr = NkCheckPassphrase(szPassphrase);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"init: passphrase refused");
        goto Cleanup;
    }
    hr = CheckFolder(szDir);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    // a new root: none of its files may exist, checked before the key exists
    hr = BaseName(szName, szBase, ARRAYSIZE(szBase));
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    for (DWORD i = 0; i < (fBackupFiles ? 4u : 2u); i++)
    {
        hr = NewFilePath(szDir, szBase, rgszSuffix[i], szPath, ARRAYSIZE(szPath));
        if (FAILED(hr))
        {
            goto Cleanup;
        }
    }
    hr = NkCreateRoot(szName, dwKeyBits, dwYears, &root);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    NkHex(root.Thumbprint, sizeof(root.Thumbprint), szHex, ARRAYSIZE(szHex));
    hr = StringCchPrintfW(szLog, ARRAYSIZE(szLog), L"init root=\"%s\" sha256=%s rsa=%lu years=%lu", szName, szHex, dwKeyBits, dwYears);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"StringCchPrintfW(init log line)");
        goto Cleanup;
    }
    // a root whose creation is not in the log is never backed up
    hr = NkAppendLog(szDir, szLog);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    hr = NkRunBackup(&root, szDir, szPassphrase, fBackupFiles, pResult);
    if (FAILED(hr))
    {
        goto Cleanup;
    }

Cleanup:
    NkFreeRoot(&root);
    return hr;
}

// the file or folder the issuance log goes next to: the root certificate, else
// the backup read (key file, QR text file, image, file or folder)
static PCWSTR BackupNextTo(_In_opt_z_ PCWSTR szCertFile, _In_ const NK_ROOT_SOURCE* pSource)
{
    PCWSTR szNextTo = pSource->szOrigin;
    if (szCertFile != NULL && szCertFile[0] != L'\0')
    {
        szNextTo = szCertFile;
    }
    else if (pSource->szKeyFile != NULL)
    {
        szNextTo = pSource->szKeyFile;
    }
    else if (pSource->szQrTextFile != NULL)
    {
        szNextTo = pSource->szQrTextFile;
    }
    return szNextTo;
}

// a folder of shares: in it; a file: its folder
_Must_inspect_result_
static HRESULT FolderOfPath(_In_z_ PCWSTR szPath, _Out_writes_z_(cch) PWSTR szDir, _In_range_(>, 0) DWORD cch)
{
    PWSTR pszFilePart = NULL;
    HRESULT hr = S_OK;

    szDir[0] = L'\0';
    DWORD dwAttributes = GetFileAttributesW(szPath);
    if (dwAttributes == INVALID_FILE_ATTRIBUTES)
    {
        hr = NK_TRACE_HR(NkHrLast(), L"GetFileAttributesW(%s)", szPath);
        goto Cleanup;
    }
    DWORD cchFull = GetFullPathNameW(szPath, cch, szDir, &pszFilePart);
    if (cchFull == 0)
    {
        hr = NK_TRACE_HR(NkHrLast(), L"GetFullPathNameW(%s)", szPath);
        goto Cleanup;
    }
    if (cchFull >= cch)
    {
        hr = NK_TRACE_WIN32(ERROR_FILENAME_EXCED_RANGE, L"GetFullPathNameW(%s): %lu characters", szPath, cchFull);
        goto Cleanup;
    }
    if ((dwAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0 && pszFilePart != NULL)
    {
        *pszFilePart = L'\0';
    }

Cleanup:
    if (FAILED(hr))
    {
        szDir[0] = L'\0';
    }
    return hr;
}

VOID NkBackupFolder(_In_opt_z_ PCWSTR szCertFile, _In_ const NK_ROOT_SOURCE* pSource, _Out_writes_z_(cch) PWSTR szDir,
    _In_range_(>, 1) DWORD cch)
{
    PCWSTR szNextTo = BackupNextTo(szCertFile, pSource);
    if (szNextTo == NULL || FAILED(FolderOfPath(szNextTo, szDir, cch)))
    {
        // the camera, or a path that cannot be read: the current folder
        DWORD cchCurrent = GetCurrentDirectoryW(cch, szDir);
        if (cchCurrent == 0 || cchCurrent >= cch)
        {
            NK_TRACE(NkTraceWarning, L"GetCurrentDirectoryW failed (0x%08X, %lu characters): issuance log in .", (DWORD)NkHrLast(),
                cchCurrent);
            szDir[0] = L'.';
            szDir[1] = L'\0';
        }
    }
}

static PCWSTR BackupKindName(_In_ const NK_ROOT_SOURCE* pSource)
{
    PCWSTR szKind = L"qr";
    if (pSource->szKeyFile != NULL)
    {
        szKind = L"file";
    }
    else if (pSource->pShares != NULL)
    {
        szKind = L"shares";
    }
    return szKind;
}

// the root and its key from the backup of pSource
_Must_inspect_result_
static HRESULT ReloadRoot(_In_opt_ const NK_ROOT* pExpected, _In_ const NK_ROOT_SOURCE* pSource, _Out_ NK_ROOT* pRoot)
{
    PBYTE pbText = NULL;
    DWORD cbText = 0;
    PCWSTR szPassphrase = (pSource->szPassphrase != NULL) ? pSource->szPassphrase : L"";
    HRESULT hr = S_OK;

    ZeroMemory(pRoot, sizeof(*pRoot));
    if (pSource->szKeyFile != NULL)
    {
        hr = NkReadKeyFile(pSource->szKeyFile, szPassphrase, pRoot);
        if (SUCCEEDED(hr) && pExpected != NULL && memcmp(pExpected->Thumbprint, pRoot->Thumbprint, sizeof(pRoot->Thumbprint)) != 0)
        {
            hr = NK_TRACE_HR(NK_E_WRONG_ROOT, L"key file %s: backup of another root", pSource->szKeyFile);
        }
    }
    else if (pSource->szQrTextFile != NULL)
    {
        hr = NkReadFile(pSource->szQrTextFile, &pbText, &cbText);
        if (FAILED(hr))
        {
            NK_TRACE_HR(hr, L"QR text file %s", pSource->szQrTextFile);
            goto Cleanup;
        }
        // NkReadFile allocates one more zeroed byte: the text is terminated
        hr = NkReadQrText((PCSTR)pbText, szPassphrase, pExpected, pRoot);
    }
    else if (pSource->pszQrText != NULL)
    {
        hr = NkReadQrText(pSource->pszQrText, szPassphrase, pExpected, pRoot);
    }
    else if (pSource->pShares != NULL)
    {
        hr = NkShareCombine(pSource->pShares, pExpected, pRoot);
    }
    else
    {
        hr = NK_TRACE_HR(NK_E_USAGE, L"no backup given");
    }

Cleanup:
    if (pbText != NULL)
    {
        SecureZeroMemory(pbText, cbText);
        NkFree(pbText);
    }
    if (FAILED(hr))
    {
        NkFreeRoot(pRoot);
    }
    return hr;
}

_Must_inspect_result_
HRESULT NkRunVerifyEx(_In_opt_ const NK_ROOT* pExpected, _In_z_ PCWSTR szLogDir, _In_ const NK_ROOT_SOURCE* pSource, _Out_ NK_ROOT* pRoot)
{
    WCHAR szName[NK_MAX_NAME + 1];
    WCHAR szHex[65];
    WCHAR szLog[256];
    HRESULT hr = S_OK;

    hr = ReloadRoot(pExpected, pSource, pRoot);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    // a test passed: the audit of the backups reads it in the issuance log
    NkRootName(pRoot, szName, ARRAYSIZE(szName));
    NkHex(pRoot->Thumbprint, sizeof(pRoot->Thumbprint), szHex, ARRAYSIZE(szHex));
    hr = StringCchPrintfW(szLog, ARRAYSIZE(szLog), L"verify root=\"%s\" sha256=%s backup=%s", szName, szHex, BackupKindName(pSource));
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"StringCchPrintfW(verify log line)");
        goto Cleanup;
    }
    hr = NkAppendLog(szLogDir, szLog);
    if (FAILED(hr))
    {
        goto Cleanup;
    }

Cleanup:
    if (FAILED(hr))
    {
        NkFreeRoot(pRoot);
    }
    return hr;
}

_Must_inspect_result_
HRESULT NkRunVerify(_In_opt_z_ PCWSTR szCertFile, _In_ const NK_ROOT_SOURCE* pSource, _Out_ NK_ROOT* pRoot)
{
    NK_ROOT expected = { 0 };
    WCHAR szDir[MAX_PATH];
    HRESULT hr = S_OK;

    ZeroMemory(pRoot, sizeof(*pRoot));
    // every backup holds its root: a certificate given is only checked against it
    if (szCertFile != NULL && szCertFile[0] != L'\0')
    {
        hr = NkLoadRootCertificateFile(szCertFile, &expected);
        if (FAILED(hr))
        {
            goto Cleanup;
        }
    }
    NkBackupFolder(szCertFile, pSource, szDir, ARRAYSIZE(szDir));
    hr = NkRunVerifyEx(expected.pCert != NULL ? &expected : NULL, szDir, pSource, pRoot);
    if (FAILED(hr))
    {
        goto Cleanup;
    }

Cleanup:
    NkFreeRoot(&expected);
    return hr;
}

VOID NkFreeSplitResult(_Inout_ NK_SPLIT_RESULT* pResult)
{
    for (DWORD i = 0; i < NK_SHARE_MAX_COUNT; i++)
    {
        if (pResult->rgpszText[i] != NULL)
        {
            // a share without passphrase is a part of the key in clear
            SecureZeroMemory(pResult->rgpszText[i], strlen(pResult->rgpszText[i]));
            NkFree(pResult->rgpszText[i]);
            pResult->rgpszText[i] = NULL;
        }
    }
}

static BOOL HasPassphrase(_In_opt_z_ PCWSTR szPassphrase)
{
    return szPassphrase != NULL && szPassphrase[0] != L'\0';
}

// the text and page files of every share: all new
_Must_inspect_result_
static HRESULT SplitFilePaths(_In_z_ PCWSTR szDir, _In_z_ PCWSTR szBase, _In_range_(1, NK_SHARE_MAX_COUNT) BYTE count,
    _Inout_ NK_SPLIT_RESULT* pResult)
{
    WCHAR szSuffix[64];
    HRESULT hr = S_OK;

    for (BYTE i = 0; i < count; i++)
    {
        hr = StringCchPrintfW(szSuffix, ARRAYSIZE(szSuffix), L"-share-%u-of-%u.txt", (UINT)i + 1, (UINT)count);
        if (FAILED(hr))
        {
            NK_TRACE_HR(hr, L"StringCchPrintfW(share file name)");
            goto Cleanup;
        }
        hr = NewFilePath(szDir, szBase, szSuffix, pResult->szTextFile[i], MAX_PATH);
        if (FAILED(hr))
        {
            goto Cleanup;
        }
        hr = StringCchPrintfW(szSuffix, ARRAYSIZE(szSuffix), L"-share-%u-of-%u.svg", (UINT)i + 1, (UINT)count);
        if (FAILED(hr))
        {
            NK_TRACE_HR(hr, L"StringCchPrintfW(share page name)");
            goto Cleanup;
        }
        hr = NewFilePath(szDir, szBase, szSuffix, pResult->szSvgFile[i], MAX_PATH);
        if (FAILED(hr))
        {
            goto Cleanup;
        }
    }

Cleanup:
    return hr;
}

// before anything is written: the first k shares and the last k shares rebuild the key
_Must_inspect_result_
static HRESULT CheckSplit(_In_ const NK_ROOT* pRoot, _In_range_(2, NK_SHARE_MAX_COUNT) BYTE threshold,
    _In_range_(2, NK_SHARE_MAX_COUNT) BYTE count, _In_reads_(count) const PCWSTR* rgszPassphrase,
    _In_ const NK_SPLIT_RESULT* pResult)
{
    NK_ROOT check = { 0 };
    NK_SHARE_SET set = { 0 };
    HRESULT hr = S_OK;

    for (int iPass = 0; iPass < 2; iPass++)
    {
        hr = NkShareSetInit(&set);
        if (FAILED(hr))
        {
            goto Cleanup;
        }
        for (BYTE j = 0; j < threshold; j++)
        {
            BYTE i = (iPass == 0) ? j : (BYTE)(count - threshold + j);
            hr = NkShareAdd(&set, pRoot, pResult->rgpszText[i], rgszPassphrase[i]);
            if (FAILED(hr))
            {
                NK_TRACE_HR(hr, L"split: share %u read back", (UINT)i + 1);
                goto Cleanup;
            }
        }
        hr = NkShareCombine(&set, pRoot, &check);
        if (FAILED(hr))
        {
            NK_TRACE_HR(hr, L"split: shares %s do not rebuild the root", (iPass == 0) ? L"first" : L"last");
            goto Cleanup;
        }
        NkFreeRoot(&check);
        NkShareSetFree(&set);
    }

Cleanup:
    NkFreeRoot(&check);
    NkShareSetFree(&set);
    return hr;
}

// share i: its text file and its page
_Must_inspect_result_
static HRESULT WriteShare(_In_ const NK_SPLIT_RESULT* pResult, _In_ BYTE i, _In_ BYTE threshold, _In_ BYTE count, _In_z_ PCWSTR szName,
    _In_z_ PCWSTR szSet, _In_ BOOL fPassphrase)
{
    PCSTR pszText = pResult->rgpszText[i];
    WCHAR szTitle[160];
    WCHAR szLine1[160];
    WCHAR szLine2[160];
    WCHAR szLine3[200];
    HRESULT hr = S_OK;

    hr = NkWriteNewFile(pResult->szTextFile[i], (const BYTE*)pszText, (DWORD)strlen(pszText));
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"share file %s", pResult->szTextFile[i]);
        goto Cleanup;
    }
    hr = StringCchPrintfW(szTitle, ARRAYSIZE(szTitle), L"NeversKey root key - share %u of %u - %s", (UINT)i + 1, (UINT)count, szName);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"StringCchPrintfW(title of the share page)");
        goto Cleanup;
    }
    hr = StringCchPrintfW(szLine1, ARRAYSIZE(szLine1), L"Thumbprint %s", pResult->szThumbprint);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"StringCchPrintfW(thumbprint line of the share page)");
        goto Cleanup;
    }
    hr = StringCchPrintfW(szLine2, ARRAYSIZE(szLine2), L"Any %u of the %u shares of split %s rebuild the root key; fewer reveal nothing.",
        (UINT)threshold, (UINT)count, szSet);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"StringCchPrintfW(threshold line of the share page)");
        goto Cleanup;
    }
    hr = StringCchPrintfW(szLine3, ARRAYSIZE(szLine3), L"%s Store offline. Never photograph or scan it on a connected device.",
        fPassphrase ? L"Protected by its custodian's passphrase." : L"Not encrypted: keep it apart from the other shares.");
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"StringCchPrintfW(storage line of the share page)");
        goto Cleanup;
    }
    hr = NkWriteQrSvg(pResult->szSvgFile[i], pszText, szTitle, szLine1, szLine2, szLine3);
    if (FAILED(hr))
    {
        goto Cleanup;
    }

Cleanup:
    return hr;
}

_Must_inspect_result_
HRESULT NkSplitRoot(_In_ const NK_ROOT* pRoot, _In_z_ PCWSTR szDir, _In_ BYTE threshold, _In_ BYTE count,
    _In_reads_(count) const PCWSTR* rgszPassphrase, _Out_ NK_SPLIT_RESULT* pResult)
{
    PBYTE pbPQ = NULL;
    DWORD cbPrime = 0;
    WCHAR szName[NK_MAX_NAME + 1];
    WCHAR szBase[NK_MAX_NAME + 1];
    WCHAR szHex[65];
    WCHAR szSet[NK_SHARE_SET_ID_BYTES * 2 + 1];
    WCHAR szLog[512];
    NK_SHARE_INFO info;
    HRESULT hr = S_OK;

    ZeroMemory(pResult, sizeof(*pResult));
    if (threshold < 2 || count < threshold || count > NK_SHARE_MAX_COUNT)
    {
        hr = NK_TRACE_HR(NK_E_USAGE, L"split %u of %u", (UINT)threshold, (UINT)count);
        goto Cleanup;
    }
    for (BYTE i = 0; i < count; i++)
    {
        if (HasPassphrase(rgszPassphrase[i]) && FAILED(NkCheckPassphrase(rgszPassphrase[i])))
        {
            hr = NK_TRACE_HR(NK_E_WEAK_PASSPHRASE, L"split: passphrase of share %u refused", (UINT)i + 1);
            goto Cleanup;
        }
    }
    hr = CheckFolder(szDir);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    NkRootName(pRoot, szName, ARRAYSIZE(szName));
    hr = BaseName(szName, szBase, ARRAYSIZE(szBase));
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    hr = SplitFilePaths(szDir, szBase, count, pResult);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    NkRootThumbprint(pRoot, pResult->szThumbprint, ARRAYSIZE(pResult->szThumbprint));
    // the shares are made of p || q, as the printed code
    hr = NkExportPrimes(pRoot->hKey, &pbPQ, &cbPrime);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    hr = NkShareSplit(pRoot, pbPQ, cbPrime, threshold, count, rgszPassphrase, pResult->rgpszText);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    hr = CheckSplit(pRoot, threshold, count, rgszPassphrase, pResult);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    hr = NkShareInspect(pResult->rgpszText[0], pRoot, &info);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    NkHex(pRoot->Thumbprint, sizeof(pRoot->Thumbprint), szHex, ARRAYSIZE(szHex));
    NkHex(info.SetId, sizeof(info.SetId), szSet, ARRAYSIZE(szSet));
    for (BYTE i = 0; i < count; i++)
    {
        hr = WriteShare(pResult, i, threshold, count, szName, szSet, HasPassphrase(rgszPassphrase[i]));
        if (FAILED(hr))
        {
            goto Cleanup;
        }
    }
    hr = StringCchPrintfW(szLog, ARRAYSIZE(szLog), L"split root=\"%s\" sha256=%s threshold=%u count=%u set=%s", szName, szHex,
        (UINT)threshold, (UINT)count, szSet);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"StringCchPrintfW(split log line)");
        goto Cleanup;
    }
    hr = NkAppendLog(szDir, szLog);
    if (FAILED(hr))
    {
        goto Cleanup;
    }

Cleanup:
    NkSecureFree(pbPQ, (SIZE_T)2 * cbPrime);
    if (FAILED(hr))
    {
        NkFreeSplitResult(pResult);
    }
    return hr;
}

_Must_inspect_result_
HRESULT NkRunSplit(_In_opt_z_ PCWSTR szCertFile, _In_ const NK_ROOT_SOURCE* pSource, _In_z_ PCWSTR szDir, _In_ BYTE threshold, _In_ BYTE count,
    _In_reads_(count) const PCWSTR* rgszPassphrase, _Out_ NK_SPLIT_RESULT* pResult)
{
    NK_ROOT root = { 0 };
    HRESULT hr = S_OK;

    ZeroMemory(pResult, sizeof(*pResult));
    if (threshold < 2 || count < threshold || count > NK_SHARE_MAX_COUNT)
    {
        hr = NK_TRACE_HR(NK_E_USAGE, L"split %u of %u", (UINT)threshold, (UINT)count);
        goto Cleanup;
    }
    hr = NkRunVerify(szCertFile, pSource, &root);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    hr = NkSplitRoot(&root, szDir, threshold, count, rgszPassphrase, pResult);
    if (FAILED(hr))
    {
        goto Cleanup;
    }

Cleanup:
    NkFreeRoot(&root);
    return hr;
}
