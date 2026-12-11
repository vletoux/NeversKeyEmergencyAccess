// Helpers shared by every part of NeversKey: memory, error codes and their
// messages, codes read out by phone, files written without loss, UTF-8, the
// growing text buffer NK_TEXT, and the DWORD values of the machine registry.

#include "nk.h"
#include <strsafe.h>

// every file NeversKey reads is small: certificates, backups, requests, exports
#define NK_MAX_READ_FILE (16 * 1024 * 1024)

_Ret_maybenull_ _Post_writable_byte_size_(cb)
PVOID NkAlloc(_In_ SIZE_T cb)
{
    return HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, cb);
}

VOID NkFree(_In_opt_ PVOID pv)
{
    if (pv != NULL)
    {
        (VOID)HeapFree(GetProcessHeap(), 0, pv);
    }
}

HRESULT NkHrFromNt(_In_ NTSTATUS status)
{
    HRESULT hr = S_OK;

    // STATUS_AUTH_TAG_MISMATCH: AES-GCM authentication failed
    if (status == (NTSTATUS)0xC000A002L)
    {
        hr = NK_E_BAD_PASSPHRASE;
    }
    else if (status != 0)
    {
        hr = HRESULT_FROM_NT(status);
    }
    return hr;
}

_Post_satisfies_(return < 0)
HRESULT NkHrLast(VOID)
{
    DWORD dwError = GetLastError();
    HRESULT hr = E_FAIL;

    if (dwError != ERROR_SUCCESS)
    {
        // crypt32 reports HRESULTs through the last error
        if ((dwError & 0x80000000) != 0)
        {
            hr = (HRESULT)dwError;
        }
        else
        {
            hr = HRESULT_FROM_WIN32(dwError);
        }
    }
    // every branch above has the severity bit set
    _Analysis_assume_(hr < 0);
    return hr;
}

// the digit of a code as typed, or 0 for a separator or another character
static WCHAR CodeDigit(_In_ WCHAR c)
{
    WCHAR cUpper = (WCHAR)towupper(c);

    if (cUpper == L'O')
    {
        cUpper = L'0';
    }
    else if (cUpper == L'I' || cUpper == L'L')
    {
        cUpper = L'1';
    }
    if (!((cUpper >= L'0' && cUpper <= L'9') || (cUpper >= L'A' && cUpper <= L'F')))
    {
        cUpper = 0;
    }
    return cUpper;
}

BOOL NkNormalizeCode(_In_z_ PCWSTR szIn, _Out_writes_z_(20) PWSTR szOut)
{
    DWORD cDigits = 0;
    DWORD cch = 0;

    for (PCWSTR p = szIn; *p != L'\0' && cDigits < 16; p++)
    {
        WCHAR c = CodeDigit(*p);
        if (c == 0)
        {
            // spaces, dashes and anything else typed between the groups
            continue;
        }
        if (cDigits > 0 && cDigits % 4 == 0)
        {
            szOut[cch++] = L'-';
        }
        szOut[cch++] = c;
        cDigits++;
    }
    szOut[cch] = L'\0';
    return cDigits == 16;
}

BOOL NkSameCode(_In_z_ PCWSTR szTyped, _In_z_ PCWSTR szCode)
{
    WCHAR szA[20];
    WCHAR szB[20];
    DWORD cDigits = 0;
    BOOL fSame = FALSE;

    if (!NkNormalizeCode(szTyped, szA) || !NkNormalizeCode(szCode, szB) || wcscmp(szA, szB) != 0)
    {
        goto Cleanup;
    }
    // NkNormalizeCode stops at 16 digits (the window drops what is typed
    // beyond): here a 17th digit is a code that differs
    for (PCWSTR p = szTyped; *p != L'\0'; p++)
    {
        if (CodeDigit(*p) != 0)
        {
            cDigits++;
        }
    }
    fSame = (cDigits == 16);

Cleanup:
    return fSame;
}

VOID NkCodeSpelling(_In_z_ PCWSTR szCode, _Out_writes_z_(cch) PWSTR sz, _In_ DWORD cch)
{
    static const PCWSTR s_nato[] = { L"Alfa", L"Bravo", L"Charlie", L"Delta", L"Echo", L"Foxtrot" };
    BOOL rgSeen[6] = { FALSE };

    if (cch == 0)
    {
        goto Cleanup;
    }
    sz[0] = L'\0';
    for (PCWSTR p = szCode; *p != L'\0'; p++)
    {
        WCHAR c = (WCHAR)towupper(*p);
        if (c < L'A' || c > L'F' || rgSeen[c - L'A'])
        {
            continue;
        }
        rgSeen[c - L'A'] = TRUE;
        // text shown to the user: cut when the buffer is short
        if (sz[0] != L'\0')
        {
            (VOID)StringCchCatW(sz, cch, L", ");
        }
        (VOID)StringCchPrintfW(sz + wcslen(sz), cch - wcslen(sz), L"%c %s", c, s_nato[c - L'A']);
    }

Cleanup:
    return;
}

// the message of a code of our own, NULL for any other code
static PCWSTR OwnMessage(_In_ HRESULT hr)
{
    PCWSTR szOwn = NULL;

    switch (hr)
    {
    case NK_E_BAD_PASSPHRASE:
        szOwn = L"Wrong passphrase, or the backup has been altered.";
        break;
    case NK_E_BAD_FORMAT:
        szOwn = L"The file is not in the expected NeversKey format, or it is damaged.";
        break;
    case NK_E_WRONG_ROOT:
        szOwn = L"The backup belongs to another root certificate.";
        break;
    case NK_E_KEY_MISMATCH:
        szOwn = L"The private key does not match the certificate.";
        break;
    case NK_E_WEAK_PASSPHRASE:
        szOwn = L"The passphrase must have at least 12 characters.";
        break;
    case NK_E_USAGE:
        szOwn = L"Invalid arguments.";
        break;
    case NK_E_BAD_ACCOUNT:
        szOwn = L"Invalid local account name (1 to 20 characters, none of \" / \\ [ ] : ; | = , + * ? < > @).";
        break;
    case NK_E_REQUEST_CODE:
        szOwn = L"The request code differs from the one read out. Ask the requester to read it again from their NeversKey window. "
            L"If it still differs, do not issue: the request file may have been swapped on its way.";
        break;
    case NK_E_NO_REQUEST:
        szOwn = L"No pending request of this account on this machine matches the response.";
        break;
    case NK_E_BAD_RESPONSE:
        szOwn = L"The response was not made for this request, or it has been altered.";
        break;
    case NK_E_NOT_FROM_ROOT:
        szOwn = L"The certificate of the card was not issued by this root.";
        break;
    case NK_E_ACCEPTOR_CA:
        szOwn = L"The acceptor certificate has CA rights: pinned, it would be a logon CA. Refused.";
        break;
    case NK_E_NO_REPORT:
        szOwn = L"No NKAUDIT: report found.";
        break;
    case NK_E_OTHER_SHARE_SET:
        szOwn = L"This share belongs to another split of the root: use shares of the same split.";
        break;
    case NK_E_SAME_SHARE:
        szOwn = L"This share has already been read.";
        break;
    case NK_E_MISSING_SHARES:
        szOwn = L"Not enough shares to rebuild the key.";
        break;
    case NK_E_NO_QR:
        szOwn = L"No NeversKey backup found (QR code or its text).";
        break;
    case NK_E_NO_CAMERA:
        szOwn = L"No camera found.";
        break;
    case NK_E_NO_PKU2U_SERVICE:
        szOwn = L"The machine does not accept this logon: check that Remote Desktop with Network Level Authentication is on there "
            L"(Check this PC, run on it), or use WinRM.";
        break;
    case NK_E_PIV_ADMIN:
        szOwn = L"The PIV card refused its management key (9B): type the one its administrator set (YubiKey Manager, PIV, Management key).";
        break;
    case NK_E_NOT_TRUSTED:
        szOwn = L"The certificate was not trusted: its thumbprint was not validated beforehand, or the person asked refused it.";
        break;
    default:
        break;
    }
    return szOwn;
}

// codes of the FACILITY_ITF range NeversKey uses (NK_E_*): a system message
// for them would be one of an unrelated component
static BOOL IsOwnRange(_In_ HRESULT hr)
{
    return HRESULT_FACILITY(hr) == FACILITY_ITF && (HRESULT_CODE(hr) & 0xFF00) == 0x0200;
}

VOID NkFormatError(_In_ HRESULT hr, _Out_writes_z_(cch) PWSTR sz, _In_ DWORD cch)
{
    PCWSTR szOwn = OwnMessage(hr);
    DWORD cchMessage = 0;

    if (cch == 0)
    {
        goto Cleanup;
    }
    sz[0] = L'\0';
    // the message is shown to the user: cut when the buffer is short
    if (szOwn != NULL)
    {
        (VOID)StringCchCopyW(sz, cch, szOwn);
        goto Cleanup;
    }
    if (IsOwnRange(hr))
    {
        (VOID)StringCchPrintfW(sz, cch, L"NeversKey error 0x%08X.", (DWORD)hr);
        goto Cleanup;
    }
    // in English like the rest of the program when Windows has its messages, else in the language of Windows
    cchMessage = FormatMessageW(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS, NULL, (DWORD)hr,
        MAKELANGID(LANG_ENGLISH, SUBLANG_ENGLISH_US), sz, cch, NULL);
    if (cchMessage == 0)
    {
        cchMessage = FormatMessageW(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS, NULL, (DWORD)hr, 0, sz, cch, NULL);
    }
    if (cchMessage == 0)
    {
        // no message: the code alone (never traced here, the trace calls this function)
        (VOID)StringCchPrintfW(sz, cch, L"Error 0x%08X.", (DWORD)hr);
        goto Cleanup;
    }
    sz[min(cchMessage, cch - 1)] = L'\0';
    // drop the trailing line break of the system messages
    while (cchMessage > 0 && (sz[cchMessage - 1] == L'\r' || sz[cchMessage - 1] == L'\n'))
    {
        sz[--cchMessage] = L'\0';
    }

Cleanup:
    return;
}

VOID NkHex(_In_reads_bytes_(cb) const BYTE* pb, _In_ DWORD cb, _Out_writes_z_(cch) PWSTR sz, _In_ DWORD cch)
{
    static const WCHAR s_digits[] = L"0123456789ABCDEF";
    DWORD i = 0;

    if (cch == 0)
    {
        goto Cleanup;
    }
    for (i = 0; i < cb && ((SIZE_T)i * 2 + 2) < cch; i++)
    {
        sz[i * 2] = s_digits[pb[i] >> 4];
        sz[i * 2 + 1] = s_digits[pb[i] & 0x0F];
    }
    sz[i * 2] = L'\0';

Cleanup:
    return;
}

_Must_inspect_result_
HRESULT NkReadFile(_In_z_ PCWSTR szPath, _Outptr_result_bytebuffer_(*pcb) PBYTE* ppb, _Out_ DWORD* pcb)
{
    LARGE_INTEGER size = { 0 };
    HANDLE hFile = INVALID_HANDLE_VALUE;
    PBYTE pb = NULL;
    DWORD cbRead = 0;
    HRESULT hr = S_OK;

    *ppb = NULL;
    *pcb = 0;
    hFile = CreateFileW(szPath, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hFile == INVALID_HANDLE_VALUE)
    {
        hr = NK_TRACE_HR(NkHrLast(), L"CreateFileW(%s)", szPath);
        goto Cleanup;
    }
    if (!GetFileSizeEx(hFile, &size))
    {
        hr = NK_TRACE_HR(NkHrLast(), L"GetFileSizeEx(%s)", szPath);
        goto Cleanup;
    }
    if (size.QuadPart > NK_MAX_READ_FILE)
    {
        hr = NK_TRACE_HR(NK_E_BAD_FORMAT, L"file %s: %I64d bytes, more than %u", szPath, size.QuadPart, NK_MAX_READ_FILE);
        goto Cleanup;
    }
    // one more zeroed byte: a text read is terminated
    pb = (PBYTE)NkAlloc((SIZE_T)size.QuadPart + 1);
    if (pb == NULL)
    {
        hr = NK_TRACE_HR(E_OUTOFMEMORY, L"NkAlloc(%I64d bytes)", size.QuadPart + 1);
        goto Cleanup;
    }
    if (!ReadFile(hFile, pb, (DWORD)size.QuadPart, &cbRead, NULL))
    {
        hr = NK_TRACE_HR(NkHrLast(), L"ReadFile(%s)", szPath);
        goto Cleanup;
    }
    if (cbRead != (DWORD)size.QuadPart)
    {
        hr = NK_TRACE_WIN32(ERROR_READ_FAULT, L"ReadFile(%s): %lu of %I64d bytes", szPath, cbRead, size.QuadPart);
        goto Cleanup;
    }
    *ppb = pb;
    *pcb = cbRead;
    pb = NULL;

Cleanup:
    NkFree(pb);
    if (hFile != INVALID_HANDLE_VALUE)
    {
        (VOID)CloseHandle(hFile);
    }
    return hr;
}

// a file written in part is removed: no half backup is left behind
static VOID DeletePartial(_In_z_ PCWSTR szPath)
{
    if (!DeleteFileW(szPath) && GetLastError() != ERROR_FILE_NOT_FOUND)
    {
        NK_TRACE(NkTraceWarning, L"DeleteFileW(%s) failed: %lu", szPath, GetLastError());
    }
}

_Must_inspect_result_
HRESULT NkWriteNewFile(_In_z_ PCWSTR szPath, _In_reads_bytes_(cb) const BYTE* pb, _In_ DWORD cb)
{
    HANDLE hFile = INVALID_HANDLE_VALUE;
    DWORD cbWritten = 0;
    BOOL fCreated = FALSE;
    HRESULT hr = S_OK;

    // never overwrite: a backup that replaces another one would be a silent loss
    hFile = CreateFileW(szPath, GENERIC_WRITE, 0, NULL, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hFile == INVALID_HANDLE_VALUE)
    {
        hr = NK_TRACE_HR(NkHrLast(), L"CreateFileW(%s, CREATE_NEW)", szPath);
        goto Cleanup;
    }
    fCreated = TRUE;
    if (!WriteFile(hFile, pb, cb, &cbWritten, NULL))
    {
        hr = NK_TRACE_HR(NkHrLast(), L"WriteFile(%s, %lu bytes)", szPath, cb);
        goto Cleanup;
    }
    if (cbWritten != cb)
    {
        hr = NK_TRACE_WIN32(ERROR_WRITE_FAULT, L"WriteFile(%s): %lu of %lu bytes", szPath, cbWritten, cb);
        goto Cleanup;
    }
    if (!FlushFileBuffers(hFile))
    {
        hr = NK_TRACE_HR(NkHrLast(), L"FlushFileBuffers(%s)", szPath);
        goto Cleanup;
    }

Cleanup:
    if (hFile != INVALID_HANDLE_VALUE)
    {
        (VOID)CloseHandle(hFile);
    }
    if (FAILED(hr) && fCreated)
    {
        DeletePartial(szPath);
    }
    return hr;
}

BOOL NkFileExists(_In_z_ PCWSTR szPath)
{
    return GetFileAttributesW(szPath) != INVALID_FILE_ATTRIBUTES;
}

_Must_inspect_result_
HRESULT NkUtf8FromWide(_In_z_ PCWSTR sz, _Outptr_result_bytebuffer_(*pcb + 1) PSTR* ppsz, _Out_ DWORD* pcb, _In_ BOOL fSecure)
{
    PSTR psz = NULL;
    int cb = 0;
    HRESULT hr = S_OK;

    *ppsz = NULL;
    *pcb = 0;
    cb = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, sz, -1, NULL, 0, NULL, NULL);
    if (cb <= 0)
    {
        hr = NK_TRACE_HR(NkHrLast(), L"WideCharToMultiByte(CP_UTF8, size)");
        goto Cleanup;
    }
    if (fSecure)
    {
        psz = (PSTR)NkSecureAlloc((SIZE_T)cb);
    }
    else
    {
        psz = (PSTR)NkAlloc((SIZE_T)cb);
    }
    if (psz == NULL)
    {
        hr = NK_TRACE_HR(E_OUTOFMEMORY, L"NkAlloc(%d bytes)", cb);
        goto Cleanup;
    }
    if (WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, sz, -1, psz, cb, NULL, NULL) != cb)
    {
        hr = NK_TRACE_HR(NkHrLast(), L"WideCharToMultiByte(CP_UTF8, %d bytes)", cb);
        goto Cleanup;
    }
    *ppsz = psz;
    psz = NULL;
    // the length without the terminating zero
    *pcb = (DWORD)cb - 1;

Cleanup:
    if (psz != NULL)
    {
        if (fSecure)
        {
            NkSecureFree(psz, (SIZE_T)cb);
        }
        else
        {
            NkFree(psz);
        }
    }
    return hr;
}

_Must_inspect_result_
HRESULT NkPathCombine(_Out_writes_z_(cch) PWSTR szOut, _In_ DWORD cch, _In_z_ PCWSTR szDir, _In_z_ PCWSTR szFile)
{
    size_t cchDir = wcslen(szDir);
    PCWSTR szSeparator = L"\\";
    HRESULT hr = S_OK;

    if (cchDir > 0 && (szDir[cchDir - 1] == L'\\' || szDir[cchDir - 1] == L'/'))
    {
        szSeparator = L"";
    }
    hr = StringCchPrintfW(szOut, cch, L"%s%s%s", szDir, szSeparator, szFile);
    if (FAILED(hr))
    {
        hr = NK_TRACE_HR(hr, L"path %s%s%s", szDir, szSeparator, szFile);
    }
    return hr;
}

// none at all is allowed: a page kept in a safe is protected by the safe
_Must_inspect_result_
HRESULT NkCheckPassphrase(_In_z_ PCWSTR szPassphrase)
{
    size_t cch = wcslen(szPassphrase);
    HRESULT hr = S_OK;

    if (cch > 0 && cch < NK_MIN_PASSPHRASE)
    {
        hr = NK_E_WEAK_PASSPHRASE;
    }
    return hr;
}

// --- text ------------------------------------------------------------------------

VOID NkTextAppend(_Inout_ NK_TEXT* pText, _In_z_ PCWSTR sz)
{
    size_t cch = wcslen(sz);
    size_t cchNew = 0;
    PWSTR pszNew = NULL;

    if (FAILED(pText->hr))
    {
        goto Cleanup;
    }
    if (pText->cch + cch + 1 > pText->cchMax)
    {
        cchNew = (pText->cchMax + cch + 1) * 2;
        pszNew = (PWSTR)NkAlloc(cchNew * sizeof(WCHAR));
        if (pszNew == NULL)
        {
            pText->hr = NK_TRACE_HR(E_OUTOFMEMORY, L"NkAlloc(%Iu characters)", cchNew);
            goto Cleanup;
        }
        if (pText->psz != NULL)
        {
            CopyMemory(pszNew, pText->psz, pText->cch * sizeof(WCHAR));
            NkFree(pText->psz);
        }
        pText->psz = pszNew;
        pText->cchMax = cchNew;
    }
    CopyMemory(pText->psz + pText->cch, sz, (cch + 1) * sizeof(WCHAR));
    pText->cch += cch;

Cleanup:
    return;
}

VOID NkTextAppendF(_Inout_ NK_TEXT* pText, _In_z_ _Printf_format_string_ PCWSTR szFormat, ...)
{
    WCHAR sz[1024];
    va_list args;
    HRESULT hr = S_OK;

    if (FAILED(pText->hr))
    {
        goto Cleanup;
    }
    va_start(args, szFormat);
    hr = StringCchVPrintfW(sz, ARRAYSIZE(sz), szFormat, args);
    va_end(args);
    if (FAILED(hr))
    {
        // the text is a script or a file: never written cut
        pText->hr = NK_TRACE_HR(hr, L"StringCchVPrintfW(%s)", szFormat);
        goto Cleanup;
    }
    NkTextAppend(pText, sz);

Cleanup:
    return;
}

// Writes the text in UTF-8, with a BOM when asked (PowerShell 5.1 reads a
// script without BOM in the ANSI code page).
_Must_inspect_result_
HRESULT NkTextWrite(_In_ const NK_TEXT* pText, _In_z_ PCWSTR szPath, _In_ BOOL fBom, _In_ BOOL fReplace)
{
    PSTR psz = NULL;
    PBYTE pb = NULL;
    DWORD cb = 0;
    DWORD cbOffset = 0;
    HRESULT hr = pText->hr;

    if (FAILED(hr))
    {
        goto Cleanup;
    }
    hr = NkUtf8FromWide((pText->psz != NULL) ? pText->psz : L"", &psz, &cb, FALSE);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    pb = (PBYTE)NkAlloc((SIZE_T)cb + 3);
    if (pb == NULL)
    {
        hr = NK_TRACE_HR(E_OUTOFMEMORY, L"NkAlloc(%Iu bytes)", (SIZE_T)cb + 3);
        goto Cleanup;
    }
    if (fBom)
    {
        pb[0] = 0xEF;
        pb[1] = 0xBB;
        pb[2] = 0xBF;
        cbOffset = 3;
    }
    CopyMemory(pb + cbOffset, psz, cb);
    if (fReplace)
    {
        hr = NkWriteFileReplace(szPath, pb, cb + cbOffset);
    }
    else
    {
        hr = NkWriteNewFile(szPath, pb, cb + cbOffset);
    }

Cleanup:
    NkFree(pb);
    NkFree(psz);
    return hr;
}

_Must_inspect_result_
HRESULT NkWriteFileReplace(_In_z_ PCWSTR szPath, _In_reads_bytes_(cb) const BYTE* pb, _In_ DWORD cb)
{
    WCHAR szTemp[MAX_PATH];
    BOOL fTemp = FALSE;
    HRESULT hr = S_OK;

    hr = StringCchPrintfW(szTemp, ARRAYSIZE(szTemp), L"%s.tmp", szPath);
    if (FAILED(hr))
    {
        hr = NK_TRACE_HR(hr, L"path %s.tmp", szPath);
        goto Cleanup;
    }
    // a temporary file left by an interrupted write: CREATE_NEW below says so if it stays
    DeletePartial(szTemp);
    hr = NkWriteNewFile(szTemp, pb, cb);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    fTemp = TRUE;
    // the previous version stays until the new one is complete
    if (!MoveFileExW(szTemp, szPath, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH))
    {
        hr = NK_TRACE_HR(NkHrLast(), L"MoveFileExW(%s, %s)", szTemp, szPath);
        goto Cleanup;
    }
    fTemp = FALSE;

Cleanup:
    if (fTemp)
    {
        DeletePartial(szTemp);
    }
    return hr;
}

// UTF-16 after its byte order mark
_Must_inspect_result_
static HRESULT WideFromUtf16(_In_reads_bytes_(cb) const BYTE* pb, _In_ DWORD cb, _Outptr_result_z_ PWSTR* ppsz)
{
    DWORD cch = cb / sizeof(WCHAR);
    PWSTR psz = NULL;
    HRESULT hr = S_OK;

    *ppsz = NULL;
    psz = (PWSTR)NkAlloc(((SIZE_T)cch + 1) * sizeof(WCHAR));
    if (psz == NULL)
    {
        hr = NK_TRACE_HR(E_OUTOFMEMORY, L"NkAlloc(%lu characters)", cch + 1);
        goto Cleanup;
    }
    CopyMemory(psz, pb, (SIZE_T)cch * sizeof(WCHAR));
    *ppsz = psz;

Cleanup:
    return hr;
}

// UTF-8 (byte order mark or not), the ANSI code page when it is not valid UTF-8
_Must_inspect_result_
static HRESULT WideFromMultiByte(_In_reads_bytes_(cb) const BYTE* pb, _In_ DWORD cb, _Outptr_result_z_ PWSTR* ppsz)
{
    PCSTR p = (PCSTR)pb;
    int cbText = (int)cb;
    UINT codePage = CP_UTF8;
    int cch = 0;
    PWSTR psz = NULL;
    HRESULT hr = S_OK;

    *ppsz = NULL;
    if (cb >= 3 && pb[0] == 0xEF && pb[1] == 0xBB && pb[2] == 0xBF)
    {
        p += 3;
        cbText -= 3;
    }
    if (cbText > 0)
    {
        cch = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, p, cbText, NULL, 0);
        if (cch <= 0)
        {
            codePage = CP_ACP;
            cch = MultiByteToWideChar(CP_ACP, 0, p, cbText, NULL, 0);
        }
        if (cch <= 0)
        {
            hr = NK_TRACE_HR(NkHrLast(), L"MultiByteToWideChar(%u, %d bytes)", codePage, cbText);
            goto Cleanup;
        }
    }
    psz = (PWSTR)NkAlloc(((SIZE_T)cch + 1) * sizeof(WCHAR));
    if (psz == NULL)
    {
        hr = NK_TRACE_HR(E_OUTOFMEMORY, L"NkAlloc(%d characters)", cch + 1);
        goto Cleanup;
    }
    if (cch > 0 && MultiByteToWideChar(codePage, 0, p, cbText, psz, cch) != cch)
    {
        hr = NK_TRACE_HR(NkHrLast(), L"MultiByteToWideChar(%u, %d bytes)", codePage, cbText);
        goto Cleanup;
    }
    *ppsz = psz;
    psz = NULL;

Cleanup:
    NkFree(psz);
    return hr;
}

// A text file in UTF-16 (BOM) or UTF-8, the ANSI code page when it is not
// valid UTF-8 (exports of management tools come in any of them).
_Must_inspect_result_
HRESULT NkReadTextFile(_In_z_ PCWSTR szPath, _Outptr_result_z_ PWSTR* ppsz)
{
    PBYTE pb = NULL;
    DWORD cb = 0;
    HRESULT hr = S_OK;

    *ppsz = NULL;
    hr = NkReadFile(szPath, &pb, &cb);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    if (cb >= 2 && pb[0] == 0xFF && pb[1] == 0xFE)
    {
        hr = WideFromUtf16(pb + 2, cb - 2, ppsz);
    }
    else
    {
        hr = WideFromMultiByte(pb, cb, ppsz);
    }

Cleanup:
    NkFree(pb);
    return hr;
}

// --- machine registry ------------------------------------------------------------

_Success_(return != FALSE)
BOOL NkRegReadMachineDword(_In_z_ PCWSTR szKey, _In_z_ PCWSTR szValue, _Out_ DWORD* pdw)
{
    DWORD cb = sizeof(*pdw);
    LSTATUS status = RegGetValueW(HKEY_LOCAL_MACHINE, szKey, szValue, RRF_RT_REG_DWORD, NULL, pdw, &cb);

    if (status != ERROR_SUCCESS && status != ERROR_FILE_NOT_FOUND)
    {
        NK_TRACE_WIN32(status, L"RegGetValueW(HKLM\\%s, %s)", szKey, szValue);
    }
    if (status != ERROR_SUCCESS)
    {
        *pdw = 0;
    }
    return status == ERROR_SUCCESS;
}

_Must_inspect_result_
HRESULT NkRegWriteMachineDword(_In_z_ PCWSTR szKey, _In_z_ PCWSTR szValue, _In_ DWORD dw)
{
    HRESULT hr = S_OK;
    LSTATUS status = RegSetKeyValueW(HKEY_LOCAL_MACHINE, szKey, szValue, REG_DWORD, &dw, sizeof(dw));

    if (status != ERROR_SUCCESS)
    {
        hr = NK_TRACE_WIN32(status, L"RegSetKeyValueW(HKLM\\%s, %s = %lu)", szKey, szValue, dw);
    }
    return hr;
}
