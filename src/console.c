// Console of the command line mode. The program is a GUI subsystem executable:
// it attaches to the console of its parent, or writes UTF-8 when its output is
// redirected to a file or a pipe (--log, scripts, tests).

#include "nk.h"
#include <strsafe.h>
#include <stdarg.h>

// the longest text NkPrint writes (the usage is the longest)
#define NK_PRINT_MAX (256 * 1024)

static HANDLE g_hOut = INVALID_HANDLE_VALUE;
static HANDLE g_hIn = INVALID_HANDLE_VALUE;
static BOOL g_fOutConsole = FALSE;
static BOOL g_fInConsole = FALSE;
// the output lost once is traced once: a closed pipe would fill the trace
static BOOL g_fWriteFailed = FALSE;

static BOOL IsUsable(_In_opt_ HANDLE h)
{
    return h != NULL && h != INVALID_HANDLE_VALUE && GetFileType(h) != FILE_TYPE_UNKNOWN;
}

static BOOL IsConsole(_In_opt_ HANDLE h)
{
    DWORD dwMode = 0;
    return h != NULL && IsUsable(h) && GetConsoleMode(h, &dwMode);
}

// CONOUT$ or CONIN$ of the console just attached, INVALID_HANDLE_VALUE when it fails
static HANDLE OpenConsoleDevice(_In_z_ PCWSTR szDevice, _In_ DWORD dwShare)
{
    HANDLE h = CreateFileW(szDevice, GENERIC_READ | GENERIC_WRITE, dwShare, NULL, OPEN_EXISTING, 0, NULL);
    if (h == INVALID_HANDLE_VALUE)
    {
        NK_TRACE_HR(NkHrLast(), L"CreateFileW(%s)", szDevice);
    }
    return h;
}

VOID NkConsoleInit(VOID)
{
    HANDLE hOut = GetStdHandle(STD_OUTPUT_HANDLE);
    HANDLE hIn = GetStdHandle(STD_INPUT_HANDLE);

    // no console of the parent (started from Explorer, or a process without one) is a normal case
    if ((!IsUsable(hOut) || !IsUsable(hIn)) && AttachConsole(ATTACH_PARENT_PROCESS))
    {
        if (!IsUsable(hOut))
        {
            hOut = OpenConsoleDevice(L"CONOUT$", FILE_SHARE_WRITE);
        }
        if (!IsUsable(hIn))
        {
            hIn = OpenConsoleDevice(L"CONIN$", FILE_SHARE_READ);
        }
        // the shell has already printed its prompt
        g_hOut = hOut;
        g_fOutConsole = IsConsole(hOut);
        NkPrint(L"\n");
    }
    g_hOut = hOut;
    g_hIn = hIn;
    g_fOutConsole = IsConsole(hOut);
    g_fInConsole = IsConsole(hIn);
}

// --log <file>. The window passes an empty file it created in its %TEMP% to the
// elevated process; any process of the user can replace that file by a link to a
// system file. So an existing file is opened without following a reparse point,
// and kept only when it is a plain file with a single name; else a new file.
_Must_inspect_result_
HRESULT NkConsoleToFile(_In_z_ PCWSTR szPath)
{
    BY_HANDLE_FILE_INFORMATION info;
    HANDLE hFile = INVALID_HANDLE_VALUE;
    HRESULT hr = S_OK;

    hFile = CreateFileW(szPath, GENERIC_WRITE | FILE_READ_ATTRIBUTES, FILE_SHARE_READ, NULL, OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    if (hFile == INVALID_HANDLE_VALUE)
    {
        if (GetLastError() != ERROR_FILE_NOT_FOUND)
        {
            hr = NK_TRACE_HR(NkHrLast(), L"CreateFileW(%s, OPEN_EXISTING)", szPath);
            goto Cleanup;
        }
        hFile = CreateFileW(szPath, GENERIC_WRITE, FILE_SHARE_READ, NULL, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hFile == INVALID_HANDLE_VALUE)
        {
            hr = NK_TRACE_HR(NkHrLast(), L"CreateFileW(%s, CREATE_NEW)", szPath);
            goto Cleanup;
        }
    }
    else
    {
        if (!GetFileInformationByHandle(hFile, &info))
        {
            hr = NK_TRACE_HR(NkHrLast(), L"GetFileInformationByHandle(%s)", szPath);
            goto Cleanup;
        }
        if ((info.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY)) != 0 || info.nNumberOfLinks != 1)
        {
            hr = NK_TRACE_WIN32(ERROR_CANT_ACCESS_FILE, L"log file %s (attributes 0x%lX, %lu names): not a plain file",
                szPath, info.dwFileAttributes, info.nNumberOfLinks);
            goto Cleanup;
        }
        if (!SetEndOfFile(hFile))
        {
            hr = NK_TRACE_HR(NkHrLast(), L"SetEndOfFile(%s)", szPath);
            goto Cleanup;
        }
    }
    g_hOut = hFile;
    hFile = INVALID_HANDLE_VALUE;
    g_fOutConsole = FALSE;

Cleanup:
    if (hFile != INVALID_HANDLE_VALUE)
    {
        (VOID)CloseHandle(hFile);
    }
    return hr;
}

static VOID WriteFailed(_In_ HRESULT hr, _In_z_ PCWSTR szCall)
{
    if (!g_fWriteFailed)
    {
        g_fWriteFailed = TRUE;
        NK_TRACE_HR(hr, L"%s (output of the command line)", szCall);
    }
}

static VOID Write(_In_z_ PCWSTR sz)
{
    PSTR pszUtf8 = NULL;
    DWORD cbUtf8 = 0;
    DWORD dwWritten = 0;
    HRESULT hr = S_OK;
    size_t cch = wcslen(sz);

    if (!IsUsable(g_hOut))
    {
        OutputDebugStringW(sz);
        goto Cleanup;
    }
    if (g_fOutConsole)
    {
        if (!WriteConsoleW(g_hOut, sz, (DWORD)cch, &dwWritten, NULL))
        {
            WriteFailed(NkHrLast(), L"WriteConsoleW");
        }
        goto Cleanup;
    }
    hr = NkUtf8FromWide(sz, &pszUtf8, &cbUtf8, FALSE);
    if (FAILED(hr))
    {
        WriteFailed(hr, L"NkUtf8FromWide");
        goto Cleanup;
    }
    if (!WriteFile(g_hOut, pszUtf8, cbUtf8, &dwWritten, NULL))
    {
        WriteFailed(NkHrLast(), L"WriteFile");
        goto Cleanup;
    }
    if (dwWritten != cbUtf8)
    {
        WriteFailed(HRESULT_FROM_WIN32(ERROR_WRITE_FAULT), L"WriteFile");
        goto Cleanup;
    }

Cleanup:
    NkFree(pszUtf8);
}

VOID NkPrint(_In_z_ _Printf_format_string_ PCWSTR szFormat, ...)
{
    WCHAR sz[2048];
    PWSTR psz = NULL;
    va_list args;
    HRESULT hr = S_OK;

    va_start(args, szFormat);
    hr = StringCchVPrintfW(sz, ARRAYSIZE(sz), szFormat, args);
    va_end(args);
    // longer texts (the usage) on the heap, never cut
    for (size_t cch = 2 * ARRAYSIZE(sz); hr == STRSAFE_E_INSUFFICIENT_BUFFER && cch <= NK_PRINT_MAX; cch *= 2)
    {
        NkFree(psz);
        psz = (PWSTR)NkAlloc(cch * sizeof(WCHAR));
        if (psz == NULL)
        {
            NK_TRACE_HR(E_OUTOFMEMORY, L"NkAlloc(%Iu characters)", cch);
            break;
        }
        va_start(args, szFormat);
        hr = StringCchVPrintfW(psz, cch, szFormat, args);
        va_end(args);
    }
    if (SUCCEEDED(hr) && psz != NULL)
    {
        Write(psz);
    }
    else
    {
        if (FAILED(hr))
        {
            NK_TRACE(NkTraceWarning, L"output cut: 0x%08X", (DWORD)hr);
        }
        // what fits: StringCchVPrintfW keeps it terminated
        Write(sz);
    }
    NkFree(psz);
}

VOID NkPrintError(_In_z_ PCWSTR szContext, _In_ HRESULT hr)
{
    WCHAR szMessage[512];

    NkFormatError(hr, szMessage, ARRAYSIZE(szMessage));
    NkPrint(L"%s: %s (0x%08X)\n", szContext, szMessage, (DWORD)hr);
    NK_TRACE_HR(hr, L"%s", szContext);
}

static VOID TrimLineEnd(_Inout_z_ PWSTR sz)
{
    size_t cch = wcslen(sz);

    while (cch > 0 && (sz[cch - 1] == L'\r' || sz[cch - 1] == L'\n'))
    {
        sz[--cch] = L'\0';
    }
}

// One line typed in the console, read in pieces until its end so that nothing
// of it stays for the next prompt. *pfTooLong: longer than cch - 1 characters,
// read in full and dropped; sz is then empty.
_Success_(return != FALSE)
static BOOL ReadConsoleLine(_In_ BOOL fEcho, _Out_writes_z_(cch) PWSTR sz, _In_range_(1, MAXDWORD) DWORD cch, _Out_ BOOL* pfTooLong)
{
    WCHAR rgch[64];
    DWORD dwMode = 0;
    DWORD dwInput = 0;
    DWORD cchRead = 0;
    DWORD cchUsed = 0;
    BOOL fModeSet = FALSE;
    BOOL fEnd = FALSE;
    BOOL fResult = FALSE;

    sz[0] = L'\0';
    *pfTooLong = FALSE;
    if (!GetConsoleMode(g_hIn, &dwMode))
    {
        NK_TRACE_HR(NkHrLast(), L"GetConsoleMode(input)");
        goto Cleanup;
    }
    dwInput = (dwMode | ENABLE_LINE_INPUT | ENABLE_PROCESSED_INPUT) & ~ENABLE_ECHO_INPUT;
    if (fEcho)
    {
        dwInput |= ENABLE_ECHO_INPUT;
    }
    if (!SetConsoleMode(g_hIn, dwInput))
    {
        NK_TRACE_HR(NkHrLast(), L"SetConsoleMode(input, 0x%lX)", dwInput);
        goto Cleanup;
    }
    fModeSet = TRUE;
    while (!fEnd)
    {
        if (!ReadConsoleW(g_hIn, rgch, ARRAYSIZE(rgch), &cchRead, NULL))
        {
            NK_TRACE_HR(NkHrLast(), L"ReadConsoleW");
            goto Cleanup;
        }
        // nothing read: Ctrl+C or the end of the input
        fEnd = (cchRead == 0 || rgch[cchRead - 1] == L'\n');
        for (DWORD i = 0; i < cchRead && i < ARRAYSIZE(rgch); i++)
        {
            if (rgch[i] == L'\r' || rgch[i] == L'\n')
            {
                continue;
            }
            if (cchUsed + 1 < cch)
            {
                sz[cchUsed++] = rgch[i];
            }
            else
            {
                *pfTooLong = TRUE;
            }
        }
        sz[cchUsed] = L'\0';
    }
    fResult = !*pfTooLong;

Cleanup:
    SecureZeroMemory(rgch, sizeof(rgch));
    if (fModeSet && !SetConsoleMode(g_hIn, dwMode))
    {
        NK_TRACE_HR(NkHrLast(), L"SetConsoleMode(input, 0x%lX)", dwMode);
    }
    if (!fResult)
    {
        SecureZeroMemory(sz, (SIZE_T)cch * sizeof(WCHAR));
    }
    return fResult;
}

// Redirected input (scripts, tests): one UTF-8 line, read byte by byte so that
// the next line stays for the next prompt. A line longer than sz is read to its
// end and dropped (*pfTooLong).
_Success_(return != FALSE)
static BOOL ReadRedirectedLine(_Out_writes_z_(cch) PWSTR sz, _In_range_(1, MAXDWORD) DWORD cch, _Out_ BOOL* pfTooLong)
{
    // a UTF-16 character is 3 UTF-8 bytes at most, a surrogate pair 4; the byte order mark 3
    char rgbLine[NK_MAX_PASSPHRASE * 3 + 3 + 1];
    PCSTR pszLine = rgbLine;
    DWORD cb = 0;
    DWORD cbOne = 0;
    char c = 0;
    int cchWide = 0;
    BOOL fResult = FALSE;

    sz[0] = L'\0';
    *pfTooLong = FALSE;
    for (;;)
    {
        if (!ReadFile(g_hIn, &c, 1, &cbOne, NULL))
        {
            if (GetLastError() != ERROR_BROKEN_PIPE && GetLastError() != ERROR_HANDLE_EOF)
            {
                NK_TRACE_HR(NkHrLast(), L"ReadFile(standard input)");
                goto Cleanup;
            }
            break;
        }
        if (cbOne == 0 || c == '\n')
        {
            break;
        }
        if ((SIZE_T)cb + 1 < sizeof(rgbLine))
        {
            rgbLine[cb++] = c;
        }
        else
        {
            *pfTooLong = TRUE;
        }
    }
    rgbLine[cb] = '\0';
    if (*pfTooLong)
    {
        goto Cleanup;
    }
    // Windows PowerShell starts redirected input with a UTF-8 byte order mark
    if (cb >= 3 && (BYTE)rgbLine[0] == 0xEF && (BYTE)rgbLine[1] == 0xBB && (BYTE)rgbLine[2] == 0xBF)
    {
        pszLine += 3;
    }
    cchWide = MultiByteToWideChar(CP_UTF8, 0, pszLine, -1, sz, (int)min(cch, (DWORD)MAXLONG));
    if (cchWide <= 0)
    {
        if (GetLastError() == ERROR_INSUFFICIENT_BUFFER)
        {
            *pfTooLong = TRUE;
        }
        else
        {
            NK_TRACE_HR(NkHrLast(), L"MultiByteToWideChar(CP_UTF8, standard input)");
        }
        goto Cleanup;
    }
    TrimLineEnd(sz);
    fResult = TRUE;

Cleanup:
    SecureZeroMemory(rgbLine, sizeof(rgbLine));
    c = 0;
    if (!fResult)
    {
        SecureZeroMemory(sz, (SIZE_T)cch * sizeof(WCHAR));
    }
    return fResult;
}

// A passphrase longer than sz is not cut: the whole line is read, wiped, and
// refused, with the last error ERROR_INSUFFICIENT_BUFFER for the caller to say so.
_Success_(return != FALSE)
BOOL NkReadPassphrase(_In_z_ PCWSTR szPrompt, _Out_writes_z_(cch) PWSTR sz, _In_ DWORD cch)
{
    BOOL fTooLong = FALSE;
    BOOL fResult = FALSE;

    if (cch == 0)
    {
        goto Cleanup;
    }
    sz[0] = L'\0';
    if (!IsUsable(g_hIn))
    {
        goto Cleanup;
    }
    if (g_fInConsole)
    {
        NkPrint(L"%s", szPrompt);
        fResult = ReadConsoleLine(FALSE, sz, cch, &fTooLong);
        // the line typed is not echoed, its line break neither
        NkPrint(L"\n");
    }
    else
    {
        fResult = ReadRedirectedLine(sz, cch, &fTooLong);
    }
    if (fTooLong)
    {
        NK_TRACE(NkTraceWarning, L"passphrase longer than %lu characters refused", cch - 1);
    }

Cleanup:
    if (fTooLong)
    {
        SetLastError(ERROR_INSUFFICIENT_BUFFER);
    }
    return fResult;
}

BOOL NkConsoleCanAsk(VOID)
{
    return g_fInConsole && g_fOutConsole;
}

_Success_(return != FALSE)
BOOL NkReadLine(_In_z_ PCWSTR szPrompt, _Out_writes_z_(cch) PWSTR sz, _In_ DWORD cch)
{
    BOOL fTooLong = FALSE;
    BOOL fResult = FALSE;

    if (cch == 0)
    {
        goto Cleanup;
    }
    sz[0] = L'\0';
    if (!g_fInConsole)
    {
        goto Cleanup;
    }
    NkPrint(L"%s", szPrompt);
    fResult = ReadConsoleLine(TRUE, sz, cch, &fTooLong);

Cleanup:
    if (fTooLong)
    {
        SetLastError(ERROR_INSUFFICIENT_BUFFER);
    }
    return fResult;
}
