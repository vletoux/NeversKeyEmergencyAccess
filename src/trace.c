// Trace of NeversKey and NeversKey Vault, for support: every failure with the
// call that failed, its arguments and its code.
//
// The events go to the ETW provider of NeversKey,
// {F88AA186-45F8-4646-BE9A-7E9CFFF4C41E}, one string event per line:
//   NkWriteNewFile(392) : CreateFileW(E:\root.nkroot, CREATE_NEW) failed: 0x80070050 The file exists.
// The traces of the EIDVirtual library come in as well, under the name EIDVirtual
// (issue.c). Nothing is written while no session listens: "trace add"
// (trace_record.c) records them to a file, any ETW tool can show them live
// (tracelog, logman, xperf with this provider). The line also goes to the debugger.
//
// Never trace secret material: passphrases, keys, shares, PINs, decrypted backups.

#include "nk.h"
#include <strsafe.h>
#include <stdarg.h>
#include <evntprov.h>
#include <evntrace.h>

// {F88AA186-45F8-4646-BE9A-7E9CFFF4C41E}, NeversKey only
const GUID NK_TRACE_PROVIDER = { 0xf88aa186, 0x45f8, 0x4646, { 0xbe, 0x9a, 0x7e, 0x9c, 0xff, 0xf4, 0xc4, 0x1e } };

#define NK_TRACE_LINE_MAX 2048

static REGHANDLE g_hEtw = 0;

// The PIV management key is the only secret the command line can carry: its
// value is masked before the command line is traced.
static VOID MaskedCommandLine(_Out_writes_z_(cch) PWSTR sz, _In_ DWORD cch)
{
    static const WCHAR s_szSecret[] = L"--admin-key";
    const size_t cchSecret = ARRAYSIZE(s_szSecret) - 1;
    PWSTR p = sz;

    // cut when too long: the start of the command line is enough to know the command
    (VOID)StringCchCopyW(sz, cch, GetCommandLineW());
    while (*p != L'\0')
    {
        if (_wcsnicmp(p, s_szSecret, cchSecret) != 0)
        {
            p++;
            continue;
        }
        p += cchSecret;
        while (*p == L' ' || *p == L'\t')
        {
            p++;
        }
        while (*p != L'\0' && *p != L' ' && *p != L'\t')
        {
            *p = L'*';
            p++;
        }
    }
}

VOID NkTraceInit(VOID)
{
    WCHAR szCommandLine[1024];
    ULONG ulError = ERROR_SUCCESS;

    if (g_hEtw != 0)
    {
        goto Cleanup;
    }
    ulError = EventRegister(&NK_TRACE_PROVIDER, NULL, NULL, &g_hEtw);
    if (ulError != ERROR_SUCCESS)
    {
        // the debugger still gets the lines
        g_hEtw = 0;
        NK_TRACE_WIN32(ulError, L"EventRegister");
        goto Cleanup;
    }
    MaskedCommandLine(szCommandLine, ARRAYSIZE(szCommandLine));
    NK_TRACE(NkTraceInfo, L"start, command line: %s", szCommandLine);

Cleanup:
    return;
}

VOID NkTraceClose(VOID)
{
    if (g_hEtw != 0)
    {
        (VOID)EventUnregister(g_hEtw);
        g_hEtw = 0;
    }
}

static VOID TraceWrite(_In_range_(NkTraceError, NkTraceVerbose) NK_TRACE_LEVEL level, _In_z_ PCSTR szFunction, _In_ int iLine,
    _In_z_ PCWSTR szText)
{
    WCHAR szLine[NK_TRACE_LINE_MAX];
    // NkTraceError..NkTraceVerbose are TRACE_LEVEL_ERROR..TRACE_LEVEL_VERBOSE (2..5)
    UCHAR ucLevel = (UCHAR)(level + TRACE_LEVEL_ERROR);

    // the line is cut when too long rather than lost: STRSAFE_E_INSUFFICIENT_BUFFER keeps what fits
    (VOID)StringCchPrintfW(szLine, ARRAYSIZE(szLine), L"%S(%d) : %s", szFunction, iLine, szText);
    if (g_hEtw != 0 && EventProviderEnabled(g_hEtw, ucLevel, 0))
    {
        // the trace has nowhere to report its own failure
        (VOID)EventWriteString(g_hEtw, ucLevel, 0, szLine);
    }
    (VOID)StringCchCatW(szLine, ARRAYSIZE(szLine), L"\r\n");
    OutputDebugStringW(szLine);
}

VOID NkTraceEx(_In_ NK_TRACE_LEVEL level, _In_z_ PCSTR szFunction, _In_ int iLine, _In_z_ _Printf_format_string_ PCWSTR szFormat, ...)
{
    WCHAR szText[1536];
    va_list args;
    // a trace between a failed call and the GetLastError of its caller changes nothing
    DWORD dwLastError = GetLastError();

    if (level >= NkTraceError && level <= NkTraceVerbose)
    {
        va_start(args, szFormat);
        (VOID)StringCchVPrintfW(szText, ARRAYSIZE(szText), szFormat, args);
        va_end(args);
        TraceWrite(level, szFunction, iLine, szText);
    }
    SetLastError(dwLastError);
}

_Post_equal_to_(hr)
HRESULT NkTraceHrEx(_In_ HRESULT hr, _In_z_ PCSTR szFunction, _In_ int iLine, _In_z_ _Printf_format_string_ PCWSTR szFormat, ...)
{
    WCHAR szCall[1024];
    WCHAR szMessage[384];
    WCHAR szText[1536];
    va_list args;
    DWORD dwLastError = GetLastError();

    va_start(args, szFormat);
    (VOID)StringCchVPrintfW(szCall, ARRAYSIZE(szCall), szFormat, args);
    va_end(args);
    NkFormatError(hr, szMessage, ARRAYSIZE(szMessage));
    (VOID)StringCchPrintfW(szText, ARRAYSIZE(szText), L"%s failed: 0x%08X %s", szCall, (DWORD)hr, szMessage);
    TraceWrite(NkTraceError, szFunction, iLine, szText);
    SetLastError(dwLastError);
    return hr;
}
