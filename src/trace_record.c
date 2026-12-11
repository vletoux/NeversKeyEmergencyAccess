// The trace recorded on demand. "trace add" writes an Autologger for the ETW
// provider of NeversKey (trace.c) and starts its session now: every event goes
// to a circular file, %ProgramData%\NeversKey\Logs\NeversKey.etl (64 MB), from
// now on and from each boot, until "trace remove" stops the session, deletes the
// Autologger and the recorded files. "trace show" reads the recorded files back,
// the earlier boots first, one event at a time. Adding or removing needs
// administrator rights; showing needs read access to the folder (users can read).

#include "nk.h"
#include <strsafe.h>
#include <shlobj.h>
#include <sddl.h>
#include <aclapi.h>
#include <evntrace.h>
#include <evntcons.h>

#define NK_RECORD_SESSION       L"NeversKey"
#define NK_RECORD_AUTOLOGGER    L"SYSTEM\\CurrentControlSet\\Control\\WMI\\Autologger\\" NK_RECORD_SESSION
#define NK_RECORD_FILE_NAME     L"NeversKey.etl"
#define NK_RECORD_MAX_MB        64
#define NK_RECORD_FILES         4   // files of the earlier boots kept by the Autologger (FileMax)
#define NK_RECORD_TEXT_MAX      4096
#define NK_RECORD_PROPERTIES_SIZE (sizeof(EVENT_TRACE_PROPERTIES) + 2 * MAX_PATH * sizeof(WCHAR))

#ifndef INVALID_PROCESSTRACE_HANDLE
#define INVALID_PROCESSTRACE_HANDLE ((TRACEHANDLE)INVALID_HANDLE_VALUE)
#endif

// The GUID of the session itself (the Guid value of the Autologger), not the provider's:
// {FB3F8950-F328-4ADE-A1AE-96613D06D93A}
static const GUID NK_RECORD_SESSION_GUID = { 0xfb3f8950, 0xf328, 0x4ade, { 0xa1, 0xae, 0x96, 0x61, 0x3d, 0x06, 0xd9, 0x3a } };

// the properties of the session; szFile: the file it writes, NULL for a query or a control
_Must_inspect_result_
static HRESULT NewProperties(_In_opt_z_ PCWSTR szFile, _Outptr_ PEVENT_TRACE_PROPERTIES* ppProperties)
{
    PEVENT_TRACE_PROPERTIES pProperties = NULL;
    HRESULT hr = S_OK;

    *ppProperties = NULL;
    pProperties = (PEVENT_TRACE_PROPERTIES)NkAlloc(NK_RECORD_PROPERTIES_SIZE);
    if (pProperties == NULL)
    {
        hr = NK_TRACE_HR(E_OUTOFMEMORY, L"NkAlloc(%Iu bytes)", NK_RECORD_PROPERTIES_SIZE);
        goto Cleanup;
    }
    pProperties->Wnode.BufferSize = (ULONG)NK_RECORD_PROPERTIES_SIZE;
    pProperties->Wnode.Flags = WNODE_FLAG_TRACED_GUID;
    // QueryPerformanceCounter, as the Autologger (ClockType 1)
    pProperties->Wnode.ClientContext = 1;
    pProperties->Wnode.Guid = NK_RECORD_SESSION_GUID;
    pProperties->LoggerNameOffset = sizeof(EVENT_TRACE_PROPERTIES);
    pProperties->LogFileNameOffset = sizeof(EVENT_TRACE_PROPERTIES) + MAX_PATH * sizeof(WCHAR);
    if (szFile != NULL)
    {
        pProperties->LogFileMode = EVENT_TRACE_FILE_MODE_CIRCULAR;
        pProperties->MaximumFileSize = NK_RECORD_MAX_MB;
        pProperties->BufferSize = 64;
        pProperties->MinimumBuffers = 4;
        pProperties->MaximumBuffers = 32;
        pProperties->FlushTimer = 1;
        hr = StringCchCopyW((PWSTR)((PBYTE)pProperties + pProperties->LogFileNameOffset), MAX_PATH, szFile);
        if (FAILED(hr))
        {
            hr = NK_TRACE_HR(hr, L"StringCchCopyW(%s)", szFile);
            goto Cleanup;
        }
    }
    *ppProperties = pProperties;
    pProperties = NULL;

Cleanup:
    NkFree(pProperties);
    return hr;
}

// %ProgramData%\NeversKey\Logs, or the file in it
_Must_inspect_result_
static HRESULT RecordPath(_In_ BOOL fFile, _Out_writes_z_(cch) PWSTR sz, _In_ DWORD cch)
{
    PWSTR pszProgramData = NULL;
    HRESULT hr = S_OK;

    sz[0] = L'\0';
    hr = SHGetKnownFolderPath(&FOLDERID_ProgramData, 0, NULL, &pszProgramData);
    if (FAILED(hr))
    {
        hr = NK_TRACE_HR(hr, L"SHGetKnownFolderPath(ProgramData)");
        goto Cleanup;
    }
    hr = StringCchPrintfW(sz, cch, fFile ? L"%s\\NeversKey\\Logs\\" NK_RECORD_FILE_NAME : L"%s\\NeversKey\\Logs", pszProgramData);
    if (FAILED(hr))
    {
        sz[0] = L'\0';
        hr = NK_TRACE_HR(hr, L"StringCchPrintfW(%s\\NeversKey\\Logs)", pszProgramData);
        goto Cleanup;
    }

Cleanup:
    CoTaskMemFree(pszProgramData);
    return hr;
}

// A folder the elevated session writes to: a plain folder (no junction a user
// put there) owned by the administrators or SYSTEM, so that no user can swap it
// once checked.
_Must_inspect_result_
static HRESULT CheckFolder(_In_z_ PCWSTR szDir)
{
    BY_HANDLE_FILE_INFORMATION info;
    HANDLE hDir = INVALID_HANDLE_VALUE;
    PSID pOwner = NULL;
    PSECURITY_DESCRIPTOR pSd = NULL;
    DWORD dwError = ERROR_SUCCESS;
    HRESULT hr = S_OK;

    hDir = CreateFileW(szDir, READ_CONTROL | FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    if (hDir == INVALID_HANDLE_VALUE)
    {
        hr = NK_TRACE_HR(NkHrLast(), L"CreateFileW(%s)", szDir);
        goto Cleanup;
    }
    if (!GetFileInformationByHandle(hDir, &info))
    {
        hr = NK_TRACE_HR(NkHrLast(), L"GetFileInformationByHandle(%s)", szDir);
        goto Cleanup;
    }
    if ((info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0 || (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0)
    {
        hr = NK_TRACE_WIN32(ERROR_CANT_ACCESS_FILE, L"folder %s (attributes 0x%lX): not a plain folder", szDir,
            info.dwFileAttributes);
        goto Cleanup;
    }
    dwError = GetSecurityInfo(hDir, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION, &pOwner, NULL, NULL, NULL, &pSd);
    if (dwError != ERROR_SUCCESS)
    {
        hr = NK_TRACE_WIN32(dwError, L"GetSecurityInfo(%s)", szDir);
        goto Cleanup;
    }
    if (pOwner == NULL || (!IsWellKnownSid(pOwner, WinBuiltinAdministratorsSid) && !IsWellKnownSid(pOwner, WinLocalSystemSid)))
    {
        hr = NK_TRACE_WIN32(ERROR_INVALID_OWNER, L"folder %s: not owned by the administrators", szDir);
        goto Cleanup;
    }

Cleanup:
    if (pSd != NULL)
    {
        (VOID)LocalFree(pSd);
    }
    if (hDir != INVALID_HANDLE_VALUE)
    {
        (VOID)CloseHandle(hDir);
    }
    return hr;
}

// %ProgramData%\NeversKey, then Logs: SYSTEM and the administrators write
// there, users only read the recorded trace
_Must_inspect_result_
static HRESULT CreateRecordFolder(VOID)
{
    WCHAR szDir[MAX_PATH];
    SECURITY_ATTRIBUTES sa = { sizeof(sa), NULL, FALSE };
    PSECURITY_DESCRIPTOR pSd = NULL;
    PWSTR pszSlash = NULL;
    HRESULT hr = S_OK;

    hr = RecordPath(FALSE, szDir, ARRAYSIZE(szDir));
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    pszSlash = wcsrchr(szDir, L'\\');
    if (pszSlash == NULL)
    {
        hr = NK_TRACE_HR(E_UNEXPECTED, L"folder %s", szDir);
        goto Cleanup;
    }
    *pszSlash = L'\0';
    if (!CreateDirectoryW(szDir, NULL) && GetLastError() != ERROR_ALREADY_EXISTS)
    {
        hr = NK_TRACE_HR(NkHrLast(), L"CreateDirectoryW(%s)", szDir);
        goto Cleanup;
    }
    hr = CheckFolder(szDir);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    *pszSlash = L'\\';
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FRFX;;;BU)", SDDL_REVISION_1, &pSd,
        NULL))
    {
        hr = NK_TRACE_HR(NkHrLast(), L"ConvertStringSecurityDescriptorToSecurityDescriptorW");
        goto Cleanup;
    }
    sa.lpSecurityDescriptor = pSd;
    if (!CreateDirectoryW(szDir, &sa) && GetLastError() != ERROR_ALREADY_EXISTS)
    {
        hr = NK_TRACE_HR(NkHrLast(), L"CreateDirectoryW(%s)", szDir);
        goto Cleanup;
    }
    hr = CheckFolder(szDir);

Cleanup:
    if (pSd != NULL)
    {
        (VOID)LocalFree(pSd);
    }
    return hr;
}

// S_FALSE: no such session
_Must_inspect_result_
static HRESULT ControlSession(_In_ ULONG ulControl, _Out_writes_opt_z_(cchFile) PWSTR szFile, _In_ DWORD cchFile)
{
    PEVENT_TRACE_PROPERTIES pProperties = NULL;
    ULONG ulError = ERROR_SUCCESS;
    HRESULT hr = S_OK;

    if (szFile != NULL && cchFile > 0)
    {
        szFile[0] = L'\0';
    }
    hr = NewProperties(NULL, &pProperties);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    ulError = ControlTraceW(0, NK_RECORD_SESSION, pProperties, ulControl);
    if (ulError == ERROR_WMI_INSTANCE_NOT_FOUND)
    {
        hr = S_FALSE;
        goto Cleanup;
    }
    if (ulError != ERROR_SUCCESS)
    {
        hr = NK_TRACE_WIN32(ulError, L"ControlTraceW(%s, %lu)", NK_RECORD_SESSION, ulControl);
        goto Cleanup;
    }
    if (szFile != NULL && cchFile > 0)
    {
        hr = StringCchCopyW(szFile, cchFile, (PCWSTR)((PBYTE)pProperties + pProperties->LogFileNameOffset));
        if (FAILED(hr))
        {
            szFile[0] = L'\0';
            hr = NK_TRACE_HR(hr, L"StringCchCopyW(file of the session %s)", NK_RECORD_SESSION);
            goto Cleanup;
        }
    }

Cleanup:
    NkFree(pProperties);
    return hr;
}

_Must_inspect_result_
static HRESULT SetAutologgerString(_In_z_ PCWSTR szKey, _In_z_ PCWSTR szValue, _In_z_ PCWSTR szData)
{
    HRESULT hr = S_OK;
    const DWORD cbData = (DWORD)((wcslen(szData) + 1) * sizeof(WCHAR));
    LSTATUS status = RegSetKeyValueW(HKEY_LOCAL_MACHINE, szKey, szValue, REG_SZ, szData, cbData);

    if (status != ERROR_SUCCESS)
    {
        hr = NK_TRACE_WIN32(status, L"RegSetKeyValueW(HKLM\\%s, %s = %s)", szKey, szValue, szData);
    }
    return hr;
}

// The Autologger starts the session at each boot. FileName holds the path
// expanded: the Autologger does not expand environment variables.
_Must_inspect_result_
static HRESULT WriteAutologger(_In_z_ PCWSTR szFile)
{
    static const struct
    {
        PCWSTR szValue;
        DWORD dw;
    } s_rgDword[] = {
        { L"Start", 1 },
        { L"LogFileMode", EVENT_TRACE_FILE_MODE_CIRCULAR },
        { L"MaxFileSize", NK_RECORD_MAX_MB },
        { L"FileMax", NK_RECORD_FILES },
        { L"BufferSize", 64 },
        { L"FlushTimer", 1 },
        { L"ClockType", 1 },
        // the result of the start at the next boot, written there by ETW (trace shows it)
        { L"Status", 0 },
    };
    WCHAR szSession[40];
    WCHAR szProvider[40];
    WCHAR szProviderKey[ARRAYSIZE(NK_RECORD_AUTOLOGGER) + 40];
    HRESULT hr = S_OK;

    if (StringFromGUID2(&NK_RECORD_SESSION_GUID, szSession, ARRAYSIZE(szSession)) == 0 ||
        StringFromGUID2(&NK_TRACE_PROVIDER, szProvider, ARRAYSIZE(szProvider)) == 0)
    {
        hr = NK_TRACE_HR(E_UNEXPECTED, L"StringFromGUID2");
        goto Cleanup;
    }
    hr = SetAutologgerString(NK_RECORD_AUTOLOGGER, L"Guid", szSession);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    hr = SetAutologgerString(NK_RECORD_AUTOLOGGER, L"FileName", szFile);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    for (DWORD i = 0; i < ARRAYSIZE(s_rgDword); i++)
    {
        hr = NkRegWriteMachineDword(NK_RECORD_AUTOLOGGER, s_rgDword[i].szValue, s_rgDword[i].dw);
        if (FAILED(hr))
        {
            goto Cleanup;
        }
    }
    hr = StringCchPrintfW(szProviderKey, ARRAYSIZE(szProviderKey), L"%s\\%s", NK_RECORD_AUTOLOGGER, szProvider);
    if (FAILED(hr))
    {
        hr = NK_TRACE_HR(hr, L"StringCchPrintfW(%s\\%s)", NK_RECORD_AUTOLOGGER, szProvider);
        goto Cleanup;
    }
    hr = NkRegWriteMachineDword(szProviderKey, L"Enabled", 1);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    hr = NkRegWriteMachineDword(szProviderKey, L"EnableLevel", TRACE_LEVEL_VERBOSE);

Cleanup:
    return hr;
}

// the session of now, joined when the Autologger of this boot or an earlier "trace add" runs it
_Must_inspect_result_
static HRESULT StartSession(_In_z_ PCWSTR szFile)
{
    PEVENT_TRACE_PROPERTIES pProperties = NULL;
    TRACEHANDLE hSession = 0;
    ULONG ulError = ERROR_SUCCESS;
    HRESULT hr = S_OK;

    hr = NewProperties(szFile, &pProperties);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    ulError = StartTraceW(&hSession, NK_RECORD_SESSION, pProperties);
    if (ulError == ERROR_ALREADY_EXISTS)
    {
        NK_TRACE(NkTraceInfo, L"session %s already running", NK_RECORD_SESSION);
        ulError = ControlTraceW(0, NK_RECORD_SESSION, pProperties, EVENT_TRACE_CONTROL_QUERY);
        if (ulError != ERROR_SUCCESS)
        {
            hr = NK_TRACE_WIN32(ulError, L"ControlTraceW(%s, query)", NK_RECORD_SESSION);
            goto Cleanup;
        }
        hSession = pProperties->Wnode.HistoricalContext;
    }
    else if (ulError != ERROR_SUCCESS)
    {
        hr = NK_TRACE_WIN32(ulError, L"StartTraceW(%s, %s)", NK_RECORD_SESSION, szFile);
        goto Cleanup;
    }
    ulError = EnableTraceEx2(hSession, &NK_TRACE_PROVIDER, EVENT_CONTROL_CODE_ENABLE_PROVIDER, TRACE_LEVEL_VERBOSE, 0, 0, 0, NULL);
    if (ulError != ERROR_SUCCESS)
    {
        hr = NK_TRACE_WIN32(ulError, L"EnableTraceEx2(%s)", NK_RECORD_SESSION);
        goto Cleanup;
    }

Cleanup:
    NkFree(pProperties);
    return hr;
}

_Must_inspect_result_
HRESULT NkTraceAdd(VOID)
{
    WCHAR szFile[MAX_PATH];
    HRESULT hr = S_OK;

    // a refusal said plainly, before anything is created
    if (!NkIsElevated())
    {
        hr = NK_TRACE_WIN32(ERROR_ACCESS_DENIED, L"trace add: not elevated");
        goto Cleanup;
    }
    hr = CreateRecordFolder();
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    hr = RecordPath(TRUE, szFile, ARRAYSIZE(szFile));
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    hr = WriteAutologger(szFile);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    hr = StartSession(szFile);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    NK_TRACE(NkTraceInfo, L"trace added: %s", szFile);

Cleanup:
    return hr;
}

// the recorded files of the folder, the current one and those of the earlier boots
_Must_inspect_result_
static HRESULT DeleteRecordedFiles(VOID)
{
    WCHAR szDir[MAX_PATH];
    WCHAR szPattern[MAX_PATH];
    WCHAR szPath[MAX_PATH];
    WIN32_FIND_DATAW find;
    HANDLE hFind = INVALID_HANDLE_VALUE;
    HRESULT hr = S_OK;

    hr = RecordPath(FALSE, szDir, ARRAYSIZE(szDir));
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    hr = StringCchPrintfW(szPattern, ARRAYSIZE(szPattern), L"%s\\" NK_RECORD_FILE_NAME L"*", szDir);
    if (FAILED(hr))
    {
        hr = NK_TRACE_HR(hr, L"StringCchPrintfW(%s)", szDir);
        goto Cleanup;
    }
    hFind = FindFirstFileW(szPattern, &find);
    if (hFind == INVALID_HANDLE_VALUE)
    {
        hr = NkHrLast();
        if (hr == HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND) || hr == HRESULT_FROM_WIN32(ERROR_PATH_NOT_FOUND))
        {
            hr = S_OK;
        }
        else
        {
            hr = NK_TRACE_HR(hr, L"FindFirstFileW(%s)", szPattern);
        }
        goto Cleanup;
    }
    do
    {
        if ((find.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0)
        {
            continue;
        }
        hr = StringCchPrintfW(szPath, ARRAYSIZE(szPath), L"%s\\%s", szDir, find.cFileName);
        if (FAILED(hr))
        {
            hr = NK_TRACE_HR(hr, L"StringCchPrintfW(%s\\%s)", szDir, find.cFileName);
            goto Cleanup;
        }
        if (!DeleteFileW(szPath))
        {
            hr = NK_TRACE_HR(NkHrLast(), L"DeleteFileW(%s)", szPath);
            goto Cleanup;
        }
        NK_TRACE(NkTraceInfo, L"deleted %s", szPath);
    } while (FindNextFileW(hFind, &find));
    if (GetLastError() != ERROR_NO_MORE_FILES)
    {
        hr = NK_TRACE_HR(NkHrLast(), L"FindNextFileW(%s)", szPattern);
    }

Cleanup:
    if (hFind != INVALID_HANDLE_VALUE)
    {
        (VOID)FindClose(hFind);
    }
    return hr;
}

_Must_inspect_result_
HRESULT NkTraceRemove(VOID)
{
    LSTATUS status = ERROR_SUCCESS;
    HRESULT hr = S_OK;
    BOOL fFound = FALSE;

    if (!NkIsElevated())
    {
        hr = NK_TRACE_WIN32(ERROR_ACCESS_DENIED, L"trace remove: not elevated");
        goto Cleanup;
    }
    hr = ControlSession(EVENT_TRACE_CONTROL_STOP, NULL, 0);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    fFound = (hr == S_OK);
    status = RegDeleteTreeW(HKEY_LOCAL_MACHINE, NK_RECORD_AUTOLOGGER);
    if (status == ERROR_SUCCESS)
    {
        status = RegDeleteKeyW(HKEY_LOCAL_MACHINE, NK_RECORD_AUTOLOGGER);
        fFound = TRUE;
    }
    if (status != ERROR_SUCCESS && status != ERROR_FILE_NOT_FOUND)
    {
        hr = NK_TRACE_WIN32(status, L"RegDeleteTreeW(HKLM\\%s)", NK_RECORD_AUTOLOGGER);
        goto Cleanup;
    }
    // the session stopped: its file is closed
    hr = DeleteRecordedFiles();
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    hr = fFound ? S_OK : S_FALSE;

Cleanup:
    return hr;
}

_Must_inspect_result_
HRESULT NkTraceQuery(_Out_ NK_TRACE_STATE* pState)
{
    DWORD dwStatus = 0;
    DWORD cbStatus = sizeof(dwStatus);
    LSTATUS status = ERROR_SUCCESS;
    HRESULT hr = S_OK;

    ZeroMemory(pState, sizeof(*pState));
    status = RegGetValueW(HKEY_LOCAL_MACHINE, NK_RECORD_AUTOLOGGER, L"Guid", RRF_RT_REG_SZ, NULL, NULL, NULL);
    if (status != ERROR_SUCCESS && status != ERROR_FILE_NOT_FOUND)
    {
        hr = NK_TRACE_WIN32(status, L"RegGetValueW(HKLM\\%s, Guid)", NK_RECORD_AUTOLOGGER);
        goto Cleanup;
    }
    pState->fAdded = (status == ERROR_SUCCESS);
    if (pState->fAdded)
    {
        status = RegGetValueW(HKEY_LOCAL_MACHINE, NK_RECORD_AUTOLOGGER, L"Status", RRF_RT_REG_DWORD, NULL, &dwStatus, &cbStatus);
        if (status == ERROR_SUCCESS)
        {
            pState->dwBootStatus = dwStatus;
        }
        else if (status != ERROR_FILE_NOT_FOUND)
        {
            hr = NK_TRACE_WIN32(status, L"RegGetValueW(HKLM\\%s, Status)", NK_RECORD_AUTOLOGGER);
            goto Cleanup;
        }
    }
    hr = ControlSession(EVENT_TRACE_CONTROL_QUERY, pState->szFile, ARRAYSIZE(pState->szFile));
    if (hr == HRESULT_FROM_WIN32(ERROR_ACCESS_DENIED))
    {
        // a standard user may not query a session: the Autologger says enough
        hr = S_OK;
        pState->fRunningUnknown = TRUE;
        goto Cleanup;
    }
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    pState->fRunning = (hr == S_OK);
    hr = S_OK;

Cleanup:
    return hr;
}

// --- reading --------------------------------------------------------------------

typedef struct _NK_DUMP {
    PFN_NK_TRACE_EVENT pfnEvent;
    PVOID pvContext;
    DWORD cEvents;
} NK_DUMP;

static VOID WINAPI OnDumpEvent(_In_ PEVENT_RECORD pEvent)
{
    NK_DUMP* pDump = (NK_DUMP*)pEvent->UserContext;
    WCHAR szText[NK_RECORD_TEXT_MAX + 1];
    FILETIME ft;
    size_t cchCopy = 0;
    size_t cch = 0;

    // string events of the provider only: other providers may share a file given by the user
    if (pDump == NULL || !IsEqualGUID(&pEvent->EventHeader.ProviderId, &NK_TRACE_PROVIDER) ||
        (pEvent->EventHeader.Flags & EVENT_HEADER_FLAG_STRING_ONLY) == 0 || pEvent->UserData == NULL ||
        pEvent->UserDataLength < sizeof(WCHAR))
    {
        goto Cleanup;
    }
    cchCopy = min(pEvent->UserDataLength / sizeof(WCHAR), NK_RECORD_TEXT_MAX);
    CopyMemory(szText, pEvent->UserData, cchCopy * sizeof(WCHAR));
    szText[cchCopy] = L'\0';
    // the text ends at its zero, within what was copied
    cch = wcsnlen(szText, cchCopy);
    while (cch > 0 && (szText[cch - 1] == L'\r' || szText[cch - 1] == L'\n' || szText[cch - 1] == L' '))
    {
        szText[--cch] = L'\0';
    }
    // one event, one line
    for (size_t i = 0; i < cch; i++)
    {
        if (szText[i] == L'\r' || szText[i] == L'\n' || szText[i] == L'\t')
        {
            szText[i] = L' ';
        }
    }
    ft.dwLowDateTime = pEvent->EventHeader.TimeStamp.LowPart;
    ft.dwHighDateTime = (DWORD)pEvent->EventHeader.TimeStamp.HighPart;
    pDump->cEvents++;
    pDump->pfnEvent(pDump->pvContext, &ft, pEvent->EventHeader.ProcessId, pEvent->EventHeader.ThreadId,
        pEvent->EventHeader.EventDescriptor.Level, szText);

Cleanup:
    return;
}

_Must_inspect_result_
static HRESULT DumpFile(_In_z_ PCWSTR szFile, _Inout_ NK_DUMP* pDump)
{
    EVENT_TRACE_LOGFILEW logFile = { 0 };
    TRACEHANDLE hTrace = INVALID_PROCESSTRACE_HANDLE;
    ULONG ulError = ERROR_SUCCESS;
    HRESULT hr = S_OK;

    // OpenTraceW does not write the name
    logFile.LogFileName = (PWSTR)szFile;
    logFile.ProcessTraceMode = PROCESS_TRACE_MODE_EVENT_RECORD;
    logFile.EventRecordCallback = OnDumpEvent;
    logFile.Context = pDump;
    hTrace = OpenTraceW(&logFile);
    if (hTrace == INVALID_PROCESSTRACE_HANDLE)
    {
        hr = NK_TRACE_HR(NkHrLast(), L"OpenTraceW(%s)", szFile);
        goto Cleanup;
    }
    ulError = ProcessTrace(&hTrace, 1, NULL, NULL);
    if (ulError != ERROR_SUCCESS && ulError != ERROR_CANCELLED)
    {
        hr = NK_TRACE_WIN32(ulError, L"ProcessTrace(%s)", szFile);
        goto Cleanup;
    }

Cleanup:
    if (hTrace != INVALID_PROCESSTRACE_HANDLE)
    {
        (VOID)CloseTrace(hTrace);
    }
    return hr;
}

// The running session keeps its file open: flushed, then read from a copy in
// %TEMP%. *pfCopy: szCopy is to delete.
_Must_inspect_result_
static HRESULT CopyRunningFile(_In_z_ PCWSTR szFile, _Out_writes_z_(cch) PWSTR szCopy, _In_ DWORD cch, _Out_ BOOL* pfCopy)
{
    WCHAR szTempDir[MAX_PATH];
    DWORD cchTemp = 0;
    HRESULT hr = S_OK;
    HRESULT hrFlush = S_OK;

    *pfCopy = FALSE;
    szCopy[0] = L'\0';
    hrFlush = ControlSession(EVENT_TRACE_CONTROL_FLUSH, NULL, 0);
    if (FAILED(hrFlush))
    {
        // not elevated: the last second of events may be missing, the rest is there
        NK_TRACE(NkTraceWarning, L"flush of %s failed: 0x%08X", NK_RECORD_SESSION, (DWORD)hrFlush);
    }
    cchTemp = GetTempPathW(ARRAYSIZE(szTempDir), szTempDir);
    if (cchTemp == 0 || cchTemp >= ARRAYSIZE(szTempDir))
    {
        hr = NK_TRACE_HR(NkHrLast(), L"GetTempPathW");
        goto Cleanup;
    }
    if (cch < MAX_PATH || GetTempFileNameW(szTempDir, L"nkt", 0, szCopy) == 0)
    {
        hr = NK_TRACE_HR(NkHrLast(), L"GetTempFileNameW(%s)", szTempDir);
        szCopy[0] = L'\0';
        goto Cleanup;
    }
    // GetTempFileNameW created it
    *pfCopy = TRUE;
    if (!CopyFileW(szFile, szCopy, FALSE))
    {
        hr = NK_TRACE_HR(NkHrLast(), L"CopyFileW(%s, %s)", szFile, szCopy);
        goto Cleanup;
    }

Cleanup:
    return hr;
}

// the recorded files, oldest first: those of the earlier boots, then the current one
#define NK_RECORD_LIST_MAX (NK_RECORD_FILES + 4)

typedef struct _NK_RECORD_FILE {
    FILETIME ftWrite;
    WCHAR szPath[MAX_PATH];
} NK_RECORD_FILE;

static int __cdecl CompareRecordFiles(_In_ const void* p1, _In_ const void* p2)
{
    return CompareFileTime(&((const NK_RECORD_FILE*)p1)->ftWrite, &((const NK_RECORD_FILE*)p2)->ftWrite);
}

_Must_inspect_result_
static HRESULT ListRecordedFiles(_Out_writes_to_(NK_RECORD_LIST_MAX, *pcFiles) NK_RECORD_FILE* rgFiles, _Out_ DWORD* pcFiles)
{
    WCHAR szDir[MAX_PATH];
    WCHAR szPattern[MAX_PATH];
    WIN32_FIND_DATAW find;
    HANDLE hFind = INVALID_HANDLE_VALUE;
    DWORD cFiles = 0;
    HRESULT hr = S_OK;

    *pcFiles = 0;
    hr = RecordPath(FALSE, szDir, ARRAYSIZE(szDir));
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    hr = StringCchPrintfW(szPattern, ARRAYSIZE(szPattern), L"%s\\" NK_RECORD_FILE_NAME L"*", szDir);
    if (FAILED(hr))
    {
        hr = NK_TRACE_HR(hr, L"StringCchPrintfW(%s)", szDir);
        goto Cleanup;
    }
    hFind = FindFirstFileW(szPattern, &find);
    if (hFind == INVALID_HANDLE_VALUE)
    {
        hr = NkHrLast();
        if (hr == HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND) || hr == HRESULT_FROM_WIN32(ERROR_PATH_NOT_FOUND))
        {
            hr = S_OK;
        }
        else
        {
            hr = NK_TRACE_HR(hr, L"FindFirstFileW(%s)", szPattern);
        }
        goto Cleanup;
    }
    do
    {
        if ((find.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0)
        {
            continue;
        }
        if (cFiles == NK_RECORD_LIST_MAX)
        {
            NK_TRACE(NkTraceWarning, L"more than %u recorded files in %s: %s not read", NK_RECORD_LIST_MAX, szDir, find.cFileName);
            continue;
        }
        rgFiles[cFiles].ftWrite = find.ftLastWriteTime;
        hr = StringCchPrintfW(rgFiles[cFiles].szPath, ARRAYSIZE(rgFiles[cFiles].szPath), L"%s\\%s", szDir, find.cFileName);
        if (FAILED(hr))
        {
            hr = NK_TRACE_HR(hr, L"StringCchPrintfW(%s\\%s)", szDir, find.cFileName);
            goto Cleanup;
        }
        cFiles++;
    } while (FindNextFileW(hFind, &find));
    if (GetLastError() != ERROR_NO_MORE_FILES)
    {
        hr = NK_TRACE_HR(NkHrLast(), L"FindNextFileW(%s)", szPattern);
        goto Cleanup;
    }
    qsort(rgFiles, cFiles, sizeof(rgFiles[0]), CompareRecordFiles);
    *pcFiles = cFiles;

Cleanup:
    if (hFind != INVALID_HANDLE_VALUE)
    {
        (VOID)FindClose(hFind);
    }
    return hr;
}

// one recorded file read; the file the running session writes is read from a copy
_Must_inspect_result_
static HRESULT DumpRecordedFile(_In_z_ PCWSTR szFile, _In_z_ PCWSTR szRunning, _Inout_ NK_DUMP* pDump)
{
    WCHAR szCopy[MAX_PATH];
    PCWSTR szRead = szFile;
    BOOL fCopy = FALSE;
    HRESULT hr = S_OK;

    szCopy[0] = L'\0';
    if (szRunning[0] != L'\0' && CompareStringOrdinal(szRunning, -1, szFile, -1, TRUE) == CSTR_EQUAL)
    {
        hr = CopyRunningFile(szFile, szCopy, ARRAYSIZE(szCopy), &fCopy);
        if (FAILED(hr))
        {
            goto Cleanup;
        }
        szRead = szCopy;
    }
    hr = DumpFile(szRead, pDump);

Cleanup:
    if (fCopy && !DeleteFileW(szCopy))
    {
        NK_TRACE_HR(NkHrLast(), L"DeleteFileW(%s)", szCopy);
    }
    return hr;
}

_Must_inspect_result_
HRESULT NkTraceDump(_In_opt_z_ PCWSTR szFile, _In_ PFN_NK_TRACE_EVENT pfnEvent, _In_opt_ PVOID pvContext)
{
    NK_RECORD_FILE rgFiles[NK_RECORD_LIST_MAX];
    WCHAR szRunning[MAX_PATH];
    NK_DUMP dump = { pfnEvent, pvContext, 0 };
    DWORD cFiles = 0;
    HRESULT hr = S_OK;

    if (szFile != NULL)
    {
        hr = DumpFile(szFile, &dump);
        goto Cleanup;
    }
    hr = ListRecordedFiles(rgFiles, &cFiles);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    if (cFiles == 0)
    {
        hr = HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND);
        NK_TRACE(NkTraceInfo, L"no recorded trace");
        goto Cleanup;
    }
    // not elevated: the query is refused, the files are read as they are on disk
    if (ControlSession(EVENT_TRACE_CONTROL_QUERY, szRunning, ARRAYSIZE(szRunning)) != S_OK)
    {
        szRunning[0] = L'\0';
    }
    for (DWORD i = 0; i < cFiles; i++)
    {
        hr = DumpRecordedFile(rgFiles[i].szPath, szRunning, &dump);
        if (FAILED(hr))
        {
            goto Cleanup;
        }
    }

Cleanup:
    NK_TRACE(NkTraceVerbose, L"%lu events read", dump.cEvents);
    return hr;
}
