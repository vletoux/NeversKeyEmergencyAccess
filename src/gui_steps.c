// The log of a page (IDC_LOG) and its steps. Every line written to the log also
// goes to the trace file; a page with a log shows its lines as a check list,
// filled step by step, and the link "Advanced: show the log" swaps the list for
// the log.

#include "gui_internal.h"
#include <strsafe.h>

#define NK_STEPS_PROP   L"NkSteps"
#define NK_STEPS_MAX    48

typedef struct _NK_STEPS {
    HWND hList;
    HWND hLog;
    HWND hLink;
    BOOL fLog;                  // the log shown instead of the list
    BOOL fShown;                // the page shows them (the backup hides them for a page to print)
    BOOL fPending;              // the last row waits for what runs elevated
    NK_LIST List;
    NK_LIST_ROW rgRows[NK_STEPS_MAX];
} NK_STEPS;

// --- the steps ----------------------------------------------------------------------

static NK_STEPS* StepsOf(_In_opt_ HWND hWnd)
{
    NK_STEPS* pSteps = NULL;

    if (hWnd != NULL)
    {
        pSteps = (NK_STEPS*)GetPropW(hWnd, NK_STEPS_PROP);
    }
    return pSteps;
}

static VOID StepsRefresh(_In_ NK_STEPS* pSteps)
{
    NkListShow(pSteps->hList, &pSteps->List);
    NkListScrollToEnd(pSteps->hList);
    (VOID)UpdateWindow(pSteps->hList);
}

static VOID StepsPlace(_In_ const NK_STEPS* pSteps)
{
    BOOL fList = pSteps->fShown && !pSteps->fLog;
    BOOL fLog = pSteps->fShown && pSteps->fLog;

    (VOID)ShowWindow(pSteps->hList, fList ? SW_SHOW : SW_HIDE);
    (VOID)ShowWindow(pSteps->hLog, fLog ? SW_SHOW : SW_HIDE);
    (VOID)EnableWindow(pSteps->hLog, fLog);
    if (pSteps->hLink != NULL)
    {
        (VOID)ShowWindow(pSteps->hLink, pSteps->fShown ? SW_SHOW : SW_HIDE);
        (VOID)EnableWindow(pSteps->hLink, pSteps->fShown);
        (VOID)SetWindowTextW(pSteps->hLink, pSteps->fLog ? L"<a>Advanced: hide the log</a>" : L"<a>Advanced: show the log</a>");
    }
}

// the list over the place of the log, which hides behind "Advanced"; a page
// without that link (IDC_LOG_LINK) shows the list only. A page with its own check
// area (IDC_CHECKAREA) keeps its log as it is.
VOID NkGuiStepsAttach(_In_ HWND hDlg)
{
    RECT rc;
    HWND hLog = GetDlgItem(hDlg, IDC_LOG);
    NK_STEPS* pSteps = NULL;

    if (hLog == NULL || GetDlgItem(hDlg, IDC_CHECKAREA) != NULL)
    {
        goto Cleanup;
    }
    pSteps = (NK_STEPS*)NkAlloc(sizeof(NK_STEPS));
    if (pSteps == NULL)
    {
        (VOID)NK_TRACE_HR(E_OUTOFMEMORY, L"NkAlloc(steps)");
        goto Cleanup;
    }
    NkGuiChildRect(hLog, hDlg, &rc);
    pSteps->hList = NkListCreate(hDlg, IDC_STEPS_LIST, &rc);
    if (pSteps->hList == NULL)
    {
        goto Cleanup;
    }
    // read after the log in the tab order, as on the page
    (VOID)SetWindowPos(pSteps->hList, hLog, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
    pSteps->hLog = hLog;
    pSteps->hLink = GetDlgItem(hDlg, IDC_LOG_LINK);
    // the page itself is not shown yet: the style of the log says what it will show
    pSteps->fShown = (GetWindowLongPtrW(hLog, GWL_STYLE) & WS_VISIBLE) != 0;
    pSteps->List.pRows = pSteps->rgRows;
    if (!SetPropW(hDlg, NK_STEPS_PROP, pSteps))
    {
        (VOID)NK_TRACE_HR(NkHrLast(), L"SetPropW(page, %s)", NK_STEPS_PROP);
        goto Cleanup;
    }
    if (!SetPropW(hLog, NK_STEPS_PROP, pSteps))
    {
        (VOID)NK_TRACE_HR(NkHrLast(), L"SetPropW(log, %s)", NK_STEPS_PROP);
        (VOID)RemovePropW(hDlg, NK_STEPS_PROP);
        goto Cleanup;
    }
    NkListShow(pSteps->hList, &pSteps->List);
    StepsPlace(pSteps);
    // owned by the page from now on, freed by NkGuiStepsDetach
    pSteps = NULL;

Cleanup:
    if (pSteps != NULL)
    {
        if (pSteps->hList != NULL)
        {
            (VOID)DestroyWindow(pSteps->hList);
        }
        NkFree(pSteps);
    }
}

VOID NkGuiStepsDetach(_In_ HWND hDlg)
{
    NK_STEPS* pSteps = (NK_STEPS*)RemovePropW(hDlg, NK_STEPS_PROP);

    if (pSteps != NULL)
    {
        (VOID)RemovePropW(pSteps->hLog, NK_STEPS_PROP);
        NkFree(pSteps);
    }
}

BOOL NkGuiStepsShow(_In_ HWND hDlg, _In_ BOOL fShow)
{
    NK_STEPS* pSteps = StepsOf(hDlg);

    if (pSteps != NULL)
    {
        pSteps->fShown = fShow;
        StepsPlace(pSteps);
    }
    return pSteps != NULL;
}

BOOL NkGuiStepsToggle(_In_ HWND hDlg)
{
    NK_STEPS* pSteps = StepsOf(hDlg);

    if (pSteps != NULL)
    {
        pSteps->fLog = !pSteps->fLog;
        StepsPlace(pSteps);
    }
    return pSteps != NULL;
}

static VOID StepsDropPending(_Inout_ NK_STEPS* pSteps)
{
    if (pSteps->fPending && pSteps->List.cRows > 0)
    {
        pSteps->List.cRows--;
    }
    pSteps->fPending = FALSE;
}

VOID NkStepsEndPending(_In_ HWND hLog)
{
    NK_STEPS* pSteps = StepsOf(hLog);

    if (pSteps != NULL && pSteps->fPending)
    {
        StepsDropPending(pSteps);
        StepsRefresh(pSteps);
    }
}

_Success_(return != FALSE)
static BOOL StartsWith(_In_z_ PCWSTR sz, _In_z_ PCWSTR szPrefix, _Outptr_result_z_ PCWSTR* ppszRest)
{
    size_t cchPrefix = wcslen(szPrefix);
    PCWSTR pszRest = NULL;
    BOOL fStarts = FALSE;

    *ppszRest = NULL;
    if (wcsncmp(sz, szPrefix, cchPrefix) != 0)
    {
        goto Cleanup;
    }
    pszRest = sz + cchPrefix;
    while (*pszRest == L' ')
    {
        pszRest++;
    }
    *ppszRest = pszRest;
    fStarts = TRUE;

Cleanup:
    return fStarts;
}

// A line of what ran elevated, as its log has it: "ok <step>", "warning <step>",
// "FAILED <step>", or an error. FALSE for its other lines, which stay in the log.
_Success_(return != FALSE)
static BOOL ElevatedStep(_In_z_ PCWSTR szLine, _Out_ NK_MARK* pMark, _Outptr_result_z_ PCWSTR* ppszText)
{
    BOOL fStep = TRUE;

    *pMark = NkMarkNone;
    if (StartsWith(szLine, L"ok ", ppszText))
    {
        *pMark = NkMarkOk;
    }
    else if (StartsWith(szLine, L"warning ", ppszText))
    {
        *pMark = NkMarkWarning;
    }
    else if (StartsWith(szLine, L"FAILED ", ppszText))
    {
        *pMark = NkMarkFailed;
    }
    else if (_wcsnicmp(szLine, L"error", 5) == 0)
    {
        *pMark = NkMarkFailed;
        *ppszText = szLine;
    }
    else
    {
        *ppszText = NULL;
        fStep = FALSE;
    }
    return fStep;
}

// what became of a named item (a share read or written, a step of a check)
static NK_MARK ItemMark(_In_z_ PCWSTR szWhat)
{
    NK_MARK mark = NkMarkWarning;

    if (wcsstr(szWhat, L"refused") != NULL || wcsstr(szWhat, L"NOT recoverable") != NULL)
    {
        mark = NkMarkFailed;
    }
    else if (wcsstr(szWhat, L"security") != NULL)
    {
        mark = NkMarkSecurity;
    }
    else if (wcsstr(szWhat, L"recoverable") != NULL || wcsstr(szWhat, L"read") != NULL || wcschr(szWhat, L'\\') != NULL)
    {
        mark = NkMarkOk;
    }
    return mark;
}

// the step marks the first word of a log line can be: OK, Warning, Failed, Pending
_Success_(return != FALSE)
static BOOL StepMark(_In_z_ PCWSTR szFirst, _Out_ NK_MARK* pMark)
{
    static const struct {
        PCWSTR szWord;
        NK_MARK mark;
    } s_rgSteps[] = {
        { L"OK", NkMarkOk },
        { L"Warning", NkMarkWarning },
        { L"Failed", NkMarkFailed },
        { L"Pending", NkMarkMuted },
    };
    BOOL fStep = FALSE;

    *pMark = NkMarkNone;
    for (DWORD i = 0; i < ARRAYSIZE(s_rgSteps); i++)
    {
        if (wcscmp(szFirst, s_rgSteps[i].szWord) == 0)
        {
            *pMark = s_rgSteps[i].mark;
            fStep = TRUE;
            break;
        }
    }
    return fStep;
}

static VOID StepsAddRow(_Inout_ NK_STEPS* pSteps, _In_ DWORD dwFlags, _In_ NK_MARK mark, _In_z_ PCWSTR szText, _In_z_ PCWSTR szDetail,
    _In_ BOOL fPending)
{
    StepsDropPending(pSteps);
    if (pSteps->List.cRows >= NK_STEPS_MAX)
    {
        // the oldest row goes
        MoveMemory(&pSteps->rgRows[0], &pSteps->rgRows[1], (NK_STEPS_MAX - 1) * sizeof(NK_LIST_ROW));
        pSteps->List.cRows--;
    }
    (VOID)NkListAddRow(&pSteps->List, NK_STEPS_MAX, dwFlags, mark, szText, szDetail);
    pSteps->fPending = fPending;
    StepsRefresh(pSteps);
}

// One line of the log as a row: a step (OK, Warning, Failed, and those of what
// ran elevated: ok, warning, FAILED), or a named item (a share, a machine) and
// what became of it. The other lines stay in the log only.
static VOID StepsAdd(_Inout_ NK_STEPS* pSteps, _In_z_ PCWSTR szFirst, _In_opt_z_ PCWSTR szSecond, _In_opt_z_ PCWSTR szThird)
{
    WCHAR szText[ARRAYSIZE(pSteps->rgRows[0].szText)];
    WCHAR szDetail[ARRAYSIZE(pSteps->rgRows[0].szDetail)];
    PCWSTR szWhat = (szSecond != NULL) ? szSecond : L"";
    PCWSTR szWhy = (szThird != NULL) ? szThird : L"";
    PCWSTR szSeparator = (szWhy[0] != L'\0') ? L": " : L"";
    PCWSTR szRest = NULL;
    PCWSTR szSlash = NULL;
    NK_MARK mark = NkMarkOk;

    // shown to the user: a long text is cut
    szDetail[0] = L'\0';
    if (StepMark(szFirst, &mark))
    {
        (VOID)StringCchPrintfW(szText, ARRAYSIZE(szText), L"%s%s%s", szWhat, szSeparator, szWhy);
        StepsAddRow(pSteps, NK_ROW_WRAP, mark, szText, szDetail, wcscmp(szFirst, L"Pending") == 0);
    }
    else if (wcscmp(szFirst, L"Elevated") == 0)
    {
        if (ElevatedStep(szWhat, &mark, &szRest))
        {
            (VOID)StringCchCopyW(szText, ARRAYSIZE(szText), szRest);
            StepsAddRow(pSteps, NK_ROW_WRAP, mark, szText, szDetail, FALSE);
        }
    }
    else
    {
        // a file written: its name, the folder is on the page
        szSlash = wcsrchr(szWhat, L'\\');
        if (szSlash != NULL && szWhy[0] == L'\0')
        {
            szWhat = szSlash + 1;
        }
        (VOID)StringCchCopyW(szText, ARRAYSIZE(szText), szFirst);
        (VOID)StringCchPrintfW(szDetail, ARRAYSIZE(szDetail), L"%s%s%s", szWhat, szSeparator, szWhy);
        StepsAddRow(pSteps, 0, ItemMark((szSecond != NULL) ? szSecond : L""), szText, szDetail, FALSE);
    }
}

// --- the log ------------------------------------------------------------------------

VOID NkGuiClearLog(_In_ HWND hDlg)
{
    NK_STEPS* pSteps = StepsOf(hDlg);

    (VOID)SetDlgItemTextW(hDlg, IDC_LOG, L"");
    if (pSteps != NULL)
    {
        pSteps->List.cRows = 0;
        pSteps->fPending = FALSE;
        StepsRefresh(pSteps);
    }
}

VOID NkGuiAddLog(_In_ HWND hLog, _In_z_ PCWSTR szFirst, _In_opt_z_ PCWSTR szSecond, _In_opt_z_ PCWSTR szThird)
{
    WCHAR szLine[1024];
    PCWSTR szDash = L"";
    PCWSTR szTraceDash = L"";
    PCWSTR szColon = L"";
    int cch = GetWindowTextLengthW(hLog);
    NK_STEPS* pSteps = StepsOf(hLog);

    if (szSecond != NULL)
    {
        szDash = L"  \x2013  ";
        szTraceDash = L" - ";
    }
    else
    {
        szSecond = L"";
    }
    if (szThird != NULL && szThird[0] != L'\0')
    {
        szColon = L": ";
    }
    else
    {
        szThird = L"";
    }
    // shown to the user: a long line is cut
    (VOID)StringCchPrintfW(szLine, ARRAYSIZE(szLine), L"%s%s%s%s%s%s", (cch > 0) ? L"\r\n" : L"", szFirst, szDash, szSecond, szColon, szThird);
    // every line of the window log goes to the trace file too
    NK_TRACE(NkTraceInfo, L"%s%s%s%s%s", szFirst, szTraceDash, szSecond, szColon, szThird);
    (VOID)SendMessageW(hLog, EM_SETSEL, (WPARAM)cch, (LPARAM)cch);
    (VOID)SendMessageW(hLog, EM_REPLACESEL, FALSE, (LPARAM)szLine);
    (VOID)UpdateWindow(hLog);
    if (pSteps != NULL)
    {
        StepsAdd(pSteps, szFirst, (szDash[0] != L'\0') ? szSecond : NULL, szThird);
    }
}

BOOL NkGuiLogHasFailure(_In_ HWND hDlg)
{
    BOOL fFailed = FALSE;
    int cch = GetWindowTextLengthW(GetDlgItem(hDlg, IDC_LOG)) + 1;
    PWSTR pszLog = (PWSTR)NkAlloc((SIZE_T)cch * sizeof(WCHAR));

    if (pszLog == NULL)
    {
        (VOID)NK_TRACE_HR(E_OUTOFMEMORY, L"NkAlloc(%d characters of the log)", cch);
        goto Cleanup;
    }
    pszLog[0] = L'\0';
    (VOID)GetDlgItemTextW(hDlg, IDC_LOG, pszLog, cch);
    fFailed = wcsncmp(pszLog, L"Failed", 6) == 0 || wcsstr(pszLog, L"\nFailed") != NULL;

Cleanup:
    NkFree(pszLog);
    return fFailed;
}

VOID WINAPI NkGuiLogStep(_In_ PVOID pvContext, _In_ NK_STEP_STATUS status, _In_z_ PCWSTR szText)
{
    static const PCWSTR s_rgszStatus[] = { L"OK", L"Warning", L"Failed" };
    PCWSTR szStatus = L"Failed";

    if ((DWORD)status < ARRAYSIZE(s_rgszStatus))
    {
        szStatus = s_rgszStatus[status];
    }
    NkGuiAddLog((HWND)pvContext, szStatus, szText, NULL);
}
