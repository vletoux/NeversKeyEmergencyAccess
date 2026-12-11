// The Aero wizard: one per action, opened over the main window, and its pages.
// Next runs the action of the page; a page opened from another one goes on a
// history that Back walks back; a modal page (camera, custodian passphrase) is
// added while an action waits for it, and removed afterwards.

#include "gui_internal.h"
#include <strsafe.h>

#define NK_MAX_HISTORY      16
#define NK_PAGE_PROP        L"NkPageId"
// PropSheet_IndexToHwnd up to this index: more than any wizard ever holds
#define NK_MAX_PAGES        32

typedef struct _NK_MODAL {
    struct _NK_MODAL* pOuter;
    int id;
    BOOL fEnded;
    INT_PTR result;
} NK_MODAL;

// the page as created: WM_INITDIALOG receives a copy of it, extra fields included
typedef struct _NK_PROPSHEETPAGE {
    PROPSHEETPAGEW Page;
    int id;
} NK_PROPSHEETPAGE;

HINSTANCE g_hInstance = NULL;
HWND g_hSheet = NULL;           // the wizard shown, else the main window
HWND g_hHome = NULL;            // the main window
WCHAR g_szCaption[64];
PFN_NK_QUERY_CLOSE g_pfnQueryClose = NULL;

static const NK_PAGE_INFO* g_rgPages = NULL;
static DWORD g_cPages = 0;
static BOOL g_fWizard = FALSE;          // a wizard is shown, over the main window
static int g_idWizard = 0;              // its first page: ending it ends the wizard
static INT_PTR g_wizardResult = IDCANCEL;
static int g_rgHistory[NK_MAX_HISTORY];
static DWORD g_cHistory = 0;
static BOOL g_fInNext = FALSE;          // inside PSN_WIZNEXT: the page to go to is returned
static int g_idNext = -1;
static NK_MODAL* g_pModal = NULL;       // innermost modal page

static const NK_PAGE_INFO* PageInfo(_In_ int id)
{
    const NK_PAGE_INFO* pInfo = NULL;

    for (DWORD i = 0; i < g_cPages; i++)
    {
        if (g_rgPages[i].id == id)
        {
            pInfo = &g_rgPages[i];
            break;
        }
    }
    if (pInfo == NULL)
    {
        (VOID)NK_TRACE_HR(E_INVALIDARG, L"page %d not in the table of the application", id);
    }
    return pInfo;
}

int NkGuiPageId(_In_ HWND hDlg)
{
    return (int)(INT_PTR)GetPropW(hDlg, NK_PAGE_PROP);
}

_Ret_maybenull_
static HPROPSHEETPAGE MakePage(_In_ const NK_PAGE_INFO* pInfo, _In_ LPARAM lParam, _In_opt_z_ PCWSTR szTitle)
{
    NK_PROPSHEETPAGE psp = { { sizeof(psp) } };
    HPROPSHEETPAGE hPage = NULL;

    psp.Page.dwFlags = PSP_USEHEADERTITLE;
    psp.Page.hInstance = g_hInstance;
    psp.Page.pszTemplate = MAKEINTRESOURCEW(pInfo->id);
    psp.Page.pfnDlgProc = pInfo->pfnProc;
    psp.Page.lParam = lParam;
    psp.Page.pszHeaderTitle = (szTitle != NULL) ? szTitle : pInfo->szTitle;
    psp.id = pInfo->id;
    hPage = CreatePropertySheetPageW(&psp.Page);
    if (hPage == NULL)
    {
        (VOID)NK_TRACE_HR(NkHrLast(), L"CreatePropertySheetPageW(%d)", pInfo->id);
    }
    return hPage;
}

_Ret_maybenull_
HPROPSHEETPAGE NkGuiAddPage(_In_ int id, _In_ LPARAM lParam, _In_opt_z_ PCWSTR szTitle)
{
    HPROPSHEETPAGE hPage = NULL;
    const NK_PAGE_INFO* pInfo = PageInfo(id);

    if (pInfo == NULL)
    {
        goto Cleanup;
    }
    hPage = MakePage(pInfo, lParam, szTitle);
    if (hPage == NULL)
    {
        goto Cleanup;
    }
    if (!PropSheet_AddPage(g_hSheet, hPage))
    {
        (VOID)NK_TRACE_HR(E_FAIL, L"PropSheet_AddPage(%d)", id);
        (VOID)DestroyPropertySheetPage(hPage);
        hPage = NULL;
        goto Cleanup;
    }

Cleanup:
    return hPage;
}

VOID NkGuiRemovePage(_In_ HPROPSHEETPAGE hPage)
{
    (VOID)PropSheet_RemovePage(g_hSheet, 0, hPage);
}

static VOID UpdateButtons(_In_ HWND hDlg)
{
    DWORD dwShow = 0;
    DWORD dwEnable = PSWIZB_BACK;
    const NK_PAGE_INFO* pInfo = PageInfo(NkGuiPageId(hDlg));

    if (pInfo == NULL || PropSheet_GetCurrentPageHwnd(g_hSheet) != hDlg)
    {
        goto Cleanup;
    }
    if (g_cHistory > 0 || (g_pModal != NULL && g_pModal->id == pInfo->id))
    {
        dwShow |= PSWIZB_BACK;
    }
    if (pInfo->szNext != NULL)
    {
        dwShow |= PSWIZB_NEXT;
        (VOID)PropSheet_SetButtonText(g_hSheet, PSWIZB_NEXT, pInfo->szNext);
    }
    (VOID)PropSheet_ShowWizButtons(g_hSheet, dwShow, PSWIZB_BACK | PSWIZB_NEXT | PSWIZB_FINISH);
    if (pInfo->pfnReady == NULL || pInfo->pfnReady(hDlg))
    {
        dwEnable |= PSWIZB_NEXT;
    }
    (VOID)PropSheet_EnableWizButtons(g_hSheet, dwEnable, PSWIZB_BACK | PSWIZB_NEXT);
    (VOID)PropSheet_SetButtonText(g_hSheet, PSWIZB_CANCEL, L"Cancel");

Cleanup:
    return;
}

VOID NkGuiGoToPage(_In_ HWND hFrom, _In_ int id, _In_ BOOL fHistory)
{
    if (fHistory && g_cHistory < NK_MAX_HISTORY)
    {
        g_rgHistory[g_cHistory++] = NkGuiPageId(hFrom);
    }
    if (g_fInNext)
    {
        g_idNext = id;
    }
    else
    {
        (VOID)PropSheet_SetCurSelByID(g_hSheet, id);
    }
}

BOOL NkGuiInWizard(VOID)
{
    return g_fWizard;
}

// the wizard closes as by Cancel, once the current message is handled
static VOID CloseWizard(VOID)
{
    if (!PostMessageW(g_hSheet, PSM_PRESSBUTTON, PSBTN_CANCEL, 0))
    {
        (VOID)NK_TRACE_HR(NkHrLast(), L"PostMessageW(PSM_PRESSBUTTON)");
    }
}

// the action is done: its wizard closes, the main window shows the new state
VOID NkGuiCloseWizard(_In_ HWND hFrom)
{
    UNREFERENCED_PARAMETER(hFrom);
    if (g_fWizard)
    {
        CloseWizard();
    }
}

// the action succeeded: its wizard goes away, what was done is said in a task
// dialog over the main window, then the wizard closes. szAction: the next step at
// hand, a button of that dialog; when it is chosen the wizard is left open and
// hidden, for the caller to do it, then NkGuiShowWizard or NkGuiCloseWizard.
BOOL NkGuiReportDone(_In_ HWND hFrom, _In_z_ PCWSTR szMain, _In_opt_z_ PCWSTR szContent, _In_opt_z_ PCWSTR szAction)
{
    HWND hOwner = hFrom;
    BOOL fAction = FALSE;

    if (g_fWizard)
    {
        (VOID)ShowWindow(g_hSheet, SW_HIDE);
        hOwner = g_hSheet;
    }
    fAction = NkUiDone(hOwner, szMain, szContent, szAction);
    if (!fAction)
    {
        NkGuiCloseWizard(hFrom);
    }
    return fAction;
}

VOID NkGuiShowWizard(VOID)
{
    if (g_fWizard)
    {
        (VOID)ShowWindow(g_hSheet, SW_SHOW);
        (VOID)SetForegroundWindow(g_hSheet);
    }
}

VOID NkGuiEndPage(_In_ HWND hPage, _In_ INT_PTR result)
{
    BOOL fModal = FALSE;
    int id = NkGuiPageId(hPage);

    for (NK_MODAL* pModal = g_pModal; pModal != NULL; pModal = pModal->pOuter)
    {
        if (pModal->id == id)
        {
            pModal->fEnded = TRUE;
            pModal->result = result;
            fModal = TRUE;
        }
    }
    // the page a wizard of its own was opened for (asked from the main window)
    if (!fModal && g_fWizard && id == g_idWizard)
    {
        g_wizardResult = result;
        CloseWizard();
    }
}

// the messages of the thread until the modal page ends or the wizard closes
static VOID RunModalLoop(_In_ const NK_MODAL* pModal)
{
    MSG msg;

    while (!pModal->fEnded && PropSheet_GetCurrentPageHwnd(g_hSheet) != NULL)
    {
        BOOL fRet = GetMessageW(&msg, NULL, 0, 0);
        if (fRet == -1)
        {
            (VOID)NK_TRACE_HR(NkHrLast(), L"GetMessageW");
        }
        if (fRet == 0 || fRet == -1)
        {
            // WM_QUIT, posted again for the message loop of the main window
            PostQuitMessage(0);
            break;
        }
        if (!PropSheet_IsDialogMessage(g_hSheet, &msg))
        {
            (VOID)TranslateMessage(&msg);
            (VOID)DispatchMessageW(&msg);
        }
    }
}

INT_PTR NkGuiRunModalPage(_In_ int id, _In_ LPARAM lParam, _In_opt_z_ PCWSTR szTitle)
{
    NK_MODAL modal = { g_pModal, id, FALSE, IDCANCEL };
    INT_PTR result = IDCANCEL;
    HWND hReturn = NULL;
    HPROPSHEETPAGE hPage = NULL;

    // asked from the main window: the page in a wizard of its own
    if (!g_fWizard)
    {
        result = NkGuiWizard(id, lParam, szTitle);
        goto Cleanup;
    }
    hReturn = PropSheet_GetCurrentPageHwnd(g_hSheet);
    if (hReturn == NULL)
    {
        goto Cleanup;
    }
    hPage = NkGuiAddPage(id, lParam, szTitle);
    if (hPage == NULL)
    {
        goto Cleanup;
    }
    g_pModal = &modal;
    (VOID)PropSheet_SetCurSel(g_hSheet, hPage, 0);
    RunModalLoop(&modal);
    g_pModal = modal.pOuter;
    // NULL: the wizard is closing and destroys its pages itself
    if (PropSheet_GetCurrentPageHwnd(g_hSheet) != NULL)
    {
        (VOID)PropSheet_SetCurSelByID(g_hSheet, NkGuiPageId(hReturn));
        // destroyed now: a thread may be sending to it (camera)
        (VOID)PropSheet_RemovePage(g_hSheet, 0, hPage);
    }
    if (modal.fEnded)
    {
        result = modal.result;
    }

Cleanup:
    return result;
}

static VOID SetResult(_In_ HWND hDlg, _In_ LONG_PTR result, _Out_ INT_PTR* pResult)
{
    (VOID)SetWindowLongPtrW(hDlg, DWLP_MSGRESULT, result);
    *pResult = TRUE;
}

// the notifications of the wizard to the page; TRUE when handled here
static BOOL PageOnNotify(_In_ HWND hDlg, _In_ const NMHDR* pHeader, _Inout_ INT_PTR* pResult)
{
    BOOL fHandled = TRUE;
    BOOL fOuter = FALSE;
    int idOuter = 0;
    int idBack = -1;

    switch (pHeader->code)
    {
    case PSN_SETACTIVE:
        // the page is only current once the notification is handled; the
        // page procedure sees it too (its own refresh)
        (VOID)PostMessageW(hDlg, WM_NK_UPDATE, 0, 0);
        (VOID)SetWindowLongPtrW(hDlg, DWLP_MSGRESULT, 0);
        fHandled = FALSE;
        break;
    case PSN_QUERYCANCEL:
        // Cancel ends the action; the main window stays
        SetResult(hDlg, FALSE, pResult);
        break;
    case PSN_WIZBACK:
        if (g_pModal != NULL && g_pModal->id == NkGuiPageId(hDlg))
        {
            NkGuiEndPage(hDlg, IDCANCEL);
        }
        else if (g_cHistory > 0)
        {
            idBack = g_rgHistory[--g_cHistory];
        }
        SetResult(hDlg, idBack, pResult);
        break;
    case PSN_WIZNEXT:
        // Next runs the action of the page (IDOK), which may name the page to go to
        fOuter = g_fInNext;
        idOuter = g_idNext;
        g_fInNext = TRUE;
        g_idNext = -1;
        (VOID)SendMessageW(hDlg, WM_COMMAND, IDOK, 0);
        SetResult(hDlg, g_idNext, pResult);
        g_fInNext = fOuter;
        g_idNext = idOuter;
        break;
    default:
        fHandled = FALSE;
        break;
    }
    return fHandled;
}

BOOL NkGuiPageDialogProc(_In_ HWND hDlg, _In_ UINT message, _In_ WPARAM wParam, _In_ LPARAM lParam, _Out_ INT_PTR* pResult)
{
    BOOL fHandled = FALSE;

    *pResult = FALSE;
    if (message == WM_INITDIALOG)
    {
        if (!SetPropW(hDlg, NK_PAGE_PROP, (HANDLE)(INT_PTR)((const NK_PROPSHEETPAGE*)lParam)->id))
        {
            (VOID)NK_TRACE_HR(NkHrLast(), L"SetPropW(%s)", NK_PAGE_PROP);
        }
    }
    if (NkUiDialogProc(hDlg, message, wParam, lParam, pResult))
    {
        fHandled = TRUE;
        goto Cleanup;
    }
    *pResult = FALSE;
    switch (message)
    {
    case WM_INITDIALOG:
        // a page with a log shows its steps instead
        NkGuiStepsAttach(hDlg);
        break;
    case WM_NOTIFY:
        if (NkGuiIsLinkClick(lParam, IDC_LOG_LINK) && NkGuiStepsToggle(hDlg))
        {
            *pResult = TRUE;
            fHandled = TRUE;
        }
        else
        {
            fHandled = PageOnNotify(hDlg, (const NMHDR*)lParam, pResult);
        }
        break;
    case WM_COMMAND:
        switch (HIWORD(wParam))
        {
        case EN_CHANGE:
        case CBN_SELCHANGE:
        case CBN_EDITCHANGE:
        case BN_CLICKED:
            // once the page has handled it
            (VOID)PostMessageW(hDlg, WM_NK_UPDATE, 0, 0);
            break;
        default:
            break;
        }
        break;
    case WM_DEVICECHANGE:
        (VOID)PostMessageW(hDlg, WM_NK_UPDATE, 0, 0);
        break;
    case WM_NK_UPDATE:
        // the page may still change the buttons after this
        UpdateButtons(hDlg);
        break;
    case WM_DESTROY:
        (VOID)RemovePropW(hDlg, NK_PAGE_PROP);
        NkGuiStepsDetach(hDlg);
        break;
    default:
        break;
    }

Cleanup:
    return fHandled;
}

// only top-level windows receive them: the theme, the devices (USB keys, cards)
static LRESULT CALLBACK SheetSubclassProc(_In_ HWND hWnd, _In_ UINT message, _In_ WPARAM wParam, _In_ LPARAM lParam, _In_ UINT_PTR uId,
    _In_ DWORD_PTR dwRefData)
{
    UNREFERENCED_PARAMETER(uId);
    UNREFERENCED_PARAMETER(dwRefData);
    if (message == WM_DEVICECHANGE || message == WM_SETTINGCHANGE)
    {
        for (int i = 0; i < NK_MAX_PAGES; i++)
        {
            HWND hPage = PropSheet_IndexToHwnd(hWnd, i);
            if (hPage != NULL)
            {
                (VOID)SendMessageW(hPage, message, wParam, lParam);
            }
        }
    }
    return DefSubclassProc(hWnd, message, wParam, lParam);
}

static int CALLBACK SheetCallback(_In_ HWND hWnd, _In_ UINT message, _In_ LPARAM lParam)
{
    UNREFERENCED_PARAMETER(lParam);
    if (message == PSCB_INITIALIZED)
    {
        g_hSheet = hWnd;
        (VOID)PostMessageW(PropSheet_GetCurrentPageHwnd(hWnd), WM_NK_UPDATE, 0, 0);
        if (!SetWindowSubclass(hWnd, SheetSubclassProc, 0, 0))
        {
            NK_TRACE(NkTraceWarning, L"SetWindowSubclass(wizard) failed: devices and theme changes not seen by the pages");
        }
    }
    return 0;
}

INT_PTR NkGuiWizard(_In_ int id, _In_ LPARAM lParam, _In_opt_z_ PCWSTR szTitle)
{
    PROPSHEETHEADERW psh = { sizeof(psh) };
    HPROPSHEETPAGE hPage = NULL;
    const NK_PAGE_INFO* pInfo = NULL;
    INT_PTR result = IDCANCEL;

    if (g_fWizard)
    {
        (VOID)NK_TRACE_HR(E_UNEXPECTED, L"wizard %d asked while wizard %d is shown", id, g_idWizard);
        goto Cleanup;
    }
    pInfo = PageInfo(id);
    if (pInfo == NULL)
    {
        goto Cleanup;
    }
    hPage = MakePage(pInfo, lParam, szTitle);
    if (hPage == NULL)
    {
        goto Cleanup;
    }
    g_fWizard = TRUE;
    g_idWizard = id;
    g_wizardResult = IDCANCEL;
    g_cHistory = 0;
    psh.dwFlags = PSH_WIZARD | PSH_AEROWIZARD | PSH_USEICONID | PSH_USECALLBACK;
    psh.hwndParent = g_hHome;
    psh.hInstance = g_hInstance;
    psh.pszIcon = MAKEINTRESOURCEW(IDI_APP);
    psh.pszCaption = g_szCaption;
    psh.nPages = 1;
    psh.phpage = &hPage;
    psh.pfnCallback = SheetCallback;
    // the sheet owns the page from here, even when it fails
    if (PropertySheetW(&psh) == -1)
    {
        (VOID)NK_TRACE_HR(NkHrLast(), L"PropertySheetW(%d)", id);
    }
    result = g_wizardResult;
    g_fWizard = FALSE;
    g_idWizard = 0;
    g_cHistory = 0;
    g_hSheet = g_hHome;
    if (g_hHome != NULL)
    {
        (VOID)SetForegroundWindow(g_hHome);
    }

Cleanup:
    return result;
}

int NkGuiRun(_In_ HINSTANCE hInstance, _In_reads_(cPages) const NK_PAGE_INFO* rgPages, _In_ DWORD cPages, _In_z_ PCWSTR szCaption,
    _In_opt_ PFN_NK_QUERY_CLOSE pfnQueryClose)
{
    INITCOMMONCONTROLSEX icc = { sizeof(icc), ICC_STANDARD_CLASSES | ICC_LINK_CLASS | ICC_LISTVIEW_CLASSES };
    int iExit = 0;

    g_hInstance = hInstance;
    g_rgPages = rgPages;
    g_cPages = cPages;
    g_pfnQueryClose = pfnQueryClose;
    // the title of the windows: a long one is cut
    (VOID)StringCchCopyW(g_szCaption, ARRAYSIZE(g_szCaption), szCaption);
    // without the link and list view classes, the dialogs cannot be created
    if (!InitCommonControlsEx(&icc))
    {
        (VOID)NK_TRACE_HR(NkHrLast(), L"InitCommonControlsEx");
        iExit = 1;
        goto Cleanup;
    }
    NkDarkInit();
    // the main window: the first page of the table is its procedure
    if (DialogBoxParamW(hInstance, MAKEINTRESOURCEW(rgPages[0].id), NULL, rgPages[0].pfnProc, 0) == -1)
    {
        (VOID)NK_TRACE_HR(NkHrLast(), L"DialogBoxParamW(%d)", rgPages[0].id);
        iExit = 1;
        goto Cleanup;
    }

Cleanup:
    return iExit;
}
