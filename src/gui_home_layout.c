// The home dialog laid out from its template: the controls the model changes,
// the page of the state, the window fitted to what it shows.
//
// The main window of each application is its IDD_HOME, laid out in the resource
// editor: title, band, the object (its art drawn in IDC_HOME_ART), the status, the
// links. What can be done in a state is a page of its own (IDD_HOME_V_*,
// IDD_HOME_W_*), a child dialog put where IDC_HOME_PAGE stands. The code only
// hides the band when there is none (what is under it moves up), moves what is
// under the page (preparation row, status, links) under the page or the object,
// whichever ends lower, and under the lines of the status, packs the radio
// buttons shown into the first places, and fits the height of the window.

#include "gui_internal.h"
#include <windowsx.h>
#include <uxtheme.h>
#include <shellapi.h>
#include <shlobj.h>
#include <strsafe.h>

// where the controls go, computed in steps by HomeLayout
typedef struct _NK_HOME_LAYOUT {
    UINT dpi;
    const NK_HOME_CTL* pPage;
    const NK_HOME_CTL* pStatus;
    RECT rcPage;                // the place of the page in the template, at the current DPI
    int yMiddleTop;             // the top of the object and what is around it
    int dyBand;                 // what is under the band moves up when it is hidden
    int yContentBottom;         // the bottom of the object, of the page
    int dyFooter;               // what is under the page moves by this
    int dyStatus;               // the status grows by this, what is under it moves
    RECT rcStatusTemplate;
} NK_HOME_LAYOUT;

// --- controls -----------------------------------------------------------------------

static BOOL IsShown(_In_ HWND h)
{
    return (GetWindowLongPtrW(h, GWL_STYLE) & WS_VISIBLE) != 0;
}

static VOID Show(_In_opt_ HWND h, _In_ BOOL fShow)
{
    if (h != NULL && IsShown(h) != fShow)
    {
        (VOID)ShowWindow(h, fShow ? SW_SHOWNA : SW_HIDE);
    }
}

// set only when it changes: no flicker, no event for a screen reader
VOID NkGuiSetText(_In_opt_ HWND h, _In_z_ PCWSTR sz)
{
    WCHAR szOld[400];

    if (h == NULL)
    {
        goto Cleanup;
    }
    szOld[0] = L'\0';
    (VOID)GetWindowTextW(h, szOld, ARRAYSIZE(szOld));
    if (wcscmp(szOld, sz) != 0)
    {
        (VOID)SetWindowTextW(h, sz);
    }

Cleanup:
    return;
}

static LONG_PTR ButtonType(_In_ HWND h)
{
    return GetWindowLongPtrW(h, GWL_STYLE) & BS_TYPEMASK;
}

static BOOL IsClass(_In_ HWND h, _In_z_ PCWSTR szClass)
{
    WCHAR szName[16];

    return GetClassNameW(h, szName, ARRAYSIZE(szName)) > 0 && _wcsicmp(szName, szClass) == 0;
}

static BOOL IsRadio(_In_ HWND h)
{
    LONG_PTR type = ButtonType(h);

    return IsClass(h, WC_BUTTONW) && (type == BS_AUTORADIOBUTTON || type == BS_RADIOBUTTON);
}

static BOOL IsCommandLinkButton(_In_ HWND h)
{
    LONG_PTR type = ButtonType(h);

    return type == BS_COMMANDLINK || type == BS_DEFCOMMANDLINK;
}

static BOOL IsDefault(_In_ HWND h)
{
    LONG_PTR type = ButtonType(h);

    return type == BS_DEFCOMMANDLINK || type == BS_DEFPUSHBUTTON;
}

BOOL NkGuiIsSysLink(_In_ HWND h)
{
    return IsClass(h, WC_LINK);
}

// the control id of the page, else of the dialog
_Ret_maybenull_
static HWND HomeItem(_In_ HWND hDlg, _In_ const NK_HOME_STATE* pState, _In_ int id)
{
    HWND h = NULL;

    if (pState->hPage != NULL)
    {
        h = GetDlgItem(pState->hPage, id);
    }
    if (h == NULL)
    {
        h = GetDlgItem(hDlg, id);
    }
    return h;
}

// --- the template -------------------------------------------------------------------

// the controls of the dialog as the template has them
VOID NkGuiHomeCapture(_In_ HWND hDlg, _Inout_ NK_HOME_STATE* pState)
{
    RECT rcClient;
    int yBottom = 0;

    pState->cCtl = 0;
    pState->dpiTemplate = GetDpiForWindow(hDlg);
    for (HWND h = GetWindow(hDlg, GW_CHILD); h != NULL && pState->cCtl < NK_HOME_MAX_CTL; h = GetWindow(h, GW_HWNDNEXT))
    {
        NK_HOME_CTL* pCtl = &pState->rgCtl[pState->cCtl++];
        pCtl->h = h;
        NkGuiChildRect(h, hDlg, &pCtl->rc);
        pCtl->fVisible = IsShown(h);
        pCtl->szText[0] = L'\0';
        (VOID)GetWindowTextW(h, pCtl->szText, ARRAYSIZE(pCtl->szText));
        yBottom = max(yBottom, pCtl->rc.bottom);
    }
    NkGuiClientRect(hDlg, &rcClient);
    pState->cxClient = rcClient.right;
    pState->cyMargin = max(0, rcClient.bottom - yBottom);
}

_Ret_maybenull_
static const NK_HOME_CTL* CtlOf(_In_ const NK_HOME_STATE* pState, _In_ int id)
{
    const NK_HOME_CTL* pCtl = NULL;

    for (DWORD i = 0; i < pState->cCtl; i++)
    {
        if (GetDlgCtrlID(pState->rgCtl[i].h) == id)
        {
            pCtl = &pState->rgCtl[i];
            break;
        }
    }
    return pCtl;
}

// a length of the template at the current DPI
static int ScaledLength(_In_ const NK_HOME_STATE* pState, _In_ UINT dpi, _In_ int v)
{
    return MulDiv(v, (int)dpi, (int)pState->dpiTemplate);
}

// a rectangle of the template at the current DPI
static RECT Scaled(_In_ const NK_HOME_STATE* pState, _In_ UINT dpi, _In_ const RECT* prc)
{
    RECT rc = { ScaledLength(pState, dpi, prc->left), ScaledLength(pState, dpi, prc->top), ScaledLength(pState, dpi, prc->right),
        ScaledLength(pState, dpi, prc->bottom) };
    return rc;
}

// --- fonts, glyphs, the model applied -----------------------------------------------

// the fonts the templates cannot say: title, name, thumbprints, code, icon of the status
VOID NkGuiHomeApplyFonts(_In_ HWND hParent, _In_ const NK_HOME_STATE* pState)
{
    const struct {
        int id;
        HFONT hFont;
    } rgFonts[] = {
        { IDC_HOME_TITLE, pState->hTitle },
        { IDC_HOME_NAME, pState->hBold },
        { IDC_HOME_TOPPRINT, pState->hMono },
        { IDC_HOME_FOOT, pState->hMono },
        { IDC_HOME_CODE, pState->hCode },
        { IDC_HOME_STATUSICON, pState->hGlyph },
    };

    for (DWORD i = 0; i < ARRAYSIZE(rgFonts); i++)
    {
        HWND h = GetDlgItem(hParent, rgFonts[i].id);
        if (h != NULL && rgFonts[i].hFont != NULL)
        {
            (VOID)SendMessageW(h, WM_SETFONT, (WPARAM)rgFonts[i].hFont, FALSE);
        }
    }
}

// the icons of the buttons of hParent (the dialog or the page), before the
// shield of an elevated action replaces one; the command links framed as buttons
static VOID ApplyGlyphs(_In_ HWND hParent, _In_ const NK_HOME_STATE* pState)
{
    for (DWORD i = 0; i < pState->cGlyphs; i++)
    {
        HWND h = GetDlgItem(hParent, pState->rgGlyphs[i].id);
        BOOL fLink = FALSE;
        if (h == NULL)
        {
            continue;
        }
        fLink = IsCommandLinkButton(h);
        NkUiSetGlyphIcon(hParent, pState->rgGlyphs[i].id, pState->rgGlyphs[i].glyph, fLink ? 20 : 16);
        if (fLink)
        {
            NkUiSetBordered(h);
        }
        else
        {
            // some room between the icon and the text
            RECT rcMargin = { MulDiv(6, (int)GetDpiForWindow(h), 96), 0, 0, 0 };
            (VOID)Button_SetTextMargin(h, &rcMargin);
        }
    }
}

// an action that runs elevated: the shield on its button, and said to a screen reader
static VOID ApplyShield(_In_ HWND h, _Inout_ NK_HOME_STATE* pState)
{
    WCHAR szName[160];
    WCHAR szText[96];
    SHSTOCKICONINFO info = { sizeof(info) };
    HRESULT hr = S_OK;

    if (!IsCommandLinkButton(h))
    {
        (VOID)Button_SetElevationRequiredState(h, TRUE);
    }
    else
    {
        // the shield in place of the arrow: the dark command links draw it too
        if (pState->hShield == NULL)
        {
            hr = SHGetStockIconInfo(SIID_SHIELD, SHGSI_ICON | SHGSI_SMALLICON, &info);
            if (FAILED(hr))
            {
                NK_TRACE(NkTraceWarning, L"SHGetStockIconInfo(SIID_SHIELD) failed: 0x%08X", hr);
                info.hIcon = NULL;
            }
            pState->hShield = info.hIcon;
        }
        if (pState->hShield != NULL)
        {
            (VOID)SendMessageW(h, BM_SETIMAGE, IMAGE_ICON, (LPARAM)pState->hShield);
        }
    }
    szText[0] = L'\0';
    (VOID)GetWindowTextW(h, szText, ARRAYSIZE(szText));
    // read out by a screen reader: a long name is cut
    (VOID)StringCchPrintfW(szName, ARRAYSIZE(szName), L"%s (asks for administrator rights)", szText);
    NkUiSetAccName(h, szName);
}

// a control of the dialog or of the page changed by the model: hidden, its text,
// default, elevated
static VOID ApplySet(_In_ HWND hDlg, _Inout_ NK_HOME_STATE* pState)
{
    const NK_HOME* pModel = &pState->Model;

    for (DWORD i = 0; i < pModel->cSet; i++)
    {
        const NK_HOME_SET* pSet = &pModel->rgSet[i];
        HWND h = HomeItem(hDlg, pState, pSet->id);
        if (h == NULL)
        {
            continue;
        }
        if ((pSet->dwFlags & NK_ACT_HIDDEN) != 0)
        {
            Show(h, FALSE);
            continue;
        }
        if (pSet->szText[0] != L'\0')
        {
            NkGuiSetText(h, pSet->szText);
        }
        if ((pSet->dwFlags & NK_ACT_PRIMARY) != 0)
        {
            (VOID)SendMessageW(h, BM_SETSTYLE, IsCommandLinkButton(h) ? BS_DEFCOMMANDLINK : BS_DEFPUSHBUTTON, TRUE);
        }
        if ((pSet->dwFlags & NK_ACT_SHIELD) != 0)
        {
            ApplyShield(h, pState);
        }
    }
}

// the texts of the model in the statics of the dialog; an empty one is hidden
static VOID ApplyTexts(_In_ HWND hDlg, _In_ const NK_HOME* pModel)
{
    const struct {
        int id;
        PCWSTR sz;
    } rgTexts[] = {
        { IDC_HOME_TOP, pModel->szTop },
        { IDC_HOME_TOPPRINT, pModel->szTopFingerprint },
        { IDC_HOME_BANDTEXT, pModel->szBand },
        { IDC_HOME_COUNTDOWN, pModel->szBandRight },
        { IDC_HOME_NAME, pModel->szName },
        { IDC_HOME_META, pModel->szMeta },
        { IDC_HOME_FOOT, pModel->szFoot },
    };

    NkGuiSetText(GetDlgItem(hDlg, IDC_HOME_TITLE), pModel->szTitle);
    for (DWORD i = 0; i < ARRAYSIZE(rgTexts); i++)
    {
        HWND h = GetDlgItem(hDlg, rgTexts[i].id);
        NkGuiSetText(h, rgTexts[i].sz);
        if (rgTexts[i].sz[0] == L'\0')
        {
            Show(h, FALSE);
        }
    }
}

// the radio buttons: the ones of the model, the one chosen
static VOID ApplySegments(_In_ const NK_HOME_STATE* pState)
{
    const NK_HOME* pModel = &pState->Model;

    for (DWORD i = 0; i < pState->cCtl; i++)
    {
        HWND h = pState->rgCtl[i].h;
        int id = 0;
        DWORD j = 0;
        if (!IsRadio(h))
        {
            continue;
        }
        id = GetDlgCtrlID(h);
        while (j < pModel->cSegments && pModel->rgidSegments[j] != id)
        {
            j++;
        }
        Show(h, j < pModel->cSegments);
        if (j < pModel->cSegments)
        {
            NkGuiSetText(h, pModel->rgszSegments[j]);
            (VOID)Button_SetCheck(h, (id == pModel->idSegment) ? BST_CHECKED : BST_UNCHECKED);
        }
    }
}

// the dialog back to its template, then the texts of the model
static VOID ApplyFrame(_In_ HWND hDlg, _In_ const NK_HOME_STATE* pState)
{
    static const int s_rgidPrint[] = { IDC_HOME_FOOT, IDC_HOME_TOPPRINT };
    const NK_HOME* pModel = &pState->Model;
    const NK_HOME_CTL* pBand = CtlOf(pState, IDC_HOME_BAND);
    BOOL fBand = pModel->band != NkBandNone;
    HWND hIcon = GetDlgItem(hDlg, IDC_HOME_STATUSICON);

    for (DWORD i = 0; i < pState->cCtl; i++)
    {
        const NK_HOME_CTL* pCtl = &pState->rgCtl[i];
        BOOL fOnBand = pBand != NULL && pCtl->rc.top >= pBand->rc.top && pCtl->rc.bottom <= pBand->rc.bottom;
        NkGuiSetText(pCtl->h, pCtl->szText);
        Show(pCtl->h, pCtl->fVisible && (!fOnBand || fBand));
    }
    ApplyTexts(hDlg, pModel);
    ApplySegments(pState);
    // the status, an icon before it when it tells an error or a success: the
    // color is not the only sign
    NkGuiSetText(GetDlgItem(hDlg, IDC_STATUS), pModel->szStatus);
    NkGuiSetText(hIcon, pModel->fStatusError ? L"\xE7BA" : L"\xE73E");
    Show(hIcon, pModel->fStatusError || pModel->fStatusSuccess);
    // the thumbprint links, read out as what they do
    for (DWORD i = 0; i < ARRAYSIZE(s_rgidPrint); i++)
    {
        HWND h = GetDlgItem(hDlg, s_rgidPrint[i]);
        if (h != NULL && pModel->pCert != NULL)
        {
            NkUiSetAccName(h, L"Thumbprint of the certificate of the vault: view the certificate");
        }
    }
    (VOID)InvalidateRect(GetDlgItem(hDlg, IDC_HOME_ART), NULL, FALSE);
}

VOID NkGuiHomeUpdateRowActions(_In_ HWND hPage, _In_ const NK_HOME* pModel)
{
    HWND hList = GetDlgItem(hPage, IDC_HOME_LIST);
    BOOL fSelected = hList != NULL && ListView_GetNextItem(hList, -1, LVNI_SELECTED) >= 0;

    for (DWORD i = 0; i < pModel->cRowActions; i++)
    {
        HWND h = GetDlgItem(hPage, pModel->rgidRowActions[i]);
        if (h != NULL)
        {
            (VOID)EnableWindow(h, fSelected);
        }
    }
}

// the list of the machines in the colors of the page, dark or light
VOID NkGuiHomeListColors(_In_ HWND hList)
{
    const NK_PALETTE* pPalette = NkGuiPalette();
    BOOL fDark = NkIsDarkMode() && !NkUiHighContrast();
    HRESULT hr = SetWindowTheme(hList, fDark ? L"DarkMode_Explorer" : L"Explorer", NULL);

    if (SUCCEEDED(hr))
    {
        hr = SetWindowTheme(ListView_GetHeader(hList), fDark ? L"DarkMode_ItemsView" : NULL, NULL);
    }
    if (FAILED(hr))
    {
        NK_TRACE(NkTraceWarning, L"SetWindowTheme(list of the machines) failed: 0x%08X", hr);
    }
    (VOID)ListView_SetBkColor(hList, pPalette->panel);
    (VOID)ListView_SetTextBkColor(hList, pPalette->panel);
    (VOID)ListView_SetTextColor(hList, pPalette->fg);
    (VOID)InvalidateRect(hList, NULL, TRUE);
}

// how far step i of 3 is: done, now, or to come
static PCWSTR StepState(_In_ DWORD i, _In_ DWORD iStep)
{
    PCWSTR szState = L"";

    if (i < iStep)
    {
        szState = L": done";
    }
    else if (i == iStep)
    {
        szState = L": now";
    }
    return szState;
}

// the steps of the page: done ones checked, the current one in bold
static VOID ApplySteps(_In_ HWND hPage, _In_ const NK_HOME_STATE* pState)
{
    const NK_HOME* pModel = &pState->Model;

    for (DWORD i = 0; i < 3; i++)
    {
        WCHAR szTemplate[160];
        WCHAR szShown[160];
        WCHAR szName[200];
        PCWSTR szLabel = szTemplate;
        WCHAR mark = (WCHAR)(L'1' + i);
        HWND h = GetDlgItem(hPage, IDC_HOME_STEP1 + (int)i);
        if (h == NULL)
        {
            continue;
        }
        szTemplate[0] = L'\0';
        (VOID)GetWindowTextW(h, szTemplate, ARRAYSIZE(szTemplate));
        // the label of the template without its number
        while (*szLabel != L'\0' && (iswdigit(*szLabel) || *szLabel == L' '))
        {
            szLabel++;
        }
        if (i < pModel->iStep)
        {
            mark = 0x2713;
        }
        // shown and read out: a long label is cut
        (VOID)StringCchPrintfW(szShown, ARRAYSIZE(szShown), L"%c  %s", mark, szLabel);
        (VOID)StringCchPrintfW(szName, ARRAYSIZE(szName), L"Step %u of 3, %s%s", i + 1, szLabel, StepState(i, pModel->iStep));
        if (i == pModel->iStep && pState->hBold != NULL)
        {
            (VOID)SendMessageW(h, WM_SETFONT, (WPARAM)pState->hBold, FALSE);
        }
        (VOID)SetWindowTextW(h, szShown);
        NkUiSetAccName(h, szName);
    }
}

// the list of the machines and the buttons that act on the row selected
static VOID ApplyList(_In_ HWND hPage, _In_ HWND hList, _In_ const NK_HOME* pModel)
{
    RECT rc;
    LVCOLUMNW col = { LVCF_TEXT | LVCF_WIDTH };

    (VOID)ListView_SetExtendedListViewStyle(hList, LVS_EX_FULLROWSELECT | LVS_EX_DOUBLEBUFFER);
    NkGuiClientRect(hList, &rc);
    col.pszText = L"Machine";
    col.cx = rc.right * 45 / 100;
    if (ListView_InsertColumn(hList, 0, &col) == -1)
    {
        NK_TRACE(NkTraceWarning, L"ListView_InsertColumn(Machine) failed");
    }
    col.pszText = L"Thumbprint";
    col.cx = rc.right - col.cx;
    if (ListView_InsertColumn(hList, 1, &col) == -1)
    {
        NK_TRACE(NkTraceWarning, L"ListView_InsertColumn(Thumbprint) failed");
    }
    for (DWORD i = 0; i < pModel->cRows; i++)
    {
        LVITEMW item = { LVIF_TEXT };
        item.iItem = (int)i;
        item.pszText = (PWSTR)pModel->rgRows[i].szName;
        if (ListView_InsertItem(hList, &item) == -1)
        {
            NK_TRACE(NkTraceWarning, L"ListView_InsertItem(%s) failed", pModel->rgRows[i].szName);
            continue;
        }
        ListView_SetItemText(hList, (int)i, 1, (PWSTR)pModel->rgRows[i].szDetail);
    }
    if (pModel->cRows > 0)
    {
        ListView_SetItemState(hList, 0, LVIS_SELECTED | LVIS_FOCUSED, LVIS_SELECTED | LVIS_FOCUSED);
    }
    NkGuiHomeListColors(hList);
    NkGuiHomeUpdateRowActions(hPage, pModel);
}

// the page of the state, created again from its template
static VOID ApplyPage(_In_ HWND hDlg, _Inout_ NK_HOME_STATE* pState)
{
    const NK_HOME* pModel = &pState->Model;
    HWND hPage = NULL;
    HWND hList = NULL;

    if (pState->hPage != NULL)
    {
        (VOID)DestroyWindow(pState->hPage);
        pState->hPage = NULL;
    }
    hPage = CreateDialogParamW(g_hInstance, MAKEINTRESOURCEW(pModel->idPage), hDlg, NkGuiHomePageProc, 0);
    if (hPage == NULL)
    {
        (VOID)NK_TRACE_HR(NkHrLast(), L"CreateDialogParamW(%d)", pModel->idPage);
        goto Cleanup;
    }
    pState->hPage = hPage;
    NkGuiHomeApplyFonts(hPage, pState);
    ApplyGlyphs(hPage, pState);
    ApplyGlyphs(hDlg, pState);
    ApplySteps(hPage, pState);
    if (pModel->szBox[0] != L'\0')
    {
        NkGuiSetText(GetDlgItem(hPage, IDC_HOME_BOXTEXT), pModel->szBox);
    }
    NkGuiSetText(GetDlgItem(hPage, IDC_HOME_CODE), pModel->szCode);
    NkGuiSetText(GetDlgItem(hPage, IDC_HOME_HINT), pModel->szCodeHint);
    hList = GetDlgItem(hPage, IDC_HOME_LIST);
    if (hList != NULL)
    {
        ApplyList(hPage, hList, pModel);
    }
    ApplySet(hDlg, pState);

Cleanup:
    return;
}

// --- layout -------------------------------------------------------------------------

// the height of what the page shows
static int PageHeight(_In_ HWND hPage)
{
    int yBottom = 0;

    for (HWND h = GetWindow(hPage, GW_CHILD); h != NULL; h = GetWindow(h, GW_HWNDNEXT))
    {
        if (IsShown(h))
        {
            RECT rc;
            NkGuiChildRect(h, hPage, &rc);
            yBottom = max(yBottom, (int)rc.bottom);
        }
    }
    return yBottom + 1;
}

static VOID Place(_In_ HWND h, _In_ const RECT* prc)
{
    if (!SetWindowPos(h, NULL, prc->left, prc->top, prc->right - prc->left, prc->bottom - prc->top, SWP_NOZORDER | SWP_NOACTIVATE))
    {
        NK_TRACE(NkTraceWarning, L"SetWindowPos(%d) failed: 0x%08X", GetDlgCtrlID(h), NkHrLast());
    }
}

// the main window fits what it shows: the width of its template, the height of its content
static VOID FitWindow(_In_ HWND hDlg, _Inout_ NK_HOME_STATE* pState, _In_ int cx, _In_ int cy)
{
    RECT rc = { 0, 0, cx, cy };
    RECT rcWindow;
    MONITORINFO mi = { sizeof(mi) };
    UINT dpi = GetDpiForWindow(hDlg);
    DWORD dwStyle = (DWORD)GetWindowLongPtrW(hDlg, GWL_STYLE);
    DWORD dwExStyle = (DWORD)GetWindowLongPtrW(hDlg, GWL_EXSTYLE);
    int cxWindow = 0;
    int cyWindow = 0;

    if (!AdjustWindowRectExForDpi(&rc, dwStyle, FALSE, dwExStyle, dpi))
    {
        NK_TRACE(NkTraceWarning, L"AdjustWindowRectExForDpi failed: 0x%08X", NkHrLast());
    }
    if (!GetWindowRect(hDlg, &rcWindow))
    {
        NK_TRACE(NkTraceWarning, L"GetWindowRect(main window) failed: 0x%08X", NkHrLast());
        SetRectEmpty(&rcWindow);
    }
    cxWindow = rc.right - rc.left;
    cyWindow = rc.bottom - rc.top;
    if (!pState->fPlaced)
    {
        // centred on the screen the first time, a third from the top
        if (GetMonitorInfoW(MonitorFromWindow(hDlg, MONITOR_DEFAULTTONEAREST), &mi))
        {
            rcWindow.left = mi.rcWork.left + ((mi.rcWork.right - mi.rcWork.left) - cxWindow) / 2;
            rcWindow.top = mi.rcWork.top + ((mi.rcWork.bottom - mi.rcWork.top) - cyWindow) / 3;
        }
        else
        {
            NK_TRACE(NkTraceWarning, L"GetMonitorInfoW failed: 0x%08X", NkHrLast());
        }
        pState->fPlaced = TRUE;
    }
    if (!SetWindowPos(hDlg, NULL, rcWindow.left, rcWindow.top, cxWindow, cyWindow, SWP_NOZORDER | SWP_NOACTIVATE))
    {
        NK_TRACE(NkTraceWarning, L"SetWindowPos(main window) failed: 0x%08X", NkHrLast());
    }
}

// The object and what is around it, between the band and the bottom of the page
// in the template: moved up with the band hidden, the radio buttons shown packed
// into the first places.
static VOID LayoutMiddle(_In_ const NK_HOME_STATE* pState, _Inout_ NK_HOME_LAYOUT* pLayout)
{
    RECT rgrcRadio[NK_HOME_MAX_SEGMENTS];
    DWORD cRadios = 0;
    DWORD iRadio = 0;

    for (DWORD i = 0; i < pState->cCtl && cRadios < ARRAYSIZE(rgrcRadio); i++)
    {
        if (IsRadio(pState->rgCtl[i].h))
        {
            rgrcRadio[cRadios++] = Scaled(pState, pLayout->dpi, &pState->rgCtl[i].rc);
        }
    }
    pLayout->yContentBottom = pLayout->rcPage.top + pLayout->dyBand;
    for (DWORD i = 0; i < pState->cCtl; i++)
    {
        const NK_HOME_CTL* pCtl = &pState->rgCtl[i];
        RECT rc = Scaled(pState, pLayout->dpi, &pCtl->rc);
        if (pCtl == pLayout->pPage || rc.top >= pLayout->rcPage.bottom || rc.top < pLayout->yMiddleTop)
        {
            continue;
        }
        if (IsRadio(pCtl->h) && IsShown(pCtl->h) && iRadio < cRadios)
        {
            rc = rgrcRadio[iRadio++];
        }
        (VOID)OffsetRect(&rc, 0, pLayout->dyBand);
        Place(pCtl->h, &rc);
        if (IsShown(pCtl->h))
        {
            pLayout->yContentBottom = max(pLayout->yContentBottom, (int)rc.bottom);
        }
    }
}

// the thumbprint under the object: a link as wide as its text, centred in its place
static VOID LayoutFootLink(_In_ HWND hDlg, _In_ const NK_HOME_STATE* pState, _In_ UINT dpi)
{
    RECT rc;
    WCHAR szLine[64];
    PCWSTR szText = NULL;
    PWSTR pszEnd = NULL;
    int cx = 0;
    HWND hFoot = GetDlgItem(hDlg, IDC_HOME_FOOT);

    if (hFoot == NULL || !NkGuiIsSysLink(hFoot) || !IsShown(hFoot))
    {
        goto Cleanup;
    }
    NkGuiChildRect(hFoot, hDlg, &rc);
    // its first line, without the <a>, is the widest
    szText = wcschr(pState->Model.szFoot, L'>');
    // measured only: a cut line is narrower, the link keeps its place
    (VOID)StringCchCopyW(szLine, ARRAYSIZE(szLine), (szText != NULL) ? szText + 1 : pState->Model.szFoot);
    pszEnd = wcspbrk(szLine, L"\n<");
    if (pszEnd != NULL)
    {
        *pszEnd = L'\0';
    }
    cx = NkGuiTextWidth(hDlg, (HFONT)SendMessageW(hFoot, WM_GETFONT, 0, 0), szLine) + MulDiv(4, (int)dpi, 96);
    if (cx < rc.right - rc.left)
    {
        rc.left += ((rc.right - rc.left) - cx) / 2;
        rc.right = rc.left + cx;
        Place(hFoot, &rc);
    }

Cleanup:
    return;
}

// the page, under its place in the template
static VOID LayoutPage(_In_ const NK_HOME_STATE* pState, _Inout_ NK_HOME_LAYOUT* pLayout)
{
    int cyPage = 0;

    if (pState->hPage == NULL)
    {
        goto Cleanup;
    }
    cyPage = PageHeight(pState->hPage);
    if (!SetWindowPos(pState->hPage, pLayout->pPage->h, pLayout->rcPage.left, pLayout->rcPage.top + pLayout->dyBand,
        pLayout->rcPage.right - pLayout->rcPage.left, cyPage, SWP_NOACTIVATE | SWP_SHOWWINDOW))
    {
        NK_TRACE(NkTraceWarning, L"SetWindowPos(page) failed: 0x%08X", NkHrLast());
    }
    pLayout->yContentBottom = max(pLayout->yContentBottom, pLayout->rcPage.top + pLayout->dyBand + cyPage);

Cleanup:
    return;
}

// the height the status needs for its lines, up to five
static int StatusHeight(_In_ HWND hDlg, _In_ HWND hStatus, _In_z_ PCWSTR szStatus, _In_ int cx)
{
    RECT rcCalc = { 0, 0, cx, 0 };
    TEXTMETRICW tm = { 0 };
    HGDIOBJ hOld = NULL;
    HDC hdc = GetDC(hDlg);

    if (hdc == NULL)
    {
        NK_TRACE(NkTraceWarning, L"GetDC failed: 0x%08X", NkHrLast());
        goto Cleanup;
    }
    hOld = SelectObject(hdc, (HFONT)SendMessageW(hStatus, WM_GETFONT, 0, 0));
    if (!GetTextMetricsW(hdc, &tm))
    {
        NK_TRACE(NkTraceWarning, L"GetTextMetricsW failed: 0x%08X", NkHrLast());
        goto Cleanup;
    }
    (VOID)DrawTextW(hdc, szStatus, -1, &rcCalc, DT_CALCRECT | DT_WORDBREAK | DT_NOPREFIX | DT_EDITCONTROL);

Cleanup:
    if (hOld != NULL)
    {
        (VOID)SelectObject(hdc, hOld);
    }
    if (hdc != NULL)
    {
        (VOID)ReleaseDC(hDlg, hdc);
    }
    return min((int)rcCalc.bottom, 5 * tm.tmHeight);
}

// the status under the page, over as many lines as it needs; it takes the room of
// its icon and of a link right of it when they are hidden
static VOID LayoutStatus(_In_ HWND hDlg, _In_ const NK_HOME_STATE* pState, _Inout_ NK_HOME_LAYOUT* pLayout)
{
    const NK_HOME_CTL* pStatus = pLayout->pStatus;
    const NK_HOME_CTL* pIcon = CtlOf(pState, IDC_HOME_STATUSICON);
    RECT rc;
    int cy = 0;

    if (pStatus == NULL)
    {
        goto Cleanup;
    }
    pLayout->rcStatusTemplate = Scaled(pState, pLayout->dpi, &pStatus->rc);
    rc = pLayout->rcStatusTemplate;
    if (pIcon != NULL && !IsShown(pIcon->h))
    {
        rc.left = Scaled(pState, pLayout->dpi, &pIcon->rc).left;
    }
    for (DWORD i = 0; i < pState->cCtl; i++)
    {
        const NK_HOME_CTL* pCtl = &pState->rgCtl[i];
        if (pCtl->rc.left >= pStatus->rc.right && pCtl->rc.top < pStatus->rc.bottom && pCtl->rc.bottom > pStatus->rc.top && !IsShown(pCtl->h))
        {
            rc.right = max(rc.right, Scaled(pState, pLayout->dpi, &pCtl->rc).right);
        }
    }
    cy = StatusHeight(hDlg, pStatus->h, pState->Model.szStatus, rc.right - rc.left);
    pLayout->dyStatus = max(0, cy - (int)(rc.bottom - rc.top));
    rc.bottom += pLayout->dyStatus;
    (VOID)OffsetRect(&rc, 0, pLayout->dyFooter);
    Place(pStatus->h, &rc);

Cleanup:
    return;
}

// what is under the page moved down with it and under the status; the bottom of
// what the dialog shows
static int LayoutFooter(_In_ HWND hDlg, _In_ const NK_HOME_STATE* pState, _In_ const NK_HOME_LAYOUT* pLayout)
{
    int yBottom = pLayout->yContentBottom;

    for (DWORD i = 0; i < pState->cCtl; i++)
    {
        const NK_HOME_CTL* pCtl = &pState->rgCtl[i];
        RECT rc = Scaled(pState, pLayout->dpi, &pCtl->rc);
        if (pCtl == pLayout->pPage || rc.top < pLayout->rcPage.bottom)
        {
            // above the page or around the object: placed already
            if (IsShown(pCtl->h))
            {
                int dy = (rc.top >= pLayout->yMiddleTop) ? pLayout->dyBand : 0;
                yBottom = max(yBottom, (int)rc.bottom + dy);
            }
            continue;
        }
        if (pCtl == pLayout->pStatus)
        {
            NkGuiChildRect(pCtl->h, hDlg, &rc);
        }
        else
        {
            int dy = pLayout->dyFooter;
            if (pLayout->pStatus != NULL && rc.top >= pLayout->rcStatusTemplate.bottom)
            {
                dy += pLayout->dyStatus;
            }
            (VOID)OffsetRect(&rc, 0, dy);
            Place(pCtl->h, &rc);
        }
        if (IsShown(pCtl->h))
        {
            yBottom = max(yBottom, (int)rc.bottom);
        }
    }
    return yBottom;
}

// Every control at its place in the template, moved only by the band hidden,
// the height of the page and the lines of the status.
static VOID HomeLayout(_In_ HWND hDlg, _Inout_ NK_HOME_STATE* pState)
{
    NK_HOME_LAYOUT layout = { 0 };
    const NK_HOME_CTL* pBand = CtlOf(pState, IDC_HOME_BAND);
    RECT rcBand = { 0 };
    int yBottom = 0;

    layout.dpi = GetDpiForWindow(hDlg);
    layout.pPage = CtlOf(pState, IDC_HOME_PAGE);
    layout.pStatus = CtlOf(pState, IDC_STATUS);
    if (layout.pPage == NULL)
    {
        (VOID)NK_TRACE_HR(E_UNEXPECTED, L"the home dialog has no IDC_HOME_PAGE");
        goto Cleanup;
    }
    layout.rcPage = Scaled(pState, layout.dpi, &layout.pPage->rc);
    layout.yMiddleTop = layout.rcPage.top;
    if (pBand != NULL)
    {
        rcBand = Scaled(pState, layout.dpi, &pBand->rc);
        layout.yMiddleTop = rcBand.bottom;
        if (pState->Model.band == NkBandNone)
        {
            layout.dyBand = rcBand.top - layout.rcPage.top;
        }
    }
    LayoutMiddle(pState, &layout);
    LayoutFootLink(hDlg, pState, layout.dpi);
    LayoutPage(pState, &layout);
    layout.dyFooter = layout.yContentBottom - layout.rcPage.bottom;
    LayoutStatus(hDlg, pState, &layout);
    yBottom = LayoutFooter(hDlg, pState, &layout);
    FitWindow(hDlg, pState, ScaledLength(pState, layout.dpi, pState->cxClient), yBottom + ScaledLength(pState, layout.dpi, pState->cyMargin));

Cleanup:
    return;
}

VOID NkGuiHomeApply(_In_ HWND hDlg, _Inout_ NK_HOME_STATE* pState)
{
    ApplyFrame(hDlg, pState);
    ApplyPage(hDlg, pState);
    HomeLayout(hDlg, pState);
}

// the control to give the focus to: the one of the same id, else the default one
// of the page, else its first one
_Ret_maybenull_
HWND NkGuiHomeFocusTarget(_In_ HWND hDlg, _In_ const NK_HOME_STATE* pState, _In_ int idFocus)
{
    HWND hTarget = NULL;
    HWND hFirst = NULL;

    if (idFocus != 0)
    {
        HWND h = HomeItem(hDlg, pState, idFocus);
        if (h != NULL && IsShown(h) && IsWindowEnabled(h))
        {
            hTarget = h;
            goto Cleanup;
        }
    }
    if (pState->hPage == NULL)
    {
        goto Cleanup;
    }
    for (HWND h = GetWindow(pState->hPage, GW_CHILD); h != NULL; h = GetWindow(h, GW_HWNDNEXT))
    {
        if (!IsShown(h) || !IsWindowEnabled(h) || (GetWindowLongPtrW(h, GWL_STYLE) & WS_TABSTOP) == 0)
        {
            continue;
        }
        if (IsDefault(h))
        {
            hTarget = h;
            goto Cleanup;
        }
        if (hFirst == NULL)
        {
            hFirst = h;
        }
    }
    hTarget = hFirst;

Cleanup:
    return hTarget;
}
