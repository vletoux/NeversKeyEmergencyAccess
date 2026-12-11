// The main window of each application: the model of its state, the home dialog
// and the page of the state (laid out by gui_home_layout.c), their fonts and
// colors, the links and the context menu.

#include "gui_internal.h"
#include <windowsx.h>
#include <cryptuiapi.h>
#include <strsafe.h>

#define NK_HOME_PROP L"NkHome"
#define WM_NK_HOME_RELAYOUT (WM_APP + 40)

// the commands of the context menu of the main window
#define NK_COPY_STATUS  1
#define NK_COPY_CODE    2
#define NK_COPY_PATH    3

// the brushes of the statics of the home dialog
#define NK_BRUSH_PAGE   0
#define NK_BRUSH_BAND   1
#define NK_BRUSH_LINE   2

_Ret_maybenull_
static NK_HOME_STATE* HomeState(_In_ HWND hDlg)
{
    return (NK_HOME_STATE*)GetPropW(hDlg, NK_HOME_PROP);
}

// --- the model ----------------------------------------------------------------------

VOID NkGuiHomeSetGlyphs(_In_ HWND hHome, _In_reads_(cGlyphs) const NK_HOME_GLYPH* rgGlyphs, _In_ DWORD cGlyphs)
{
    NK_HOME_STATE* pState = HomeState(hHome);

    if (pState != NULL)
    {
        pState->rgGlyphs = rgGlyphs;
        pState->cGlyphs = cGlyphs;
    }
}

VOID NkGuiHomeSet(_Inout_ NK_HOME* pHome, _In_ int id, _In_ DWORD dwFlags, _In_opt_z_ PCWSTR szText)
{
    if (pHome->cSet < NK_HOME_MAX_SET)
    {
        NK_HOME_SET* pSet = &pHome->rgSet[pHome->cSet++];
        pSet->id = id;
        pSet->dwFlags = dwFlags;
        // shown to the user: a long text is cut
        (VOID)StringCchCopyW(pSet->szText, ARRAYSIZE(pSet->szText), (szText != NULL) ? szText : L"");
    }
}

VOID NkGuiHomeAddSegment(_Inout_ NK_HOME* pHome, _In_ int id, _In_z_ PCWSTR szText)
{
    if (pHome->cSegments < NK_HOME_MAX_SEGMENTS)
    {
        pHome->rgidSegments[pHome->cSegments] = id;
        (VOID)StringCchCopyW(pHome->rgszSegments[pHome->cSegments], ARRAYSIZE(pHome->rgszSegments[0]), szText);
        pHome->cSegments++;
    }
}

VOID NkGuiHomeAddRow(_Inout_ NK_HOME* pHome, _In_z_ PCWSTR szName, _In_z_ PCWSTR szDetail)
{
    if (pHome->cRows < NK_HOME_MAX_ROWS)
    {
        NK_HOME_ROW* pRow = &pHome->rgRows[pHome->cRows++];
        (VOID)StringCchCopyW(pRow->szName, ARRAYSIZE(pRow->szName), szName);
        (VOID)StringCchCopyW(pRow->szDetail, ARRAYSIZE(pRow->szDetail), szDetail);
    }
}

int NkGuiHomeSelectedRow(_In_ HWND hHome)
{
    NK_HOME_STATE* pState = HomeState(hHome);
    HWND hList = NULL;
    int iRow = -1;

    if (pState != NULL && pState->hPage != NULL)
    {
        hList = GetDlgItem(pState->hPage, IDC_HOME_LIST);
    }
    if (hList != NULL)
    {
        iRow = ListView_GetNextItem(hList, -1, LVNI_SELECTED);
    }
    return iRow;
}

// --- fonts, colors ------------------------------------------------------------------

static VOID FreeFonts(_Inout_ NK_HOME_STATE* pState)
{
    NkGuiDeleteFont(&pState->hTitle);
    NkGuiDeleteFont(&pState->hBold);
    NkGuiDeleteFont(&pState->hMono);
    NkGuiDeleteFont(&pState->hCode);
    NkGuiDeleteFont(&pState->hGlyph);
}

static VOID MakeFonts(_In_ HWND hDlg, _Inout_ NK_HOME_STATE* pState)
{
    LOGFONTW lf = { 0 };
    HFONT hFont = (HFONT)SendMessageW(hDlg, WM_GETFONT, 0, 0);

    FreeFonts(pState);
    if (hFont == NULL)
    {
        NK_TRACE(NkTraceWarning, L"the home dialog has no font: the system font is used");
        goto Cleanup;
    }
    if (GetObjectW(hFont, sizeof(lf), &lf) == 0)
    {
        NK_TRACE(NkTraceWarning, L"GetObjectW(font) failed: 0x%08X", NkHrLast());
        goto Cleanup;
    }
    pState->hTitle = NkGuiCreateFont(&lf, 4, 3, 0, NULL);
    pState->hBold = NkGuiCreateFont(&lf, 1, 1, FW_SEMIBOLD, NULL);
    pState->hMono = NkGuiCreateFont(&lf, 9, 10, 0, L"Consolas");
    pState->hCode = NkGuiCreateFont(&lf, 17, 10, 0, L"Consolas");
    pState->hGlyph = NkGuiCreateFont(&lf, 4, 3, 0, NkGuiGlyphFace(hDlg));

Cleanup:
    return;
}

// a brush kept until its color changes; NULL when it cannot be created
_Ret_maybenull_
static HBRUSH HomeBrush(_Inout_ NK_HOME_STATE* pState, _In_range_(0, 2) DWORD i, _In_ COLORREF color)
{
    if (pState->rghBrush[i] == NULL || pState->rgBrushColor[i] != color)
    {
        if (pState->rghBrush[i] != NULL)
        {
            (VOID)DeleteObject(pState->rghBrush[i]);
        }
        pState->rghBrush[i] = CreateSolidBrush(color);
        pState->rgBrushColor[i] = color;
        if (pState->rghBrush[i] == NULL)
        {
            NK_TRACE(NkTraceWarning, L"CreateSolidBrush failed: 0x%08X", NkHrLast());
        }
    }
    return pState->rghBrush[i];
}

// the color of the status line: an error, a success, else muted
static COLORREF StatusColor(_In_ const NK_HOME* pModel, _In_ const NK_PALETTE* pPalette)
{
    COLORREF color = pPalette->muted;

    if (pModel->fStatusError)
    {
        color = pPalette->danger;
    }
    else if (pModel->fStatusSuccess)
    {
        color = pPalette->ok;
    }
    return color;
}

// the color of step i: done, now, to come
static COLORREF StepColor(_In_ DWORD i, _In_ DWORD iStep, _In_ const NK_PALETTE* pPalette)
{
    COLORREF color = pPalette->faint;

    if (i < iStep)
    {
        color = pPalette->ok;
    }
    else if (i == iStep)
    {
        color = pPalette->fg;
    }
    return color;
}

// the text color of a static of the page or of the dialog; FALSE: not one of ours
_Success_(return != FALSE)
static BOOL StaticColor(_In_ int id, _In_ const NK_HOME* pModel, _In_ const NK_PALETTE* pPalette, _Out_ COLORREF* pColor)
{
    BOOL fOurs = TRUE;

    *pColor = pPalette->fg;
    switch (id)
    {
    case IDC_HOME_TITLE:
        *pColor = pPalette->accent;
        break;
    case IDC_HOME_TOP:
    case IDC_HOME_NAME:
    case IDC_HOME_CODE:
        *pColor = pPalette->fg;
        break;
    case IDC_HOME_META:
    case IDC_HOME_FOOT:
    case IDC_HOME_TOPPRINT:
    case IDC_HOME_BOXTEXT:
    case IDC_HOME_HINT:
    case IDC_HOME_LISTTITLE:
    case IDC_HOME_PREPTITLE:
    case IDC_HOME_PREPTITLE2:
        *pColor = pPalette->muted;
        break;
    case IDC_HOME_PREPNOTE:
        *pColor = pPalette->faint;
        break;
    case IDC_HOME_STEP1:
    case IDC_HOME_STEP2:
    case IDC_HOME_STEP3:
        *pColor = StepColor((DWORD)(id - IDC_HOME_STEP1), pModel->iStep, pPalette);
        break;
    case IDC_STATUS:
    case IDC_HOME_STATUSICON:
        *pColor = StatusColor(pModel, pPalette);
        break;
    default:
        fOurs = FALSE;
        break;
    }
    return fOurs;
}

// the colors of the texts of the page and of the dialog: before NkUiDialogProc
_Success_(return != FALSE)
static BOOL HomeCtlColor(_Inout_ NK_HOME_STATE* pState, _In_ WPARAM wParam, _In_ LPARAM lParam, _Out_ INT_PTR* pResult)
{
    const NK_PALETTE* pPalette = NkGuiPalette();
    const NK_HOME* pModel = &pState->Model;
    HDC hdc = (HDC)wParam;
    int id = GetDlgCtrlID((HWND)lParam);
    BOOL fDanger = pModel->band == NkBandDanger;
    COLORREF color = 0;
    BOOL fHandled = TRUE;

    *pResult = 0;
    switch (id)
    {
    case IDC_HOME_BAND:
    case IDC_HOME_BANDTEXT:
    case IDC_HOME_COUNTDOWN:
        (VOID)SetTextColor(hdc, fDanger ? pPalette->danger : pPalette->warn);
        (VOID)SetBkColor(hdc, fDanger ? pPalette->dangerBg : pPalette->warnBg);
        *pResult = (INT_PTR)HomeBrush(pState, NK_BRUSH_BAND, fDanger ? pPalette->dangerBg : pPalette->warnBg);
        break;
    case IDC_HOME_SEP:
    case IDC_HOME_PREPSEP:
        // a line: a static of one unit high
        *pResult = (INT_PTR)HomeBrush(pState, NK_BRUSH_LINE, pPalette->line);
        break;
    default:
        if (!StaticColor(id, pModel, pPalette, &color))
        {
            fHandled = FALSE;
            break;
        }
        (VOID)SetTextColor(hdc, color);
        (VOID)SetBkColor(hdc, pPalette->panel);
        *pResult = (INT_PTR)HomeBrush(pState, NK_BRUSH_PAGE, pPalette->panel);
        break;
    }
    return fHandled;
}

// --- showing the model --------------------------------------------------------------

// TRUE when pHome is the model shown but for the countdown of the band: that
// static alone is updated, every second while the vault is open
static BOOL UpdateCountdown(_In_ HWND hDlg, _Inout_ NK_HOME_STATE* pState, _In_ const NK_HOME* pHome)
{
    // static: the model is too large for the stack of a window procedure; the window thread only
    static NK_HOME s_compare;
    BOOL fCountdownOnly = FALSE;

    s_compare = *pHome;
    CopyMemory(s_compare.szBandRight, pState->Model.szBandRight, sizeof(s_compare.szBandRight));
    if (memcmp(&s_compare, &pState->Model, sizeof(NK_HOME)) != 0)
    {
        goto Cleanup;
    }
    fCountdownOnly = TRUE;
    if (wcscmp(pHome->szBandRight, pState->Model.szBandRight) != 0)
    {
        CopyMemory(pState->Model.szBandRight, pHome->szBandRight, sizeof(pState->Model.szBandRight));
        NkGuiSetText(GetDlgItem(hDlg, IDC_HOME_COUNTDOWN), pHome->szBandRight);
    }

Cleanup:
    return fCountdownOnly;
}

// a new status is read out as it shows
static VOID AnnounceStatus(_In_ HWND hHome, _Inout_ NK_HOME_STATE* pState, _In_ const NK_HOME* pHome)
{
    WCHAR szName[420];
    HWND hStatus = GetDlgItem(hHome, IDC_STATUS);

    if (hStatus == NULL)
    {
        goto Cleanup;
    }
    // read out by a screen reader: a long status is cut
    (VOID)StringCchPrintfW(szName, ARRAYSIZE(szName), L"%s%s", pHome->fStatusError ? L"Error: " : L"", pHome->szStatus);
    NkUiSetAccName(hStatus, szName);
    NkUiSetLive(hStatus, pHome->fStatusError);
    if (wcscmp(pState->szAnnounced, pHome->szStatus) != 0)
    {
        // compared only: a long status is cut the same way each time
        (VOID)StringCchCopyW(pState->szAnnounced, ARRAYSIZE(pState->szAnnounced), pHome->szStatus);
        NkUiAnnounce(hStatus);
    }

Cleanup:
    return;
}

VOID NkGuiHomeShow(_In_ HWND hHome, _In_ const NK_HOME* pHome)
{
    HWND hFocus = GetFocus();
    HWND hTarget = NULL;
    int idFocus = 0;
    BOOL fFocus = FALSE;
    NK_HOME_STATE* pState = HomeState(hHome);

    if (pState == NULL)
    {
        goto Cleanup;
    }
    if (pState->fShown && UpdateCountdown(hHome, pState, pHome))
    {
        goto Cleanup;
    }
    // the focus stays on the control of the same id, if any
    if (hFocus != NULL && (GetParent(hFocus) == hHome || (pState->hPage != NULL && GetParent(hFocus) == pState->hPage)))
    {
        idFocus = GetDlgCtrlID(hFocus);
    }
    fFocus = GetForegroundWindow() == hHome || !IsWindowVisible(hHome);
    (VOID)SendMessageW(hHome, WM_SETREDRAW, FALSE, 0);
    pState->Model = *pHome;
    pState->fShown = TRUE;
    NkGuiHomeApply(hHome, pState);
    AnnounceStatus(hHome, pState, pHome);
    (VOID)SendMessageW(hHome, WM_SETREDRAW, TRUE, 0);
    if (fFocus)
    {
        hTarget = NkGuiHomeFocusTarget(hHome, pState, idFocus);
    }
    if (hTarget != NULL)
    {
        (VOID)SendMessageW(hHome, WM_NEXTDLGCTL, (WPARAM)hTarget, TRUE);
    }
    (VOID)RedrawWindow(hHome, NULL, NULL, RDW_INVALIDATE | RDW_ERASE | RDW_ALLCHILDREN);

Cleanup:
    return;
}

// --- the page of the state ----------------------------------------------------------

// the link of the box copies the path; the list enables the buttons of its row,
// a double click or Enter runs the first one
static BOOL HomePageOnNotify(_In_ HWND hDlg, _In_ HWND hHome, _In_ const NK_HOME_STATE* pState, _In_ LPARAM lParam)
{
    const NMHDR* pHeader = (const NMHDR*)lParam;
    const NK_HOME* pModel = &pState->Model;
    BOOL fHandled = FALSE;

    if (NkGuiIsLinkClick(lParam, IDC_HOME_BOXLINK) && pModel->szPath[0] != L'\0')
    {
        NkGuiCopyText(hHome, pModel->szPath);
        fHandled = TRUE;
        goto Cleanup;
    }
    if (pHeader->idFrom != IDC_HOME_LIST)
    {
        goto Cleanup;
    }
    if (pHeader->code == LVN_ITEMCHANGED)
    {
        NkGuiHomeUpdateRowActions(hDlg, pModel);
    }
    else if ((pHeader->code == NM_DBLCLK || pHeader->code == NM_RETURN) && pModel->cRowActions > 0 &&
        ListView_GetNextItem(pHeader->hwndFrom, -1, LVNI_SELECTED) >= 0)
    {
        if (!PostMessageW(hHome, WM_COMMAND, MAKEWPARAM(pModel->rgidRowActions[0], BN_CLICKED), 0))
        {
            (VOID)NK_TRACE_HR(NkHrLast(), L"PostMessageW(WM_COMMAND %d)", pModel->rgidRowActions[0]);
        }
    }

Cleanup:
    return fHandled;
}

// the page: its colors and its command links as the dialog's, its clicks to the dialog
INT_PTR CALLBACK NkGuiHomePageProc(_In_ HWND hDlg, _In_ UINT message, _In_ WPARAM wParam, _In_ LPARAM lParam)
{
    INT_PTR result = 0;
    HWND hHome = GetParent(hDlg);
    NK_HOME_STATE* pState = HomeState(hHome);

    if (message == WM_CTLCOLORSTATIC && pState != NULL && HomeCtlColor(pState, wParam, lParam, &result))
    {
        goto Cleanup;
    }
    if (NkUiDialogProc(hDlg, message, wParam, lParam, &result))
    {
        goto Cleanup;
    }
    result = FALSE;
    switch (message)
    {
    case WM_INITDIALOG:
        // the focus is given by NkGuiHomeShow
        break;
    case WM_COMMAND:
        // posted: the command shows the next state, which destroys this page
        if (HIWORD(wParam) == BN_CLICKED && !PostMessageW(hHome, WM_COMMAND, MAKEWPARAM(LOWORD(wParam), BN_CLICKED), 0))
        {
            (VOID)NK_TRACE_HR(NkHrLast(), L"PostMessageW(WM_COMMAND %u)", (UINT)LOWORD(wParam));
        }
        result = TRUE;
        break;
    case WM_CONTEXTMENU:
        (VOID)SendMessageW(hHome, WM_CONTEXTMENU, wParam, lParam);
        result = TRUE;
        break;
    case WM_NOTIFY:
        if (pState != NULL)
        {
            result = HomePageOnNotify(hDlg, hHome, pState, lParam);
        }
        break;
    case WM_THEMECHANGED:
        if (GetDlgItem(hDlg, IDC_HOME_LIST) != NULL)
        {
            NkGuiHomeListColors(GetDlgItem(hDlg, IDC_HOME_LIST));
        }
        break;
    default:
        break;
    }

Cleanup:
    return result;
}

// --- the home dialog ----------------------------------------------------------------

_Ret_maybenull_
static HICON LoadAppIcon(_In_ int cx)
{
    HICON hIcon = (HICON)LoadImageW(g_hInstance, MAKEINTRESOURCEW(IDI_APP), IMAGE_ICON, cx, cx, 0);

    if (hIcon == NULL)
    {
        NK_TRACE(NkTraceWarning, L"LoadImageW(IDI_APP, %d) failed: 0x%08X", cx, NkHrLast());
    }
    return hIcon;
}

static VOID HomeOnInitDialog(_In_ HWND hDlg)
{
    UINT dpi = GetDpiForWindow(hDlg);
    NK_HOME_STATE* pState = NULL;

    g_hHome = hDlg;
    g_hSheet = hDlg;
    (VOID)SetWindowTextW(hDlg, g_szCaption);
    pState = (NK_HOME_STATE*)NkAlloc(sizeof(NK_HOME_STATE));
    if (pState == NULL)
    {
        (VOID)NK_TRACE_HR(E_OUTOFMEMORY, L"NkAlloc(home)");
        goto Cleanup;
    }
    if (!SetPropW(hDlg, NK_HOME_PROP, pState))
    {
        (VOID)NK_TRACE_HR(NkHrLast(), L"SetPropW(%s)", NK_HOME_PROP);
        goto Cleanup;
    }
    pState->hIconBig = LoadAppIcon(GetSystemMetricsForDpi(SM_CXICON, dpi));
    pState->hIconSmall = LoadAppIcon(GetSystemMetricsForDpi(SM_CXSMICON, dpi));
    (VOID)SendMessageW(hDlg, WM_SETICON, ICON_BIG, (LPARAM)pState->hIconBig);
    (VOID)SendMessageW(hDlg, WM_SETICON, ICON_SMALL, (LPARAM)pState->hIconSmall);
    NkGuiHomeCapture(hDlg, pState);
    MakeFonts(hDlg, pState);
    NkGuiHomeApplyFonts(hDlg, pState);
    // owned by the window from now on, freed at WM_DESTROY
    pState = NULL;

Cleanup:
    NkFree(pState);
}

// the art: a vault, a TPM, a key, in the colors of the theme
static BOOL HomeOnDrawItem(_In_ const NK_HOME_STATE* pState, _In_ const DRAWITEMSTRUCT* pDraw)
{
    const NK_PALETTE* pPalette = NkGuiPalette();
    RECT rc = pDraw->rcItem;
    int cx = rc.right - rc.left;
    int cy = rc.bottom - rc.top;
    int size = min(cx, cy);
    BOOL fDrawn = FALSE;

    if (pDraw->CtlID != IDC_HOME_ART)
    {
        goto Cleanup;
    }
    NkGuiFillColor(pDraw->hDC, &rc, pPalette->panel);
    NkGuiDrawArt(pDraw->hDC, rc.left + (cx - size) / 2, rc.top + (cy - size) / 2, size, pState->Model.art, pState->Model.badge, pPalette);
    fDrawn = TRUE;

Cleanup:
    return fDrawn;
}

// the certificate of the vault, as Windows shows it
static VOID ViewCertificate(_In_ HWND hDlg, _In_ PCCERT_CONTEXT pCert)
{
    CRYPTUI_VIEWCERTIFICATE_STRUCTW view = { sizeof(view) };
    BOOL fChanged = FALSE;

    view.hwndParent = hDlg;
    view.pCertContext = pCert;
    if (!CryptUIDlgViewCertificateW(&view, &fChanged) && GetLastError() != ERROR_CANCELLED)
    {
        (VOID)NK_TRACE_HR(NkHrLast(), L"CryptUIDlgViewCertificateW");
    }
}

// the links of the dialog: a click as that of a button; the thumbprint shows the certificate
static BOOL HomeOnNotify(_In_ HWND hDlg, _In_opt_ const NK_HOME_STATE* pState, _In_ const NMHDR* pHeader)
{
    BOOL fHandled = FALSE;

    if ((pHeader->code != NM_CLICK && pHeader->code != NM_RETURN) || GetParent(pHeader->hwndFrom) != hDlg || !NkGuiIsSysLink(pHeader->hwndFrom))
    {
        goto Cleanup;
    }
    if (pHeader->idFrom == IDC_ABOUT)
    {
        NkGuiShowNameStory(hDlg);
    }
    else if ((pHeader->idFrom == IDC_HOME_FOOT || pHeader->idFrom == IDC_HOME_TOPPRINT) && pState != NULL && pState->Model.pCert != NULL)
    {
        ViewCertificate(hDlg, pState->Model.pCert);
    }
    else if (!PostMessageW(hDlg, WM_COMMAND, MAKEWPARAM((UINT)pHeader->idFrom, BN_CLICKED), 0))
    {
        (VOID)NK_TRACE_HR(NkHrLast(), L"PostMessageW(WM_COMMAND %Iu)", pHeader->idFrom);
    }
    fHandled = TRUE;

Cleanup:
    return fHandled;
}

// where the context menu opens: at the mouse, or under the focus from the keyboard
static POINT ContextMenuPoint(_In_ HWND hDlg, _In_ LPARAM lParam)
{
    POINT pt = { GET_X_LPARAM(lParam), GET_Y_LPARAM(lParam) };
    RECT rc;
    HWND hFocus = NULL;

    if (lParam == -1)
    {
        hFocus = GetFocus();
        if (!GetWindowRect((hFocus != NULL) ? hFocus : hDlg, &rc))
        {
            NK_TRACE(NkTraceWarning, L"GetWindowRect failed: 0x%08X", NkHrLast());
            SetRectEmpty(&rc);
        }
        pt.x = rc.left;
        pt.y = rc.bottom;
    }
    return pt;
}

static VOID AppendMenuItem(_In_ HMENU hMenu, _In_ UINT_PTR uId, _In_z_ PCWSTR szText)
{
    if (!AppendMenuW(hMenu, MF_STRING, uId, szText))
    {
        NK_TRACE(NkTraceWarning, L"AppendMenuW(%s) failed: 0x%08X", szText, NkHrLast());
    }
}

// The path of the request, the status line and the code to read out, to paste in
// a ticket or a chat. FALSE when there is nothing to copy.
static BOOL HomeOnContextMenu(_In_ HWND hDlg, _In_ const NK_HOME_STATE* pState, _In_ LPARAM lParam)
{
    const NK_HOME* pModel = &pState->Model;
    POINT pt = ContextMenuPoint(hDlg, lParam);
    PCWSTR szCopy = NULL;
    HMENU hMenu = NULL;
    BOOL fHandled = FALSE;

    if (pModel->szStatus[0] == L'\0' && pModel->szCode[0] == L'\0' && pModel->szPath[0] == L'\0')
    {
        goto Cleanup;
    }
    fHandled = TRUE;
    hMenu = CreatePopupMenu();
    if (hMenu == NULL)
    {
        (VOID)NK_TRACE_HR(NkHrLast(), L"CreatePopupMenu");
        goto Cleanup;
    }
    if (pModel->szPath[0] != L'\0')
    {
        AppendMenuItem(hMenu, NK_COPY_PATH, L"Copy the &path of the request");
    }
    if (pModel->szStatus[0] != L'\0')
    {
        AppendMenuItem(hMenu, NK_COPY_STATUS, L"&Copy the status line");
    }
    // an em dash stands for no code yet
    if (pModel->szCode[0] != L'\0' && wcscmp(pModel->szCode, L"\x2014") != 0)
    {
        AppendMenuItem(hMenu, NK_COPY_CODE, L"Copy the c&ode to read out");
    }
    // 0: closed without a choice
    switch (TrackPopupMenu(hMenu, TPM_RETURNCMD | TPM_NONOTIFY, pt.x, pt.y, 0, hDlg, NULL))
    {
    case NK_COPY_STATUS:
        szCopy = pModel->szStatus;
        break;
    case NK_COPY_CODE:
        szCopy = pModel->szCode;
        break;
    case NK_COPY_PATH:
        szCopy = pModel->szPath;
        break;
    default:
        break;
    }
    if (szCopy != NULL)
    {
        NkGuiCopyText(hDlg, szCopy);
    }

Cleanup:
    if (hMenu != NULL)
    {
        (VOID)DestroyMenu(hMenu);
    }
    return fHandled;
}

// after a DPI change: the fonts, the page and the layout again
static VOID HomeOnRelayout(_In_ HWND hDlg, _Inout_ NK_HOME_STATE* pState)
{
    NK_HOME* pModel = (NK_HOME*)NkAlloc(sizeof(NK_HOME));

    MakeFonts(hDlg, pState);
    NkGuiHomeApplyFonts(hDlg, pState);
    if (pModel == NULL)
    {
        (VOID)NK_TRACE_HR(E_OUTOFMEMORY, L"NkAlloc(home model)");
        goto Cleanup;
    }
    *pModel = pState->Model;
    pState->fShown = FALSE;
    NkGuiHomeShow(hDlg, pModel);

Cleanup:
    NkFree(pModel);
}

static VOID HomeOnDestroy(_In_ HWND hDlg, _In_ NK_HOME_STATE* pState)
{
    FreeFonts(pState);
    for (DWORD i = 0; i < ARRAYSIZE(pState->rghBrush); i++)
    {
        if (pState->rghBrush[i] != NULL)
        {
            (VOID)DeleteObject(pState->rghBrush[i]);
        }
    }
    if (pState->hShield != NULL)
    {
        (VOID)DestroyIcon(pState->hShield);
    }
    if (pState->hIconBig != NULL)
    {
        (VOID)DestroyIcon(pState->hIconBig);
    }
    if (pState->hIconSmall != NULL)
    {
        (VOID)DestroyIcon(pState->hIconSmall);
    }
    (VOID)RemovePropW(hDlg, NK_HOME_PROP);
    NkFree(pState);
}

BOOL NkGuiHomeDialogProc(_In_ HWND hDlg, _In_ UINT message, _In_ WPARAM wParam, _In_ LPARAM lParam, _Out_ INT_PTR* pResult)
{
    NK_HOME_STATE* pState = HomeState(hDlg);
    BOOL fHandled = FALSE;

    *pResult = 0;
    switch (message)
    {
    case WM_INITDIALOG:
        // not handled: NkUiDialogProc goes on with the dialog; the focus is given by NkGuiHomeShow
        HomeOnInitDialog(hDlg);
        break;
    case WM_CLOSE:
        if (g_pfnQueryClose == NULL || g_pfnQueryClose())
        {
            (VOID)EndDialog(hDlg, 0);
        }
        fHandled = TRUE;
        break;
    case WM_CTLCOLORSTATIC:
        // *pResult: the brush
        fHandled = pState != NULL && HomeCtlColor(pState, wParam, lParam, pResult);
        break;
    case WM_DRAWITEM:
        fHandled = pState != NULL && HomeOnDrawItem(pState, (const DRAWITEMSTRUCT*)lParam);
        if (fHandled)
        {
            (VOID)SetWindowLongPtrW(hDlg, DWLP_MSGRESULT, TRUE);
        }
        break;
    case WM_NOTIFY:
        fHandled = HomeOnNotify(hDlg, pState, (const NMHDR*)lParam);
        break;
    case WM_CONTEXTMENU:
        fHandled = pState != NULL && HomeOnContextMenu(hDlg, pState, lParam);
        break;
    case WM_DPICHANGED:
        // the dialog scales its controls first; then the fonts, the page and the layout again
        (VOID)PostMessageW(hDlg, WM_NK_HOME_RELAYOUT, 0, 0);
        break;
    case WM_NK_HOME_RELAYOUT:
        if (pState != NULL && pState->fShown)
        {
            HomeOnRelayout(hDlg, pState);
        }
        fHandled = TRUE;
        break;
    case WM_SETTINGCHANGE:
    case WM_THEMECHANGED:
        if (pState != NULL)
        {
            (VOID)InvalidateRect(GetDlgItem(hDlg, IDC_HOME_ART), NULL, FALSE);
        }
        break;
    case WM_DESTROY:
        g_hHome = NULL;
        if (pState != NULL)
        {
            HomeOnDestroy(hDlg, pState);
        }
        break;
    default:
        break;
    }
    if (fHandled && message != WM_CTLCOLORSTATIC)
    {
        *pResult = TRUE;
    }
    return fHandled;
}
