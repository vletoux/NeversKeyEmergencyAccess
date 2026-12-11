// The check list: a scrolling list of what was checked, a summary, section titles
// and rows with their mark, a detail, a badge and up to two buttons, drawn in the
// colors of the theme. Its buttons send their WM_COMMAND to the parent.

#include "gui_internal.h"
#include <uxtheme.h>
#include <shellapi.h>
#include <shlobj.h>
#include <strsafe.h>

#define NK_LIST_CLASS   L"NeversKeyCheckList"
#define NK_LIST_PROP    L"NkList"
#define NK_HOT_PROP     L"NkHot"
#define NK_ROUND_ELLIPSE (-1)

// rgTop, rgHeight: Model.cRows entries; rghButton: room for NK_LIST_MAX_BUTTONS per row
typedef struct _NK_LIST_STATE {
    NK_LIST Model;              // pRows owned
    int* rgTop;                 // per row, in content coordinates
    int* rgHeight;
    int cySummary;
    int cyContent;
    int yScroll;
    HWND* rghButton;
    DWORD cButtons;
    HFONT hFont;                // font of the dialog, not owned
    HFONT hBold;
    HFONT hTitle;
    HFONT hSmall;
    HFONT hGlyph;
    HFONT hMarkGlyph;
    UINT dpi;
} NK_LIST_STATE;

// --- drawing helpers ---------------------------------------------------------------

static VOID DrawTextIn(_In_ HDC hdc, _In_opt_ HFONT hFont, _In_ COLORREF color, _In_z_ PCWSTR sz, _In_ RECT rc, _In_ UINT uFormat)
{
    HGDIOBJ hOld = NULL;

    if (hFont != NULL)
    {
        hOld = SelectObject(hdc, hFont);
    }
    (VOID)SetBkMode(hdc, TRANSPARENT);
    (VOID)SetTextColor(hdc, color);
    (VOID)DrawTextW(hdc, sz, -1, &rc, uFormat | DT_NOPREFIX);
    if (hOld != NULL)
    {
        (VOID)SelectObject(hdc, hOld);
    }
}

// a rounded rectangle, or an ellipse (iRadius NK_ROUND_ELLIPSE), filled
static VOID PaintRound(_In_ HDC hdc, _In_ const RECT* prc, _In_ int iPenStyle, _In_ int cxPen, _In_ COLORREF crPen, _In_ COLORREF crFill,
    _In_ int iRadius)
{
    HPEN hPen = CreatePen(iPenStyle, cxPen, crPen);
    HBRUSH hBrush = CreateSolidBrush(crFill);
    HGDIOBJ hOldPen = NULL;
    HGDIOBJ hOldBrush = NULL;

    if (hPen == NULL || hBrush == NULL)
    {
        NK_TRACE(NkTraceWarning, L"CreatePen or CreateSolidBrush failed: 0x%08X", NkHrLast());
        goto Cleanup;
    }
    hOldPen = SelectObject(hdc, hPen);
    hOldBrush = SelectObject(hdc, hBrush);
    if (iRadius == NK_ROUND_ELLIPSE)
    {
        (VOID)Ellipse(hdc, prc->left, prc->top, prc->right, prc->bottom);
    }
    else
    {
        (VOID)RoundRect(hdc, prc->left, prc->top, prc->right, prc->bottom, iRadius, iRadius);
    }

Cleanup:
    if (hOldPen != NULL)
    {
        (VOID)SelectObject(hdc, hOldPen);
    }
    if (hOldBrush != NULL)
    {
        (VOID)SelectObject(hdc, hOldBrush);
    }
    if (hPen != NULL)
    {
        (VOID)DeleteObject(hPen);
    }
    if (hBrush != NULL)
    {
        (VOID)DeleteObject(hBrush);
    }
}

static VOID DrawShield(_In_ HDC hdc, _In_ int x, _In_ int y, _In_ int size)
{
    SHSTOCKICONINFO info = { sizeof(info) };
    HRESULT hr = SHGetStockIconInfo(SIID_SHIELD, SHGSI_ICON | SHGSI_SMALLICON, &info);

    if (FAILED(hr))
    {
        NK_TRACE(NkTraceWarning, L"SHGetStockIconInfo(SIID_SHIELD) failed: 0x%08X", hr);
        info.hIcon = NULL;
        goto Cleanup;
    }
    if (info.hIcon == NULL)
    {
        NK_TRACE(NkTraceWarning, L"SHGetStockIconInfo(SIID_SHIELD) gave no icon");
        goto Cleanup;
    }
    if (!DrawIconEx(hdc, x, y, info.hIcon, size, size, 0, NULL, DI_NORMAL))
    {
        NK_TRACE(NkTraceWarning, L"DrawIconEx(shield) failed: 0x%08X", NkHrLast());
        goto Cleanup;
    }

Cleanup:
    if (info.hIcon != NULL)
    {
        (VOID)DestroyIcon(info.hIcon);
    }
}

// The buttons of the check list are push buttons drawn by their parent through
// custom draw: owner-drawn ones would be panes for UI Automation (Narrator), and
// Enter would not press the one that has the focus. The drawing code takes the
// DRAWITEMSTRUCT it had as owner-drawn buttons.
_Success_(return != FALSE)
static BOOL CustomDrawItem(_In_ const NMCUSTOMDRAW* pcd, _Out_ DRAWITEMSTRUCT* pDraw)
{
    BOOL fDraw = FALSE;

    ZeroMemory(pDraw, sizeof(*pDraw));
    if (pcd->hdr.code != NM_CUSTOMDRAW || pcd->dwDrawStage != CDDS_PREPAINT)
    {
        goto Cleanup;
    }
    pDraw->CtlType = ODT_BUTTON;
    pDraw->CtlID = (UINT)pcd->hdr.idFrom;
    pDraw->itemAction = ODA_DRAWENTIRE;
    if ((pcd->uItemState & CDIS_SELECTED) != 0)
    {
        pDraw->itemState |= ODS_SELECTED;
    }
    if ((pcd->uItemState & CDIS_FOCUS) != 0)
    {
        pDraw->itemState |= ODS_FOCUS;
    }
    if ((pcd->uItemState & CDIS_DISABLED) != 0)
    {
        pDraw->itemState |= ODS_DISABLED;
    }
    pDraw->hwndItem = pcd->hdr.hwndFrom;
    pDraw->hDC = pcd->hdc;
    pDraw->rcItem = pcd->rc;
    fDraw = TRUE;

Cleanup:
    return fDraw;
}

// a button of the list drawn hot while the mouse is over it
static LRESULT CALLBACK HotSubclassProc(_In_ HWND hWnd, _In_ UINT message, _In_ WPARAM wParam, _In_ LPARAM lParam, _In_ UINT_PTR uId,
    _In_ DWORD_PTR dwRefData)
{
    UNREFERENCED_PARAMETER(uId);
    UNREFERENCED_PARAMETER(dwRefData);
    switch (message)
    {
    case WM_MOUSEMOVE:
        if (GetPropW(hWnd, NK_HOT_PROP) == NULL)
        {
            TRACKMOUSEEVENT tme = { sizeof(tme), TME_LEAVE, hWnd, 0 };
            if (!SetPropW(hWnd, NK_HOT_PROP, (HANDLE)1) || !TrackMouseEvent(&tme))
            {
                NK_TRACE(NkTraceWarning, L"SetPropW or TrackMouseEvent failed: 0x%08X", NkHrLast());
            }
            (VOID)InvalidateRect(hWnd, NULL, FALSE);
        }
        break;
    case WM_MOUSELEAVE:
        (VOID)RemovePropW(hWnd, NK_HOT_PROP);
        (VOID)InvalidateRect(hWnd, NULL, FALSE);
        break;
    case WM_NCDESTROY:
        (VOID)RemovePropW(hWnd, NK_HOT_PROP);
        (VOID)RemoveWindowSubclass(hWnd, HotSubclassProc, 0);
        break;
    default:
        break;
    }
    return DefSubclassProc(hWnd, message, wParam, lParam);
}

// --- the model ------------------------------------------------------------------------

static NK_LIST_STATE* ListState(_In_ HWND hWnd)
{
    return (NK_LIST_STATE*)GetPropW(hWnd, NK_LIST_PROP);
}

static int LPx(_In_ const NK_LIST_STATE* pState, _In_ int v)
{
    return MulDiv(v, (int)pState->dpi, 96);
}

_Ret_maybenull_
NK_LIST_ROW* NkListAddRow(_Inout_ NK_LIST* pList, _In_ DWORD cMax, _In_ DWORD dwFlags, _In_ NK_MARK mark, _In_z_ PCWSTR szText,
    _In_opt_z_ PCWSTR szDetail)
{
    NK_LIST_ROW* pRow = NULL;

    if (pList->cRows >= cMax)
    {
        goto Cleanup;
    }
    pRow = &pList->pRows[pList->cRows++];
    ZeroMemory(pRow, sizeof(*pRow));
    pRow->dwFlags = dwFlags;
    pRow->mark = mark;
    // shown to the user: a long text is cut
    (VOID)StringCchCopyW(pRow->szText, ARRAYSIZE(pRow->szText), szText);
    if (szDetail != NULL)
    {
        (VOID)StringCchCopyW(pRow->szDetail, ARRAYSIZE(pRow->szDetail), szDetail);
    }

Cleanup:
    return pRow;
}

VOID NkListAddButton(_Inout_ NK_LIST_ROW* pRow, _In_ int id, _In_ DWORD dwFlags, _In_z_ PCWSTR szText)
{
    if (pRow->cButtons < NK_LIST_MAX_BUTTONS)
    {
        NK_LIST_BUTTON* pButton = &pRow->rgButtons[pRow->cButtons++];
        pButton->id = id;
        pButton->dwFlags = dwFlags;
        (VOID)StringCchCopyW(pButton->szText, ARRAYSIZE(pButton->szText), szText);
    }
}

static VOID MarkColors(_In_ const NK_PALETTE* pPalette, _In_ NK_MARK mark, _Out_ COLORREF* pFg, _Out_ COLORREF* pBg)
{
    switch (mark)
    {
    case NkMarkOk:
        *pFg = pPalette->ok;
        *pBg = pPalette->okBg;
        break;
    case NkMarkInfo:
        *pFg = pPalette->accent;
        *pBg = pPalette->accentBg;
        break;
    case NkMarkWarning:
        *pFg = pPalette->warn;
        *pBg = pPalette->warnBg;
        break;
    case NkMarkFailed:
    case NkMarkSecurity:
        *pFg = pPalette->danger;
        *pBg = pPalette->dangerBg;
        break;
    default:
        *pFg = pPalette->faint;
        *pBg = pPalette->hover;
        break;
    }
}

// the color of a step's sentence
static COLORREF WrapTextColor(_In_ const NK_PALETTE* pPalette, _In_ NK_MARK mark)
{
    COLORREF color = pPalette->fg;

    if (mark == NkMarkFailed)
    {
        color = pPalette->danger;
    }
    else if (mark == NkMarkMuted)
    {
        color = pPalette->muted;
    }
    return color;
}

// the color of the detail under a row
static COLORREF DetailColor(_In_ const NK_PALETTE* pPalette, _In_ NK_MARK mark)
{
    COLORREF color = pPalette->muted;

    if (mark == NkMarkFailed || mark == NkMarkSecurity)
    {
        color = pPalette->danger;
    }
    else if (mark == NkMarkWarning)
    {
        color = pPalette->warn;
    }
    return color;
}

static VOID ListFreeFonts(_Inout_ NK_LIST_STATE* pState)
{
    NkGuiDeleteFont(&pState->hBold);
    NkGuiDeleteFont(&pState->hTitle);
    NkGuiDeleteFont(&pState->hSmall);
    NkGuiDeleteFont(&pState->hGlyph);
    NkGuiDeleteFont(&pState->hMarkGlyph);
}

static VOID ListMakeFonts(_In_ HWND hWnd, _Inout_ NK_LIST_STATE* pState)
{
    LOGFONTW lf = { 0 };
    PCWSTR szGlyphFace = NULL;

    ListFreeFonts(pState);
    pState->dpi = GetDpiForWindow(hWnd);
    pState->hFont = (HFONT)SendMessageW(GetParent(hWnd), WM_GETFONT, 0, 0);
    if (pState->hFont == NULL)
    {
        NK_TRACE(NkTraceWarning, L"the parent of the check list has no font: the system font is used");
        goto Cleanup;
    }
    if (GetObjectW(pState->hFont, sizeof(lf), &lf) == 0)
    {
        NK_TRACE(NkTraceWarning, L"GetObjectW(font) failed: 0x%08X", NkHrLast());
        goto Cleanup;
    }
    szGlyphFace = NkGuiGlyphFace(hWnd);
    pState->hBold = NkGuiCreateFont(&lf, 1, 1, FW_SEMIBOLD, NULL);
    pState->hTitle = NkGuiCreateFont(&lf, 5, 4, FW_SEMIBOLD, NULL);
    pState->hSmall = NkGuiCreateFont(&lf, 9, 10, 0, NULL);
    pState->hGlyph = NkGuiCreateFont(&lf, 4, 3, 0, szGlyphFace);
    pState->hMarkGlyph = NkGuiCreateFont(&lf, 3, 4, 0, szGlyphFace);

Cleanup:
    return;
}

static const NK_LIST_BUTTON* ListFindButton(_In_ const NK_LIST_STATE* pState, _In_ int id)
{
    const NK_LIST_BUTTON* pFound = NULL;

    for (DWORD i = 0; i < pState->Model.cRows && pFound == NULL; i++)
    {
        const NK_LIST_ROW* pRow = &pState->Model.pRows[i];
        for (DWORD j = 0; j < pRow->cButtons; j++)
        {
            if (pRow->rgButtons[j].id == id)
            {
                pFound = &pRow->rgButtons[j];
                break;
            }
        }
    }
    return pFound;
}

static int ListButtonWidth(_In_ HWND hWnd, _In_ const NK_LIST_STATE* pState, _In_ const NK_LIST_BUTTON* pButton)
{
    int cx = NkGuiTextWidth(hWnd, pState->hFont, pButton->szText) + LPx(pState, 24);

    if ((pButton->dwFlags & NK_ACT_SHIELD) != 0)
    {
        cx += LPx(pState, 20);
    }
    return cx;
}

// where the text of a row ends: left of its badge and its buttons
static int ListTextRight(_In_ HWND hWnd, _In_ const NK_LIST_STATE* pState, _In_ const NK_LIST_ROW* pRow, _In_ int xRight)
{
    int x = xRight - LPx(pState, 8);

    for (DWORD j = 0; j < pRow->cButtons; j++)
    {
        x -= ListButtonWidth(hWnd, pState, &pRow->rgButtons[j]) + LPx(pState, 6);
    }
    if (pRow->szBadge[0] != L'\0')
    {
        x -= NkGuiTextWidth(hWnd, pState->hSmall, pRow->szBadge) + LPx(pState, 16) + LPx(pState, 8);
    }
    return x;
}

// --- layout -------------------------------------------------------------------------

// the height of a row; hdc has the small font selected, NULL: not measured
static int ListRowHeight(_In_ HWND hWnd, _In_opt_ HDC hdc, _In_ const NK_LIST_STATE* pState, _In_ const NK_LIST_ROW* pRow, _In_ int xRight)
{
    int xTextLeft = LPx(pState, 40);
    int xTextRight = max(xTextLeft + LPx(pState, 40), ListTextRight(hWnd, pState, pRow, xRight));
    RECT rcCalc = { xTextLeft, 0, xTextRight, 0 };
    int cy = 0;

    if ((pRow->dwFlags & NK_ROW_HEADER) != 0)
    {
        cy = LPx(pState, 30);
    }
    else if ((pRow->dwFlags & NK_ROW_WRAP) != 0)
    {
        // a step: its sentence over as many lines as it needs
        if (hdc != NULL)
        {
            HGDIOBJ hPrevious = SelectObject(hdc, pState->hFont);
            (VOID)DrawTextW(hdc, pRow->szText, -1, &rcCalc, DT_CALCRECT | DT_WORDBREAK | DT_NOPREFIX);
            (VOID)SelectObject(hdc, hPrevious);
        }
        cy = max(LPx(pState, 34), LPx(pState, 9) + rcCalc.bottom + LPx(pState, 9));
    }
    else
    {
        if (pRow->szDetail[0] != L'\0' && hdc != NULL)
        {
            (VOID)DrawTextW(hdc, pRow->szDetail, -1, &rcCalc, DT_CALCRECT | DT_WORDBREAK | DT_NOPREFIX);
        }
        cy = max(LPx(pState, 40), LPx(pState, 8) + LPx(pState, 18) + rcCalc.bottom + LPx(pState, 8));
    }
    return cy;
}

// the buttons, right-aligned in their row
static VOID ListPlaceButtons(_In_ HWND hWnd, _In_ const NK_LIST_STATE* pState, _In_ int xRight)
{
    for (DWORD i = 0; i < pState->Model.cRows; i++)
    {
        const NK_LIST_ROW* pRow = &pState->Model.pRows[i];
        int x = xRight - LPx(pState, 8);
        int cy = LPx(pState, 26);
        int yButton = pState->rgTop[i] - pState->yScroll + LPx(pState, 7);
        for (DWORD j = 0; j < pRow->cButtons; j++)
        {
            int cx = ListButtonWidth(hWnd, pState, &pRow->rgButtons[j]);
            HWND hButton = GetDlgItem(hWnd, pRow->rgButtons[j].id);
            x -= cx;
            if (hButton != NULL)
            {
                (VOID)SetWindowPos(hButton, NULL, x, yButton, cx, cy, SWP_NOZORDER | SWP_NOACTIVATE);
            }
            x -= LPx(pState, 6);
        }
    }
}

static VOID ListLayoutOnce(_In_ HWND hWnd, _Inout_ NK_LIST_STATE* pState)
{
    RECT rc;
    HGDIOBJ hOld = NULL;
    int y = 0;
    HDC hdc = GetDC(hWnd);

    NkGuiClientRect(hWnd, &rc);
    if (hdc == NULL)
    {
        NK_TRACE(NkTraceWarning, L"GetDC failed, rows not measured: 0x%08X", NkHrLast());
    }
    else
    {
        hOld = SelectObject(hdc, pState->hSmall);
    }
    pState->cySummary = 0;
    if (pState->Model.mark != NkMarkNone)
    {
        pState->cySummary = LPx(pState, 56);
        y = pState->cySummary + LPx(pState, 6);
    }
    for (DWORD i = 0; i < pState->Model.cRows; i++)
    {
        pState->rgTop[i] = y;
        pState->rgHeight[i] = ListRowHeight(hWnd, hdc, pState, &pState->Model.pRows[i], rc.right);
        y += pState->rgHeight[i];
    }
    if (hOld != NULL)
    {
        (VOID)SelectObject(hdc, hOld);
    }
    if (hdc != NULL)
    {
        (VOID)ReleaseDC(hWnd, hdc);
    }
    pState->cyContent = y + LPx(pState, 4);
    pState->yScroll = min(max(pState->yScroll, 0), max(0, pState->cyContent - rc.bottom));
    ListPlaceButtons(hWnd, pState, rc.right);
}

static VOID ListLayout(_In_ HWND hWnd, _Inout_ NK_LIST_STATE* pState)
{
    // twice when the scroll bar comes or goes: the width changes
    for (int iPass = 0; iPass < 2; iPass++)
    {
        RECT rcBefore;
        RECT rcAfter;
        NkGuiClientRect(hWnd, &rcBefore);
        ListLayoutOnce(hWnd, pState);
        SCROLLINFO si = { sizeof(si), SIF_RANGE | SIF_PAGE | SIF_POS, 0, pState->cyContent - 1, (UINT)rcBefore.bottom, pState->yScroll, 0 };
        (VOID)SetScrollInfo(hWnd, SB_VERT, &si, TRUE);
        NkGuiClientRect(hWnd, &rcAfter);
        if (rcAfter.right == rcBefore.right)
        {
            break;
        }
    }
    (VOID)InvalidateRect(hWnd, NULL, FALSE);
}

static VOID ListScrollTo(_In_ HWND hWnd, _Inout_ NK_LIST_STATE* pState, _In_ int y)
{
    RECT rc;
    int yNew = 0;

    NkGuiClientRect(hWnd, &rc);
    yNew = min(max(y, 0), max(0, pState->cyContent - rc.bottom));
    if (yNew != pState->yScroll)
    {
        pState->yScroll = yNew;
        ListLayout(hWnd, pState);
        (VOID)RedrawWindow(hWnd, NULL, NULL, RDW_INVALIDATE | RDW_ALLCHILDREN);
    }
}

VOID NkListScrollToEnd(_In_ HWND hList)
{
    NK_LIST_STATE* pState = ListState(hList);

    if (pState != NULL)
    {
        ListScrollTo(hList, pState, pState->cyContent);
    }
}

// --- painting -----------------------------------------------------------------------

// one family of imageres: 1402 error, 1403 warning, 1405 success; 0: none
static int ImageresIcon(_In_ NK_MARK mark)
{
    int id = 0;

    switch (mark)
    {
    case NkMarkOk:
        id = 1405;
        break;
    case NkMarkFailed:
        id = 1402;
        break;
    case NkMarkWarning:
        id = 1403;
        break;
    default:
        break;
    }
    return id;
}

_Ret_maybenull_
static HICON LoadImageresIcon(_In_ int id, _In_ int px)
{
    WCHAR szSystem[MAX_PATH];
    WCHAR szPath[MAX_PATH];
    HICON hIcon = NULL;
    HRESULT hr = S_OK;

    if (GetSystemDirectoryW(szSystem, ARRAYSIZE(szSystem)) == 0)
    {
        hr = NK_TRACE_HR(NkHrLast(), L"GetSystemDirectoryW");
        goto Cleanup;
    }
    hr = NkPathCombine(szPath, ARRAYSIZE(szPath), szSystem, L"imageres.dll");
    if (FAILED(hr))
    {
        hr = NK_TRACE_HR(hr, L"NkPathCombine(%s, imageres.dll)", szSystem);
        goto Cleanup;
    }
    hr = SHDefExtractIconW(szPath, -id, 0, &hIcon, NULL, MAKELONG(px, px));
    if (hr != S_OK)
    {
        NK_TRACE(NkTraceWarning, L"SHDefExtractIconW(%s, %d) failed: 0x%08X", szPath, -id, hr);
        hIcon = NULL;
        goto Cleanup;
    }

Cleanup:
    return hIcon;
}

_Ret_maybenull_
static HICON LoadStockMarkIcon(_In_ NK_MARK mark, _In_ int px)
{
    static const SHSTOCKICONID s_rgSiid[] = { SIID_INFO, SIID_INFO, SIID_INFO, SIID_WARNING, SIID_ERROR, SIID_SHIELD };
    SHSTOCKICONINFO info = { sizeof(info) };
    HICON hIcon = NULL;
    HRESULT hr = S_OK;

    if ((DWORD)mark >= ARRAYSIZE(s_rgSiid))
    {
        goto Cleanup;
    }
    hr = SHGetStockIconInfo(s_rgSiid[mark], SHGSI_ICONLOCATION, &info);
    if (FAILED(hr))
    {
        NK_TRACE(NkTraceWarning, L"SHGetStockIconInfo(%d) failed: 0x%08X", (int)s_rgSiid[mark], hr);
        goto Cleanup;
    }
    hr = SHDefExtractIconW(info.szPath, info.iIcon, 0, &hIcon, NULL, MAKELONG(px, px));
    if (hr != S_OK)
    {
        NK_TRACE(NkTraceWarning, L"SHDefExtractIconW(%s, %d) failed: 0x%08X", info.szPath, info.iIcon, hr);
        hIcon = NULL;
        goto Cleanup;
    }

Cleanup:
    return hIcon;
}

// The marks are the icons of Windows: imageres 1402, 1403, 1405 (error,
// warning, success, one family), else the stock icons the UAC shield comes
// from (information, shield). Kept per mark and size, for the process.
_Ret_maybenull_
static HICON MarkIcon(_In_ NK_MARK mark, _In_ int px)
{
    static HICON s_rghIcon[NkMarkMuted + 1];
    static int s_rgpx[NkMarkMuted + 1];
    HICON hIcon = NULL;

    if (mark <= NkMarkNone || mark >= NkMarkMuted)
    {
        goto Cleanup;
    }
    if (s_rghIcon[mark] != NULL && s_rgpx[mark] == px)
    {
        hIcon = s_rghIcon[mark];
        goto Cleanup;
    }
    if (s_rghIcon[mark] != NULL)
    {
        (VOID)DestroyIcon(s_rghIcon[mark]);
        s_rghIcon[mark] = NULL;
    }
    if (ImageresIcon(mark) != 0)
    {
        hIcon = LoadImageresIcon(ImageresIcon(mark), px);
    }
    if (hIcon == NULL)
    {
        hIcon = LoadStockMarkIcon(mark, px);
    }
    s_rghIcon[mark] = hIcon;
    s_rgpx[mark] = px;

Cleanup:
    return hIcon;
}

// our round mark, when the icon of Windows cannot be used
static VOID PaintRoundMark(_In_ HDC hdc, _In_ const NK_LIST_STATE* pState, _In_ const NK_PALETTE* pPalette, _In_ NK_MARK mark,
    _In_ const RECT* prc, _In_opt_ HFONT hGlyph)
{
    COLORREF crFg;
    COLORREF crBg;
    PCWSTR szGlyph = NULL;
    PCWSTR szText = L"\x2013";

    MarkColors(pPalette, mark, &crFg, &crBg);
    PaintRound(hdc, prc, PS_SOLID, LPx(pState, 1), crFg, crBg, NK_ROUND_ELLIPSE);
    switch (mark)
    {
    case NkMarkOk:
        szGlyph = L"\xE73E";
        break;
    case NkMarkFailed:
        szGlyph = L"\xE711";
        break;
    case NkMarkSecurity:
        szGlyph = L"\xEA18";
        break;
    case NkMarkWarning:
        szText = L"!";
        break;
    case NkMarkInfo:
        szText = L"i";
        break;
    default:
        break;
    }
    if (szGlyph != NULL)
    {
        DrawTextIn(hdc, hGlyph, crFg, szGlyph, *prc, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
    }
    else
    {
        DrawTextIn(hdc, pState->hBold, crFg, szText, *prc, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
    }
}

static VOID PaintMark(_In_ HDC hdc, _In_ const NK_LIST_STATE* pState, _In_ const NK_PALETTE* pPalette, _In_ NK_MARK mark, _In_ int x, _In_ int y,
    _In_ int d, _In_opt_ HFONT hGlyph)
{
    // the icon of Windows, our round mark only when it cannot be loaded; high
    // contrast keeps the colors the person chose
    int px = LPx(pState, 20);
    HICON hIcon = NULL;
    RECT rc = { x, y, x + d, y + d };

    if (d >= LPx(pState, 28))
    {
        px = LPx(pState, 32);
    }
    if (!NkUiHighContrast())
    {
        hIcon = MarkIcon(mark, px);
    }
    if (hIcon == NULL || !DrawIconEx(hdc, x + (d - px) / 2, y + (d - px) / 2, hIcon, px, px, 0, NULL, DI_NORMAL))
    {
        PaintRoundMark(hdc, pState, pPalette, mark, &rc, hGlyph);
    }
}

static VOID PaintSummary(_In_ HDC hdc, _In_ const NK_LIST_STATE* pState, _In_ const NK_PALETTE* pPalette, _In_ int cxClient)
{
    const NK_LIST* pModel = &pState->Model;
    COLORREF crFg;
    COLORREF crBg;
    int d = LPx(pState, 30);
    RECT rcBox = { 0, -pState->yScroll, cxClient, -pState->yScroll + pState->cySummary };
    RECT rcTitle = { LPx(pState, 52), rcBox.top + LPx(pState, 8), cxClient - LPx(pState, 10), rcBox.top + LPx(pState, 30) };
    RECT rcDetail = { rcTitle.left, rcTitle.bottom, rcTitle.right, rcBox.bottom - LPx(pState, 6) };

    MarkColors(pPalette, pModel->mark, &crFg, &crBg);
    PaintRound(hdc, &rcBox, PS_INSIDEFRAME, 1, crBg, crBg, LPx(pState, 8));
    PaintMark(hdc, pState, pPalette, pModel->mark, LPx(pState, 12), rcBox.top + (pState->cySummary - d) / 2, d, pState->hGlyph);
    DrawTextIn(hdc, pState->hTitle, crFg, pModel->szSummary, rcTitle, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
    DrawTextIn(hdc, pState->hSmall, crFg, pModel->szSummaryDetail, rcDetail, DT_LEFT | DT_TOP | DT_SINGLELINE | DT_END_ELLIPSIS);
}

// the text of a row on one line, its detail under it, its badge right of it
static VOID PaintRowText(_In_ HWND hWnd, _In_ HDC hdc, _In_ const NK_LIST_STATE* pState, _In_ const NK_PALETTE* pPalette,
    _In_ const NK_LIST_ROW* pRow, _In_ int yTop, _In_ int yBottom, _In_ int xTextRight)
{
    int xTextLeft = LPx(pState, 40);
    RECT rcText = { xTextLeft, yTop + LPx(pState, 8), xTextRight, yTop + LPx(pState, 30) };
    COLORREF crText = pPalette->fg;

    if (pRow->mark == NkMarkMuted)
    {
        crText = pPalette->muted;
    }
    DrawTextIn(hdc, pState->hFont, crText, pRow->szText, rcText, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
    if (pRow->szDetail[0] != L'\0')
    {
        RECT rcDetail = { xTextLeft, yTop + LPx(pState, 26), max(xTextLeft + LPx(pState, 40), xTextRight), yBottom - LPx(pState, 4) };
        DrawTextIn(hdc, pState->hSmall, DetailColor(pPalette, pRow->mark), pRow->szDetail, rcDetail, DT_LEFT | DT_TOP | DT_WORDBREAK);
    }
    if (pRow->szBadge[0] != L'\0')
    {
        COLORREF crFg;
        COLORREF crBg;
        int cx = NkGuiTextWidth(hWnd, pState->hSmall, pRow->szBadge) + LPx(pState, 16);
        RECT rcBadge = { xTextRight + LPx(pState, 8), yTop + LPx(pState, 11), xTextRight + LPx(pState, 8) + cx, yTop + LPx(pState, 29) };
        MarkColors(pPalette, pRow->badge, &crFg, &crBg);
        PaintRound(hdc, &rcBadge, PS_INSIDEFRAME, 1, crBg, crBg, LPx(pState, 18));
        DrawTextIn(hdc, pState->hSmall, crFg, pRow->szBadge, rcBadge, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
    }
}

// a row between yTop and yBottom: its mark, then its sentence or its text
static VOID PaintRow(_In_ HWND hWnd, _In_ HDC hdc, _In_ const NK_LIST_STATE* pState, _In_ const NK_PALETTE* pPalette,
    _In_ const NK_LIST_ROW* pRow, _In_ int yTop, _In_ int yBottom, _In_ int cxClient)
{
    int xTextLeft = LPx(pState, 40);
    int d = LPx(pState, 22);
    int yMark = yTop + LPx(pState, 9);
    int xTextRight = ListTextRight(hWnd, pState, pRow, cxClient);

    if ((pRow->dwFlags & NK_ROW_CERT) != 0)
    {
        COLORREF crFg;
        COLORREF crBg;
        RECT rcGlyph = { LPx(pState, 6), yMark, LPx(pState, 6) + d, yMark + d };
        MarkColors(pPalette, pRow->mark, &crFg, &crBg);
        DrawTextIn(hdc, pState->hGlyph, crFg, L"\xEB95", rcGlyph, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
    }
    else
    {
        PaintMark(hdc, pState, pPalette, pRow->mark, LPx(pState, 6), yMark, d, pState->hMarkGlyph);
    }
    if ((pRow->dwFlags & NK_ROW_WRAP) != 0)
    {
        RECT rcWrap = { xTextLeft, yTop + LPx(pState, 9), max(xTextLeft + LPx(pState, 40), xTextRight), yBottom };
        DrawTextIn(hdc, pState->hFont, WrapTextColor(pPalette, pRow->mark), pRow->szText, rcWrap, DT_LEFT | DT_TOP | DT_WORDBREAK);
    }
    else
    {
        PaintRowText(hWnd, hdc, pState, pPalette, pRow, yTop, yBottom, xTextRight);
    }
}

static VOID PaintList(_In_ HWND hWnd, _In_ HDC hdc, _In_ const NK_LIST_STATE* pState)
{
    const NK_PALETTE* pPalette = NkGuiPalette();
    const NK_LIST* pModel = &pState->Model;
    RECT rc;

    NkGuiClientRect(hWnd, &rc);
    NkGuiFillColor(hdc, &rc, pPalette->panel);
    if (pModel->mark != NkMarkNone)
    {
        PaintSummary(hdc, pState, pPalette, rc.right);
    }
    for (DWORD i = 0; i < pModel->cRows; i++)
    {
        const NK_LIST_ROW* pRow = &pModel->pRows[i];
        int yTop = pState->rgTop[i] - pState->yScroll;
        int yBottom = yTop + pState->rgHeight[i];
        if (yBottom < 0 || yTop > rc.bottom)
        {
            continue;
        }
        if ((pRow->dwFlags & NK_ROW_HEADER) != 0)
        {
            RECT rcText = { 0, yTop + LPx(pState, 8), rc.right, yBottom - LPx(pState, 2) };
            RECT rcLine = { 0, yBottom - 1, rc.right, yBottom };
            DrawTextIn(hdc, pState->hBold, pPalette->muted, pRow->szText, rcText, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
            NkGuiFillColor(hdc, &rcLine, pPalette->lineStrong);
            continue;
        }
        if (i + 1 < pModel->cRows && (pModel->pRows[i + 1].dwFlags & NK_ROW_HEADER) == 0)
        {
            RECT rcLine = { LPx(pState, 40), yBottom - 1, rc.right, yBottom };
            NkGuiFillColor(hdc, &rcLine, pPalette->line);
        }
        PaintRow(hWnd, hdc, pState, pPalette, pRow, yTop, yBottom, rc.right);
    }
}

static VOID DrawListButton(_In_ const NK_LIST_STATE* pState, _In_ const DRAWITEMSTRUCT* pDraw)
{
    const NK_PALETTE* pPalette = NkGuiPalette();
    const NK_LIST_BUTTON* pButton = ListFindButton(pState, (int)pDraw->CtlID);
    HDC hdc = pDraw->hDC;
    RECT rc = pDraw->rcItem;
    RECT rcText = pDraw->rcItem;
    BOOL fHot = GetPropW(pDraw->hwndItem, NK_HOT_PROP) != NULL;
    BOOL fPressed = (pDraw->itemState & ODS_SELECTED) != 0;
    BOOL fFocus = (pDraw->itemState & ODS_FOCUS) != 0 && (SendMessageW(pDraw->hwndItem, WM_QUERYUISTATE, 0, 0) & UISF_HIDEFOCUS) == 0;
    DWORD dwFlags = 0;
    PCWSTR szText = L"";
    COLORREF crFill = pPalette->panel;
    COLORREF crLine = pPalette->lineStrong;
    COLORREF crText = pPalette->fg;

    if (pButton != NULL)
    {
        dwFlags = pButton->dwFlags;
        szText = pButton->szText;
    }
    if (fPressed)
    {
        crFill = pPalette->accentBg;
    }
    else if (fHot)
    {
        crFill = pPalette->hover;
    }
    if ((dwFlags & NK_ACT_DANGER) != 0)
    {
        crLine = pPalette->danger;
        crText = pPalette->danger;
    }
    else if (fHot)
    {
        crLine = pPalette->fg;
    }
    NkGuiFillColor(hdc, &rc, pPalette->panel);
    PaintRound(hdc, &rc, PS_INSIDEFRAME, 1, crLine, crFill, LPx(pState, 6));
    rcText.left += LPx(pState, 12);
    if ((dwFlags & NK_ACT_SHIELD) != 0)
    {
        int cxIcon = LPx(pState, 16);
        DrawShield(hdc, rcText.left - LPx(pState, 2), rc.top + (rc.bottom - rc.top - cxIcon) / 2, cxIcon);
        rcText.left += LPx(pState, 18);
    }
    DrawTextIn(hdc, pState->hFont, crText, szText, rcText, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
    if (fFocus)
    {
        RECT rcFocus = rc;
        (VOID)InflateRect(&rcFocus, -LPx(pState, 3), -LPx(pState, 3));
        (VOID)SetTextColor(hdc, pPalette->fg);
        (VOID)SetBkColor(hdc, pPalette->panel);
        (VOID)DrawFocusRect(hdc, &rcFocus);
    }
}

// --- the window ---------------------------------------------------------------------

static VOID ListApplyTheme(_In_ HWND hWnd)
{
    BOOL fDark = NkIsDarkMode();
    HRESULT hr = S_OK;

    NkDarkAllowWindow(hWnd, fDark);
    hr = SetWindowTheme(hWnd, fDark ? L"DarkMode_Explorer" : NULL, NULL);
    if (FAILED(hr))
    {
        NK_TRACE(NkTraceWarning, L"SetWindowTheme(check list) failed: 0x%08X", hr);
    }
}

// the rows, their places and the buttons of the model shown
static VOID ListFreeModel(_Inout_ NK_LIST_STATE* pState)
{
    NkFree(pState->Model.pRows);
    NkFree(pState->rgTop);
    NkFree(pState->rgHeight);
    NkFree(pState->rghButton);
    pState->Model.pRows = NULL;
    pState->Model.cRows = 0;
    pState->rgTop = NULL;
    pState->rgHeight = NULL;
    pState->rghButton = NULL;
    pState->cButtons = 0;
}

static LRESULT ListOnCreate(_In_ HWND hWnd)
{
    LRESULT lResult = -1;
    NK_LIST_STATE* pState = (NK_LIST_STATE*)NkAlloc(sizeof(NK_LIST_STATE));

    if (pState == NULL)
    {
        (VOID)NK_TRACE_HR(E_OUTOFMEMORY, L"NkAlloc(check list)");
        goto Cleanup;
    }
    if (!SetPropW(hWnd, NK_LIST_PROP, pState))
    {
        (VOID)NK_TRACE_HR(NkHrLast(), L"SetPropW(%s)", NK_LIST_PROP);
        goto Cleanup;
    }
    ListMakeFonts(hWnd, pState);
    ListApplyTheme(hWnd);
    // owned by the window from now on, freed at WM_DESTROY
    pState = NULL;
    lResult = 0;

Cleanup:
    NkFree(pState);
    return lResult;
}

// drawn in memory then copied: no flicker while it scrolls
static VOID ListOnPaint(_In_ HWND hWnd, _In_opt_ const NK_LIST_STATE* pState)
{
    PAINTSTRUCT ps;
    RECT rc;
    HDC hMem = NULL;
    HBITMAP hBitmap = NULL;
    HGDIOBJ hOld = NULL;
    HDC hdc = BeginPaint(hWnd, &ps);

    if (hdc == NULL)
    {
        NK_TRACE(NkTraceWarning, L"BeginPaint(check list) failed: 0x%08X", NkHrLast());
        goto Cleanup;
    }
    if (pState == NULL)
    {
        goto Cleanup;
    }
    NkGuiClientRect(hWnd, &rc);
    hMem = CreateCompatibleDC(hdc);
    if (hMem == NULL)
    {
        NK_TRACE(NkTraceWarning, L"CreateCompatibleDC failed: 0x%08X", NkHrLast());
        goto Cleanup;
    }
    hBitmap = CreateCompatibleBitmap(hdc, max(rc.right, 1), max(rc.bottom, 1));
    if (hBitmap == NULL)
    {
        NK_TRACE(NkTraceWarning, L"CreateCompatibleBitmap(%d x %d) failed: 0x%08X", rc.right, rc.bottom, NkHrLast());
        goto Cleanup;
    }
    hOld = SelectObject(hMem, hBitmap);
    PaintList(hWnd, hMem, pState);
    if (!BitBlt(hdc, 0, 0, rc.right, rc.bottom, hMem, 0, 0, SRCCOPY))
    {
        NK_TRACE(NkTraceWarning, L"BitBlt(check list) failed: 0x%08X", NkHrLast());
        goto Cleanup;
    }

Cleanup:
    if (hOld != NULL)
    {
        (VOID)SelectObject(hMem, hOld);
    }
    if (hBitmap != NULL)
    {
        (VOID)DeleteObject(hBitmap);
    }
    if (hMem != NULL)
    {
        (VOID)DeleteDC(hMem);
    }
    if (hdc != NULL)
    {
        (VOID)EndPaint(hWnd, &ps);
    }
}

static VOID ListOnVScroll(_In_ HWND hWnd, _Inout_ NK_LIST_STATE* pState, _In_ WORD wRequest)
{
    RECT rc;
    SCROLLINFO si = { sizeof(si), SIF_ALL };
    int y = pState->yScroll;

    NkGuiClientRect(hWnd, &rc);
    switch (wRequest)
    {
    case SB_LINEUP:
        y -= LPx(pState, 24);
        break;
    case SB_LINEDOWN:
        y += LPx(pState, 24);
        break;
    case SB_PAGEUP:
        y -= rc.bottom;
        break;
    case SB_PAGEDOWN:
        y += rc.bottom;
        break;
    case SB_THUMBTRACK:
    case SB_THUMBPOSITION:
        if (GetScrollInfo(hWnd, SB_VERT, &si))
        {
            y = si.nTrackPos;
        }
        else
        {
            NK_TRACE(NkTraceWarning, L"GetScrollInfo failed: 0x%08X", NkHrLast());
        }
        break;
    case SB_TOP:
        y = 0;
        break;
    case SB_BOTTOM:
        y = pState->cyContent;
        break;
    default:
        break;
    }
    ListScrollTo(hWnd, pState, y);
}

// fonts and places again: the DPI or the theme changed
static VOID ListOnRefresh(_In_ HWND hWnd, _Inout_ NK_LIST_STATE* pState)
{
    ListMakeFonts(hWnd, pState);
    if (pState->rgTop != NULL)
    {
        ListLayout(hWnd, pState);
    }
    (VOID)RedrawWindow(hWnd, NULL, NULL, RDW_INVALIDATE | RDW_ALLCHILDREN);
}

static VOID ListOnDestroy(_In_ HWND hWnd, _In_ NK_LIST_STATE* pState)
{
    ListFreeFonts(pState);
    ListFreeModel(pState);
    (VOID)RemovePropW(hWnd, NK_LIST_PROP);
    NkFree(pState);
}

static LRESULT CALLBACK ListWndProc(_In_ HWND hWnd, _In_ UINT message, _In_ WPARAM wParam, _In_ LPARAM lParam)
{
    NK_LIST_STATE* pState = ListState(hWnd);
    DRAWITEMSTRUCT draw;
    LRESULT lResult = 0;

    switch (message)
    {
    case WM_CREATE:
        lResult = ListOnCreate(hWnd);
        break;
    case WM_ERASEBKGND:
        // WM_PAINT draws everything
        lResult = TRUE;
        break;
    case WM_PAINT:
        ListOnPaint(hWnd, pState);
        break;
    case WM_SIZE:
        if (pState != NULL && pState->rgTop != NULL)
        {
            ListLayout(hWnd, pState);
        }
        break;
    case WM_VSCROLL:
        if (pState != NULL)
        {
            ListOnVScroll(hWnd, pState, LOWORD(wParam));
        }
        break;
    case WM_MOUSEWHEEL:
        if (pState != NULL)
        {
            ListScrollTo(hWnd, pState, pState->yScroll - MulDiv(GET_WHEEL_DELTA_WPARAM(wParam), LPx(pState, 60), WHEEL_DELTA));
        }
        break;
    case WM_COMMAND:
        // the buttons act in the page
        lResult = SendMessageW(GetParent(hWnd), WM_COMMAND, wParam, lParam);
        break;
    case WM_NOTIFY:
        if (pState != NULL && CustomDrawItem((const NMCUSTOMDRAW*)lParam, &draw))
        {
            DrawListButton(pState, &draw);
            lResult = CDRF_SKIPDEFAULT;
        }
        break;
    case WM_SETTINGCHANGE:
        // light or dark: SetWindowTheme sends WM_THEMECHANGED, handled below
        if (lParam != 0 && CompareStringOrdinal((PCWSTR)lParam, -1, L"ImmersiveColorSet", -1, TRUE) == CSTR_EQUAL)
        {
            ListApplyTheme(hWnd);
        }
        break;
    case WM_DPICHANGED_AFTERPARENT:
    case WM_THEMECHANGED:
        if (pState != NULL)
        {
            ListOnRefresh(hWnd, pState);
        }
        break;
    case WM_DESTROY:
        if (pState != NULL)
        {
            ListOnDestroy(hWnd, pState);
        }
        break;
    default:
        lResult = DefWindowProcW(hWnd, message, wParam, lParam);
        break;
    }
    return lResult;
}

_Ret_maybenull_
HWND NkListCreate(_In_ HWND hParent, _In_ int id, _In_ const RECT* prc)
{
    static BOOL s_fRegistered = FALSE;
    HWND hList = NULL;

    if (!s_fRegistered)
    {
        WNDCLASSEXW wc = { sizeof(wc) };
        wc.lpfnWndProc = ListWndProc;
        wc.hInstance = g_hInstance;
        wc.hCursor = LoadCursorW(NULL, IDC_ARROW);
        wc.lpszClassName = NK_LIST_CLASS;
        if (RegisterClassExW(&wc) == 0)
        {
            (VOID)NK_TRACE_HR(NkHrLast(), L"RegisterClassExW(%s)", NK_LIST_CLASS);
            goto Cleanup;
        }
        s_fRegistered = TRUE;
    }
    hList = CreateWindowExW(WS_EX_CONTROLPARENT, NK_LIST_CLASS, L"", WS_CHILD | WS_VISIBLE | WS_VSCROLL | WS_CLIPCHILDREN,
        prc->left, prc->top, prc->right - prc->left, prc->bottom - prc->top, hParent, (HMENU)(INT_PTR)id, g_hInstance, NULL);
    if (hList == NULL)
    {
        (VOID)NK_TRACE_HR(NkHrLast(), L"CreateWindowExW(%s, %d)", NK_LIST_CLASS, id);
        goto Cleanup;
    }

Cleanup:
    return hList;
}

// the buttons of the rows of the model, read out with the row they act on
static VOID ListCreateButtons(_In_ HWND hList, _Inout_ NK_LIST_STATE* pState)
{
    for (DWORD i = 0; i < pState->Model.cRows; i++)
    {
        const NK_LIST_ROW* pRow = &pState->Model.pRows[i];
        for (DWORD j = 0; j < pRow->cButtons; j++)
        {
            // "Enable" alone says nothing to a screen reader: the row it acts on
            WCHAR szName[ARRAYSIZE(pRow->szText) + ARRAYSIZE(pRow->szDetail) + 40];
            HWND hButton = CreateWindowExW(0, WC_BUTTONW, pRow->rgButtons[j].szText, WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON,
                0, 0, 10, 10, hList, (HMENU)(INT_PTR)pRow->rgButtons[j].id, g_hInstance, NULL);
            if (hButton == NULL)
            {
                NK_TRACE(NkTraceWarning, L"CreateWindowExW(button %s) failed: 0x%08X", pRow->rgButtons[j].szText, NkHrLast());
                continue;
            }
            pState->rghButton[pState->cButtons++] = hButton;
            (VOID)SendMessageW(hButton, WM_SETFONT, (WPARAM)pState->hFont, FALSE);
            if (!SetWindowSubclass(hButton, HotSubclassProc, 0, 0))
            {
                NK_TRACE(NkTraceWarning, L"SetWindowSubclass(button %s) failed", pRow->rgButtons[j].szText);
            }
            (VOID)StringCchPrintfW(szName, ARRAYSIZE(szName), L"%s: %s. %s", pRow->rgButtons[j].szText, pRow->szText, pRow->szDetail);
            (VOID)SetWindowTextW(hButton, szName);
        }
    }
}

// the model copied in the state; on failure the list shows no row
_Must_inspect_result_
static HRESULT ListCopyModel(_Inout_ NK_LIST_STATE* pState, _In_ const NK_LIST* pList)
{
    SIZE_T cRows = max(pList->cRows, 1);
    HRESULT hr = S_OK;

    pState->Model = *pList;
    pState->Model.pRows = (NK_LIST_ROW*)NkAlloc(cRows * sizeof(NK_LIST_ROW));
    pState->rgTop = (int*)NkAlloc(cRows * sizeof(int));
    pState->rgHeight = (int*)NkAlloc(cRows * sizeof(int));
    pState->rghButton = (HWND*)NkAlloc(cRows * NK_LIST_MAX_BUTTONS * sizeof(HWND));
    if (pState->Model.pRows == NULL || pState->rgTop == NULL || pState->rgHeight == NULL || pState->rghButton == NULL)
    {
        hr = NK_TRACE_HR(E_OUTOFMEMORY, L"NkAlloc(%lu rows of the check list)", pList->cRows);
        goto Cleanup;
    }
    if (pList->cRows > 0)
    {
        CopyMemory(pState->Model.pRows, pList->pRows, (SIZE_T)pList->cRows * sizeof(NK_LIST_ROW));
    }

Cleanup:
    if (FAILED(hr))
    {
        ListFreeModel(pState);
    }
    return hr;
}

VOID NkListShow(_In_ HWND hList, _In_ const NK_LIST* pList)
{
    WCHAR szName[ARRAYSIZE(pList->szSummary) + ARRAYSIZE(pList->szSummaryDetail) + 4];
    HWND hFocus = GetFocus();
    int idFocus = 0;
    NK_LIST_STATE* pState = ListState(hList);

    if (pState == NULL)
    {
        goto Cleanup;
    }
    if (hFocus != NULL && GetParent(hFocus) == hList)
    {
        idFocus = GetDlgCtrlID(hFocus);
    }
    (VOID)SendMessageW(hList, WM_SETREDRAW, FALSE, 0);
    for (DWORD i = 0; i < pState->cButtons; i++)
    {
        (VOID)DestroyWindow(pState->rghButton[i]);
    }
    ListFreeModel(pState);
    if (SUCCEEDED(ListCopyModel(pState, pList)))
    {
        ListCreateButtons(hList, pState);
    }
    (VOID)StringCchPrintfW(szName, ARRAYSIZE(szName), L"%s. %s", pList->szSummary, pList->szSummaryDetail);
    NkUiSetAccName(hList, szName);
    ListLayout(hList, pState);
    if (idFocus != 0 && GetDlgItem(hList, idFocus) != NULL)
    {
        (VOID)SetFocus(GetDlgItem(hList, idFocus));
    }
    (VOID)SendMessageW(hList, WM_SETREDRAW, TRUE, 0);
    (VOID)RedrawWindow(hList, NULL, NULL, RDW_INVALIDATE | RDW_ALLCHILDREN);

Cleanup:
    return;
}
