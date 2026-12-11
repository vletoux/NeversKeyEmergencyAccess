// The frame of the Aero style dialogs (see ui.h): content and command areas,
// main instruction, dark mode painting of the dialogs and of their command
// links, the eye that reveals the passphrases, accessibility, and the icons
// the dialogs show.

#include "nk.h"
#include "ui.h"
#include "darkmode.h"
#include "resource_ids.h"
#include <commctrl.h>
#include <uxtheme.h>
#include <strsafe.h>
#include <shellapi.h>
#include <shlobj.h>
#define COBJMACROS
#include <initguid.h>
#include <oleacc.h>

// from UIAutomationCoreApi.h (it needs the C++ UI Automation types): the live
// setting property and the Polite and Assertive values of enum LiveSetting
DEFINE_GUID(NK_LiveSetting_Property_GUID, 0xc12bcd8e, 0x2a8e, 0x4950, 0x8a, 0xe7, 0x36, 0x25, 0x11, 0x1d, 0x58, 0xeb);
#define NK_LIVE_POLITE 1
#define NK_LIVE_ASSERTIVE 2

#define NK_UI_PROP L"NkUi"
#define NK_UI_BORDER_PROP L"NkBorder"
#define NK_UI_MAX_ICONS 16

typedef struct _NK_THEME {
    COLORREF content;
    COLORREF footer;
    COLORREF line;
    COLORREF text;
    COLORREF title;
    COLORREF control;
    COLORREF linkHot;
    COLORREF linkPressed;
    COLORREF linkBorder;
    COLORREF linkTitle;
    COLORREF linkNote;
    COLORREF linkArrow;
    COLORREF disabled;
    COLORREF error;
    COLORREF success;
} NK_THEME;

static const NK_THEME g_light = {
    RGB(255, 255, 255), RGB(240, 240, 240), RGB(223, 223, 223), RGB(0, 0, 0), RGB(0, 51, 153), RGB(255, 255, 255),
    RGB(229, 243, 255), RGB(204, 232, 255), RGB(204, 228, 247), RGB(0, 51, 153), RGB(68, 68, 68), RGB(0, 138, 0),
    RGB(131, 131, 131), RGB(196, 43, 28), RGB(16, 124, 16),
};

static const NK_THEME g_dark = {
    RGB(32, 32, 32), RGB(43, 43, 43), RGB(62, 62, 62), RGB(240, 240, 240), RGB(153, 204, 255), RGB(45, 45, 45),
    RGB(50, 50, 50), RGB(64, 64, 64), RGB(85, 85, 85), RGB(153, 204, 255), RGB(200, 200, 200), RGB(153, 204, 255),
    RGB(120, 120, 120), RGB(255, 153, 164), RGB(108, 203, 95),
};

typedef enum _NK_STATUS_KIND {
    NkStatusNeutral = 0,
    NkStatusError,
    NkStatusSuccess,
} NK_STATUS_KIND;

// per dialog state
typedef struct _NK_UI {
    HFONT hTitleFont;
    BOOL fDark;
    BOOL fThemed;                       // controls switched to the dark theme at least once
    int footerTop;                      // client coordinates
    NK_STATUS_KIND statusKind;
    HICON rghIcon[NK_UI_MAX_ICONS];
    int rgidIcon[NK_UI_MAX_ICONS];      // the control of each icon
} NK_UI;

static HBRUSH g_hContent = NULL;
static HBRUSH g_hFooter = NULL;
static HBRUSH g_hControl = NULL;
static int g_brushesDark = -1;

static const NK_THEME* Theme(_In_ const NK_UI* pUi)
{
    const NK_THEME* pTheme = &g_light;

    if (pUi->fDark)
    {
        pTheme = &g_dark;
    }
    return pTheme;
}

static VOID DeleteBrush(_Inout_ HBRUSH* phBrush)
{
    if (*phBrush != NULL)
    {
        (VOID)DeleteObject(*phBrush);
        *phBrush = NULL;
    }
}

static HBRUSH NewBrush(_In_ COLORREF color)
{
    HBRUSH hBrush = CreateSolidBrush(color);

    if (hBrush == NULL)
    {
        NK_TRACE(NkTraceWarning, L"CreateSolidBrush(0x%06lX) failed", color);
    }
    return hBrush;
}

// the brushes of the theme, shared by every dialog of the process
static VOID EnsureBrushes(_In_ BOOL fDark)
{
    const NK_THEME* pTheme = fDark ? &g_dark : &g_light;

    if (g_brushesDark == (int)fDark && g_hContent != NULL && g_hFooter != NULL && g_hControl != NULL)
    {
        goto Cleanup;
    }
    DeleteBrush(&g_hContent);
    DeleteBrush(&g_hFooter);
    DeleteBrush(&g_hControl);
    g_hContent = NewBrush(pTheme->content);
    g_hFooter = NewBrush(pTheme->footer);
    g_hControl = NewBrush(pTheme->control);
    g_brushesDark = (int)fDark;

Cleanup:
    return;
}

static BOOL IsClass(_In_ HWND hWnd, _In_z_ PCWSTR szClass)
{
    WCHAR sz[32];
    BOOL fClass = FALSE;

    if (GetClassNameW(hWnd, sz, ARRAYSIZE(sz)) != 0)
    {
        fClass = (_wcsicmp(sz, szClass) == 0);
    }
    return fClass;
}

static BOOL IsCommandLink(_In_ HWND hWnd)
{
    LONG_PTR style = GetWindowLongPtrW(hWnd, GWL_STYLE) & BS_TYPEMASK;
    return IsClass(hWnd, WC_BUTTONW) && (style == BS_COMMANDLINK || style == BS_DEFCOMMANDLINK);
}

// the rectangle of a control in the client coordinates of the dialog
_Success_(return != FALSE)
static BOOL ControlRect(_In_ HWND hDlg, _In_ HWND hControl, _Out_ RECT* pRect)
{
    BOOL fResult = FALSE;

    SetRectEmpty(pRect);
    if (!GetWindowRect(hControl, pRect))
    {
        NK_TRACE_HR(NkHrLast(), L"GetWindowRect");
        goto Cleanup;
    }
    // 0 is also a valid offset: the result says nothing of a failure
    (VOID)MapWindowPoints(NULL, hDlg, (LPPOINT)pRect, 2);
    fResult = TRUE;

Cleanup:
    return fResult;
}

static BOOL IsInFooter(_In_ HWND hDlg, _In_ const NK_UI* pUi, _In_ HWND hControl)
{
    RECT rc;
    return ControlRect(hDlg, hControl, &rc) && rc.top >= pUi->footerTop;
}

static VOID UpdateFooter(_In_ HWND hDlg, _Inout_ NK_UI* pUi)
{
    RECT rc = { 0 };
    HWND hFooter = GetDlgItem(hDlg, IDC_FOOTER);

    if (hFooter != NULL && ControlRect(hDlg, hFooter, &rc))
    {
        pUi->footerTop = rc.top;
    }
    else if (GetClientRect(hDlg, &rc))
    {
        // no command area: the content goes down to the bottom
        pUi->footerTop = rc.bottom;
    }
}

static VOID CreateTitleFont(_In_ HWND hDlg, _Inout_ NK_UI* pUi)
{
    LOGFONTW lf = { 0 };
    HFONT hDialogFont = (HFONT)SendMessageW(hDlg, WM_GETFONT, 0, 0);
    HWND hTitle = GetDlgItem(hDlg, IDC_TITLE);

    if (pUi->hTitleFont != NULL)
    {
        (VOID)DeleteObject(pUi->hTitleFont);
        pUi->hTitleFont = NULL;
    }
    if (hDialogFont == NULL || GetObjectW(hDialogFont, sizeof(lf), &lf) == 0)
    {
        goto Cleanup;
    }
    // main instruction: 12 pt for a 9 pt dialog font
    lf.lfHeight = MulDiv(lf.lfHeight, 4, 3);
    lf.lfWeight = FW_NORMAL;
    pUi->hTitleFont = CreateFontIndirectW(&lf);
    if (pUi->hTitleFont == NULL)
    {
        NK_TRACE(NkTraceWarning, L"CreateFontIndirectW(%s) failed", lf.lfFaceName);
        goto Cleanup;
    }
    if (hTitle != NULL)
    {
        (VOID)SendMessageW(hTitle, WM_SETFONT, (WPARAM)pUi->hTitleFont, FALSE);
    }

Cleanup:
    return;
}

static BOOL CALLBACK ThemeChild(_In_ HWND hChild, _In_ LPARAM lParam)
{
    const NK_UI* pUi = (const NK_UI*)lParam;
    BOOL fDark = pUi->fDark;
    PCWSTR szTheme = NULL;

    // light mode on a dialog never switched: the controls stay untouched
    if (!fDark && !pUi->fThemed)
    {
        goto Cleanup;
    }
    NkDarkAllowWindow(hChild, fDark);
    if (IsClass(hChild, WC_BUTTONW))
    {
        if (!IsCommandLink(hChild))
        {
            szTheme = fDark ? L"DarkMode_Explorer" : NULL;
            (VOID)SetWindowTheme(hChild, szTheme, NULL);
        }
    }
    else if (IsClass(hChild, WC_EDITW) || IsClass(hChild, WC_COMBOBOXW))
    {
        szTheme = fDark ? L"DarkMode_CFD" : NULL;
        (VOID)SetWindowTheme(hChild, szTheme, NULL);
    }
    // buttons only reopen their theme on an explicit WM_THEMECHANGED
    (VOID)SendMessageW(hChild, WM_THEMECHANGED, 0, 0);

Cleanup:
    return TRUE;
}

static VOID ApplyTheme(_In_ HWND hDlg, _Inout_ NK_UI* pUi)
{
    pUi->fDark = NkIsDarkMode();
    EnsureBrushes(pUi->fDark);
    NkDarkAllowWindow(hDlg, pUi->fDark);
    NkDarkTitleBar(hDlg, pUi->fDark);
    (VOID)EnumChildWindows(hDlg, ThemeChild, (LPARAM)pUi);
    if (pUi->fDark)
    {
        pUi->fThemed = TRUE;
    }
    (VOID)RedrawWindow(hDlg, NULL, NULL, RDW_INVALIDATE | RDW_ERASE | RDW_ALLCHILDREN | RDW_FRAME);
}

static VOID PaintBackground(_In_ HWND hDlg, _In_ const NK_UI* pUi, _In_ HDC hdc)
{
    RECT rc = { 0 };
    RECT rcFooter = { 0 };
    RECT rcLine = { 0 };
    HBRUSH hLine = NULL;

    if (!GetClientRect(hDlg, &rc))
    {
        goto Cleanup;
    }
    rcFooter = rc;
    rcFooter.top = pUi->footerTop;
    rc.bottom = pUi->footerTop;
    (VOID)FillRect(hdc, &rc, g_hContent);
    if (rcFooter.top >= rcFooter.bottom)
    {
        goto Cleanup;
    }
    (VOID)FillRect(hdc, &rcFooter, g_hFooter);
    rcLine = rcFooter;
    rcLine.bottom = rcLine.top + 1;
    hLine = NewBrush(Theme(pUi)->line);
    if (hLine != NULL)
    {
        (VOID)FillRect(hdc, &rcLine, hLine);
    }

Cleanup:
    DeleteBrush(&hLine);
}

// --- dark command links ------------------------------------------------------------

static VOID FrameWith(_In_ HDC hdc, _In_ const RECT* pRect, _In_ COLORREF color)
{
    HBRUSH hBrush = NewBrush(color);

    if (hBrush != NULL)
    {
        (VOID)FrameRect(hdc, pRect, hBrush);
    }
    DeleteBrush(&hBrush);
}

static VOID FillWith(_In_ HDC hdc, _In_ const RECT* pRect, _In_ COLORREF color)
{
    HBRUSH hBrush = NewBrush(color);

    if (hBrush != NULL)
    {
        (VOID)FillRect(hdc, pRect, hBrush);
    }
    DeleteBrush(&hBrush);
}

static VOID DrawLinkBackground(_In_ HWND hButton, _In_ HDC hdc, _In_ const RECT* pRect, _In_ const NK_THEME* pTheme, _In_ BOOL fHot,
    _In_ BOOL fPressed)
{
    (VOID)FillRect(hdc, pRect, g_hContent);
    if (fHot || fPressed)
    {
        FillWith(hdc, pRect, fPressed ? pTheme->linkPressed : pTheme->linkHot);
        FrameWith(hdc, pRect, pTheme->linkBorder);
    }
    else if (GetPropW(hButton, NK_UI_BORDER_PROP) != NULL)
    {
        FrameWith(hdc, pRect, pTheme->line);
    }
}

// the native icon set on the link, else the green arrow of Segoe MDL2 Assets;
// *prcGlyph: where it was drawn
static VOID DrawLinkGlyph(_In_ HWND hButton, _In_ HDC hdc, _In_ const RECT* pRect, _In_ int pad, _In_ COLORREF color,
    _Out_ RECT* prcGlyph)
{
    HICON hIcon = (HICON)SendMessageW(hButton, BM_GETIMAGE, IMAGE_ICON, 0);
    ICONINFO iconInfo = { 0 };
    BITMAP bitmap = { 0 };
    SIZE glyph = { 0 };

    SetRect(prcGlyph, pRect->left + pad, pRect->top + pad, pRect->left + pad, pRect->top + pad);
    if (hIcon != NULL && GetIconInfo(hIcon, &iconInfo))
    {
        if (GetObjectW((iconInfo.hbmColor != NULL) ? iconInfo.hbmColor : iconInfo.hbmMask, sizeof(bitmap), &bitmap) != 0)
        {
            SetRect(prcGlyph, pRect->left + pad, pRect->top + pad, pRect->left + pad + bitmap.bmWidth, pRect->top + pad + bitmap.bmWidth);
            (VOID)DrawIconEx(hdc, prcGlyph->left, prcGlyph->top, hIcon, bitmap.bmWidth, bitmap.bmWidth, 0, NULL, DI_NORMAL);
        }
        if (iconInfo.hbmColor != NULL)
        {
            (VOID)DeleteObject(iconInfo.hbmColor);
        }
        if (iconInfo.hbmMask != NULL)
        {
            (VOID)DeleteObject(iconInfo.hbmMask);
        }
        goto Cleanup;
    }
    if (!GetTextExtentPoint32W(hdc, L"\xE72A", 1, &glyph))
    {
        goto Cleanup;
    }
    (VOID)SetTextColor(hdc, color);
    SetRect(prcGlyph, pRect->left + pad, pRect->top + pad, pRect->left + pad + glyph.cx, pRect->top + pad + glyph.cy);
    (VOID)DrawTextW(hdc, L"\xE72A", 1, prcGlyph, DT_SINGLELINE | DT_NOPREFIX);

Cleanup:
    return;
}

static HFONT ScaledFont(_In_ const LOGFONTW* plf, _In_opt_z_ PCWSTR szFace)
{
    LOGFONTW lf = *plf;
    HFONT hFont = NULL;

    lf.lfHeight = MulDiv(plf->lfHeight, 4, 3);
    if (szFace != NULL)
    {
        ZeroMemory(&lf, sizeof(lf));
        lf.lfHeight = MulDiv(plf->lfHeight, 4, 3);
        lf.lfCharSet = DEFAULT_CHARSET;
        if (FAILED(StringCchCopyW(lf.lfFaceName, ARRAYSIZE(lf.lfFaceName), szFace)))
        {
            goto Cleanup;
        }
    }
    hFont = CreateFontIndirectW(&lf);
    if (hFont == NULL)
    {
        NK_TRACE(NkTraceWarning, L"CreateFontIndirectW(%s) failed", lf.lfFaceName);
    }

Cleanup:
    return hFont;
}

// dark command link: green arrow, title, note, hot and pressed states
static LRESULT DrawCommandLink(_In_ const NK_UI* pUi, _In_ LPNMCUSTOMDRAW pDraw)
{
    const NK_THEME* pTheme = Theme(pUi);
    HWND hButton = pDraw->hdr.hwndFrom;
    HDC hdc = pDraw->hdc;
    RECT rc = pDraw->rc;
    RECT rcGlyph = { 0 };
    RECT rcText = { 0 };
    RECT rcTitle = { 0 };
    RECT rcNote = { 0 };
    RECT rcFocus = { 0 };
    WCHAR szTitle[128];
    WCHAR szNote[256];
    DWORD cchNote = ARRAYSIZE(szNote);
    LOGFONTW lf = { 0 };
    HFONT hFont = NULL;
    HFONT hTitleFont = NULL;
    HFONT hGlyphFont = NULL;
    HGDIOBJ hOld = NULL;
    BOOL fEnabled = FALSE;
    BOOL fHot = FALSE;
    BOOL fPressed = FALSE;
    int dpi = 96;
    int pad = 0;
    LRESULT lr = CDRF_DODEFAULT;

    if (pDraw->dwDrawStage != CDDS_PREPAINT)
    {
        goto Cleanup;
    }
    fEnabled = IsWindowEnabled(hButton);
    fHot = fEnabled && (pDraw->uItemState & CDIS_HOT) != 0;
    fPressed = fEnabled && (pDraw->uItemState & CDIS_SELECTED) != 0;
    dpi = (int)GetDpiForWindow(hButton);
    pad = MulDiv(9, dpi, 96);
    hFont = (HFONT)SendMessageW(hButton, WM_GETFONT, 0, 0);
    if (hFont == NULL || GetObjectW(hFont, sizeof(lf), &lf) == 0)
    {
        // the native drawing then
        goto Cleanup;
    }
    hTitleFont = ScaledFont(&lf, NULL);
    hGlyphFont = ScaledFont(&lf, L"Segoe MDL2 Assets");
    if (hTitleFont == NULL || hGlyphFont == NULL)
    {
        goto Cleanup;
    }
    szTitle[0] = L'\0';
    szNote[0] = L'\0';
    (VOID)GetWindowTextW(hButton, szTitle, ARRAYSIZE(szTitle));
    (VOID)SendMessageW(hButton, BCM_GETNOTE, (WPARAM)&cchNote, (LPARAM)szNote);

    DrawLinkBackground(hButton, hdc, &rc, pTheme, fHot, fPressed);
    (VOID)SetBkMode(hdc, TRANSPARENT);
    hOld = SelectObject(hdc, hGlyphFont);
    DrawLinkGlyph(hButton, hdc, &rc, pad, fEnabled ? pTheme->linkArrow : pTheme->disabled, &rcGlyph);

    SetRect(&rcText, rcGlyph.right + pad, rc.top + pad - MulDiv(2, dpi, 96), rc.right - pad, rc.bottom - pad / 2);
    (VOID)SelectObject(hdc, hTitleFont);
    (VOID)SetTextColor(hdc, fEnabled ? pTheme->linkTitle : pTheme->disabled);
    rcTitle = rcText;
    (VOID)DrawTextW(hdc, szTitle, -1, &rcTitle, DT_SINGLELINE | DT_NOPREFIX | DT_CALCRECT);
    (VOID)DrawTextW(hdc, szTitle, -1, &rcTitle, DT_SINGLELINE | DT_NOPREFIX);
    if (szNote[0] != L'\0')
    {
        rcNote = rcText;
        rcNote.top = rcTitle.bottom + MulDiv(1, dpi, 96);
        (VOID)SelectObject(hdc, hFont);
        (VOID)SetTextColor(hdc, fEnabled ? pTheme->linkNote : pTheme->disabled);
        (VOID)DrawTextW(hdc, szNote, -1, &rcNote, DT_WORDBREAK | DT_NOPREFIX);
    }
    if ((pDraw->uItemState & CDIS_FOCUS) != 0 && (SendMessageW(hButton, WM_QUERYUISTATE, 0, 0) & UISF_HIDEFOCUS) == 0)
    {
        rcFocus = rc;
        (VOID)InflateRect(&rcFocus, -2, -2);
        (VOID)SetTextColor(hdc, pTheme->text);
        (VOID)SetBkColor(hdc, pTheme->content);
        (VOID)DrawFocusRect(hdc, &rcFocus);
    }
    lr = CDRF_SKIPDEFAULT;

Cleanup:
    if (hOld != NULL)
    {
        (VOID)SelectObject(hdc, hOld);
    }
    if (hTitleFont != NULL)
    {
        (VOID)DeleteObject(hTitleFont);
    }
    if (hGlyphFont != NULL)
    {
        (VOID)DeleteObject(hGlyphFont);
    }
    return lr;
}

// light: the native drawing, then the rounded border of a framed command link
static LRESULT DrawBorderedLink(_In_ LPNMCUSTOMDRAW pDraw)
{
    HPEN hPen = NULL;
    HGDIOBJ hOldPen = NULL;
    HGDIOBJ hOldBrush = NULL;
    int radius = 0;
    LRESULT lr = CDRF_DODEFAULT;

    if (pDraw->dwDrawStage == CDDS_PREPAINT)
    {
        lr = CDRF_NOTIFYPOSTPAINT;
        goto Cleanup;
    }
    if (pDraw->dwDrawStage != CDDS_POSTPAINT || (pDraw->uItemState & (CDIS_HOT | CDIS_SELECTED)) != 0)
    {
        goto Cleanup;
    }
    radius = MulDiv(6, (int)GetDpiForWindow(pDraw->hdr.hwndFrom), 96);
    hPen = CreatePen(PS_SOLID, 1, RGB(204, 204, 204));
    if (hPen == NULL)
    {
        NK_TRACE(NkTraceWarning, L"CreatePen failed");
        goto Cleanup;
    }
    hOldPen = SelectObject(pDraw->hdc, hPen);
    hOldBrush = SelectObject(pDraw->hdc, GetStockObject(NULL_BRUSH));
    (VOID)RoundRect(pDraw->hdc, pDraw->rc.left, pDraw->rc.top, pDraw->rc.right, pDraw->rc.bottom, radius, radius);

Cleanup:
    if (hOldPen != NULL)
    {
        (VOID)SelectObject(pDraw->hdc, hOldPen);
    }
    if (hOldBrush != NULL)
    {
        (VOID)SelectObject(pDraw->hdc, hOldBrush);
    }
    if (hPen != NULL)
    {
        (VOID)DeleteObject(hPen);
    }
    return lr;
}

// the text and background colours of a control; FALSE: the default ones
_Success_(return != FALSE)
static BOOL OnCtlColor(_In_ HWND hDlg, _In_ const NK_UI* pUi, _In_ UINT message, _In_ HDC hdc, _In_ HWND hControl, _Out_ INT_PTR* pResult)
{
    const NK_THEME* pTheme = Theme(pUi);
    BOOL fFooter = FALSE;
    COLORREF text = pTheme->text;
    BOOL fHandled = FALSE;

    *pResult = 0;
    // high contrast: the colours of the system, untouched
    if (NkUiHighContrast())
    {
        goto Cleanup;
    }
    fFooter = IsInFooter(hDlg, pUi, hControl);
    // edits and lists, and the read-only or disabled edits that come as statics: only dark mode changes them
    if (message == WM_CTLCOLOREDIT || message == WM_CTLCOLORLISTBOX || (message == WM_CTLCOLORSTATIC && IsClass(hControl, WC_EDITW)))
    {
        if (pUi->fDark)
        {
            (VOID)SetTextColor(hdc, pTheme->text);
            (VOID)SetBkColor(hdc, pTheme->control);
            *pResult = (INT_PTR)g_hControl;
            fHandled = TRUE;
        }
        goto Cleanup;
    }
    if (message == WM_CTLCOLORSTATIC)
    {
        if (GetDlgCtrlID(hControl) == IDC_TITLE)
        {
            text = pTheme->title;
        }
        else if (GetDlgCtrlID(hControl) == IDC_STATUS && pUi->statusKind == NkStatusError)
        {
            text = pTheme->error;
        }
        else if (GetDlgCtrlID(hControl) == IDC_STATUS && pUi->statusKind == NkStatusSuccess)
        {
            text = pTheme->success;
        }
        else if (!IsWindowEnabled(hControl))
        {
            text = pTheme->disabled;
        }
        (VOID)SetTextColor(hdc, text);
    }
    else if (message != WM_CTLCOLORBTN && message != WM_CTLCOLORDLG)
    {
        goto Cleanup;
    }
    (VOID)SetBkColor(hdc, fFooter ? pTheme->footer : pTheme->content);
    *pResult = (INT_PTR)(fFooter ? g_hFooter : g_hContent);
    fHandled = TRUE;

Cleanup:
    return fHandled;
}

// --- passphrase reveal -----------------------------------------------------------------
//
// Every password edit of a dialog gets an eye inside its right end: a click (or
// Alt+F8, as in the Windows password boxes) shows or hides the passphrases of
// the dialog, all together, so that a passphrase and its confirmation are
// checked side by side. They are hidden again once read (NkUiHidePassphrases).

#define NK_REVEAL_ID        0x7E7E
#define NK_REVEAL_PROP      L"NkReveal"     // on the edit: its masking character
#define NK_GLYPH_EYE        0xE7B3          // RedEye, in Segoe Fluent Icons and Segoe MDL2 Assets
#define NK_MASK_CHAR        0x25CF          // BLACK CIRCLE, the mask of the Windows password boxes

static int CALLBACK FontExistsProc(_In_ const LOGFONTW* plf, _In_ const TEXTMETRICW* ptm, _In_ DWORD type, _In_ LPARAM lParam)
{
    UNREFERENCED_PARAMETER(plf);
    UNREFERENCED_PARAMETER(ptm);
    UNREFERENCED_PARAMETER(type);
    *(BOOL*)lParam = TRUE;
    // the first face found is enough
    return 0;
}

// Segoe Fluent Icons (Windows 11), else Segoe MDL2 Assets (Windows 10)
static PCWSTR GlyphFace(_In_ HDC hdc)
{
    static PCWSTR s_szFace = NULL;
    LOGFONTW lf = { 0 };
    BOOL fFound = FALSE;

    if (s_szFace != NULL)
    {
        goto Cleanup;
    }
    lf.lfCharSet = DEFAULT_CHARSET;
    if (SUCCEEDED(StringCchCopyW(lf.lfFaceName, ARRAYSIZE(lf.lfFaceName), L"Segoe Fluent Icons")))
    {
        // returns the last value of the callback, not a success
        (VOID)EnumFontFamiliesExW(hdc, &lf, FontExistsProc, (LPARAM)&fFound, 0);
    }
    s_szFace = fFound ? L"Segoe Fluent Icons" : L"Segoe MDL2 Assets";

Cleanup:
    return s_szFace;
}

static BOOL IsRevealed(_In_ HWND hEdit)
{
    return SendMessageW(hEdit, EM_GETPASSWORDCHAR, 0, 0) == 0;
}

static VOID SetRevealed(_In_ HWND hDlg, _In_ BOOL fShow)
{
    for (HWND h = GetWindow(hDlg, GW_CHILD); h != NULL; h = GetWindow(h, GW_HWNDNEXT))
    {
        WCHAR ch = (WCHAR)(INT_PTR)GetPropW(h, NK_REVEAL_PROP);
        HWND hEye = NULL;
        if (ch == 0 || IsRevealed(h) == fShow)
        {
            continue;
        }
        (VOID)SendMessageW(h, EM_SETPASSWORDCHAR, fShow ? 0 : ch, 0);
        hEye = GetDlgItem(h, NK_REVEAL_ID);
        (VOID)SetWindowTextW(hEye, fShow ? L"Hide the passphrase" : L"Show the passphrase");
        (VOID)InvalidateRect(h, NULL, TRUE);
        (VOID)InvalidateRect(hEye, NULL, TRUE);
    }
}

VOID NkUiHidePassphrases(_In_ HWND hDlg)
{
    SetRevealed(hDlg, FALSE);
}

static VOID PlaceReveal(_In_ HWND hEdit)
{
    RECT rc = { 0 };
    int cx = 0;
    int cxMargin = 0;

    if (!GetClientRect(hEdit, &rc))
    {
        NK_TRACE_HR(NkHrLast(), L"GetClientRect(password edit)");
        goto Cleanup;
    }
    cx = rc.bottom - rc.top + 2;
    cxMargin = cx + 2;
    (VOID)SetWindowPos(GetDlgItem(hEdit, NK_REVEAL_ID), NULL, rc.right - cx, 0, cx, rc.bottom, SWP_NOZORDER | SWP_NOACTIVATE);
    (VOID)SendMessageW(hEdit, EM_SETMARGINS, EC_RIGHTMARGIN, MAKELPARAM(0, cxMargin));

Cleanup:
    return;
}

static VOID DrawReveal(_In_ HWND hEdit, _In_ const DRAWITEMSTRUCT* pDraw)
{
    const NK_UI* pUi = (const NK_UI*)GetPropW(GetParent(hEdit), NK_UI_PROP);
    const NK_THEME* pTheme = (pUi != NULL) ? Theme(pUi) : &g_light;
    BOOL fShown = IsRevealed(hEdit);
    RECT rc = pDraw->rcItem;
    COLORREF fill = pTheme->control;
    COLORREF glyph = pTheme->linkNote;
    WCHAR szGlyph[2] = { NK_GLYPH_EYE, L'\0' };
    LOGFONTW lf = { 0 };
    HFONT hFont = NULL;
    HGDIOBJ hOld = NULL;

    if ((pDraw->itemState & ODS_SELECTED) != 0)
    {
        fill = pTheme->linkPressed;
    }
    else if (fShown)
    {
        fill = pTheme->linkHot;
    }
    if (!IsWindowEnabled(hEdit))
    {
        glyph = pTheme->disabled;
    }
    else if (fShown)
    {
        glyph = pTheme->title;
    }
    FillWith(pDraw->hDC, &rc, fill);
    lf.lfHeight = -MulDiv(rc.bottom - rc.top, 7, 10);
    lf.lfCharSet = DEFAULT_CHARSET;
    lf.lfQuality = CLEARTYPE_QUALITY;
    if (FAILED(StringCchCopyW(lf.lfFaceName, ARRAYSIZE(lf.lfFaceName), GlyphFace(pDraw->hDC))))
    {
        goto Cleanup;
    }
    hFont = CreateFontIndirectW(&lf);
    if (hFont == NULL)
    {
        NK_TRACE(NkTraceWarning, L"CreateFontIndirectW(%s) failed", lf.lfFaceName);
        goto Cleanup;
    }
    hOld = SelectObject(pDraw->hDC, hFont);
    (VOID)SetBkMode(pDraw->hDC, TRANSPARENT);
    (VOID)SetTextColor(pDraw->hDC, glyph);
    (VOID)DrawTextW(pDraw->hDC, szGlyph, 1, &rc, DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);

Cleanup:
    if (hOld != NULL)
    {
        (VOID)SelectObject(pDraw->hDC, hOld);
    }
    if (hFont != NULL)
    {
        (VOID)DeleteObject(hFont);
    }
}

static LRESULT CALLBACK RevealEditProc(_In_ HWND hEdit, _In_ UINT message, _In_ WPARAM wParam, _In_ LPARAM lParam, _In_ UINT_PTR uId,
    _In_ DWORD_PTR dwRef)
{
    LRESULT lr = 0;
    BOOL fHandled = FALSE;

    UNREFERENCED_PARAMETER(uId);
    UNREFERENCED_PARAMETER(dwRef);
    switch (message)
    {
    case WM_COMMAND:
        if (LOWORD(wParam) == NK_REVEAL_ID && HIWORD(wParam) == BN_CLICKED)
        {
            SetRevealed(GetParent(hEdit), !IsRevealed(hEdit));
            (VOID)SetFocus(hEdit);
            fHandled = TRUE;
        }
        break;
    case WM_SYSKEYDOWN:
        if (wParam == VK_F8)
        {
            SetRevealed(GetParent(hEdit), !IsRevealed(hEdit));
            fHandled = TRUE;
        }
        break;
    case WM_DRAWITEM:
        if (wParam == NK_REVEAL_ID)
        {
            DrawReveal(hEdit, (const DRAWITEMSTRUCT*)lParam);
            lr = TRUE;
            fHandled = TRUE;
        }
        break;
    case WM_SIZE:
        lr = DefSubclassProc(hEdit, message, wParam, lParam);
        PlaceReveal(hEdit);
        fHandled = TRUE;
        break;
    case WM_ENABLE:
        (VOID)EnableWindow(GetDlgItem(hEdit, NK_REVEAL_ID), (BOOL)wParam);
        break;
    case WM_NCDESTROY:
        (VOID)RemovePropW(hEdit, NK_REVEAL_PROP);
        (VOID)RemoveWindowSubclass(hEdit, RevealEditProc, 0);
        break;
    default:
        break;
    }
    if (!fHandled)
    {
        lr = DefSubclassProc(hEdit, message, wParam, lParam);
    }
    return lr;
}

static VOID AddReveal(_In_ HWND hEdit)
{
    WCHAR ch = (WCHAR)SendMessageW(hEdit, EM_GETPASSWORDCHAR, 0, 0);
    HWND hEye = NULL;

    hEye = CreateWindowExW(0, WC_BUTTONW, L"Show the passphrase", WS_CHILD | WS_VISIBLE | BS_OWNERDRAW, 0, 0, 10, 10, hEdit,
        (HMENU)(INT_PTR)NK_REVEAL_ID, (HINSTANCE)GetWindowLongPtrW(hEdit, GWLP_HINSTANCE), NULL);
    if (hEye == NULL)
    {
        NK_TRACE_HR(NkHrLast(), L"CreateWindowExW(reveal button)");
        goto Cleanup;
    }
    if (!SetPropW(hEdit, NK_REVEAL_PROP, (HANDLE)(INT_PTR)((ch != 0) ? ch : NK_MASK_CHAR)))
    {
        NK_TRACE_HR(NkHrLast(), L"SetPropW(%s)", NK_REVEAL_PROP);
        (VOID)DestroyWindow(hEye);
        goto Cleanup;
    }
    // the edit must not paint over its button
    (VOID)SetWindowLongPtrW(hEdit, GWL_STYLE, GetWindowLongPtrW(hEdit, GWL_STYLE) | WS_CLIPCHILDREN);
    if (!SetWindowSubclass(hEdit, RevealEditProc, 0, 0))
    {
        NK_TRACE(NkTraceWarning, L"SetWindowSubclass(password edit) failed");
        (VOID)RemovePropW(hEdit, NK_REVEAL_PROP);
        (VOID)DestroyWindow(hEye);
        goto Cleanup;
    }
    PlaceReveal(hEdit);

Cleanup:
    return;
}

static VOID AddReveals(_In_ HWND hDlg)
{
    for (HWND h = GetWindow(hDlg, GW_CHILD); h != NULL; h = GetWindow(h, GW_HWNDNEXT))
    {
        if (IsClass(h, WC_EDITW) && (GetWindowLongPtrW(h, GWL_STYLE) & ES_PASSWORD) != 0)
        {
            AddReveal(h);
        }
    }
}

// --- the dialog procedure ------------------------------------------------------------

static BOOL CALLBACK RemoveBorderProp(_In_ HWND hChild, _In_ LPARAM lParam)
{
    UNREFERENCED_PARAMETER(lParam);
    (VOID)RemovePropW(hChild, NK_UI_BORDER_PROP);
    return TRUE;
}

VOID NkUiSetBordered(_In_ HWND hButton)
{
    if (!SetPropW(hButton, NK_UI_BORDER_PROP, (HANDLE)1))
    {
        NK_TRACE_HR(NkHrLast(), L"SetPropW(%s)", NK_UI_BORDER_PROP);
    }
}

static VOID InitUi(_In_ HWND hDlg)
{
    NK_UI* pUi = (NK_UI*)NkAlloc(sizeof(NK_UI));

    if (pUi == NULL)
    {
        NK_TRACE_HR(E_OUTOFMEMORY, L"NkAlloc(%Iu bytes)", sizeof(NK_UI));
        goto Cleanup;
    }
    if (!SetPropW(hDlg, NK_UI_PROP, pUi))
    {
        NK_TRACE_HR(NkHrLast(), L"SetPropW(%s)", NK_UI_PROP);
        goto Cleanup;
    }
    CreateTitleFont(hDlg, pUi);
    UpdateFooter(hDlg, pUi);
    ApplyTheme(hDlg, pUi);
    AddReveals(hDlg);
    pUi = NULL;

Cleanup:
    // the dialog then keeps the native look
    NkFree(pUi);
}

static VOID FreeUi(_In_ HWND hDlg, _In_ NK_UI* pUi)
{
    if (pUi->hTitleFont != NULL)
    {
        (VOID)DeleteObject(pUi->hTitleFont);
    }
    for (DWORD i = 0; i < NK_UI_MAX_ICONS; i++)
    {
        if (pUi->rghIcon[i] != NULL)
        {
            (VOID)DestroyIcon(pUi->rghIcon[i]);
        }
    }
    (VOID)EnumChildWindows(hDlg, RemoveBorderProp, 0);
    (VOID)RemovePropW(hDlg, NK_UI_PROP);
    NkFree(pUi);
}

_Success_(return != FALSE)
static BOOL OnNotify(_In_ HWND hDlg, _In_ const NK_UI* pUi, _In_ LPNMHDR pHeader)
{
    LRESULT lr = 0;
    BOOL fHandled = FALSE;

    if (pHeader->code != NM_CUSTOMDRAW || !IsCommandLink(pHeader->hwndFrom))
    {
        goto Cleanup;
    }
    if (pUi->fDark)
    {
        lr = DrawCommandLink(pUi, (LPNMCUSTOMDRAW)pHeader);
        fHandled = TRUE;
    }
    else if (GetPropW(pHeader->hwndFrom, NK_UI_BORDER_PROP) != NULL && !NkUiHighContrast())
    {
        lr = DrawBorderedLink((LPNMCUSTOMDRAW)pHeader);
        fHandled = TRUE;
    }
    if (fHandled)
    {
        (VOID)SetWindowLongPtrW(hDlg, DWLP_MSGRESULT, lr);
    }

Cleanup:
    return fHandled;
}

_Success_(return != FALSE)
BOOL NkUiDialogProc(_In_ HWND hDlg, _In_ UINT message, _In_ WPARAM wParam, _In_ LPARAM lParam, _Out_ INT_PTR* pResult)
{
    NK_UI* pUi = (NK_UI*)GetPropW(hDlg, NK_UI_PROP);
    BOOL fHandled = FALSE;

    *pResult = 0;
    if (message == WM_INITDIALOG)
    {
        // the dialog procedure still handles WM_INITDIALOG itself
        InitUi(hDlg);
        goto Cleanup;
    }
    if (pUi == NULL)
    {
        goto Cleanup;
    }
    switch (message)
    {
    case WM_ERASEBKGND:
        PaintBackground(hDlg, pUi, (HDC)wParam);
        (VOID)SetWindowLongPtrW(hDlg, DWLP_MSGRESULT, TRUE);
        *pResult = TRUE;
        fHandled = TRUE;
        break;
    case WM_PRINTCLIENT:
        // command links paint their parent's background through this message
        PaintBackground(hDlg, pUi, (HDC)wParam);
        *pResult = TRUE;
        fHandled = TRUE;
        break;
    case WM_CTLCOLOREDIT:
    case WM_CTLCOLORLISTBOX:
    case WM_CTLCOLORSTATIC:
    case WM_CTLCOLORBTN:
    case WM_CTLCOLORDLG:
        fHandled = OnCtlColor(hDlg, pUi, message, (HDC)wParam, (HWND)lParam, pResult);
        break;
    case WM_NOTIFY:
        fHandled = OnNotify(hDlg, pUi, (LPNMHDR)lParam);
        if (fHandled)
        {
            *pResult = TRUE;
        }
        break;
    case WM_SETTINGCHANGE:
        if (lParam != 0 && CompareStringOrdinal((PCWSTR)lParam, -1, L"ImmersiveColorSet", -1, TRUE) == CSTR_EQUAL)
        {
            ApplyTheme(hDlg, pUi);
        }
        break;
    case WM_THEMECHANGED:
        ApplyTheme(hDlg, pUi);
        break;
    case WM_DPICHANGED_AFTERPARENT:
    case WM_DPICHANGED:
        CreateTitleFont(hDlg, pUi);
        UpdateFooter(hDlg, pUi);
        break;
    case WM_SIZE:
        UpdateFooter(hDlg, pUi);
        break;
    case WM_DESTROY:
        FreeUi(hDlg, pUi);
        break;
    default:
        break;
    }

Cleanup:
    return fHandled;
}

VOID NkUiSetStatus(_In_ HWND hDlg, _In_z_ PCWSTR szText, _In_ BOOL fError)
{
    NK_UI* pUi = (NK_UI*)GetPropW(hDlg, NK_UI_PROP);
    HWND hStatus = GetDlgItem(hDlg, IDC_STATUS);

    if (pUi != NULL)
    {
        if (szText[0] == L'\0')
        {
            pUi->statusKind = NkStatusNeutral;
        }
        else if (fError)
        {
            pUi->statusKind = NkStatusError;
        }
        else
        {
            pUi->statusKind = NkStatusSuccess;
        }
    }
    (VOID)SetWindowTextW(hStatus, szText);
    (VOID)InvalidateRect(hStatus, NULL, TRUE);
    // read out by screen readers as it changes, an error at once
    if (hStatus != NULL && szText[0] != L'\0')
    {
        NkUiSetLive(hStatus, fError);
        NkUiAnnounce(hStatus);
    }
}

// --- accessibility ------------------------------------------------------------------

BOOL NkUiHighContrast(VOID)
{
    HIGHCONTRASTW hc = { sizeof(hc) };
    return SystemParametersInfoW(SPI_GETHIGHCONTRAST, sizeof(hc), &hc, 0) && (hc.dwFlags & HCF_HIGHCONTRASTON) != 0;
}

// The annotation service of the UI thread, created once. COM stays initialized
// on that thread for the life of the process: the object is used until the end.
static IAccPropServices* AccProps(VOID)
{
    static IAccPropServices* s_pProps = NULL;
    static BOOL s_fTried = FALSE;
    HRESULT hr = S_OK;

    if (s_fTried)
    {
        goto Cleanup;
    }
    s_fTried = TRUE;
    hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE);
    // RPC_E_CHANGED_MODE: COM is already there, in another apartment model: usable as it is
    if (FAILED(hr) && hr != RPC_E_CHANGED_MODE)
    {
        NK_TRACE_HR(hr, L"CoInitializeEx");
        goto Cleanup;
    }
    hr = CoCreateInstance(&CLSID_AccPropServices, NULL, CLSCTX_INPROC_SERVER, &IID_IAccPropServices, (void**)&s_pProps);
    if (FAILED(hr))
    {
        s_pProps = NULL;
        NK_TRACE_HR(hr, L"CoCreateInstance(CLSID_AccPropServices)");
        goto Cleanup;
    }

Cleanup:
    return s_pProps;
}

VOID NkUiSetAccName(_In_ HWND hWnd, _In_z_ PCWSTR szName)
{
    IAccPropServices* pProps = AccProps();
    HRESULT hr = S_OK;

    if (pProps == NULL || hWnd == NULL)
    {
        goto Cleanup;
    }
    hr = IAccPropServices_SetHwndPropStr(pProps, hWnd, (DWORD)OBJID_CLIENT, CHILDID_SELF, PROPID_ACC_NAME, szName);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"SetHwndPropStr(PROPID_ACC_NAME, %s)", szName);
    }

Cleanup:
    return;
}

VOID NkUiSetLive(_In_ HWND hWnd, _In_ BOOL fAssertive)
{
    IAccPropServices* pProps = AccProps();
    VARIANT v;
    HRESULT hr = S_OK;

    if (pProps == NULL || hWnd == NULL)
    {
        goto Cleanup;
    }
    VariantInit(&v);
    v.vt = VT_I4;
    v.lVal = fAssertive ? NK_LIVE_ASSERTIVE : NK_LIVE_POLITE;
    hr = IAccPropServices_SetHwndProp(pProps, hWnd, (DWORD)OBJID_CLIENT, CHILDID_SELF, NK_LiveSetting_Property_GUID, v);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"SetHwndProp(LiveSetting)");
    }

Cleanup:
    return;
}

VOID NkUiAnnounce(_In_ HWND hWnd)
{
    if (hWnd != NULL)
    {
        NotifyWinEvent(EVENT_OBJECT_LIVEREGIONCHANGED, hWnd, OBJID_CLIENT, CHILDID_SELF);
    }
}

// --- icons -------------------------------------------------------------------------

// the slot of the icon of that control (shown again: theme, dpi), else a free one,
// else NK_UI_MAX_ICONS
static DWORD IconSlot(_In_ const NK_UI* pUi, _In_ int id)
{
    DWORD iSlot = NK_UI_MAX_ICONS;

    for (DWORD i = 0; i < NK_UI_MAX_ICONS; i++)
    {
        if (pUi->rghIcon[i] != NULL && pUi->rgidIcon[i] == id)
        {
            iSlot = i;
            break;
        }
        if (pUi->rghIcon[i] == NULL && iSlot == NK_UI_MAX_ICONS)
        {
            iSlot = i;
        }
    }
    return iSlot;
}

// keeps the icon to destroy it with the dialog, and shows it on the control;
// the icon is destroyed here when it cannot be kept
static VOID SetIcon(_In_ HWND hDlg, _In_ int id, _In_ HICON hIcon)
{
    NK_UI* pUi = (NK_UI*)GetPropW(hDlg, NK_UI_PROP);
    HWND hControl = GetDlgItem(hDlg, id);
    HICON hOld = NULL;
    DWORD iSlot = NK_UI_MAX_ICONS;

    if (hControl == NULL || pUi == NULL)
    {
        goto Cleanup;
    }
    iSlot = IconSlot(pUi, id);
    if (iSlot >= NK_UI_MAX_ICONS)
    {
        NK_TRACE(NkTraceWarning, L"icon of control %d: the %u slots are taken", id, NK_UI_MAX_ICONS);
        goto Cleanup;
    }
    hOld = pUi->rghIcon[iSlot];
    pUi->rghIcon[iSlot] = hIcon;
    pUi->rgidIcon[iSlot] = id;
    hIcon = NULL;
    if (IsClass(hControl, WC_BUTTONW))
    {
        (VOID)SendMessageW(hControl, BM_SETIMAGE, IMAGE_ICON, (LPARAM)pUi->rghIcon[iSlot]);
    }
    else
    {
        (VOID)SendMessageW(hControl, STM_SETICON, (WPARAM)pUi->rghIcon[iSlot], 0);
    }

Cleanup:
    // shown no more: the control has the new one
    if (hOld != NULL)
    {
        (VOID)DestroyIcon(hOld);
    }
    if (hIcon != NULL)
    {
        (VOID)DestroyIcon(hIcon);
    }
}

VOID NkUiSetStockIcon(_In_ HWND hDlg, _In_ int id, _In_ int siid, _In_ int size)
{
    SHSTOCKICONINFO info = { sizeof(info) };
    HICON hIcon = NULL;
    int px = MulDiv(size, (int)GetDpiForWindow(hDlg), 96);
    HRESULT hr = S_OK;

    hr = SHGetStockIconInfo((SHSTOCKICONID)siid, SHGSI_ICONLOCATION, &info);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"SHGetStockIconInfo(%d)", siid);
        goto Cleanup;
    }
    hr = SHDefExtractIconW(info.szPath, info.iIcon, 0, &hIcon, NULL, MAKELONG(px, px));
    if (hr != S_OK || hIcon == NULL)
    {
        NK_TRACE(NkTraceWarning, L"SHDefExtractIconW(%s, %d) failed: 0x%08X", info.szPath, info.iIcon, (DWORD)hr);
        goto Cleanup;
    }
    SetIcon(hDlg, id, hIcon);

Cleanup:
    return;
}

VOID NkUiSetAppIcon(_In_ HWND hDlg, _In_ int id, _In_ int size)
{
    int px = MulDiv(size, (int)GetDpiForWindow(hDlg), 96);
    HICON hIcon = (HICON)LoadImageW(GetModuleHandleW(NULL), MAKEINTRESOURCEW(IDI_APP), IMAGE_ICON, px, px, 0);

    if (hIcon == NULL)
    {
        NK_TRACE_HR(NkHrLast(), L"LoadImageW(IDI_APP, %d px)", px);
        goto Cleanup;
    }
    SetIcon(hDlg, id, hIcon);

Cleanup:
    return;
}

// the glyph drawn white on black in pdwPixels, its grey levels then the alpha of the colour
_Success_(return != FALSE)
static BOOL DrawGlyph(_In_ HDC hdc, _In_ HBITMAP hColor, _Inout_updates_((SIZE_T)px * px) PDWORD pdwPixels, _In_ int px, _In_ WCHAR glyph,
    _In_ COLORREF color)
{
    LOGFONTW lf = { 0 };
    RECT rc = { 0, 0, px, px };
    HFONT hFont = NULL;
    HGDIOBJ hOldBitmap = NULL;
    HGDIOBJ hOldFont = NULL;
    BOOL fResult = FALSE;

    lf.lfHeight = -px;
    lf.lfCharSet = DEFAULT_CHARSET;
    lf.lfQuality = ANTIALIASED_QUALITY;
    if (FAILED(StringCchCopyW(lf.lfFaceName, ARRAYSIZE(lf.lfFaceName), GlyphFace(hdc))))
    {
        goto Cleanup;
    }
    hFont = CreateFontIndirectW(&lf);
    if (hFont == NULL)
    {
        NK_TRACE(NkTraceWarning, L"CreateFontIndirectW(%s) failed", lf.lfFaceName);
        goto Cleanup;
    }
    hOldBitmap = SelectObject(hdc, hColor);
    hOldFont = SelectObject(hdc, hFont);
    (VOID)SetBkMode(hdc, TRANSPARENT);
    (VOID)SetTextColor(hdc, RGB(255, 255, 255));
    (VOID)DrawTextW(hdc, &glyph, 1, &rc, DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);
    // the pixels are read below: the drawing must be done
    (VOID)GdiFlush();
    for (SIZE_T i = 0; i < (SIZE_T)px * px; i++)
    {
        DWORD a = pdwPixels[i] & 0xFF;
        // straight alpha, as in an .ico file
        pdwPixels[i] = (a << 24) | ((DWORD)GetRValue(color) << 16) | ((DWORD)GetGValue(color) << 8) | GetBValue(color);
    }
    fResult = TRUE;

Cleanup:
    if (hOldFont != NULL)
    {
        (VOID)SelectObject(hdc, hOldFont);
    }
    if (hOldBitmap != NULL)
    {
        (VOID)SelectObject(hdc, hOldBitmap);
    }
    if (hFont != NULL)
    {
        (VOID)DeleteObject(hFont);
    }
    return fResult;
}

VOID NkUiSetGlyphIcon(_In_ HWND hDlg, _In_ int id, _In_ WCHAR glyph, _In_ int size)
{
    const NK_UI* pUi = (const NK_UI*)GetPropW(hDlg, NK_UI_PROP);
    COLORREF color = (pUi != NULL) ? Theme(pUi)->linkTitle : g_light.linkTitle;
    int px = MulDiv(size, (int)GetDpiForWindow(hDlg), 96);
    BITMAPINFO bmi = { { sizeof(BITMAPINFOHEADER), px, -px, 1, 32, BI_RGB } };
    PDWORD pdwPixels = NULL;
    HICON hIcon = NULL;
    HDC hdc = NULL;
    HBITMAP hColor = NULL;
    HBITMAP hMask = NULL;
    ICONINFO info = { 0 };

    if (px <= 0)
    {
        goto Cleanup;
    }
    hdc = CreateCompatibleDC(NULL);
    if (hdc == NULL)
    {
        NK_TRACE(NkTraceWarning, L"CreateCompatibleDC failed");
        goto Cleanup;
    }
    hColor = CreateDIBSection(hdc, &bmi, DIB_RGB_COLORS, (PVOID*)&pdwPixels, NULL, 0);
    hMask = CreateBitmap(px, px, 1, 1, NULL);
    if (hColor == NULL || hMask == NULL || pdwPixels == NULL)
    {
        NK_TRACE(NkTraceWarning, L"bitmaps of a %d px icon failed", px);
        goto Cleanup;
    }
    if (!DrawGlyph(hdc, hColor, pdwPixels, px, glyph, color))
    {
        goto Cleanup;
    }
    info.fIcon = TRUE;
    info.hbmMask = hMask;
    info.hbmColor = hColor;
    hIcon = CreateIconIndirect(&info);
    if (hIcon == NULL)
    {
        NK_TRACE_HR(NkHrLast(), L"CreateIconIndirect(%d px)", px);
        goto Cleanup;
    }
    // the icon holds copies of the bitmaps
    SetIcon(hDlg, id, hIcon);

Cleanup:
    if (hColor != NULL)
    {
        (VOID)DeleteObject(hColor);
    }
    if (hMask != NULL)
    {
        (VOID)DeleteObject(hMask);
    }
    if (hdc != NULL)
    {
        (VOID)DeleteDC(hdc);
    }
}
