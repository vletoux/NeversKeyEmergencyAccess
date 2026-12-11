// Palette and drawings of the window code: the colors of the theme, the art of
// the home page (a vault, what carries a NeversKey), the QR codes, and the font
// and text measures the home page and the check list share.
//
// Drawing is best effort: a GDI object that cannot be created is traced and the
// shape is skipped, the window stays usable.

#include "gui_internal.h"
#include <math.h>
#include <strsafe.h>

// --- palette ------------------------------------------------------------------------

#define NK_HEX(x) RGB(((x) >> 16) & 0xFF, ((x) >> 8) & 0xFF, (x) & 0xFF)

// faint text still reads at 4.5:1 on its panel (WCAG AA)
static const NK_PALETTE s_light = {
    NK_HEX(0xFFFFFF), NK_HEX(0x1D2320), NK_HEX(0x5D6661), NK_HEX(0x6B736E), NK_HEX(0xD9DDD9), NK_HEX(0xB9BFBA), NK_HEX(0x1F5FA8),
    NK_HEX(0xE5EEF9), NK_HEX(0x8A5A00), NK_HEX(0xFBF0D6), NK_HEX(0xD8A640), NK_HEX(0xA42D2D), NK_HEX(0xFBE7E6), NK_HEX(0x2D6A3E),
    NK_HEX(0xE3F1E6), NK_HEX(0xF3F4F2),
};

// the content of the dark dialogs is RGB(32, 32, 32) (ui.c)
static const NK_PALETTE s_dark = {
    NK_HEX(0x202020), NK_HEX(0xE7EBE8), NK_HEX(0xA3ACA6), NK_HEX(0x838C86), NK_HEX(0x3A3F3C), NK_HEX(0x4A544F), NK_HEX(0x7FB2EC),
    NK_HEX(0x1B2C40), NK_HEX(0xF0C46A), NK_HEX(0x3A2E14), NK_HEX(0xA47A24), NK_HEX(0xF19A95), NK_HEX(0x3D1E1D), NK_HEX(0x8FD19F),
    NK_HEX(0x1C3324), NK_HEX(0x2B2B2B),
};

// high contrast: the colors the person chose, nothing of ours
static NK_PALETTE s_contrast;

const NK_PALETTE* NkGuiPalette(VOID)
{
    const NK_PALETTE* pPalette = &s_light;

    if (NkUiHighContrast())
    {
        COLORREF crWindow = GetSysColor(COLOR_WINDOW);
        COLORREF crText = GetSysColor(COLOR_WINDOWTEXT);
        COLORREF crLink = GetSysColor(COLOR_HOTLIGHT);
        NK_PALETTE contrast = { crWindow, crText, crText, GetSysColor(COLOR_GRAYTEXT), crText, crText, crLink, crWindow, crText,
            crWindow, crText, crText, crWindow, crText, crWindow, crWindow };
        s_contrast = contrast;
        pPalette = &s_contrast;
    }
    else if (NkIsDarkMode())
    {
        pPalette = &s_dark;
    }
    return pPalette;
}

// --- fonts and text -------------------------------------------------------------------

static int CALLBACK HasFontProc(_In_ const LOGFONTW* plf, _In_ const TEXTMETRICW* ptm, _In_ DWORD dwType, _In_ LPARAM lParam)
{
    UNREFERENCED_PARAMETER(plf);
    UNREFERENCED_PARAMETER(ptm);
    UNREFERENCED_PARAMETER(dwType);
    *(BOOL*)lParam = TRUE;
    return 0;
}

BOOL NkGuiHasFont(_In_ HDC hdc, _In_z_ PCWSTR szFace)
{
    LOGFONTW lf = { 0 };
    BOOL fFound = FALSE;
    HRESULT hr = S_OK;

    lf.lfCharSet = DEFAULT_CHARSET;
    hr = StringCchCopyW(lf.lfFaceName, ARRAYSIZE(lf.lfFaceName), szFace);
    if (FAILED(hr))
    {
        hr = NK_TRACE_HR(hr, L"StringCchCopyW(%s)", szFace);
        goto Cleanup;
    }
    // the result is the last value the callback returned: fFound says it all
    (VOID)EnumFontFamiliesExW(hdc, &lf, HasFontProc, (LPARAM)&fFound, 0);

Cleanup:
    return fFound;
}

PCWSTR NkGuiGlyphFace(_In_ HWND hWnd)
{
    // Segoe Fluent Icons comes with Windows 11; Windows 10 has the same glyphs in MDL2
    PCWSTR szFace = L"Segoe MDL2 Assets";
    HDC hdc = GetDC(hWnd);

    if (hdc == NULL)
    {
        NK_TRACE(NkTraceWarning, L"GetDC failed: 0x%08X", NkHrLast());
        goto Cleanup;
    }
    if (NkGuiHasFont(hdc, L"Segoe Fluent Icons"))
    {
        szFace = L"Segoe Fluent Icons";
    }

Cleanup:
    if (hdc != NULL)
    {
        (VOID)ReleaseDC(hWnd, hdc);
    }
    return szFace;
}

_Ret_maybenull_
HFONT NkGuiCreateFont(_In_ const LOGFONTW* plfBase, _In_ int iNumerator, _In_ int iDenominator, _In_ LONG lWeight, _In_opt_z_ PCWSTR szFace)
{
    LOGFONTW lf = *plfBase;
    HFONT hFont = NULL;
    HRESULT hr = S_OK;

    lf.lfHeight = MulDiv(plfBase->lfHeight, iNumerator, iDenominator);
    if (lWeight != 0)
    {
        lf.lfWeight = lWeight;
    }
    if (szFace != NULL)
    {
        hr = StringCchCopyW(lf.lfFaceName, ARRAYSIZE(lf.lfFaceName), szFace);
        if (FAILED(hr))
        {
            hr = NK_TRACE_HR(hr, L"StringCchCopyW(%s)", szFace);
            goto Cleanup;
        }
    }
    hFont = CreateFontIndirectW(&lf);
    if (hFont == NULL)
    {
        NK_TRACE(NkTraceWarning, L"CreateFontIndirectW(%s, %ld) failed: 0x%08X", lf.lfFaceName, lf.lfHeight, NkHrLast());
        goto Cleanup;
    }

Cleanup:
    return hFont;
}

VOID NkGuiDeleteFont(_Inout_ HFONT* phFont)
{
    if (*phFont != NULL)
    {
        (VOID)DeleteObject(*phFont);
        *phFont = NULL;
    }
}

int NkGuiTextWidth(_In_ HWND hWnd, _In_opt_ HFONT hFont, _In_z_ PCWSTR sz)
{
    SIZE size = { 0 };
    HGDIOBJ hOld = NULL;
    HDC hdc = GetDC(hWnd);

    if (hdc == NULL)
    {
        NK_TRACE(NkTraceWarning, L"GetDC failed: 0x%08X", NkHrLast());
        goto Cleanup;
    }
    if (hFont != NULL)
    {
        hOld = SelectObject(hdc, hFont);
    }
    if (!GetTextExtentPoint32W(hdc, sz, (int)wcslen(sz), &size))
    {
        NK_TRACE(NkTraceWarning, L"GetTextExtentPoint32W(%s) failed: 0x%08X", sz, NkHrLast());
        size.cx = 0;
        goto Cleanup;
    }

Cleanup:
    if (hOld != NULL)
    {
        (VOID)SelectObject(hdc, hOld);
    }
    if (hdc != NULL)
    {
        (VOID)ReleaseDC(hWnd, hdc);
    }
    return size.cx;
}

VOID NkGuiFillColor(_In_ HDC hdc, _In_ const RECT* prc, _In_ COLORREF color)
{
    HBRUSH hBrush = CreateSolidBrush(color);

    if (hBrush == NULL)
    {
        NK_TRACE(NkTraceWarning, L"CreateSolidBrush failed: 0x%08X", NkHrLast());
        goto Cleanup;
    }
    (VOID)FillRect(hdc, prc, hBrush);

Cleanup:
    if (hBrush != NULL)
    {
        (VOID)DeleteObject(hBrush);
    }
}

// --- drawings -----------------------------------------------------------------------
//
// Drawn at four times their size with GDI, then reduced with HALFTONE: smooth
// edges without GDI+. Coordinates in a 120 x 120 box.

#define NK_ART_SCALE 4
#define NK_ART_BOX 120.0

typedef struct _NK_CANVAS {
    HDC hdc;
    double f;                   // pixels of the canvas per unit of the box
} NK_CANVAS;

// the pen and the brush of a shape, selected until EndShape
typedef struct _NK_SHAPE {
    HPEN hPen;                  // created, NULL: a stock one
    HBRUSH hBrush;
    HGDIOBJ hOldPen;
    HGDIOBJ hOldBrush;
} NK_SHAPE;

static int U(_In_ const NK_CANVAS* pCanvas, _In_ double v)
{
    return (int)(v * pCanvas->f + 0.5);
}

_Ret_maybenull_
static HPEN MakePen(_In_ const NK_CANVAS* pCanvas, _In_ COLORREF color, _In_ double width, _In_ BOOL fDashed)
{
    LOGBRUSH lb = { BS_SOLID, color, 0 };
    DWORD rgdwDash[2] = { (DWORD)U(pCanvas, 8), (DWORD)U(pCanvas, 6) };
    DWORD dwStyle = PS_GEOMETRIC | PS_ENDCAP_ROUND | PS_JOIN_ROUND;
    HPEN hPen = NULL;

    if (fDashed)
    {
        hPen = ExtCreatePen(dwStyle | PS_USERSTYLE, max(1, U(pCanvas, width)), &lb, ARRAYSIZE(rgdwDash), rgdwDash);
    }
    else
    {
        hPen = ExtCreatePen(dwStyle | PS_SOLID, max(1, U(pCanvas, width)), &lb, 0, NULL);
    }
    if (hPen == NULL)
    {
        NK_TRACE(NkTraceWarning, L"ExtCreatePen failed: 0x%08X", NkHrLast());
    }
    return hPen;
}

// a shape: stroke, fill (CLR_NONE: none)
_Must_inspect_result_
static HRESULT BeginShape(_In_ const NK_CANVAS* pCanvas, _In_ COLORREF stroke, _In_ double width, _In_ COLORREF fill, _In_ BOOL fDashed,
    _Out_ NK_SHAPE* pShape)
{
    HRESULT hr = S_OK;
    HGDIOBJ hPen = GetStockObject(NULL_PEN);
    HGDIOBJ hBrush = GetStockObject(NULL_BRUSH);

    ZeroMemory(pShape, sizeof(*pShape));
    if (stroke != CLR_NONE)
    {
        pShape->hPen = MakePen(pCanvas, stroke, width, fDashed);
        if (pShape->hPen == NULL)
        {
            hr = E_FAIL;
            goto Cleanup;
        }
        hPen = pShape->hPen;
    }
    if (fill != CLR_NONE)
    {
        pShape->hBrush = CreateSolidBrush(fill);
        if (pShape->hBrush == NULL)
        {
            hr = NkHrLast();
            NK_TRACE(NkTraceWarning, L"CreateSolidBrush failed: 0x%08X", hr);
            goto Cleanup;
        }
        hBrush = pShape->hBrush;
    }
    pShape->hOldPen = SelectObject(pCanvas->hdc, hPen);
    pShape->hOldBrush = SelectObject(pCanvas->hdc, hBrush);

Cleanup:
    if (FAILED(hr))
    {
        if (pShape->hPen != NULL)
        {
            (VOID)DeleteObject(pShape->hPen);
        }
        if (pShape->hBrush != NULL)
        {
            (VOID)DeleteObject(pShape->hBrush);
        }
        ZeroMemory(pShape, sizeof(*pShape));
    }
    return hr;
}

static VOID EndShape(_In_ const NK_CANVAS* pCanvas, _In_ const NK_SHAPE* pShape)
{
    if (pShape->hOldPen != NULL)
    {
        (VOID)SelectObject(pCanvas->hdc, pShape->hOldPen);
    }
    if (pShape->hOldBrush != NULL)
    {
        (VOID)SelectObject(pCanvas->hdc, pShape->hOldBrush);
    }
    if (pShape->hPen != NULL)
    {
        (VOID)DeleteObject(pShape->hPen);
    }
    if (pShape->hBrush != NULL)
    {
        (VOID)DeleteObject(pShape->hBrush);
    }
}

static VOID Circle(_In_ const NK_CANVAS* pCanvas, _In_ double cx, _In_ double cy, _In_ double rx, _In_ double ry, _In_ COLORREF stroke,
    _In_ double width, _In_ COLORREF fill, _In_ BOOL fDashed)
{
    NK_SHAPE shape;

    if (SUCCEEDED(BeginShape(pCanvas, stroke, width, fill, fDashed, &shape)))
    {
        (VOID)Ellipse(pCanvas->hdc, U(pCanvas, cx - rx), U(pCanvas, cy - ry), U(pCanvas, cx + rx), U(pCanvas, cy + ry));
        EndShape(pCanvas, &shape);
    }
}

static VOID Box(_In_ const NK_CANVAS* pCanvas, _In_ double x, _In_ double y, _In_ double w, _In_ double h, _In_ double r, _In_ COLORREF stroke,
    _In_ double width, _In_ COLORREF fill, _In_ BOOL fDashed)
{
    NK_SHAPE shape;

    if (SUCCEEDED(BeginShape(pCanvas, stroke, width, fill, fDashed, &shape)))
    {
        (VOID)RoundRect(pCanvas->hdc, U(pCanvas, x), U(pCanvas, y), U(pCanvas, x + w), U(pCanvas, y + h), U(pCanvas, 2 * r), U(pCanvas, 2 * r));
        EndShape(pCanvas, &shape);
    }
}

static VOID Line(_In_ const NK_CANVAS* pCanvas, _In_ double x1, _In_ double y1, _In_ double x2, _In_ double y2, _In_ COLORREF color,
    _In_ double width)
{
    NK_SHAPE shape;

    if (SUCCEEDED(BeginShape(pCanvas, color, width, CLR_NONE, FALSE, &shape)))
    {
        (VOID)MoveToEx(pCanvas->hdc, U(pCanvas, x1), U(pCanvas, y1), NULL);
        (VOID)LineTo(pCanvas->hdc, U(pCanvas, x2), U(pCanvas, y2));
        EndShape(pCanvas, &shape);
    }
}

static VOID Text(_In_ const NK_CANVAS* pCanvas, _In_ double cx, _In_ double cy, _In_ double size, _In_ BOOL fBold, _In_z_ PCWSTR szFace,
    _In_ COLORREF color, _In_z_ PCWSTR sz)
{
    LOGFONTW lf = { 0 };
    HFONT hFont = NULL;
    HGDIOBJ hOld = NULL;
    RECT rc = { U(pCanvas, cx - 60), U(pCanvas, cy - size), U(pCanvas, cx + 60), U(pCanvas, cy + size) };

    lf.lfHeight = -1;
    lf.lfWeight = fBold ? FW_SEMIBOLD : FW_NORMAL;
    lf.lfCharSet = DEFAULT_CHARSET;
    lf.lfQuality = ANTIALIASED_QUALITY;
    hFont = NkGuiCreateFont(&lf, U(pCanvas, size), 1, 0, szFace);
    if (hFont == NULL)
    {
        goto Cleanup;
    }
    hOld = SelectObject(pCanvas->hdc, hFont);
    (VOID)SetBkMode(pCanvas->hdc, TRANSPARENT);
    (VOID)SetTextColor(pCanvas->hdc, color);
    (VOID)DrawTextW(pCanvas->hdc, sz, -1, &rc, DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);

Cleanup:
    if (hOld != NULL)
    {
        (VOID)SelectObject(pCanvas->hdc, hOld);
    }
    if (hFont != NULL)
    {
        (VOID)DeleteObject(hFont);
    }
}

static VOID Wheel(_In_ const NK_CANVAS* pCanvas, _In_ double x, _In_ COLORREF color)
{
    Circle(pCanvas, x, 60, 16, 16, color, 3, CLR_NONE, FALSE);
    Circle(pCanvas, x, 60, 4, 4, CLR_NONE, 0, color, FALSE);
    for (int i = 0; i < 3; i++)
    {
        double a = (120.0 * i) * 3.14159265358979 / 180.0;
        Line(pCanvas, x, 60, x + 16 * cos(a), 60 + 16 * sin(a), color, 3);
    }
}

// the door of the vault: dashed (none), closed with its wheel and hinges, ajar
static VOID DrawVault(_In_ const NK_CANVAS* pCanvas, _In_ NK_ART art, _In_ NK_BADGE badge, _In_ const NK_PALETTE* pPalette)
{
    switch (art)
    {
    case NkArtVaultNone:
        Circle(pCanvas, 60, 60, 52, 52, pPalette->faint, 3, CLR_NONE, TRUE);
        Line(pCanvas, 60, 44, 60, 76, pPalette->faint, 3);
        Line(pCanvas, 44, 60, 76, 60, pPalette->faint, 3);
        break;
    case NkArtVaultClosed:
        Circle(pCanvas, 60, 60, 54, 54, pPalette->fg, 4, CLR_NONE, FALSE);
        Circle(pCanvas, 60, 60, 44, 44, pPalette->fg, 2, CLR_NONE, FALSE);
        Wheel(pCanvas, 60, pPalette->fg);
        Box(pCanvas, 4, 38, 8, 12, 2, CLR_NONE, 0, pPalette->fg, FALSE);
        Box(pCanvas, 4, 70, 8, 12, 2, CLR_NONE, 0, pPalette->fg, FALSE);
        break;
    default:
        Circle(pCanvas, 60, 60, 54, 54, pPalette->warn, 4, pPalette->warnBg, FALSE);
        Circle(pCanvas, 60, 60, 40, 40, pPalette->warn, 1.5, CLR_NONE, TRUE);
        Circle(pCanvas, 18, 60, 14, 50, pPalette->warn, 3, pPalette->panel, FALSE);
        Circle(pCanvas, 22, 60, 5, 14, pPalette->warn, 2.5, CLR_NONE, FALSE);
        break;
    }
    if (badge == NkBadgeAlert)
    {
        Circle(pCanvas, 100, 20, 14, 14, CLR_NONE, 0, pPalette->danger, FALSE);
        Text(pCanvas, 100, 20, 18, TRUE, L"Segoe UI", pPalette->panel, L"!");
    }
}

// the badge of a token: key generated, request waiting, valid, expired
static VOID DrawTokenBadge(_In_ const NK_CANVAS* pCanvas, _In_ NK_BADGE badge, _In_ const NK_PALETTE* pPalette)
{
    COLORREF crMark = pPalette->panel;

    switch (badge)
    {
    case NkBadgeKey:
        Circle(pCanvas, 98, 24, 15, 15, CLR_NONE, 0, pPalette->accent, FALSE);
        Circle(pCanvas, 94, 28, 4, 4, crMark, 2.5, CLR_NONE, FALSE);
        Line(pCanvas, 97, 25, 103, 19, crMark, 2.5);
        Line(pCanvas, 101, 21, 103, 23, crMark, 2.5);
        break;
    case NkBadgePending:
        Circle(pCanvas, 98, 24, 15, 15, CLR_NONE, 0, pPalette->accent, FALSE);
        Circle(pCanvas, 98, 24, 8, 8, crMark, 2.5, CLR_NONE, FALSE);
        Line(pCanvas, 98, 19, 98, 24, crMark, 2.5);
        Line(pCanvas, 98, 24, 101, 27, crMark, 2.5);
        break;
    case NkBadgeValid:
        Circle(pCanvas, 98, 24, 15, 15, CLR_NONE, 0, pPalette->ok, FALSE);
        Line(pCanvas, 91, 24, 96, 29, crMark, 3);
        Line(pCanvas, 96, 29, 105, 19, crMark, 3);
        break;
    case NkBadgeExpired:
        Circle(pCanvas, 98, 24, 15, 15, CLR_NONE, 0, pPalette->danger, FALSE);
        Line(pCanvas, 92, 18, 104, 30, crMark, 3);
        Line(pCanvas, 104, 18, 92, 30, crMark, 3);
        break;
    default:
        break;
    }
}

// what carries a NeversKey: TPM chip, PIV card (YubiKey), USB key; its badge
static VOID DrawToken(_In_ const NK_CANVAS* pCanvas, _In_ NK_ART art, _In_ NK_BADGE badge, _In_ const NK_PALETTE* pPalette)
{
    COLORREF crStroke = pPalette->fg;
    COLORREF crFill = pPalette->panel;

    if (badge == NkBadgeValid)
    {
        crStroke = pPalette->ok;
        crFill = pPalette->okBg;
    }
    else if (badge == NkBadgeExpired)
    {
        crStroke = pPalette->danger;
        crFill = pPalette->dangerBg;
    }
    switch (art)
    {
    case NkArtTpm:
        Box(pCanvas, 30, 30, 60, 60, 6, crStroke, 4, crFill, FALSE);
        for (int i = 0; i < 4; i++)
        {
            double v = 38.0 + 12.0 * i;
            Line(pCanvas, v, 22, v, 30, crStroke, 4);
            Line(pCanvas, v, 90, v, 98, crStroke, 4);
            Line(pCanvas, 22, v, 30, v, crStroke, 4);
            Line(pCanvas, 90, v, 98, v, crStroke, 4);
        }
        Text(pCanvas, 60, 61, 16, FALSE, L"Consolas", crStroke, L"TPM");
        break;
    case NkArtPiv:
        Box(pCanvas, 8, 42, 96, 36, 8, crStroke, 4, crFill, FALSE);
        Circle(pCanvas, 28, 60, 7, 7, crStroke, 3, CLR_NONE, FALSE);
        Circle(pCanvas, 62, 60, 10, 10, crStroke, 3, CLR_NONE, FALSE);
        Circle(pCanvas, 62, 60, 3, 3, CLR_NONE, 0, crStroke, FALSE);
        Line(pCanvas, 104, 54, 112, 54, crStroke, 4);
        Line(pCanvas, 112, 54, 112, 66, crStroke, 4);
        Line(pCanvas, 112, 66, 104, 66, crStroke, 4);
        break;
    case NkArtUsb:
        Box(pCanvas, 12, 38, 74, 44, 10, crStroke, 4, crFill, FALSE);
        Box(pCanvas, 86, 48, 22, 24, 2, crStroke, 4, CLR_NONE, FALSE);
        Circle(pCanvas, 28, 60, 6, 6, crStroke, 3, CLR_NONE, FALSE);
        break;
    default:
        Box(pCanvas, 12, 38, 74, 44, 10, pPalette->faint, 4, CLR_NONE, TRUE);
        Box(pCanvas, 86, 48, 22, 24, 2, pPalette->faint, 4, CLR_NONE, TRUE);
        break;
    }
    DrawTokenBadge(pCanvas, badge, pPalette);
}

VOID NkGuiDrawArt(_In_ HDC hdc, _In_ int x, _In_ int y, _In_ int size, _In_ NK_ART art, _In_ NK_BADGE badge, _In_ const NK_PALETTE* pPalette)
{
    int cxCanvas = size * NK_ART_SCALE;
    BITMAPINFO bmi = { { sizeof(BITMAPINFOHEADER), cxCanvas, -cxCanvas, 1, 32, BI_RGB } };
    RECT rc = { 0, 0, cxCanvas, cxCanvas };
    PVOID pvBits = NULL;
    HDC hMem = NULL;
    HBITMAP hBitmap = NULL;
    HGDIOBJ hOld = NULL;
    NK_CANVAS canvas = { NULL, cxCanvas / NK_ART_BOX };

    hMem = CreateCompatibleDC(hdc);
    if (hMem == NULL)
    {
        NK_TRACE(NkTraceWarning, L"CreateCompatibleDC failed: 0x%08X", NkHrLast());
        goto Cleanup;
    }
    hBitmap = CreateDIBSection(hdc, &bmi, DIB_RGB_COLORS, &pvBits, NULL, 0);
    if (hBitmap == NULL)
    {
        NK_TRACE(NkTraceWarning, L"CreateDIBSection(%d x %d) failed: 0x%08X", cxCanvas, cxCanvas, NkHrLast());
        goto Cleanup;
    }
    hOld = SelectObject(hMem, hBitmap);
    NkGuiFillColor(hMem, &rc, pPalette->panel);
    canvas.hdc = hMem;
    if (art <= NkArtVaultOpen)
    {
        DrawVault(&canvas, art, badge, pPalette);
    }
    else
    {
        DrawToken(&canvas, art, badge, pPalette);
    }
    (VOID)SetStretchBltMode(hdc, HALFTONE);
    (VOID)SetBrushOrgEx(hdc, 0, 0, NULL);
    if (!StretchBlt(hdc, x, y, size, size, hMem, 0, 0, cxCanvas, cxCanvas, SRCCOPY))
    {
        NK_TRACE(NkTraceWarning, L"StretchBlt failed: 0x%08X", NkHrLast());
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
}

VOID NkGuiDrawQr(_In_ HDC hdc, _In_ const RECT* prc, _In_reads_bytes_(NK_QR_BUFFER_LEN) const BYTE* pbQr)
{
    int cModules = NkQrSize(pbQr);
    // four modules of white around the code: the quiet zone of the standard
    int cTotal = cModules + 8;
    int cxSide = min(prc->right - prc->left, prc->bottom - prc->top);
    int cxModule = max(1, cxSide / cTotal);
    int cxDrawn = cxModule * cTotal;
    int x0 = prc->left + ((prc->right - prc->left) - cxDrawn) / 2;
    int y0 = prc->top + ((prc->bottom - prc->top) - cxDrawn) / 2;
    // always black on white, whatever the theme: it must scan
    RECT rcWhite = { x0, y0, x0 + cxDrawn, y0 + cxDrawn };
    HBRUSH hBlack = (HBRUSH)GetStockObject(BLACK_BRUSH);

    (VOID)FillRect(hdc, &rcWhite, (HBRUSH)GetStockObject(WHITE_BRUSH));
    for (int y = 0; y < cModules; y++)
    {
        int x = 0;
        while (x < cModules)
        {
            int xRun = x;
            while (xRun < cModules && NkQrModule(pbQr, xRun, y))
            {
                xRun++;
            }
            if (xRun == x)
            {
                x++;
                continue;
            }
            RECT rc = { x0 + (x + 4) * cxModule, y0 + (y + 4) * cxModule, x0 + (xRun + 4) * cxModule, y0 + (y + 5) * cxModule };
            (VOID)FillRect(hdc, &rc, hBlack);
            x = xRun;
        }
    }
}
