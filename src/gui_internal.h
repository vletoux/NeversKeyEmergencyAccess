// Internal to the window code (gui_*.c): what its files share and the two
// applications do not use. The applications include gui.h only.

#pragma once

#include "gui.h"

// --- gui_wizard.c -------------------------------------------------------------------

extern WCHAR g_szCaption[64];               // the title of the windows
extern PFN_NK_QUERY_CLOSE g_pfnQueryClose;  // NULL: the main window always closes

// --- gui_util.c ---------------------------------------------------------------------

// the client rectangle; empty (and traced) when it cannot be read
VOID NkGuiClientRect(_In_ HWND hWnd, _Out_ RECT* prc);
// the rectangle of hChild in the client coordinates of hParent
VOID NkGuiChildRect(_In_ HWND hChild, _In_ HWND hParent, _Out_ RECT* prc);
// ShellExecuteW "open", its error as an HRESULT, traced: a caller with nothing
// more to do may ignore it
HRESULT NkGuiShellOpen(_In_opt_ HWND hOwner, _In_z_ PCWSTR szFile, _In_opt_z_ PCWSTR szParameters);

// --- gui_art.c: palette, drawings, fonts ---------------------------------------------

typedef struct _NK_PALETTE {
    COLORREF panel;
    COLORREF fg;
    COLORREF muted;
    COLORREF faint;
    COLORREF line;
    COLORREF lineStrong;
    COLORREF accent;
    COLORREF accentBg;
    COLORREF warn;
    COLORREF warnBg;
    COLORREF warnLine;
    COLORREF danger;
    COLORREF dangerBg;
    COLORREF ok;
    COLORREF okBg;
    COLORREF hover;
} NK_PALETTE;

// the colors of the theme: light, dark, or those of high contrast
const NK_PALETTE* NkGuiPalette(VOID);
// the art of the home page (a vault, what carries a NeversKey), size x size at (x, y)
VOID NkGuiDrawArt(_In_ HDC hdc, _In_ int x, _In_ int y, _In_ int size, _In_ NK_ART art, _In_ NK_BADGE badge, _In_ const NK_PALETTE* pPalette);
BOOL NkGuiHasFont(_In_ HDC hdc, _In_z_ PCWSTR szFace);
// the font of the icons of the buttons on this Windows
PCWSTR NkGuiGlyphFace(_In_ HWND hWnd);
// plfBase with its height times iNumerator / iDenominator, lWeight (0: the same),
// szFace (NULL: the same); NULL when it cannot be created (traced)
_Ret_maybenull_
HFONT NkGuiCreateFont(_In_ const LOGFONTW* plfBase, _In_ int iNumerator, _In_ int iDenominator, _In_ LONG lWeight, _In_opt_z_ PCWSTR szFace);
VOID NkGuiDeleteFont(_Inout_ HFONT* phFont);
// 0 when it cannot be measured
int NkGuiTextWidth(_In_ HWND hWnd, _In_opt_ HFONT hFont, _In_z_ PCWSTR sz);
VOID NkGuiFillColor(_In_ HDC hdc, _In_ const RECT* prc, _In_ COLORREF color);

// --- gui_home.c, gui_home_layout.c ------------------------------------------------

#define NK_HOME_MAX_CTL 48

// a control of the home dialog as its template has it
typedef struct _NK_HOME_CTL {
    HWND h;
    RECT rc;                    // client pixels at dpiTemplate
    BOOL fVisible;
    WCHAR szText[160];
} NK_HOME_CTL;

typedef struct _NK_HOME_STATE {
    NK_HOME Model;
    BOOL fShown;
    HWND hPage;                 // the page of the state
    _Field_size_part_(NK_HOME_MAX_CTL, cCtl) NK_HOME_CTL rgCtl[NK_HOME_MAX_CTL];
    DWORD cCtl;
    UINT dpiTemplate;
    int cxClient;               // of the template, at dpiTemplate
    int cyMargin;               // under its lowest control
    BOOL fPlaced;               // centred once
    HFONT hTitle;
    HFONT hBold;
    HFONT hMono;
    HFONT hCode;
    HFONT hGlyph;
    HBRUSH rghBrush[3];         // the page, the band, the lines
    COLORREF rgBrushColor[3];
    HICON hShield;
    HICON hIconBig;             // of the window
    HICON hIconSmall;
    WCHAR szAnnounced[400];     // the status last announced
    _Field_size_(cGlyphs) const NK_HOME_GLYPH* rgGlyphs;   // the icon of each button, by id
    DWORD cGlyphs;
} NK_HOME_STATE;

INT_PTR CALLBACK NkGuiHomePageProc(_In_ HWND hDlg, _In_ UINT message, _In_ WPARAM wParam, _In_ LPARAM lParam);
// the controls of the dialog as its template has them: where the layout starts from
VOID NkGuiHomeCapture(_In_ HWND hDlg, _Inout_ NK_HOME_STATE* pState);
// the model of pState shown: the frame, the page of the state, the layout
VOID NkGuiHomeApply(_In_ HWND hDlg, _Inout_ NK_HOME_STATE* pState);
VOID NkGuiHomeApplyFonts(_In_ HWND hParent, _In_ const NK_HOME_STATE* pState);
VOID NkGuiHomeListColors(_In_ HWND hList);
// the buttons that act on the row selected, enabled when one is
VOID NkGuiHomeUpdateRowActions(_In_ HWND hPage, _In_ const NK_HOME* pModel);
_Ret_maybenull_
HWND NkGuiHomeFocusTarget(_In_ HWND hDlg, _In_ const NK_HOME_STATE* pState, _In_ int idFocus);
VOID NkGuiSetText(_In_opt_ HWND h, _In_z_ PCWSTR sz);
BOOL NkGuiIsSysLink(_In_ HWND h);

// --- gui_steps.c --------------------------------------------------------------------

VOID NkGuiStepsAttach(_In_ HWND hDlg);
VOID NkGuiStepsDetach(_In_ HWND hDlg);
// FALSE: the page has no steps
BOOL NkGuiStepsShow(_In_ HWND hDlg, _In_ BOOL fShow);
BOOL NkGuiStepsToggle(_In_ HWND hDlg);
