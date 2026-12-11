// Window mode, shared by NeversKey Vault (vault_app.c) and NeversKey
// (station_app.c): the Aero wizard and its pages, the home page that draws the
// vault or the NeversKey with the actions of its state, the check list, and
// small helpers. Implemented by the gui_*.c files (gui_internal.h for what they
// share among themselves).

#pragma once

#include "nk.h"
#include "cert_format.h"
#include "ui.h"
#include "darkmode.h"
#include "resource_ids.h"
#include <commctrl.h>

extern HINSTANCE g_hInstance;
extern HWND g_hSheet;           // the wizard shown, else the main window
extern HWND g_hHome;

// --- pages ------------------------------------------------------------------------
//
// One Aero wizard (PropertySheet) shows one page at a time. Next is the action of
// the page, enabled once what it needs is filled in. A page opened from another
// one goes on a history that Back walks back. A modal page (camera, custodian
// passphrase) is added while an action waits for it, and removed afterwards.

#define WM_NK_UPDATE        (WM_APP + 10)

typedef BOOL (*PFN_NK_READY)(_In_ HWND hDlg);

typedef struct _NK_PAGE_INFO {
    int id;
    DLGPROC pfnProc;
    PCWSTR szTitle;             // header title; a modal page may get its own
    PCWSTR szNext;              // the action of Next; NULL: no Next
    PFN_NK_READY pfnReady;      // NULL: Next always enabled
    BOOL fDynamic;              // added when shown: modal pages, the QR code of a new root
} NK_PAGE_INFO;

// The main window shows the vault or the NeversKey and the actions of its
// state; each action opens its own wizard over it, closed once the action is
// done. rgPages: the first one is the main window (its procedure forwards to
// NkGuiHomeDialogProc), the others the pages of the wizards. pfnQueryClose: FALSE
// keeps the main window open (the key of a vault not backed up).
typedef BOOL (*PFN_NK_QUERY_CLOSE)(VOID);
int NkGuiRun(_In_ HINSTANCE hInstance, _In_reads_(cPages) const NK_PAGE_INFO* rgPages, _In_ DWORD cPages, _In_z_ PCWSTR szCaption,
    _In_opt_ PFN_NK_QUERY_CLOSE pfnQueryClose);

// a wizard for one action, starting on page id; the result of NkGuiEndPage on that page
INT_PTR NkGuiWizard(_In_ int id, _In_ LPARAM lParam, _In_opt_z_ PCWSTR szTitle);
BOOL NkGuiInWizard(VOID);

BOOL NkGuiPageDialogProc(_In_ HWND hDlg, _In_ UINT message, _In_ WPARAM wParam, _In_ LPARAM lParam, _Out_ INT_PTR* pResult);
int NkGuiPageId(_In_ HWND hDlg);
_Ret_maybenull_
HPROPSHEETPAGE NkGuiAddPage(_In_ int id, _In_ LPARAM lParam, _In_opt_z_ PCWSTR szTitle);
VOID NkGuiRemovePage(_In_ HPROPSHEETPAGE hPage);
// to the page id; fHistory: Back comes back to the page shown now
VOID NkGuiGoToPage(_In_ HWND hFrom, _In_ int id, _In_ BOOL fHistory);
// the action is done: its wizard closes
VOID NkGuiCloseWizard(_In_ HWND hFrom);
// the action succeeded: the wizard is hidden, szMain and szContent said in a task
// dialog, then the wizard closes. szAction: a button for the next step at hand;
// TRUE when it is chosen, the wizard then still open and hidden: the caller does
// that step, then NkGuiShowWizard (the wizard goes on) or NkGuiCloseWizard
BOOL NkGuiReportDone(_In_ HWND hFrom, _In_z_ PCWSTR szMain, _In_opt_z_ PCWSTR szContent, _In_opt_z_ PCWSTR szAction);
VOID NkGuiShowWizard(VOID);
VOID NkGuiEndPage(_In_ HWND hPage, _In_ INT_PTR result);
INT_PTR NkGuiRunModalPage(_In_ int id, _In_ LPARAM lParam, _In_opt_z_ PCWSTR szTitle);

// --- helpers ------------------------------------------------------------------------

// the text of a field, the spaces around it removed
VOID NkGuiGetItemText(_In_ HWND hDlg, _In_ int id, _Out_writes_z_(cch) PWSTR sz, _In_range_(>, 0) DWORD cch);
// passphrase edits are cleared as soon as their content has been read
VOID NkGuiTakePassphrase(_In_ HWND hDlg, _In_ int id, _Out_writes_z_(cch) PWSTR sz, _In_range_(>, 0) DWORD cch);
// the status of hDlg says what failed, with the code; the error goes to the trace file
VOID NkGuiShowError(_In_ HWND hDlg, _In_z_ PCWSTR szContext, _In_ HRESULT hr);
// an Explorer window on the folder, the file selected; a failure is traced only
VOID NkGuiOpenFolderOf(_In_z_ PCWSTR szFile);
// to the clipboard, as text; a failure is traced only
VOID NkGuiCopyText(_In_ HWND hOwner, _In_z_ PCWSTR szCopy);
BOOL NkGuiIsLinkClick(_In_ LPARAM lParam, _In_ int id);
VOID NkGuiShowPku2uInfo(_In_ HWND hOwner);
VOID NkGuiShowNameStory(_In_ HWND hOwner);
// the whole SHA-1 thumbprint as a link, in groups of four: 9F84 2CA1 ...; cPerLine
// groups on a line (0: one line); empty without a certificate
VOID NkGuiFormatThumbprintLink(_In_opt_ PCCERT_CONTEXT pCert, _In_ DWORD cPerLine, _Out_writes_z_(cch) PWSTR sz, _In_range_(>, 0) DWORD cch);
VOID NkGuiShowControl(_In_ HWND hDlg, _In_ int id, _In_ BOOL fShow);
// the log of the page and its steps emptied
VOID NkGuiClearLog(_In_ HWND hDlg);
// a line of the log: szFirst, then " - szSecond", then ": szThird"; to the trace file too
VOID NkGuiAddLog(_In_ HWND hLog, _In_z_ PCWSTR szFirst, _In_opt_z_ PCWSTR szSecond, _In_opt_z_ PCWSTR szThird);
// a line of the log of the page starts with Failed
BOOL NkGuiLogHasFailure(_In_ HWND hDlg);
// a PFN_NK_STEP that writes to the log pvContext
VOID WINAPI NkGuiLogStep(_In_ PVOID pvContext, _In_ NK_STEP_STATUS status, _In_z_ PCWSTR szText);
BOOL NkGuiHasText(_In_ HWND hDlg, _In_ int id);
BOOL NkGuiHasSelection(_In_ HWND hDlg, _In_ int id);

// the newest file of szPattern (L"*.nkreq") at the root of the removable drives
// or in the default folder: what a field proposes. sz is empty when none is found.
_Success_(return != FALSE)
BOOL NkGuiFindNewestFile(_In_z_ PCWSTR szPattern, _Always_(_Out_writes_z_(cch)) PWSTR sz, _In_range_(>, 0) DWORD cch);

// drives that can carry a card: removable, or fixed but not the system drive
// (USB disks often report fixed), and able to name their device. hCombo NULL:
// only counted; the first one in *pLetter
DWORD NkGuiFillDrives(_In_opt_ HWND hCombo, _Out_opt_ WCHAR* pLetter, _Out_writes_opt_z_(cchDescription) PWSTR szDescription,
    _In_ DWORD cchDescription);

// QR code, black on white whatever the theme
VOID NkGuiDrawQr(_In_ HDC hdc, _In_ const RECT* prc, _In_reads_bytes_(NK_QR_BUFFER_LEN) const BYTE* pbQr);

// HKCU\Software\NeversKey\<szKey>. A value not written yet is
// HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND), not traced as an error. sz NULL, pb
// NULL: the value deleted. The string read is empty on failure; the bytes read
// are freed with NkFree.
_Must_inspect_result_
HRESULT NkGuiReadSetting(_In_z_ PCWSTR szKey, _In_z_ PCWSTR szValue, _Out_writes_z_(cch) PWSTR sz, _In_range_(>, 0) DWORD cch);
_Must_inspect_result_
HRESULT NkGuiWriteSetting(_In_z_ PCWSTR szKey, _In_z_ PCWSTR szValue, _In_opt_z_ PCWSTR sz);
_Must_inspect_result_
HRESULT NkGuiReadSettingBytes(_In_z_ PCWSTR szKey, _In_z_ PCWSTR szValue, _Outptr_result_bytebuffer_(*pcb) PBYTE* ppb, _Out_ DWORD* pcb);
_Must_inspect_result_
HRESULT NkGuiWriteSettingBytes(_In_z_ PCWSTR szKey, _In_z_ PCWSTR szValue, _In_reads_bytes_opt_(cb) const BYTE* pb, _In_ DWORD cb);

// --- home page ----------------------------------------------------------------------

typedef enum _NK_ART {
    NkArtVaultNone = 0,         // dashed door: no vault yet
    NkArtVaultClosed,
    NkArtVaultOpen,
    NkArtTokenNone,           // dashed USB key: nothing to carry a NeversKey
    NkArtTpm,
    NkArtPiv,
    NkArtUsb,
} NK_ART;

typedef enum _NK_BADGE {
    NkBadgeNone = 0,
    NkBadgeAlert,               // "!": a vault not backed up
    NkBadgeKey,                 // key generated
    NkBadgePending,             // request waiting
    NkBadgeValid,
    NkBadgeExpired,
} NK_BADGE;

#define NK_ACT_PRIMARY      0x01    // home: the default command link, which has the focus
#define NK_ACT_MUTED        0x02    // still clickable: the status says why it cannot run yet
#define NK_ACT_SHIELD       0x04    // runs elevated
#define NK_ACT_HIDDEN       0x40    // home: a control of the dialog not shown in this state

#define NK_HOME_MAX_SET     16
#define NK_HOME_MAX_SEGMENTS 3
#define NK_HOME_MAX_ROWS    8
#define NK_HOME_MAX_ROWACTIONS 4

typedef enum _NK_BAND {
    NkBandNone = 0,
    NkBandDanger,
    NkBandWarning,
} NK_BAND;

// a control of the home dialog or of its page, changed from its template
typedef struct _NK_HOME_SET {
    int id;
    DWORD dwFlags;              // NK_ACT_*
    WCHAR szText[96];           // empty: the text of the template
} NK_HOME_SET;

typedef struct _NK_HOME_ROW {
    WCHAR szName[64];
    WCHAR szDetail[64];
} NK_HOME_ROW;

// The home dialog (IDD_HOME of each application) and the page of the state in it
// (a child dialog put at IDC_HOME_PAGE). The layout is that of the templates; the
// model only fills the texts that change and hides what a state does not show.
// An empty text hides its static.
typedef struct _NK_HOME {
    int idPage;                 // the template of the page of the state
    WCHAR szTitle[96];          // the state, in words
    WCHAR szTop[160];           // over the title (workstation: the root and its thumbprint)
    WCHAR szTopFingerprint[96]; // a link: a click shows pCert
    PCCERT_CONTEXT pCert;       // the certificate of the vault, kept by the application
    NK_BAND band;               // NkBandNone: the band and what is on it hidden
    WCHAR szBand[200];
    WCHAR szBandRight[32];      // the countdown; alone updated every second
    NK_ART art;
    NK_BADGE badge;
    WCHAR szName[96];           // under the art: its name, details, thumbprint link
    WCHAR szMeta[128];
    WCHAR szFoot[96];
    // the radio buttons of the dialog, in their order, and the one chosen
    int rgidSegments[NK_HOME_MAX_SEGMENTS];
    WCHAR rgszSegments[NK_HOME_MAX_SEGMENTS][24];
    DWORD cSegments;
    int idSegment;
    DWORD iStep;                // the steps of the page before it are done
    WCHAR szBox[400];           // empty: the text of the template
    WCHAR szCode[24];           // the code to read out
    WCHAR szCodeHint[160];      // its letters in the NATO alphabet
    WCHAR szPath[MAX_PATH];     // a file whose path the box link and the context menu copy
    // the list of the page, and the buttons that act on the row selected
    NK_HOME_ROW rgRows[NK_HOME_MAX_ROWS];
    DWORD cRows;
    int rgidRowActions[NK_HOME_MAX_ROWACTIONS];   // the first one: double click, Enter
    DWORD cRowActions;
    NK_HOME_SET rgSet[NK_HOME_MAX_SET];
    DWORD cSet;
    WCHAR szStatus[400];
    BOOL fStatusError;
    BOOL fStatusSuccess;
} NK_HOME;

// the icon of a button of the home dialog or of its pages: a glyph of Segoe
// Fluent Icons; the command links of the pages also get a border
typedef struct _NK_HOME_GLYPH {
    int id;
    WCHAR glyph;
} NK_HOME_GLYPH;

// the table stays valid as long as the window (a static one)
VOID NkGuiHomeSetGlyphs(_In_ HWND hHome, _In_reads_(cGlyphs) const NK_HOME_GLYPH* rgGlyphs, _In_ DWORD cGlyphs);

// a control of the dialog or of the page: flags, text (NULL: that of the template)
VOID NkGuiHomeSet(_Inout_ NK_HOME* pHome, _In_ int id, _In_ DWORD dwFlags, _In_opt_z_ PCWSTR szText);
VOID NkGuiHomeAddSegment(_Inout_ NK_HOME* pHome, _In_ int id, _In_z_ PCWSTR szText);
VOID NkGuiHomeAddRow(_Inout_ NK_HOME* pHome, _In_z_ PCWSTR szName, _In_z_ PCWSTR szDetail);
// the row of IDC_HOME_LIST selected, -1: none
int NkGuiHomeSelectedRow(_In_ HWND hHome);
// shows the model: the page of the state, the texts; only the countdown when nothing else changed
VOID NkGuiHomeShow(_In_ HWND hHome, _In_ const NK_HOME* pHome);
// the main window forwards its messages here first, then to NkUiDialogProc
BOOL NkGuiHomeDialogProc(_In_ HWND hDlg, _In_ UINT message, _In_ WPARAM wParam, _In_ LPARAM lParam, _Out_ INT_PTR* pResult);

// glyphs
#define NK_GLYPH_ADD        0xE710
#define NK_GLYPH_FOLDER     0xE838
#define NK_GLYPH_PEOPLE     0xE716
#define NK_GLYPH_SAVE       0xE74E
#define NK_GLYPH_KEY        0xE8D7
#define NK_GLYPH_CERT       0xEB95
#define NK_GLYPH_LOCK       0xE72E
#define NK_GLYPH_UNLOCK     0xE785
#define NK_GLYPH_CHECK      0xE73E
#define NK_GLYPH_CANCEL     0xE711
#define NK_GLYPH_SEND       0xE724
#define NK_GLYPH_DOWNLOAD   0xE896
#define NK_GLYPH_UNDO       0xE7A7
#define NK_GLYPH_SHIELD     0xEA18
#define NK_GLYPH_CODE       0xE943
#define NK_GLYPH_SEARCH     0xE721
#define NK_GLYPH_PC         0xE7F8
#define NK_GLYPH_PACKAGE    0xE7B8
#define NK_GLYPH_SHARE      0xE72D
#define NK_GLYPH_VAULT      0xE7EF
#define NK_GLYPH_HELP       0xE897

// --- check list ---------------------------------------------------------------------
//
// A scrolling list of what was checked: a summary, section titles, and rows with
// their state, a detail, a badge and up to two buttons. The buttons send their
// WM_COMMAND to the parent of the list.

typedef enum _NK_MARK {
    NkMarkNone = 0,
    NkMarkOk,
    NkMarkInfo,
    NkMarkWarning,
    NkMarkFailed,
    NkMarkSecurity,
    NkMarkMuted,                // not checked
} NK_MARK;

#define NK_ROW_HEADER       0x01    // a section title
#define NK_ROW_CERT         0x02    // a certificate: its glyph instead of the round mark
#define NK_ROW_WRAP         0x04    // the text is a sentence, over as many lines as it needs
#define NK_ACT_DANGER       0x20    // list button: a removal

#define NK_LIST_MAX_BUTTONS 2

typedef struct _NK_LIST_BUTTON {
    int id;
    DWORD dwFlags;              // NK_ACT_SHIELD, NK_ACT_DANGER
    WCHAR szText[32];
} NK_LIST_BUTTON;

typedef struct _NK_LIST_ROW {
    DWORD dwFlags;              // NK_ROW_*
    NK_MARK mark;
    WCHAR szText[128];
    WCHAR szDetail[320];
    WCHAR szBadge[32];
    NK_MARK badge;
    NK_LIST_BUTTON rgButtons[NK_LIST_MAX_BUTTONS];
    DWORD cButtons;
} NK_LIST_ROW;

typedef struct _NK_LIST {
    NK_MARK mark;               // of the summary; NkMarkNone: no summary
    WCHAR szSummary[128];
    WCHAR szSummaryDetail[200];
    NK_LIST_ROW* pRows;
    DWORD cRows;
} NK_LIST;

_Ret_maybenull_
HWND NkListCreate(_In_ HWND hParent, _In_ int id, _In_ const RECT* prc);
// the model is copied; the scroll position kept
VOID NkListShow(_In_ HWND hList, _In_ const NK_LIST* pList);
// the row added, zeroed; NULL when full
_Ret_maybenull_
NK_LIST_ROW* NkListAddRow(_Inout_ NK_LIST* pList, _In_ DWORD cMax, _In_ DWORD dwFlags, _In_ NK_MARK mark, _In_z_ PCWSTR szText,
    _In_opt_z_ PCWSTR szDetail);
VOID NkListAddButton(_Inout_ NK_LIST_ROW* pRow, _In_ int id, _In_ DWORD dwFlags, _In_z_ PCWSTR szText);
VOID NkListScrollToEnd(_In_ HWND hList);

// --- steps --------------------------------------------------------------------------
//
// A page with a log (IDC_LOG) and its link (IDC_LOG_LINK) shows what its action
// did as a check list, filled step by step as NkGuiAddLog writes to the log; the link
// "Advanced: show the log" swaps the list for the log. Set up by NkGuiPageDialogProc.
// A pending row (NkGuiAddLog with L"Pending") stays until the next step, or until
// NkStepsEndPending: what runs elevated writes its steps once it has ended.
VOID NkStepsEndPending(_In_ HWND hLog);
