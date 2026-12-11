// Aero style dialogs, light and dark: ui_frame.c (the frame and its dialog
// procedure), ui_taskdialog.c (task dialogs, trust confirmations), ui_pickers.c
// (file and folder pickers).
//
// A dialog has a content area (white in light mode), which may start with a main
// instruction (static IDC_TITLE) and end with a command area (light grey) whose top
// is marked by the hidden static IDC_FOOTER. The pages of the wizard have neither:
// the Aero wizard draws the title and the buttons. A dialog procedure forwards its
// messages first:
//
//	INT_PTR result;
//	if (NkUiDialogProc(hDlg, message, wParam, lParam, &result))
//	{
//		return result;
//	}
//
// Command links (BS_COMMANDLINK) keep their native look in light mode and are
// painted by NkUiDialogProc in dark mode.

#pragma once

#include <windows.h>
#include "nk.h"

_Success_(return != FALSE)
BOOL NkUiDialogProc(_In_ HWND hDlg, _In_ UINT message, _In_ WPARAM wParam, _In_ LPARAM lParam, _Out_ INT_PTR* pResult);

// status line of a dialog (IDC_STATUS): error in red, success in green
VOID NkUiSetStatus(_In_ HWND hDlg, _In_z_ PCWSTR szText, _In_ BOOL fError);

// accessibility: high contrast on; the name a screen reader gives a window; a
// live region (status line) and its announcement once its text changed
BOOL NkUiHighContrast(VOID);
VOID NkUiSetAccName(_In_ HWND hWnd, _In_z_ PCWSTR szName);
VOID NkUiSetLive(_In_ HWND hWnd, _In_ BOOL fAssertive);
VOID NkUiAnnounce(_In_ HWND hWnd);

// password edits show an eye that reveals the passphrases of the dialog; this
// hides them again (once they are read)
VOID NkUiHidePassphrases(_In_ HWND hDlg);

// native icons: a stock icon of the shell on a command link or an SS_ICON
// static, sized in 96 DPI pixels; destroyed with the dialog
VOID NkUiSetStockIcon(_In_ HWND hDlg, _In_ int id, _In_ int siid, _In_ int size);
// the application icon on an SS_ICON static
VOID NkUiSetAppIcon(_In_ HWND hDlg, _In_ int id, _In_ int size);
// a glyph of Segoe Fluent Icons (else Segoe MDL2 Assets) as the icon of a command
// link, in the colour of its title for the theme of the dialog
VOID NkUiSetGlyphIcon(_In_ HWND hDlg, _In_ int id, _In_ WCHAR glyph, _In_ int size);

// a command link with a border all the time, as a button (home pages); removed with it
VOID NkUiSetBordered(_In_ HWND hButton);

// an error, in a task dialog: what failed, and why
VOID NkUiError(_In_ HWND hOwner, _In_z_ PCWSTR szMain, _In_z_ PCWSTR szContent);

// an action done, in a task dialog: what was done, what follows; szAction: a
// button for the next step at hand, TRUE when it is chosen (else Close)
BOOL NkUiDone(_In_ HWND hOwner, _In_z_ PCWSTR szMain, _In_opt_z_ PCWSTR szContent, _In_opt_z_ PCWSTR szAction);

// task dialogs: a confirmation whose accept button is szAccept (with the
// elevation shield when fShield), and an information page
BOOL NkUiConfirm(_In_ HWND hOwner, _In_z_ PCWSTR szMain, _In_z_ PCWSTR szContent, _In_z_ PCWSTR szAccept);
BOOL NkUiConfirmElevated(_In_ HWND hOwner, _In_z_ PCWSTR szMain, _In_z_ PCWSTR szContent, _In_z_ PCWSTR szAccept);
VOID NkUiInfo(_In_ HWND hOwner, _In_z_ PCWSTR szTitle, _In_z_ PCWSTR szMain, _In_z_ PCWSTR szContent, _In_opt_z_ PCWSTR szFooter);

// where fields and pickers start: the folder picked last, else Documents\NeversKey
VOID NkUiDefaultFolder(_Out_writes_z_(cch) PWSTR sz, _In_ DWORD cch);
VOID NkUiDefaultPath(_In_z_ PCWSTR szName, _Out_writes_z_(cch) PWSTR sz, _In_ DWORD cch);

// a certificate about to be trusted, shown as Remote Desktop shows one it cannot
// verify: TRUE once the person trusts it (PFN_NK_ASK_TRUST, pvOwner: the HWND, or NULL)
BOOL WINAPI NkUiAskTrust(_In_opt_ PVOID pvOwner, _Inout_ NK_TRUST_ASK* pAsk);

// file and folder pickers (IFileDialog), opened where szPath is (a name alone
// or nothing: in the default folder); the folder picked is remembered
_Success_(return != FALSE)
BOOL NkUiPickFolder(_In_ HWND hOwner, _Inout_updates_z_(cch) PWSTR szPath, _In_ DWORD cch);
_Success_(return != FALSE)
BOOL NkUiPickFile(_In_ HWND hOwner, _In_ BOOL fSave, _In_z_ PCWSTR szFilterName, _In_z_ PCWSTR szFilterSpec, _In_opt_z_ PCWSTR szDefaultExt,
    _Inout_updates_z_(cch) PWSTR szPath, _In_ DWORD cch);
// several files to open: a list of paths ending with an empty string (NkFree)
_Success_(return != FALSE)
BOOL NkUiPickFiles(_In_ HWND hOwner, _In_z_ PCWSTR szFilterName, _In_z_ PCWSTR szFilterSpec, _Outptr_result_maybenull_z_ PWSTR* ppszList);
