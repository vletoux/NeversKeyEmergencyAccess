// Dark mode of the windows (Windows 10 1903+ / Windows 11).
//
// Windows has no documented dark mode for Win32 dialogs: the app mode and the
// per-window opt-in are uxtheme ordinals (135 SetPreferredAppMode, 133
// AllowDarkModeForWindow), the controls use the "DarkMode_*" theme classes and
// the title bar DWMWA_USE_IMMERSIVE_DARK_MODE. Everything else is painted by
// the dialogs themselves (ui_frame.c).

#pragma once

#include <windows.h>

// once at startup, before the first window
VOID NkDarkInit(VOID);

// "Choose your app mode" of the user, ignored in high contrast. The environment
// variable NEVERSKEY_THEME=dark|light overrides it (screenshots, tests).
BOOL NkIsDarkMode(VOID);

VOID NkDarkTitleBar(_In_ HWND hWnd, _In_ BOOL fDark);
VOID NkDarkAllowWindow(_In_ HWND hWnd, _In_ BOOL fDark);
