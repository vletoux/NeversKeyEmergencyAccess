// Dark mode of the windows: the app mode and the per-window opt-in of uxtheme,
// the dark title bar of DWM, and the choice of the user (see darkmode.h).

#include "nk.h"
#include "darkmode.h"
#include <dwmapi.h>

#ifndef DWMWA_USE_IMMERSIVE_DARK_MODE
#define DWMWA_USE_IMMERSIVE_DARK_MODE 20
#endif

#define NK_APP_MODE_ALLOW_DARK 1

typedef int (WINAPI* PFN_SET_PREFERRED_APP_MODE)(int mode);
typedef BOOL (WINAPI* PFN_ALLOW_DARK_MODE_FOR_WINDOW)(HWND hWnd, BOOL fAllow);

static PFN_ALLOW_DARK_MODE_FOR_WINDOW g_pfnAllowDarkModeForWindow = NULL;
// -1: follow the system, 0: light, 1: dark
static int g_forced = -1;

VOID NkDarkInit(VOID)
{
    WCHAR szTheme[16];
    DWORD cchTheme = GetEnvironmentVariableW(L"NEVERSKEY_THEME", szTheme, ARRAYSIZE(szTheme));
    HMODULE hUxTheme = NULL;
    PFN_SET_PREFERRED_APP_MODE pfnSetPreferredAppMode = NULL;

    // a value longer than the buffer is not one of ours, and szTheme is not written then
    if (cchTheme > 0 && cchTheme < ARRAYSIZE(szTheme))
    {
        if (_wcsicmp(szTheme, L"dark") == 0)
        {
            g_forced = 1;
        }
        else if (_wcsicmp(szTheme, L"light") == 0)
        {
            g_forced = 0;
        }
    }
    // kept loaded for the life of the process: g_pfnAllowDarkModeForWindow points into it
    hUxTheme = LoadLibraryExW(L"uxtheme.dll", NULL, LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (hUxTheme == NULL)
    {
        NK_TRACE(NkTraceWarning, L"LoadLibraryExW(uxtheme.dll) failed: %lu", GetLastError());
        goto Cleanup;
    }
    // ordinals of Windows 10 1903 and later; absent before, the windows stay light
    pfnSetPreferredAppMode = (PFN_SET_PREFERRED_APP_MODE)(void*)GetProcAddress(hUxTheme, MAKEINTRESOURCEA(135));
    g_pfnAllowDarkModeForWindow = (PFN_ALLOW_DARK_MODE_FOR_WINDOW)(void*)GetProcAddress(hUxTheme, MAKEINTRESOURCEA(133));
    if (pfnSetPreferredAppMode != NULL)
    {
        // returns the previous mode
        (VOID)pfnSetPreferredAppMode(NK_APP_MODE_ALLOW_DARK);
    }

Cleanup:
    return;
}

BOOL NkIsDarkMode(VOID)
{
    HIGHCONTRASTW hc = { sizeof(hc) };
    DWORD dwValue = 1;
    DWORD cbValue = sizeof(dwValue);
    BOOL fDark = FALSE;

    if (SystemParametersInfoW(SPI_GETHIGHCONTRAST, sizeof(hc), &hc, 0) && (hc.dwFlags & HCF_HIGHCONTRASTON) != 0)
    {
        goto Cleanup;
    }
    if (g_forced >= 0)
    {
        fDark = (g_forced == 1);
        goto Cleanup;
    }
    // no value (older Windows, never chosen): light
    if (RegGetValueW(HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize", L"AppsUseLightTheme",
        RRF_RT_REG_DWORD, NULL, &dwValue, &cbValue) != ERROR_SUCCESS)
    {
        goto Cleanup;
    }
    fDark = (dwValue == 0);

Cleanup:
    return fDark;
}

VOID NkDarkTitleBar(_In_ HWND hWnd, _In_ BOOL fDark)
{
    BOOL fValue = fDark;
    HRESULT hr = DwmSetWindowAttribute(hWnd, DWMWA_USE_IMMERSIVE_DARK_MODE, &fValue, sizeof(fValue));

    if (FAILED(hr))
    {
        // before Windows 10 20H1 the attribute does not exist: the title bar stays light
        NK_TRACE(NkTraceVerbose, L"DwmSetWindowAttribute(DWMWA_USE_IMMERSIVE_DARK_MODE) failed: 0x%08X", (DWORD)hr);
    }
}

VOID NkDarkAllowWindow(_In_ HWND hWnd, _In_ BOOL fDark)
{
    if (g_pfnAllowDarkModeForWindow != NULL)
    {
        // returns the previous state, not a success
        (VOID)g_pfnAllowDarkModeForWindow(hWnd, fDark);
    }
}
