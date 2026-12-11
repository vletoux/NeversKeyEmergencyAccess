// Task dialogs of the windows: confirmations, errors, results, information
// pages, and the confirmation of a certificate about to be trusted.

#include "nk.h"
#include "cert_format.h"
#include "ui.h"
#include <commctrl.h>
#include <strsafe.h>
#include <shellapi.h>
#include <cryptuiapi.h>

#pragma comment(lib, "cryptui.lib")

#define NK_UI_ACCEPT        100
#define NK_DONE_ACTION      100
#define NK_TRUST_YES        100
#define NK_TRUST_VIEW       101

// The task dialog shown; its button in *pButton (IDCANCEL when it failed)
static VOID ShowTaskDialog(_In_ const TASKDIALOGCONFIG* pConfig, _Out_opt_ int* pButton)
{
    int button = IDCANCEL;
    HRESULT hr = TaskDialogIndirect(pConfig, &button, NULL, NULL);

    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"TaskDialogIndirect(%s)", (pConfig->pszMainInstruction != NULL) ? pConfig->pszMainInstruction : L"");
        button = IDCANCEL;
    }
    if (pButton != NULL)
    {
        *pButton = button;
    }
}

static HRESULT CALLBACK ShieldCallback(_In_ HWND hWnd, _In_ UINT message, _In_ WPARAM wParam, _In_ LPARAM lParam, _In_ LONG_PTR lRefData)
{
    UNREFERENCED_PARAMETER(wParam);
    UNREFERENCED_PARAMETER(lParam);
    UNREFERENCED_PARAMETER(lRefData);
    if (message == TDN_CREATED)
    {
        (VOID)SendMessageW(hWnd, TDM_SET_BUTTON_ELEVATION_REQUIRED_STATE, NK_UI_ACCEPT, TRUE);
    }
    return S_OK;
}

static BOOL Confirm(_In_ HWND hOwner, _In_z_ PCWSTR szMain, _In_z_ PCWSTR szContent, _In_z_ PCWSTR szAccept, _In_ BOOL fShield)
{
    TASKDIALOGCONFIG config = { sizeof(config) };
    TASKDIALOG_BUTTON button = { NK_UI_ACCEPT, szAccept };
    int pressed = IDCANCEL;

    config.hwndParent = GetAncestor(hOwner, GA_ROOT);
    config.dwFlags = TDF_POSITION_RELATIVE_TO_WINDOW | TDF_ALLOW_DIALOG_CANCELLATION;
    config.dwCommonButtons = TDCBF_CANCEL_BUTTON;
    config.pszWindowTitle = NK_APP_NAME;
    config.pszMainIcon = fShield ? TD_SHIELD_ICON : TD_WARNING_ICON;
    config.pszMainInstruction = szMain;
    config.pszContent = szContent;
    config.cButtons = 1;
    config.pButtons = &button;
    config.nDefaultButton = IDCANCEL;
    config.pfCallback = fShield ? ShieldCallback : NULL;
    ShowTaskDialog(&config, &pressed);
    return pressed == NK_UI_ACCEPT;
}

BOOL NkUiConfirm(_In_ HWND hOwner, _In_z_ PCWSTR szMain, _In_z_ PCWSTR szContent, _In_z_ PCWSTR szAccept)
{
    return Confirm(hOwner, szMain, szContent, szAccept, FALSE);
}

BOOL NkUiConfirmElevated(_In_ HWND hOwner, _In_z_ PCWSTR szMain, _In_z_ PCWSTR szContent, _In_z_ PCWSTR szAccept)
{
    return Confirm(hOwner, szMain, szContent, szAccept, TRUE);
}

// <a href="https://..."> of a task dialog: opened in the browser, nothing else
static HRESULT CALLBACK LinkCallback(_In_ HWND hWnd, _In_ UINT msg, _In_ WPARAM wParam, _In_ LPARAM lParam, _In_ LONG_PTR lpRefData)
{
    HINSTANCE hResult = NULL;

    UNREFERENCED_PARAMETER(wParam);
    UNREFERENCED_PARAMETER(lpRefData);
    if (msg == TDN_HYPERLINK_CLICKED && lParam != 0 && _wcsnicmp((PCWSTR)lParam, L"https://", 8) == 0)
    {
        // ShellExecuteW reports success with a value above 32
        hResult = ShellExecuteW(hWnd, L"open", (PCWSTR)lParam, NULL, NULL, SW_SHOWNORMAL);
        if ((INT_PTR)hResult <= 32)
        {
            NK_TRACE(NkTraceWarning, L"ShellExecuteW(%s) failed: %Id", (PCWSTR)lParam, (INT_PTR)hResult);
        }
    }
    return S_OK;
}

VOID NkUiError(_In_ HWND hOwner, _In_z_ PCWSTR szMain, _In_z_ PCWSTR szContent)
{
    TASKDIALOGCONFIG config = { sizeof(config) };

    config.hwndParent = GetAncestor(hOwner, GA_ROOT);
    config.dwFlags = TDF_POSITION_RELATIVE_TO_WINDOW | TDF_ALLOW_DIALOG_CANCELLATION;
    config.dwCommonButtons = TDCBF_CLOSE_BUTTON;
    config.pszWindowTitle = NK_APP_NAME;
    config.pszMainIcon = TD_ERROR_ICON;
    config.pszMainInstruction = szMain;
    config.pszContent = szContent;
    ShowTaskDialog(&config, NULL);
}

BOOL NkUiDone(_In_ HWND hOwner, _In_z_ PCWSTR szMain, _In_opt_z_ PCWSTR szContent, _In_opt_z_ PCWSTR szAction)
{
    // Close in the words of the application, not of Windows: the window is in English
    TASKDIALOG_BUTTON rgButtons[2] = { { NK_DONE_ACTION, szAction }, { IDCLOSE, L"Close" } };
    TASKDIALOGCONFIG config = { sizeof(config) };
    WCHAR szTitle[64];
    int result = IDCLOSE;

    config.hwndParent = GetAncestor(hOwner, GA_ROOT);
    // under the caption of the window it reports on (NeversKey or NeversKey Vault)
    if (GetWindowTextW(config.hwndParent, szTitle, ARRAYSIZE(szTitle)) == 0)
    {
        // a caption: cut when too long
        (VOID)StringCchCopyW(szTitle, ARRAYSIZE(szTitle), NK_APP_NAME);
    }
    config.dwFlags = TDF_POSITION_RELATIVE_TO_WINDOW | TDF_ALLOW_DIALOG_CANCELLATION;
    config.pszWindowTitle = szTitle;
    config.pszMainIcon = TD_INFORMATION_ICON;
    config.pszMainInstruction = szMain;
    config.pszContent = szContent;
    if (szAction != NULL)
    {
        config.pButtons = rgButtons;
        config.cButtons = 2;
        config.nDefaultButton = NK_DONE_ACTION;
    }
    else
    {
        config.pButtons = rgButtons + 1;
        config.cButtons = 1;
        config.nDefaultButton = IDCLOSE;
    }
    ShowTaskDialog(&config, &result);
    return result == NK_DONE_ACTION;
}

VOID NkUiInfo(_In_ HWND hOwner, _In_z_ PCWSTR szTitle, _In_z_ PCWSTR szMain, _In_z_ PCWSTR szContent, _In_opt_z_ PCWSTR szFooter)
{
    TASKDIALOGCONFIG config = { sizeof(config) };

    config.hwndParent = GetAncestor(hOwner, GA_ROOT);
    config.dwFlags = TDF_POSITION_RELATIVE_TO_WINDOW | TDF_ALLOW_DIALOG_CANCELLATION | TDF_ENABLE_HYPERLINKS;
    config.pfCallback = LinkCallback;
    config.dwCommonButtons = TDCBF_CLOSE_BUTTON;
    config.pszWindowTitle = szTitle;
    config.pszMainIcon = TD_INFORMATION_ICON;
    config.pszMainInstruction = szMain;
    config.pszContent = szContent;
    config.pszFooter = szFooter;
    if (szFooter != NULL)
    {
        config.pszFooterIcon = TD_INFORMATION_ICON;
    }
    ShowTaskDialog(&config, NULL);
}

// --- trust ----------------------------------------------------------------------------
//
// As Remote Desktop does for a certificate it cannot verify: the certificate is
// shown, and trusted only if the person says so after checking its thumbprint.
// The thumbprint to compare comes first, alone on its line, in the form its
// source shows it: SHA-1 for the root (printed on the backup page), SHA-256 for
// an acceptor (Check this PC on the machine). The rest is in the details.

typedef struct _NK_TRUST_TEXT {
    WCHAR szMain[NK_MAX_NAME + NK_MAX_HOST + 64];
    WCHAR szContent[2048];
    WCHAR szDetails[1024];
} NK_TRUST_TEXT;

static HRESULT CALLBACK TrustCallback(_In_ HWND hWnd, _In_ UINT msg, _In_ WPARAM wParam, _In_ LPARAM lParam, _In_ LONG_PTR lpRefData)
{
    const NK_TRUST_ASK* pAsk = (const NK_TRUST_ASK*)lpRefData;
    HRESULT hr = S_OK;

    switch (msg)
    {
    case TDN_CREATED:
        // the elevated part is started hidden: its first window would take that state
        (VOID)ShowWindow(hWnd, SW_SHOWNORMAL);
        (VOID)SetForegroundWindow(hWnd);
        break;
    case TDN_BUTTON_CLICKED:
        if (wParam == NK_TRUST_VIEW)
        {
            // the dialog stays open
            hr = S_FALSE;
            // pvReserved must be NULL, as documented; cryptuiapi.h annotates it _In_
#pragma warning(suppress: 6387)
            if (pAsk != NULL && pAsk->pCert != NULL && !CryptUIDlgViewContext(CERT_STORE_CERTIFICATE_CONTEXT, pAsk->pCert, hWnd, NULL, 0, NULL))
            {
                NK_TRACE_HR(NkHrLast(), L"CryptUIDlgViewContext");
            }
        }
        break;
    default:
        hr = LinkCallback(hWnd, msg, wParam, lParam, 0);
        break;
    }
    return hr;
}

static VOID TrustTextRoot(_In_ const NK_TRUST_ASK* pAsk, _In_z_ PCWSTR szSubject, _In_z_ PCWSTR szValid, _Out_ NK_TRUST_TEXT* pText)
{
    WCHAR szSha1[64];
    WCHAR szSha256[96];

    NkFormatThumbprint(pAsk->szSha1, szSha1, ARRAYSIZE(szSha1));
    NkFormatThumbprint(pAsk->szSha256, szSha256, ARRAYSIZE(szSha256));
    // text shown to the user: the buffers are sized for it
    (VOID)StringCchPrintfW(pText->szMain, ARRAYSIZE(pText->szMain), L"Trust the vault \"%s\"?", szSubject);
    (VOID)StringCchPrintfW(pText->szContent, ARRAYSIZE(pText->szContent),
        L"Compare this thumbprint with the one printed on the backup page of the vault, character for character:\n\n"
        L"%s\n\n"
        L"Trust it only if they match exactly: a file can be replaced on its way. This PC will then accept the NeversKeys this "
        L"vault issues, and deploy it to the machines.",
        szSha1);
    (VOID)StringCchPrintfW(pText->szDetails, ARRAYSIZE(pText->szDetails), L"Name: %s\nValid: %s\nSHA-256: %s", szSubject, szValid, szSha256);
}

static VOID TrustTextAcceptor(_In_ const NK_TRUST_ASK* pAsk, _In_z_ PCWSTR szSubject, _In_z_ PCWSTR szValid, _Out_ NK_TRUST_TEXT* pText)
{
    WCHAR szIssuer[256];
    WCHAR szSha1[64];
    WCHAR szSha256[96];
    WCHAR szPrevious[64];
    WCHAR szChanged[256];

    // returns the characters written, never a failure (an empty name is one character)
    (VOID)CertGetNameStringW(pAsk->pCert, CERT_NAME_SIMPLE_DISPLAY_TYPE, CERT_NAME_ISSUER_FLAG, NULL, szIssuer, ARRAYSIZE(szIssuer));
    NkFormatThumbprint(pAsk->szSha1, szSha1, ARRAYSIZE(szSha1));
    NkFormatThumbprint(pAsk->szSha256, szSha256, ARRAYSIZE(szSha256));
    szChanged[0] = L'\0';
    if (pAsk->szPrevious[0] != L'\0')
    {
        NkFormatThumbprint(pAsk->szPrevious, szPrevious, ARRAYSIZE(szPrevious));
        (VOID)StringCchPrintfW(szChanged, ARRAYSIZE(szChanged),
            L"This certificate CHANGED: the one pinned before was SHA-1 %s. It changes only when the machine was reinstalled or its "
            L"acceptor renewed.\n\n",
            szPrevious);
    }
    (VOID)StringCchPrintfW(pText->szMain, ARRAYSIZE(pText->szMain), L"Trust the certificate of %s?", pAsk->szHost);
    (VOID)StringCchPrintfW(pText->szContent, ARRAYSIZE(pText->szContent),
        L"%s"
        L"Compare this thumbprint with the one Check this PC shows on %s, under Machine certificate, character for character:\n\n"
        L"%s\n\n"
        L"Trust it only if they match exactly: a machine in the middle could present its own certificate. Once pinned, this PC "
        L"accepts %s with this certificate only.",
        szChanged, pAsk->szHost, szSha256, pAsk->szHost);
    (VOID)StringCchPrintfW(pText->szDetails, ARRAYSIZE(pText->szDetails), L"Subject: %s\nIssuer: %s\nValid: %s\nSHA-1: %s", szSubject,
        szIssuer, szValid, szSha1);
}

static PCWSTR TrustButtonText(_In_ const NK_TRUST_ASK* pAsk)
{
    PCWSTR szText = L"Trust and add the machine";

    if (pAsk->Kind == NkTrustRoot)
    {
        szText = L"Trust this vault";
    }
    else if (pAsk->szPrevious[0] != L'\0')
    {
        szText = L"Trust the new certificate";
    }
    return szText;
}

BOOL WINAPI NkUiAskTrust(_In_opt_ PVOID pvOwner, _Inout_ NK_TRUST_ASK* pAsk)
{
    TASKDIALOGCONFIG config = { sizeof(config) };
    TASKDIALOG_BUTTON rgButtons[2] = { { NK_TRUST_YES, TrustButtonText(pAsk) }, { NK_TRUST_VIEW, L"View certificate" } };
    NK_TRUST_TEXT* pText = NULL;
    WCHAR szSubject[256];
    WCHAR szFrom[16];
    WCHAR szTo[16];
    WCHAR szValid[40];
    HWND hOwner = (HWND)pvOwner;
    int button = IDCANCEL;

    pText = (NK_TRUST_TEXT*)NkAlloc(sizeof(NK_TRUST_TEXT));
    if (pText == NULL)
    {
        NK_TRACE_HR(E_OUTOFMEMORY, L"NkAlloc(%Iu bytes)", sizeof(NK_TRUST_TEXT));
        goto Cleanup;
    }
    // returns the characters written, never a failure (an empty name is one character)
    (VOID)CertGetNameStringW(pAsk->pCert, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, NULL, szSubject, ARRAYSIZE(szSubject));
    NkFileTimeDisplay(&pAsk->pCert->pCertInfo->NotBefore, NK_TIME_LOCAL, szFrom, ARRAYSIZE(szFrom));
    NkFileTimeDisplay(&pAsk->pCert->pCertInfo->NotAfter, NK_TIME_LOCAL, szTo, ARRAYSIZE(szTo));
    (VOID)StringCchPrintfW(szValid, ARRAYSIZE(szValid), L"%s to %s", szFrom, szTo);
    if (pAsk->Kind == NkTrustRoot)
    {
        TrustTextRoot(pAsk, szSubject, szValid, pText);
        config.pszWindowTitle = NK_APP_NAME L" - Verify the vault certificate";
    }
    else
    {
        TrustTextAcceptor(pAsk, szSubject, szValid, pText);
        config.pszWindowTitle = NK_APP_NAME L" - Verify the machine certificate";
    }
    config.dwFlags = TDF_ALLOW_DIALOG_CANCELLATION | TDF_ENABLE_HYPERLINKS;
    if (hOwner != NULL)
    {
        config.hwndParent = GetAncestor(hOwner, GA_ROOT);
        config.dwFlags |= TDF_POSITION_RELATIVE_TO_WINDOW;
    }
    config.pszMainIcon = TD_WARNING_ICON;
    config.pszMainInstruction = pText->szMain;
    config.pszContent = pText->szContent;
    config.pszExpandedInformation = pText->szDetails;
    config.pszCollapsedControlText = L"Certificate details";
    config.pszExpandedControlText = L"Hide the details";
    // dialog units: a SHA-256 thumbprint on one line
    config.cxWidth = 330;
    config.pButtons = rgButtons;
    config.cButtons = ARRAYSIZE(rgButtons);
    config.dwCommonButtons = TDCBF_CANCEL_BUTTON;
    config.nDefaultButton = IDCANCEL;
    config.pfCallback = TrustCallback;
    config.lpCallbackData = (LONG_PTR)pAsk;
    ShowTaskDialog(&config, &button);

Cleanup:
    NkFree(pText);
    return button == NK_TRUST_YES;
}
