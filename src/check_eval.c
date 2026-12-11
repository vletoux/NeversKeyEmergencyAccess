// The check of a machine as a target: check_probe.c reads this machine into an
// NKAUDIT: line ("k=v;k=v"); this file decides whether a crisis logon can
// reach it, and why not (Check this PC, command "check").

#include "nk.h"
#include "cert_format.h"
#include <strsafe.h>

#define NK_AUDIT_PREFIX L"NKAUDIT:"
#define NK_RENEW_DAYS 30

// --- the line ---------------------------------------------------------------------

// Value of a key of a report line ("k=v;k=v"), empty when absent or too long
// for the buffer (no value of a well-formed line is).
static VOID GetField(_In_z_ PCWSTR szLine, _In_z_ PCWSTR szKey, _Out_writes_z_(cch) PWSTR sz, _In_ DWORD cch)
{
    size_t cchKey = wcslen(szKey);
    PCWSTR p = szLine;

    sz[0] = L'\0';
    while (p != NULL && *p != L'\0')
    {
        if (wcsncmp(p, szKey, cchKey) == 0 && p[cchKey] == L'=')
        {
            PCWSTR pValue = p + cchKey + 1;
            PCWSTR pEnd = wcschr(pValue, L';');
            size_t cchValue = (pEnd != NULL) ? (size_t)(pEnd - pValue) : wcslen(pValue);
            HRESULT hr = StringCchCopyNW(sz, cch, pValue, cchValue);
            if (FAILED(hr))
            {
                NK_TRACE_HR(hr, L"StringCchCopyNW(field %s, %Iu characters)", szKey, cchValue);
                sz[0] = L'\0';
            }
            break;
        }
        p = wcschr(p, L';');
        if (p != NULL)
        {
            p++;
        }
    }
}

static BOOL FieldIs(_In_z_ PCWSTR szLine, _In_z_ PCWSTR szKey, _In_z_ PCWSTR szValue)
{
    WCHAR sz[64];

    GetField(szLine, szKey, sz, ARRAYSIZE(sz));
    return _wcsicmp(sz, szValue) == 0;
}

// --- evaluation ------------------------------------------------------------------

typedef struct _NK_EVAL {
    PFN_NK_CHECK_FINDING pfnFinding;
    PVOID pvContext;
    BOOL fRecoverable;
    DWORD cSecurity;
} NK_EVAL;

static VOID Finding(_Inout_ NK_EVAL* pEval, _In_ NK_CHECK check, _In_ NK_FINDING_LEVEL level, _In_z_ _Printf_format_string_ PCWSTR szFormat, ...)
{
    WCHAR sz[512];
    va_list args;

    va_start(args, szFormat);
    // text shown to the user: cut rather than lost
    (VOID)StringCchVPrintfW(sz, ARRAYSIZE(sz), szFormat, args);
    va_end(args);
    if (level == NkFindingBlocking)
    {
        pEval->fRecoverable = FALSE;
    }
    else if (level == NkFindingSecurity)
    {
        pEval->cSecurity++;
    }
    if (pEval->pfnFinding != NULL)
    {
        pEval->pfnFinding(pEval->pvContext, check, level, sz);
    }
}

// today + iDays, UTC, as the line writes dates (empty if it cannot be computed)
static VOID TodayPlusDays(_In_ int iDays, _Out_writes_z_(11) PWSTR sz)
{
    FILETIME ft;
    ULARGE_INTEGER uli;

    GetSystemTimeAsFileTime(&ft);
    uli.LowPart = ft.dwLowDateTime;
    uli.HighPart = ft.dwHighDateTime;
    uli.QuadPart += (ULONGLONG)((LONGLONG)iDays * 24 * 3600 * 10000000LL);
    ft.dwLowDateTime = uli.LowPart;
    ft.dwHighDateTime = uli.HighPart;
    if (FAILED(NkFileTimeText(&ft, 0, sz, 11)))
    {
        sz[0] = L'\0';
    }
}

// T1 the root, T2 the local identity provider, T4 PKU2U and Restricted Admin, Remote Desktop
static VOID EvalSettings(_Inout_ NK_EVAL* pEval, _In_z_ PCWSTR szLine)
{
    WCHAR sz[256];

    GetField(szLine, L"root", sz, ARRAYSIZE(sz));
    if (_wcsicmp(sz, L"absent") == 0 || sz[0] == L'\0')
    {
        Finding(pEval, NkCheckRoot, NkFindingBlocking, L"The root is not in Local Cert Issuer: deploy the settings (.reg, GPO or Intune).");
    }
    else if (_wcsicmp(sz, L"gpo") == 0 && !FieldIs(szLine, L"watched", L"1"))
    {
        Finding(pEval, NkCheckRoot, NkFindingInfo, L"Root in the GPO store only, .Default store absent: used from the next boot after its deployment.");
    }
    if (!FieldIs(szLine, L"idp", L"1"))
    {
        Finding(pEval, NkCheckIdp, NkFindingBlocking, L"The built-in local identity provider is not enabled (IdentityStore LoadParameters Enabled).");
    }
    GetField(szLine, L"onlineid", sz, ARRAYSIZE(sz));
    if (!(_wcsicmp(sz, L"1") == 0 || (_wcsicmp(sz, L"absent") == 0 && FieldIs(szLine, L"server", L"0"))))
    {
        Finding(pEval, NkCheckOnlineId, NkFindingBlocking, L"PKU2U online identities are not allowed (Lsa\\pku2u AllowOnlineID = %s).", sz);
    }
    GetField(szLine, L"restrictedadmin", sz, ARRAYSIZE(sz));
    if (_wcsicmp(sz, L"0") != 0)
    {
        Finding(pEval, NkCheckRestrictedAdmin, NkFindingBlocking, L"Restricted Admin mode is not enabled (Lsa DisableRestrictedAdmin = %s).", sz);
    }
    if (!FieldIs(szLine, L"rdp", L"1"))
    {
        Finding(pEval, NkCheckRdp, NkFindingBlocking, L"Remote Desktop is disabled.");
    }
    if (!FieldIs(szLine, L"nla", L"1"))
    {
        Finding(pEval, NkCheckNla, NkFindingWarning, L"Network Level Authentication is not required for Remote Desktop.");
    }
}

// PowerShell remoting, files, services and WMI: other ways in, not needed
static VOID EvalRemoteAdmin(_Inout_ NK_EVAL* pEval, _In_z_ PCWSTR szLine)
{
    WCHAR szCrisis[NK_MAX_ACCOUNT + 1];
    WCHAR szBuiltin[NK_MAX_ACCOUNT + 1];

    if (FieldIs(szLine, L"winrm", L"0"))
    {
        Finding(pEval, NkCheckRdp, NkFindingWarning, L"PowerShell remoting (WinRM) is off: Remote Desktop only.");
    }
    // the Files and Manage buttons of the workstation reach them over SMB, RPC and DCOM
    if (FieldIs(szLine, L"remoteadmin", L"0"))
    {
        Finding(pEval, NkCheckRdp, NkFindingWarning, L"The firewall closes files, services and WMI (Files and Manage of the workstation).");
    }
    if ((!FieldIs(szLine, L"winrm", L"1") && !FieldIs(szLine, L"remoteadmin", L"1")) || FieldIs(szLine, L"tokenfilter", L"1"))
    {
        return;
    }
    GetField(szLine, L"account", szCrisis, ARRAYSIZE(szCrisis));
    GetField(szLine, L"builtinadmin", szBuiltin, ARRAYSIZE(szBuiltin));
    if (szBuiltin[0] != L'\0' && _wcsicmp(szBuiltin, szCrisis) != 0)
    {
        Finding(pEval, NkCheckRdp, NkFindingInfo, L"PowerShell, Files and Manage refuse %s (Access is denied): only the built-in "
            L"administrator %s gets a full token over the network, unless LocalAccountTokenFilterPolicy = 1.", szCrisis, szBuiltin);
    }
}

// T3 the account
static VOID EvalAccount(_Inout_ NK_EVAL* pEval, _In_z_ PCWSTR szLine)
{
    WCHAR szAccount[NK_MAX_ACCOUNT + 1];
    WCHAR szBuiltin[NK_MAX_ACCOUNT + 1];
    WCHAR szState[32];

    GetField(szLine, L"account", szAccount, ARRAYSIZE(szAccount));
    GetField(szLine, L"accountstate", szState, ARRAYSIZE(szState));
    if (_wcsicmp(szState, L"enabled") == 0)
    {
        if (!FieldIs(szLine, L"accountadmin", L"1"))
        {
            Finding(pEval, NkCheckAccount, NkFindingWarning, L"The local account \"%s\" is not a member of Administrators.", szAccount);
        }
        return;
    }
    GetField(szLine, L"builtinadmin", szBuiltin, ARRAYSIZE(szBuiltin));
    if (_wcsicmp(szState, L"absent") == 0 && szBuiltin[0] != L'\0' && _wcsicmp(szBuiltin, szAccount) != 0)
    {
        Finding(pEval, NkCheckAccount, NkFindingBlocking, L"No local account \"%s\" (the built-in administrator is named \"%s\" here).", szAccount,
            szBuiltin);
    }
    else
    {
        Finding(pEval, NkCheckAccount, NkFindingBlocking, L"The local account \"%s\" is %s.", szAccount, szState[0] != L'\0' ? szState : L"unknown");
    }
}

// T5 the acceptor
static VOID EvalAcceptor(_Inout_ NK_EVAL* pEval, _In_z_ PCWSTR szLine)
{
    WCHAR szAcceptor[65];
    WCHAR szExpires[32];
    WCHAR szToday[11];
    WCHAR szSoon[11];

    GetField(szLine, L"acceptor", szAcceptor, ARRAYSIZE(szAcceptor));
    if (_wcsicmp(szAcceptor, L"absent") == 0 || szAcceptor[0] == L'\0')
    {
        Finding(pEval, NkCheckAcceptor, NkFindingBlocking, L"No acceptor certificate: run the enrolment script.");
        return;
    }
    if (FieldIs(szLine, L"acceptorca", L"1"))
    {
        Finding(pEval, NkCheckAcceptor, NkFindingSecurity, L"The acceptor certificate has CA rights: pinned in Local Cert Issuer, it is a logon CA.");
        Finding(pEval, NkCheckAcceptor, NkFindingBlocking, L"Acceptor certificate with CA rights: remove it and run the enrolment script again.");
    }
    if (!FieldIs(szLine, L"acceptorpinned", L"1"))
    {
        Finding(pEval, NkCheckAcceptor, NkFindingBlocking, L"The acceptor certificate is not pinned in Local Cert Issuer: run the enrolment script again.");
    }
    TodayPlusDays(0, szToday);
    TodayPlusDays(NK_RENEW_DAYS, szSoon);
    GetField(szLine, L"acceptorexpires", szExpires, ARRAYSIZE(szExpires));
    if (wcscmp(szExpires, szToday) < 0)
    {
        Finding(pEval, NkCheckAcceptor, NkFindingBlocking, L"The acceptor certificate expired on %s.", szExpires);
    }
    else if (wcscmp(szExpires, szSoon) < 0)
    {
        Finding(pEval, NkCheckAcceptor, NkFindingWarning, L"The acceptor certificate expires on %s: the enrolment script renews it when it runs again.",
            szExpires);
    }
    if (FieldIs(szLine, L"acceptoreventlog", L"0"))
    {
        Finding(pEval, NkCheckAcceptor, NkFindingWarning, L"The EventLog service cannot read the acceptor key: no remote Event Viewer from the workstation.");
    }
    if (FieldIs(szLine, L"acceptorname", L"0"))
    {
        Finding(pEval, NkCheckAcceptor, NkFindingInfo, L"The acceptor certificate is not named after the host (renamed machine).");
    }
}

// any other certificate of Local Cert Issuer: as many as the line holds
static VOID EvalOtherCertificates(_Inout_ NK_EVAL* pEval, _In_z_ PCWSTR szLine)
{
    DWORD cchExtra = (DWORD)wcslen(szLine) + 1;
    PWSTR pszExtra = (PWSTR)NkAlloc((SIZE_T)cchExtra * sizeof(WCHAR));
    PWSTR pContext = NULL;

    if (pszExtra == NULL)
    {
        // nothing is hidden: the machine is reported as not recoverable
        NK_TRACE_HR(E_OUTOFMEMORY, L"NkAlloc(%lu characters)", cchExtra);
        Finding(pEval, NkCheckOtherCert, NkFindingBlocking, L"The other certificates of Local Cert Issuer could not be read (out of memory).");
        goto Cleanup;
    }
    GetField(szLine, L"extra", pszExtra, cchExtra);
    for (PWSTR pItem = wcstok_s(pszExtra, L",", &pContext); pItem != NULL; pItem = wcstok_s(NULL, L",", &pContext))
    {
        PWSTR pKind = wcschr(pItem, L'/');
        if (pKind != NULL)
        {
            *pKind++ = L'\0';
        }
        if (pKind != NULL && _wcsicmp(pKind, L"leaf") == 0)
        {
            Finding(pEval, NkCheckOtherCert, NkFindingWarning, L"Other certificate in Local Cert Issuer, without CA rights: %s.", pItem);
        }
        else
        {
            Finding(pEval, NkCheckOtherCert, NkFindingSecurity, L"Unknown CA in Local Cert Issuer, a logon CA for every local account: %s.", pItem);
        }
    }

Cleanup:
    NkFree(pszExtra);
}

typedef struct _NK_PLAIN_FINDING {
    PFN_NK_FINDING pfn;
    PVOID pv;
} NK_PLAIN_FINDING;

static VOID WINAPI PlainFinding(_In_ PVOID pvContext, _In_ NK_CHECK check, _In_ NK_FINDING_LEVEL level, _In_z_ PCWSTR szText)
{
    const NK_PLAIN_FINDING* pPlain = (const NK_PLAIN_FINDING*)pvContext;

    UNREFERENCED_PARAMETER(check);
    pPlain->pfn(pPlain->pv, level, szText);
}

_Must_inspect_result_
BOOL NkAuditEvaluate(_In_z_ PCWSTR szLine, _In_z_ PCWSTR szRootSha1, _In_opt_ PFN_NK_FINDING pfnFinding, _In_opt_ PVOID pvContext,
    _Out_opt_ DWORD* pcSecurity)
{
    NK_PLAIN_FINDING plain = { pfnFinding, pvContext };
    PFN_NK_CHECK_FINDING pfnCheck = NULL;

    if (pfnFinding != NULL)
    {
        pfnCheck = PlainFinding;
    }
    return NkAuditEvaluateEx(szLine, szRootSha1, pfnCheck, &plain, pcSecurity);
}

_Must_inspect_result_
BOOL NkAuditEvaluateEx(_In_z_ PCWSTR szLine, _In_z_ PCWSTR szRootSha1, _In_opt_ PFN_NK_CHECK_FINDING pfnFinding, _In_opt_ PVOID pvContext,
    _Out_opt_ DWORD* pcSecurity)
{
    NK_EVAL eval = { pfnFinding, pvContext, TRUE, 0 };

    // the line is made in this process with this root (NkLocalProbe): its root
    // and its age need no check
    UNREFERENCED_PARAMETER(szRootSha1);
    EvalSettings(&eval, szLine);
    EvalRemoteAdmin(&eval, szLine);
    EvalAccount(&eval, szLine);
    EvalAcceptor(&eval, szLine);
    EvalOtherCertificates(&eval, szLine);
    if (pcSecurity != NULL)
    {
        *pcSecurity = eval.cSecurity;
    }
    return eval.fRecoverable;
}

// --- this machine --------------------------------------------------------------------

_Must_inspect_result_
HRESULT NkRunAuditLocal(_In_z_ PCWSTR szCertFile, _In_opt_z_ PCWSTR szAccount, _In_opt_ PFN_NK_FINDING pfnFinding, _In_opt_ PVOID pvContext,
    _Out_ NK_LOCAL_AUDIT_RESULT* pResult)
{
    NK_ROOT root = { 0 };
    NK_LOCAL_STATE* pState = NULL;
    HRESULT hr = S_OK;

    ZeroMemory(pResult, sizeof(*pResult));
    hr = NkLoadRootCertificateFile(szCertFile, &root);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"NkLoadRootCertificateFile(%s)", szCertFile);
        goto Cleanup;
    }
    // NK_LOCAL_STATE holds the whole line: too large for the stack
    pState = (NK_LOCAL_STATE*)NkAlloc(sizeof(NK_LOCAL_STATE));
    if (pState == NULL)
    {
        hr = NK_TRACE_HR(E_OUTOFMEMORY, L"NkAlloc(%Iu bytes)", sizeof(NK_LOCAL_STATE));
        goto Cleanup;
    }
    hr = NkLocalProbe(&root, szAccount, pState);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    hr = StringCchCopyW(pResult->szHost, ARRAYSIZE(pResult->szHost), pState->szHost);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"StringCchCopyW(host %s)", pState->szHost);
        goto Cleanup;
    }
    hr = StringCchPrintfW(pResult->szLine, ARRAYSIZE(pResult->szLine), L"%s%s", NK_AUDIT_PREFIX, pState->szLine);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"StringCchPrintfW(report line)");
        goto Cleanup;
    }
    pResult->fRecoverable = NkAuditEvaluate(pState->szLine, pState->szRootSha1, pfnFinding, pvContext, &pResult->cSecurity);

Cleanup:
    if (pState != NULL)
    {
        NkLocalFree(pState);
        NkFree(pState);
    }
    NkFreeRoot(&root);
    return hr;
}

VOID NkAuditField(_In_z_ PCWSTR szLine, _In_z_ PCWSTR szKey, _Out_writes_z_(cch) PWSTR sz, _In_ DWORD cch)
{
    GetField(szLine, szKey, sz, cch);
}
