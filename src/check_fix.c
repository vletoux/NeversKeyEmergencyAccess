// The changes that make this machine recoverable as a target, one at a time,
// elevated: "local-fix" of the command line and the Fix buttons of Check this
// PC. The acceptor certificate is in acceptor_cert.c, PowerShell remoting in
// winrm_enable.c. The deployment settings written here are the values of the
// .reg (deploy_reg.c) and of scripts\Enroll.ps1: the three must stay the same.

#include "nk.h"
#include "check_internal.h"
#include <lm.h>
#include <netfw.h>
#include <strsafe.h>

static const PCWSTR s_rgszFixName[NkFixCount] = { L"root", L"idp", L"onlineid", L"restrictedadmin", L"rdp", L"nla", L"account", L"acceptor",
    L"remove", L"tokenfilter" };

PCWSTR NkLocalFixName(_In_ NK_LOCAL_FIX fix)
{
    PCWSTR szName = L"";

    if (fix >= 0 && fix < NkFixCount)
    {
        szName = s_rgszFixName[fix];
    }
    return szName;
}

_Success_(return != FALSE) _Must_inspect_result_
BOOL NkLocalFixFromName(_In_z_ PCWSTR szName, _Out_ NK_LOCAL_FIX* pFix)
{
    BOOL fFound = FALSE;

    *pFix = NkFixCount;
    for (int i = 0; i < NkFixCount && !fFound; i++)
    {
        if (_wcsicmp(szName, s_rgszFixName[i]) == 0)
        {
            *pFix = (NK_LOCAL_FIX)i;
            fFound = TRUE;
        }
    }
    return fFound;
}

// --- registry ----------------------------------------------------------------------

_Must_inspect_result_
static HRESULT CreateKey(_In_z_ PCWSTR szKey)
{
    HKEY hKey = NULL;
    HRESULT hr = S_OK;
    LSTATUS status = RegCreateKeyExW(HKEY_LOCAL_MACHINE, szKey, 0, NULL, 0, KEY_WRITE, NULL, &hKey, NULL);

    if (status != ERROR_SUCCESS)
    {
        hr = NK_TRACE_WIN32(status, L"RegCreateKeyExW(HKLM\\%s)", szKey);
        goto Cleanup;
    }

Cleanup:
    if (hKey != NULL)
    {
        (VOID)RegCloseKey(hKey);
    }
    return hr;
}

// A key created then deleted in the watched .Default store makes LSASS reload
// every physical store of Local Cert Issuer at once; without it, a store LSASS
// already read is read again only at the next boot.
_Must_inspect_result_
static HRESULT ReloadTrust(VOID)
{
    static const WCHAR s_szReload[] = NK_KEY_TRUST_DEFAULT L"\\Certificates\\NeversKeyReload";
    HRESULT hr = CreateKey(s_szReload);
    LSTATUS status = ERROR_SUCCESS;

    if (FAILED(hr))
    {
        goto Cleanup;
    }
    status = RegDeleteKeyW(HKEY_LOCAL_MACHINE, s_szReload);
    if (status != ERROR_SUCCESS)
    {
        hr = NK_TRACE_WIN32(status, L"RegDeleteKeyW(HKLM\\%s)", s_szReload);
        goto Cleanup;
    }

Cleanup:
    return hr;
}

// The root in the GPO physical store of Local Cert Issuer (no other certificate
// may be added there), and the empty .Default store, which LSASS watches only
// if it existed when LSASS first used PKU2U.
_Must_inspect_result_
static HRESULT StoreRoot(_In_ const NK_ROOT* pRoot)
{
    static const PCWSTR s_rgszSub[] = { L"\\Certificates", L"\\CRLs", L"\\CTLs" };
    WCHAR szSha1[NK_SHA1_HEX_CCH];
    WCHAR szKey[256];
    PBYTE pbBlob = NULL;
    DWORD cbBlob = 0;
    LSTATUS status = ERROR_SUCCESS;
    HRESULT hr = NkCertSha1Text(pRoot->pCert, szSha1);

    if (FAILED(hr))
    {
        goto Cleanup;
    }
    hr = NkCertStoreBlob(pRoot->pCert, &pbBlob, &cbBlob);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    hr = StringCchPrintfW(szKey, ARRAYSIZE(szKey), NK_KEY_TRUST_GPO L"\\Certificates\\%s", szSha1);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"StringCchPrintfW(GPO key of %s)", szSha1);
        goto Cleanup;
    }
    status = RegSetKeyValueW(HKEY_LOCAL_MACHINE, szKey, L"Blob", REG_BINARY, pbBlob, cbBlob);
    if (status != ERROR_SUCCESS)
    {
        hr = NK_TRACE_WIN32(status, L"RegSetKeyValueW(HKLM\\%s, Blob, %lu bytes)", szKey, cbBlob);
        goto Cleanup;
    }
    for (DWORD i = 0; i < ARRAYSIZE(s_rgszSub); i++)
    {
        hr = StringCchPrintfW(szKey, ARRAYSIZE(szKey), NK_KEY_TRUST_DEFAULT L"%s", s_rgszSub[i]);
        if (FAILED(hr))
        {
            NK_TRACE_HR(hr, L"StringCchPrintfW(.Default key %s)", s_rgszSub[i]);
            goto Cleanup;
        }
        hr = CreateKey(szKey);
        if (FAILED(hr))
        {
            goto Cleanup;
        }
    }
    NK_TRACE(NkTraceInfo, L"root %s in the GPO store of Local Cert Issuer", szSha1);

Cleanup:
    NkFree(pbBlob);
    return hr;
}

_Must_inspect_result_
HRESULT NkFixDeploymentSettings(_In_ const NK_ROOT* pRoot)
{
    HRESULT hr = StoreRoot(pRoot);

    if (FAILED(hr))
    {
        goto Cleanup;
    }
    hr = NkRegWriteMachineDword(NK_KEY_IDP, L"Enabled", 1);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    // contradicts DISA STIG WN11-SO-000185 and CIS 2.3.11.3: see the documentation
    hr = NkRegWriteMachineDword(NK_KEY_PKU2U, L"AllowOnlineID", 1);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    hr = NkRegWriteMachineDword(NK_KEY_LSA, L"DisableRestrictedAdmin", 0);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    hr = ReloadTrust();

Cleanup:
    return hr;
}

_Must_inspect_result_
static HRESULT FixRoot(_In_ const NK_ROOT* pRoot)
{
    HRESULT hr = StoreRoot(pRoot);

    if (FAILED(hr))
    {
        goto Cleanup;
    }
    hr = ReloadTrust();

Cleanup:
    return hr;
}

// --- Remote Desktop ---------------------------------------------------------------------

_Must_inspect_result_
static HRESULT EnableFirewallGroups(_In_reads_(cGroups) const PCWSTR* rgszGroup, _In_ DWORD cGroups)
{
    INetFwPolicy2* pPolicy = NULL;
    BSTR bstrGroup = NULL;
    HRESULT hr = S_OK;
    HRESULT hrInit = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);

    if (FAILED(hrInit) && hrInit != RPC_E_CHANGED_MODE)
    {
        hr = NK_TRACE_HR(hrInit, L"CoInitializeEx");
        goto Cleanup;
    }
    hr = CoCreateInstance(&s_clsidNkFwPolicy2, NULL, CLSCTX_INPROC_SERVER, &s_iidNkFwPolicy2, (void**)&pPolicy);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"CoCreateInstance(HNetCfg.FwPolicy2)");
        goto Cleanup;
    }
    for (DWORD i = 0; i < cGroups; i++)
    {
        bstrGroup = SysAllocString(rgszGroup[i]);
        if (bstrGroup == NULL)
        {
            hr = NK_TRACE_HR(E_OUTOFMEMORY, L"SysAllocString(%s)", rgszGroup[i]);
            goto Cleanup;
        }
        hr = pPolicy->lpVtbl->EnableRuleGroup(pPolicy, NET_FW_PROFILE2_ALL, bstrGroup, VARIANT_TRUE);
        if (FAILED(hr))
        {
            NK_TRACE_HR(hr, L"INetFwPolicy2::EnableRuleGroup(%s)", rgszGroup[i]);
            goto Cleanup;
        }
        SysFreeString(bstrGroup);
        bstrGroup = NULL;
    }

Cleanup:
    SysFreeString(bstrGroup);
    if (pPolicy != NULL)
    {
        (VOID)pPolicy->lpVtbl->Release(pPolicy);
    }
    if (SUCCEEDED(hrInit))
    {
        CoUninitialize();
    }
    return hr;
}

// Remote Desktop and PowerShell remoting together. S_FALSE: on, but the
// firewall rules could not be enabled.
_Must_inspect_result_
static HRESULT FixRdp(VOID)
{
    // Remote Desktop, then files, services, WMI and event logs, which the Files
    // and Manage buttons of the workstation reach over SMB, RPC and DCOM
    static const PCWSTR s_rgszGroup[] = { NK_FW_GROUP_RDP, NK_FW_GROUP_FILES, NK_FW_GROUP_SERVICES, NK_FW_GROUP_WMI, NK_FW_GROUP_EVENTLOG };
    DWORD dw = 0;
    HRESULT hr = S_OK;
    HRESULT hrFirewall = S_OK;

    // a policy that allows Remote Desktop is left as it is; one that denies it wins
    BOOL fPolicy = NkRegReadMachineDword(NK_KEY_TS_POLICY, L"fDenyTSConnections", &dw);
    if (fPolicy && dw != 0)
    {
        hr = NK_TRACE_WIN32(ERROR_ACCESS_DISABLED_BY_POLICY, L"Remote Desktop denied by policy (fDenyTSConnections = %lu)", dw);
        goto Cleanup;
    }
    if (!fPolicy)
    {
        hr = NkRegWriteMachineDword(NK_KEY_TS, L"fDenyTSConnections", 0);
        if (FAILED(hr))
        {
            goto Cleanup;
        }
    }
    if (!NkProbeWinRmOn())
    {
        hr = NkFixEnableRemoting();
        if (FAILED(hr))
        {
            goto Cleanup;
        }
    }
    hrFirewall = EnableFirewallGroups(s_rgszGroup, ARRAYSIZE(s_rgszGroup));
    if (FAILED(hrFirewall))
    {
        NK_TRACE(NkTraceWarning, L"Remote Desktop on, its firewall rules not enabled: 0x%08X", (DWORD)hrFirewall);
        hr = S_FALSE;
    }

Cleanup:
    return hr;
}

_Must_inspect_result_
static HRESULT FixNla(VOID)
{
    DWORD dw = 0;
    HRESULT hr = S_OK;

    if (NkRegReadMachineDword(NK_KEY_TS_POLICY, L"UserAuthentication", &dw))
    {
        hr = NK_TRACE_WIN32(ERROR_ACCESS_DISABLED_BY_POLICY, L"Network Level Authentication set by policy (UserAuthentication = %lu)",
            dw);
        goto Cleanup;
    }
    hr = NkRegWriteMachineDword(NK_KEY_RDP_TCP, L"UserAuthentication", 1);

Cleanup:
    return hr;
}

// --- account and certificates -----------------------------------------------------------

// the account enabled and a member of Administrators
_Must_inspect_result_
static HRESULT FixAccount(_In_z_ PCWSTR szAccount)
{
    USER_INFO_1* pUser = NULL;
    BYTE rgbSid[SECURITY_MAX_SID_SIZE];
    DWORD cbSid = sizeof(rgbSid);
    WCHAR szDomain[64];
    DWORD cchDomain = ARRAYSIZE(szDomain);
    WCHAR szAdmins[GNLEN + 1];
    SID_NAME_USE use;
    HRESULT hr = S_OK;

    NET_API_STATUS status = NetUserGetInfo(NULL, szAccount, 1, (LPBYTE*)&pUser);
    if (status != NERR_Success || pUser == NULL)
    {
        hr = NK_TRACE_WIN32(status == NERR_UserNotFound ? ERROR_NO_SUCH_USER : status, L"NetUserGetInfo(%s)", szAccount);
        goto Cleanup;
    }
    if ((pUser->usri1_flags & UF_ACCOUNTDISABLE) != 0)
    {
        USER_INFO_1008 info = { pUser->usri1_flags & ~UF_ACCOUNTDISABLE };
        status = NetUserSetInfo(NULL, szAccount, 1008, (LPBYTE)&info, NULL);
        if (status != NERR_Success)
        {
            hr = NK_TRACE_WIN32(status, L"NetUserSetInfo(%s, enabled)", szAccount);
            goto Cleanup;
        }
        NK_TRACE(NkTraceInfo, L"account %s enabled", szAccount);
    }
    if (!LookupAccountNameW(NULL, szAccount, rgbSid, &cbSid, szDomain, &cchDomain, &use))
    {
        hr = NK_TRACE_HR(NkHrLast(), L"LookupAccountNameW(%s)", szAccount);
        goto Cleanup;
    }
    hr = NkProbeAdministratorsName(szAdmins, ARRAYSIZE(szAdmins));
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    LOCALGROUP_MEMBERS_INFO_0 member = { (PSID)rgbSid };
    status = NetLocalGroupAddMembers(NULL, szAdmins, 0, (LPBYTE)&member, 1);
    if (status != NERR_Success && status != ERROR_MEMBER_IN_ALIAS)
    {
        hr = NK_TRACE_WIN32(status, L"NetLocalGroupAddMembers(%s, %s)", szAdmins, szAccount);
        goto Cleanup;
    }

Cleanup:
    if (pUser != NULL)
    {
        (VOID)NetApiBufferFree(pUser);
    }
    return hr;
}

// a certificate of Local Cert Issuer removed from both physical stores
_Must_inspect_result_
static HRESULT FixRemoveCert(_In_z_ PCWSTR szSha1)
{
    static const PCWSTR s_rgszStore[] = { NK_KEY_TRUST_GPO, NK_KEY_TRUST_DEFAULT };
    WCHAR szKey[256];
    BOOL fFound = FALSE;
    HRESULT hr = S_OK;

    if (wcslen(szSha1) != 40 || wcsspn(szSha1, L"0123456789abcdefABCDEF") != 40)
    {
        hr = NK_TRACE_HR(E_INVALIDARG, L"thumbprint %.64s: not a SHA-1", szSha1);
        goto Cleanup;
    }
    for (DWORD i = 0; i < ARRAYSIZE(s_rgszStore); i++)
    {
        hr = StringCchPrintfW(szKey, ARRAYSIZE(szKey), L"%s\\Certificates\\%s", s_rgszStore[i], szSha1);
        if (FAILED(hr))
        {
            NK_TRACE_HR(hr, L"StringCchPrintfW(key of %s)", szSha1);
            goto Cleanup;
        }
        // RegDeleteTreeW empties the key, RegDeleteKeyW removes it
        LSTATUS status = RegDeleteTreeW(HKEY_LOCAL_MACHINE, szKey);
        if (status == ERROR_FILE_NOT_FOUND)
        {
            continue;
        }
        if (status == ERROR_SUCCESS)
        {
            status = RegDeleteKeyW(HKEY_LOCAL_MACHINE, szKey);
        }
        if (status != ERROR_SUCCESS)
        {
            hr = NK_TRACE_WIN32(status, L"RegDeleteTreeW / RegDeleteKeyW(HKLM\\%s)", szKey);
            goto Cleanup;
        }
        fFound = TRUE;
    }
    if (!fFound)
    {
        hr = NK_TRACE_WIN32(ERROR_NOT_FOUND, L"certificate %s in Local Cert Issuer", szSha1);
        goto Cleanup;
    }
    NK_TRACE(NkTraceInfo, L"certificate %s removed from Local Cert Issuer", szSha1);
    hr = ReloadTrust();

Cleanup:
    return hr;
}

// --- the fixes --------------------------------------------------------------------------

_Must_inspect_result_
HRESULT NkLocalFix(_In_ NK_LOCAL_FIX fix, _In_opt_ const NK_ROOT* pRoot, _In_opt_z_ PCWSTR szArg)
{
    HRESULT hr = S_OK;

    if (!NkIsElevated())
    {
        hr = NK_TRACE_WIN32(ERROR_ELEVATION_REQUIRED, L"fix %s", NkLocalFixName(fix));
        goto Cleanup;
    }
    NK_TRACE(NkTraceInfo, L"fix %s", NkLocalFixName(fix));
    switch (fix)
    {
    case NkFixRoot:
    case NkFixAcceptor:
        if (pRoot == NULL || pRoot->pCert == NULL)
        {
            hr = NK_TRACE_HR(E_INVALIDARG, L"fix %s without a root", NkLocalFixName(fix));
            goto Cleanup;
        }
        if (fix == NkFixRoot)
        {
            hr = FixRoot(pRoot);
        }
        else
        {
            hr = NkFixAcceptorCertificate(pRoot);
        }
        break;
    case NkFixAccount:
    case NkFixRemoveCert:
        if (szArg == NULL || szArg[0] == L'\0')
        {
            hr = NK_TRACE_HR(E_INVALIDARG, L"fix %s without its argument", NkLocalFixName(fix));
            goto Cleanup;
        }
        if (fix == NkFixAccount)
        {
            hr = FixAccount(szArg);
        }
        else
        {
            hr = FixRemoveCert(szArg);
        }
        break;
    case NkFixIdp:
        hr = NkRegWriteMachineDword(NK_KEY_IDP, L"Enabled", 1);
        break;
    case NkFixOnlineId:
        // contradicts DISA STIG WN11-SO-000185 and CIS 2.3.11.3: see the documentation
        hr = NkRegWriteMachineDword(NK_KEY_PKU2U, L"AllowOnlineID", 1);
        break;
    case NkFixRestrictedAdmin:
        hr = NkRegWriteMachineDword(NK_KEY_LSA, L"DisableRestrictedAdmin", 0);
        break;
    case NkFixRdp:
        hr = FixRdp();
        break;
    case NkFixNla:
        hr = FixNla();
        break;
    case NkFixTokenFilter:
        // weakens the UAC remote restrictions of every local administrator: asked
        // for in the window, with why, never as a side effect of another fix
        hr = NkRegWriteMachineDword(NK_KEY_SYSTEM_POLICY, L"LocalAccountTokenFilterPolicy", 1);
        break;
    default:
        hr = NK_TRACE_HR(E_INVALIDARG, L"fix %d", (int)fix);
        break;
    }

Cleanup:
    return hr;
}
