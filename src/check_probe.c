// This machine as a target (architecture section 5.4), read natively into one
// NKAUDIT: line ("k=v;k=v") that NkAuditEvaluate (check_eval.c) judges, and the
// certificates of Local Cert Issuer for the window. Reading needs no elevation;
// the changes are in check_fix.c.

#include "nk.h"
#include "check_internal.h"
#include <lm.h>
#include <ntsecapi.h>
#include <versionhelpers.h>
#include <netfw.h>
#include <iphlpapi.h>
#include <strsafe.h>

#pragma comment(lib, "netapi32.lib")
#pragma comment(lib, "iphlpapi.lib")
#pragma comment(lib, "oleaut32.lib")

#define NK_WINRM_PORT           5985
#define NK_AF_INET              2       // AF_INET, without winsock2.h
#define NK_TCP_TABLE_TRIES      4

// SHA-1 thumbprints of the acceptors of LocalMachine\My
typedef struct _NK_SHA1_LIST {
    _Field_size_(cMax) WCHAR (*rgSha1)[NK_SHA1_HEX_CCH];
    DWORD c;
    DWORD cMax;
} NK_SHA1_LIST;

// --- system state -------------------------------------------------------------------

// Something listens on this TCP port (IPv4); the table needs no rights. The
// table can grow between the size query and the read: asked again then.
static BOOL Listening(_In_ DWORD dwPort)
{
    PMIB_TCPTABLE pTable = NULL;
    DWORD cbTable = sizeof(MIB_TCPTABLE) + 64 * sizeof(MIB_TCPROW);
    DWORD dwError = ERROR_INSUFFICIENT_BUFFER;
    BOOL fFound = FALSE;

    for (DWORD dwTry = 0; dwTry < NK_TCP_TABLE_TRIES && dwError == ERROR_INSUFFICIENT_BUFFER; dwTry++)
    {
        NkFree(pTable);
        pTable = (PMIB_TCPTABLE)NkAlloc(cbTable);
        if (pTable == NULL)
        {
            NK_TRACE_HR(E_OUTOFMEMORY, L"NkAlloc(%lu bytes, TCP table)", cbTable);
            goto Cleanup;
        }
        dwError = GetExtendedTcpTable(pTable, &cbTable, FALSE, NK_AF_INET, TCP_TABLE_BASIC_LISTENER, 0);
    }
    if (dwError != NO_ERROR)
    {
        NK_TRACE_WIN32(dwError, L"GetExtendedTcpTable(listeners, %lu bytes)", cbTable);
        goto Cleanup;
    }
    for (DWORD i = 0; i < pTable->dwNumEntries && !fFound; i++)
    {
        // network byte order in the low word
        DWORD dwLocal = pTable->table[i].dwLocalPort;
        fFound = (((dwLocal & 0xFF) << 8) | ((dwLocal >> 8) & 0xFF)) == dwPort;
    }

Cleanup:
    NkFree(pTable);
    return fFound;
}

// Files and administration from the workstation (SMB, services, WMI): their
// firewall rules on for the profiles in use; reading them needs no rights.
static BOOL RemoteAdminOn(VOID)
{
    static const PCWSTR s_rgszGroup[] = { NK_FW_GROUP_FILES, NK_FW_GROUP_SERVICES, NK_FW_GROUP_WMI };
    INetFwPolicy2* pPolicy = NULL;
    BSTR bstrGroup = NULL;
    BOOL fOn = FALSE;
    HRESULT hr = S_OK;
    HRESULT hrInit = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);

    if (FAILED(hrInit) && hrInit != RPC_E_CHANGED_MODE)
    {
        NK_TRACE_HR(hrInit, L"CoInitializeEx");
        goto Cleanup;
    }
    hr = CoCreateInstance(&s_clsidNkFwPolicy2, NULL, CLSCTX_INPROC_SERVER, &s_iidNkFwPolicy2, (void**)&pPolicy);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"CoCreateInstance(HNetCfg.FwPolicy2)");
        goto Cleanup;
    }
    for (DWORD i = 0; i < ARRAYSIZE(s_rgszGroup); i++)
    {
        VARIANT_BOOL fEnabled = VARIANT_FALSE;
        bstrGroup = SysAllocString(s_rgszGroup[i]);
        if (bstrGroup == NULL)
        {
            NK_TRACE_HR(E_OUTOFMEMORY, L"SysAllocString(%s)", s_rgszGroup[i]);
            goto Cleanup;
        }
        hr = pPolicy->lpVtbl->get_IsRuleGroupCurrentlyEnabled(pPolicy, bstrGroup, &fEnabled);
        if (FAILED(hr))
        {
            NK_TRACE_HR(hr, L"INetFwPolicy2::get_IsRuleGroupCurrentlyEnabled(%s)", s_rgszGroup[i]);
            goto Cleanup;
        }
        SysFreeString(bstrGroup);
        bstrGroup = NULL;
        if (fEnabled != VARIANT_TRUE)
        {
            goto Cleanup;
        }
    }
    fOn = TRUE;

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
    return fOn;
}

// its listeners are not readable without elevation, its port is
BOOL NkProbeWinRmOn(VOID)
{
    SC_HANDLE hScm = NULL;
    SC_HANDLE hService = NULL;
    SERVICE_STATUS status;
    BYTE rgbConfig[8192];
    LPQUERY_SERVICE_CONFIGW pConfig = (LPQUERY_SERVICE_CONFIGW)rgbConfig;
    DWORD cbConfig = 0;
    BOOL fOn = FALSE;

    hScm = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT);
    if (hScm == NULL)
    {
        NK_TRACE_HR(NkHrLast(), L"OpenSCManagerW");
        goto Cleanup;
    }
    hService = OpenServiceW(hScm, L"WinRM", SERVICE_QUERY_STATUS | SERVICE_QUERY_CONFIG);
    if (hService == NULL)
    {
        NK_TRACE_HR(NkHrLast(), L"OpenServiceW(WinRM)");
        goto Cleanup;
    }
    if (!QueryServiceStatus(hService, &status))
    {
        NK_TRACE_HR(NkHrLast(), L"QueryServiceStatus(WinRM)");
        goto Cleanup;
    }
    if (!QueryServiceConfigW(hService, pConfig, sizeof(rgbConfig), &cbConfig))
    {
        NK_TRACE_HR(NkHrLast(), L"QueryServiceConfigW(WinRM)");
        goto Cleanup;
    }
    fOn = status.dwCurrentState == SERVICE_RUNNING && pConfig->dwStartType == SERVICE_AUTO_START && Listening(NK_WINRM_PORT);

Cleanup:
    if (hService != NULL)
    {
        (VOID)CloseServiceHandle(hService);
    }
    if (hScm != NULL)
    {
        (VOID)CloseServiceHandle(hScm);
    }
    return fOn;
}

static BOOL KeyExists(_In_z_ PCWSTR szKey)
{
    HKEY hKey = NULL;
    LSTATUS status = RegOpenKeyExW(HKEY_LOCAL_MACHINE, szKey, 0, KEY_READ, &hKey);

    if (status == ERROR_SUCCESS)
    {
        (VOID)RegCloseKey(hKey);
    }
    else if (status != ERROR_FILE_NOT_FOUND)
    {
        NK_TRACE_WIN32(status, L"RegOpenKeyExW(HKLM\\%s)", szKey);
    }
    return status == ERROR_SUCCESS;
}

BOOL NkProbeIsAcceptor(_In_ PCCERT_CONTEXT pCert)
{
    WCHAR szFriendly[64];
    // one character kept for the terminator: the property is not always terminated
    DWORD cb = sizeof(szFriendly) - sizeof(WCHAR);
    BOOL fAcceptor = FALSE;

    // no friendly name, or one too long to be ours: not an acceptor
    if (CertGetCertificateContextProperty(pCert, CERT_FRIENDLY_NAME_PROP_ID, szFriendly, &cb))
    {
        szFriendly[min(cb / sizeof(WCHAR), ARRAYSIZE(szFriendly) - 1)] = L'\0';
        fAcceptor = _wcsicmp(szFriendly, NK_FRIENDLY_ACCEPTOR) == 0;
    }
    return fAcceptor;
}

BOOL NkProbeHasPrivateKey(_In_ PCCERT_CONTEXT pCert)
{
    DWORD cb = 0;
    return CertGetCertificateContextProperty(pCert, CERT_KEY_PROV_INFO_PROP_ID, NULL, &cb);
}

// --- accounts -------------------------------------------------------------------------

// the name of a well-known or local SID
_Must_inspect_result_
static HRESULT SidName(_In_ PSID pSid, _Out_writes_z_(cch) PWSTR sz, _In_ DWORD cch)
{
    WCHAR szDomain[64];
    DWORD cchDomain = ARRAYSIZE(szDomain);
    DWORD cchName = cch;
    SID_NAME_USE use;
    HRESULT hr = S_OK;

    sz[0] = L'\0';
    if (!LookupAccountSidW(NULL, pSid, sz, &cchName, szDomain, &cchDomain, &use))
    {
        hr = NK_TRACE_HR(NkHrLast(), L"LookupAccountSidW");
        sz[0] = L'\0';
    }
    sz[cch - 1] = L'\0';
    return hr;
}

_Must_inspect_result_
HRESULT NkProbeAdministratorsName(_Out_writes_z_(cch) PWSTR sz, _In_ DWORD cch)
{
    BYTE rgbSid[SECURITY_MAX_SID_SIZE];
    DWORD cbSid = sizeof(rgbSid);
    HRESULT hr = S_OK;

    sz[0] = L'\0';
    if (!CreateWellKnownSid(WinBuiltinAdministratorsSid, NULL, rgbSid, &cbSid))
    {
        hr = NK_TRACE_HR(NkHrLast(), L"CreateWellKnownSid(WinBuiltinAdministratorsSid)");
        goto Cleanup;
    }
    hr = SidName(rgbSid, sz, cch);

Cleanup:
    return hr;
}

// The built-in administrator (RID 500), renamed or localized; empty when unknown.
static VOID BuiltinAdministrator(_Out_writes_z_(cch) PWSTR sz, _In_ DWORD cch)
{
    LSA_OBJECT_ATTRIBUTES oa = { 0 };
    LSA_HANDLE hPolicy = NULL;
    POLICY_ACCOUNT_DOMAIN_INFO* pInfo = NULL;
    BYTE rgbSid[SECURITY_MAX_SID_SIZE];
    NTSTATUS status = 0;

    sz[0] = L'\0';
    status = LsaOpenPolicy(NULL, &oa, POLICY_VIEW_LOCAL_INFORMATION, &hPolicy);
    if (status != 0)
    {
        NK_TRACE_HR(NkHrFromNt(status), L"LsaOpenPolicy(POLICY_VIEW_LOCAL_INFORMATION)");
        hPolicy = NULL;
        goto Cleanup;
    }
    status = LsaQueryInformationPolicy(hPolicy, PolicyAccountDomainInformation, (PVOID*)&pInfo);
    if (status != 0 || pInfo == NULL || pInfo->DomainSid == NULL)
    {
        NK_TRACE_HR(status != 0 ? NkHrFromNt(status) : E_UNEXPECTED, L"LsaQueryInformationPolicy(PolicyAccountDomainInformation)");
        goto Cleanup;
    }
    UCHAR cSub = *GetSidSubAuthorityCount(pInfo->DomainSid);
    if (cSub >= SID_MAX_SUB_AUTHORITIES || !InitializeSid(rgbSid, GetSidIdentifierAuthority(pInfo->DomainSid), (BYTE)(cSub + 1)))
    {
        NK_TRACE_HR(cSub >= SID_MAX_SUB_AUTHORITIES ? E_UNEXPECTED : NkHrLast(), L"InitializeSid(%lu sub-authorities)", (DWORD)cSub + 1);
        goto Cleanup;
    }
    for (UCHAR i = 0; i < cSub; i++)
    {
        *GetSidSubAuthority(rgbSid, i) = *GetSidSubAuthority(pInfo->DomainSid, i);
    }
    *GetSidSubAuthority(rgbSid, cSub) = DOMAIN_USER_RID_ADMIN;
    if (FAILED(SidName(rgbSid, sz, cch)))
    {
        sz[0] = L'\0';
    }

Cleanup:
    if (pInfo != NULL)
    {
        (VOID)LsaFreeMemory(pInfo);
    }
    if (hPolicy != NULL)
    {
        (VOID)LsaClose(hPolicy);
    }
}

// "enabled", "disabled", "absent" or "unknown"; *pfAdmin: a member of Administrators
static PCWSTR AccountState(_In_z_ PCWSTR szAccount, _Out_ BOOL* pfAdmin)
{
    USER_INFO_1* pUser = NULL;
    LOCALGROUP_USERS_INFO_0* pGroups = NULL;
    WCHAR szAdmins[GNLEN + 1];
    DWORD cRead = 0;
    DWORD cTotal = 0;
    PCWSTR szState = L"unknown";

    *pfAdmin = FALSE;
    NET_API_STATUS status = NetUserGetInfo(NULL, szAccount, 1, (LPBYTE*)&pUser);
    if (status == NERR_UserNotFound)
    {
        szState = L"absent";
        goto Cleanup;
    }
    if (status != NERR_Success || pUser == NULL)
    {
        NK_TRACE_WIN32(status, L"NetUserGetInfo(%s)", szAccount);
        goto Cleanup;
    }
    szState = ((pUser->usri1_flags & UF_ACCOUNTDISABLE) != 0) ? L"disabled" : L"enabled";
    if (FAILED(NkProbeAdministratorsName(szAdmins, ARRAYSIZE(szAdmins))))
    {
        goto Cleanup;
    }
    status = NetUserGetLocalGroups(NULL, szAccount, 0, LG_INCLUDE_INDIRECT, (LPBYTE*)&pGroups, MAX_PREFERRED_LENGTH, &cRead, &cTotal);
    if (status != NERR_Success || pGroups == NULL)
    {
        NK_TRACE_WIN32(status, L"NetUserGetLocalGroups(%s)", szAccount);
        goto Cleanup;
    }
    for (DWORD i = 0; i < cRead && !*pfAdmin; i++)
    {
        *pfAdmin = _wcsicmp(pGroups[i].lgrui0_name, szAdmins) == 0;
    }

Cleanup:
    if (pGroups != NULL)
    {
        (VOID)NetApiBufferFree(pGroups);
    }
    if (pUser != NULL)
    {
        (VOID)NetApiBufferFree(pUser);
    }
    return szState;
}

// a marked NeversKey root, of any vault
static BOOL IsNeversKeyRoot(_In_ PCCERT_CONTEXT pCert)
{
    NK_ROOT root = { 0 };
    NK_ROOT_PARAMS params;

    BOOL fNeversKey = FALSE;

    root.pCert = pCert;
    // parameters that cannot be read: not a root made by NeversKey
    if (SUCCEEDED(NkGetRootParams(&root, &params)))
    {
        fNeversKey = params.Profile == NK_ROOT_PROFILE_MARKED;
    }
    return fNeversKey;
}

// --- the line ---------------------------------------------------------------------------

// errors are kept in the text and checked once at the end
static VOID Field(_Inout_ NK_TEXT* pText, _In_z_ PCWSTR szKey, _In_z_ PCWSTR szValue)
{
    if (pText->cch > 0)
    {
        NkTextAppend(pText, L";");
    }
    NkTextAppendF(pText, L"%s=%s", szKey, szValue);
}

static VOID FieldBool(_Inout_ NK_TEXT* pText, _In_z_ PCWSTR szKey, _In_ BOOL f)
{
    Field(pText, szKey, f ? L"1" : L"0");
}

// the number, or "absent"
static VOID FieldDword(_Inout_ NK_TEXT* pText, _In_z_ PCWSTR szField, _In_z_ PCWSTR szKey, _In_z_ PCWSTR szValue)
{
    DWORD dw = 0;

    if (!NkRegReadMachineDword(szKey, szValue, &dw))
    {
        Field(pText, szField, L"absent");
        return;
    }
    if (pText->cch > 0)
    {
        NkTextAppend(pText, L";");
    }
    NkTextAppendF(pText, L"%s=%lu", szField, dw);
}

// in which physical store of Local Cert Issuer a certificate is
_Must_inspect_result_
static HRESULT InGpoStore(_In_z_ PCWSTR szSha1, _Out_ BOOL* pfGpo)
{
    WCHAR szKey[256];
    HRESULT hr = StringCchPrintfW(szKey, ARRAYSIZE(szKey), NK_KEY_TRUST_GPO L"\\Certificates\\%s", szSha1);

    *pfGpo = FALSE;
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"StringCchPrintfW(GPO key of %s)", szSha1);
        goto Cleanup;
    }
    *pfGpo = KeyExists(szKey);

Cleanup:
    return hr;
}

_Must_inspect_result_
static HRESULT ProbeHeader(_Inout_ NK_TEXT* pLine, _Inout_ NK_LOCAL_STATE* pState)
{
    WCHAR szTime[32];
    WCHAR szBuild[32];
    DWORD cbBuild = sizeof(szBuild);
    SYSTEMTIME st;
    HRESULT hr = S_OK;

    Field(pLine, L"v", L"1");
    Field(pLine, L"rootsha1", pState->szRootSha1);
    Field(pLine, L"host", pState->szHost);
    GetSystemTime(&st);
    hr = StringCchPrintfW(szTime, ARRAYSIZE(szTime), L"%04u-%02u-%02uT%02u:%02u:%02uZ", st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute,
        st.wSecond);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"StringCchPrintfW(time)");
        goto Cleanup;
    }
    Field(pLine, L"time", szTime);
    LSTATUS status = RegGetValueW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", L"CurrentBuildNumber", RRF_RT_REG_SZ,
        NULL, szBuild, &cbBuild);
    if (status != ERROR_SUCCESS)
    {
        NK_TRACE_WIN32(status, L"RegGetValueW(CurrentBuildNumber)");
        szBuild[0] = L'\0';
    }
    Field(pLine, L"build", szBuild);
    FieldBool(pLine, L"server", IsWindowsServer());

    // the root: in which physical store of Local Cert Issuer
    BOOL fGpo = FALSE;
    BOOL fDefault = FALSE;
    if (pState->szRootSha1[0] != L'\0')
    {
        WCHAR szKey[256];
        hr = InGpoStore(pState->szRootSha1, &fGpo);
        if (FAILED(hr))
        {
            goto Cleanup;
        }
        hr = StringCchPrintfW(szKey, ARRAYSIZE(szKey), NK_KEY_TRUST_DEFAULT L"\\Certificates\\%s", pState->szRootSha1);
        if (FAILED(hr))
        {
            NK_TRACE_HR(hr, L"StringCchPrintfW(.Default key of %s)", pState->szRootSha1);
            goto Cleanup;
        }
        fDefault = KeyExists(szKey);
    }
    if (fGpo && fDefault)
    {
        Field(pLine, L"root", L"both");
    }
    else if (fGpo)
    {
        Field(pLine, L"root", L"gpo");
    }
    else if (fDefault)
    {
        Field(pLine, L"root", L"default");
    }
    else
    {
        Field(pLine, L"root", L"absent");
    }
    FieldBool(pLine, L"watched", KeyExists(NK_KEY_TRUST_DEFAULT L"\\Certificates"));

Cleanup:
    return hr;
}

_Must_inspect_result_
static HRESULT AddAcceptorSha1(_Inout_ NK_SHA1_LIST* pList, _In_ PCCERT_CONTEXT pCert)
{
    HRESULT hr = S_OK;

    if (pList->c == pList->cMax)
    {
        DWORD cNew = pList->cMax + 8;
        WCHAR (*rgNew)[NK_SHA1_HEX_CCH] = (WCHAR (*)[NK_SHA1_HEX_CCH])NkAlloc((SIZE_T)cNew * sizeof(*rgNew));
        if (rgNew == NULL)
        {
            hr = NK_TRACE_HR(E_OUTOFMEMORY, L"NkAlloc(%lu thumbprints)", cNew);
            goto Cleanup;
        }
        if (pList->rgSha1 != NULL)
        {
            CopyMemory(rgNew, pList->rgSha1, (SIZE_T)pList->c * sizeof(*rgNew));
            NkFree(pList->rgSha1);
        }
        pList->rgSha1 = rgNew;
        pList->cMax = cNew;
    }
    hr = NkCertSha1Text(pCert, pList->rgSha1[pList->c]);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    pList->c++;

Cleanup:
    return hr;
}

// The acceptors of LocalMachine\My, and in the line the newest one with its key.
_Must_inspect_result_
static HRESULT ProbeAcceptor(_In_opt_ HCERTSTORE hMy, _In_opt_ HCERTSTORE hTrust, _In_z_ PCWSTR szHost, _Inout_ NK_TEXT* pLine,
    _Inout_ NK_SHA1_LIST* pList)
{
    PCCERT_CONTEXT pCert = NULL;
    PCCERT_CONTEXT pAcceptor = NULL;
    BOOL fEventLog = FALSE;
    PCCERT_CONTEXT pPinned = NULL;
    WCHAR szSha256[NK_SHA256_HEX_CCH];
    WCHAR szExpires[16];
    WCHAR szName[128];
    HRESULT hr = S_OK;

    while (hMy != NULL && (pCert = CertEnumCertificatesInStore(hMy, pCert)) != NULL)
    {
        if (!NkProbeIsAcceptor(pCert))
        {
            continue;
        }
        hr = AddAcceptorSha1(pList, pCert);
        if (FAILED(hr))
        {
            goto Cleanup;
        }
        if (NkProbeHasPrivateKey(pCert) && (pAcceptor == NULL || CompareFileTime(&pCert->pCertInfo->NotAfter, &pAcceptor->pCertInfo->NotAfter) > 0))
        {
            if (pAcceptor != NULL)
            {
                (VOID)CertFreeCertificateContext(pAcceptor);
            }
            pAcceptor = CertDuplicateCertificateContext(pCert);
        }
    }
    if (pAcceptor == NULL)
    {
        Field(pLine, L"acceptor", L"absent");
        goto Cleanup;
    }
    hr = NkCertSha256Text(pAcceptor, szSha256);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    Field(pLine, L"acceptor", szSha256);
    hr = NkFileTimeText(&pAcceptor->pCertInfo->NotAfter, 0, szExpires, ARRAYSIZE(szExpires));
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    Field(pLine, L"acceptorexpires", szExpires);
    if (hTrust != NULL)
    {
        pPinned = CertFindCertificateInStore(hTrust, X509_ASN_ENCODING, 0, CERT_FIND_EXISTING, pAcceptor, NULL);
    }
    FieldBool(pLine, L"acceptorpinned", pPinned != NULL);
    FieldBool(pLine, L"acceptorca", NkHasCaRights(pAcceptor));
    // left out when the key cannot be read here: no finding then
    if (SUCCEEDED(NkAcceptorEventLogAccess(pAcceptor, FALSE, &fEventLog)))
    {
        FieldBool(pLine, L"acceptoreventlog", fEventLog);
    }
    if (CertGetNameStringW(pAcceptor, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, NULL, szName, ARRAYSIZE(szName)) <= 1)
    {
        szName[0] = L'\0';
    }
    FieldBool(pLine, L"acceptorname", _wcsicmp(szName, szHost) == 0);

Cleanup:
    if (pCert != NULL)
    {
        (VOID)CertFreeCertificateContext(pCert);
    }
    if (pPinned != NULL)
    {
        (VOID)CertFreeCertificateContext(pPinned);
    }
    if (pAcceptor != NULL)
    {
        (VOID)CertFreeCertificateContext(pAcceptor);
    }
    return hr;
}

_Must_inspect_result_
static HRESULT NextLocalCert(_Inout_ NK_LOCAL_STATE* pState, _Inout_ DWORD* pcMax, _Outptr_ NK_LOCAL_CERT** ppCert)
{
    HRESULT hr = S_OK;

    *ppCert = NULL;
    if (pState->cCerts == *pcMax)
    {
        DWORD cNew = *pcMax + 8;
        NK_LOCAL_CERT* pNew = (NK_LOCAL_CERT*)NkAlloc((SIZE_T)cNew * sizeof(NK_LOCAL_CERT));
        if (pNew == NULL)
        {
            hr = NK_TRACE_HR(E_OUTOFMEMORY, L"NkAlloc(%lu certificates)", cNew);
            goto Cleanup;
        }
        if (pState->pCerts != NULL)
        {
            CopyMemory(pNew, pState->pCerts, (SIZE_T)pState->cCerts * sizeof(NK_LOCAL_CERT));
            NkFree(pState->pCerts);
        }
        pState->pCerts = pNew;
        *pcMax = cNew;
    }
    *ppCert = &pState->pCerts[pState->cCerts++];

Cleanup:
    return hr;
}

static NK_CERT_KIND CertKind(_In_ const NK_LOCAL_STATE* pState, _In_ PCCERT_CONTEXT pCert, _In_z_ PCWSTR szSha1, _In_ const NK_SHA1_LIST* pList)
{
    BOOL fAcceptor = FALSE;
    NK_CERT_KIND kind = NkCertOtherCa;

    for (DWORD i = 0; i < pList->c && !fAcceptor; i++)
    {
        fAcceptor = _wcsicmp(pList->rgSha1[i], szSha1) == 0;
    }
    if (pState->szRootSha1[0] != L'\0' && _wcsicmp(szSha1, pState->szRootSha1) == 0)
    {
        kind = NkCertVaultRoot;
    }
    else if (fAcceptor)
    {
        kind = NkCertAcceptor;
    }
    else if (!NkHasCaRights(pCert))
    {
        kind = NkCertLeaf;
    }
    else if (IsNeversKeyRoot(pCert))
    {
        kind = NkCertOtherRoot;
    }
    return kind;
}

// Every certificate of Local Cert Issuer; in the line, the others than the root
// and the acceptors: a CA there is a logon CA for every local account.
_Must_inspect_result_
static HRESULT ProbeTrustStore(_In_opt_ HCERTSTORE hTrust, _In_ const NK_SHA1_LIST* pList, _Inout_ NK_TEXT* pLine, _Inout_ NK_LOCAL_STATE* pState)
{
    NK_TEXT extra = { NULL, 0, 0, S_OK };
    PCCERT_CONTEXT pCert = NULL;
    DWORD cMax = 0;
    HRESULT hr = S_OK;

    while (hTrust != NULL && (pCert = CertEnumCertificatesInStore(hTrust, pCert)) != NULL)
    {
        NK_LOCAL_CERT* pLocal = NULL;
        hr = NextLocalCert(pState, &cMax, &pLocal);
        if (FAILED(hr))
        {
            goto Cleanup;
        }
        hr = NkCertSha1Text(pCert, pLocal->szSha1);
        if (FAILED(hr))
        {
            goto Cleanup;
        }
        if (CertGetNameStringW(pCert, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, NULL, pLocal->szName, ARRAYSIZE(pLocal->szName)) <= 1)
        {
            pLocal->szName[0] = L'\0';
        }
        pLocal->NotAfter = pCert->pCertInfo->NotAfter;
        hr = InGpoStore(pLocal->szSha1, &pLocal->fGpo);
        if (FAILED(hr))
        {
            goto Cleanup;
        }
        pLocal->Kind = CertKind(pState, pCert, pLocal->szSha1, pList);
        if (pLocal->Kind == NkCertVaultRoot || pLocal->Kind == NkCertAcceptor)
        {
            continue;
        }
        if (extra.cch > 0)
        {
            NkTextAppend(&extra, L",");
        }
        NkTextAppendF(&extra, L"%s/%s", pLocal->szSha1, pLocal->Kind == NkCertLeaf ? L"leaf" : L"ca");
    }
    hr = extra.hr;
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"NkTextAppend(other certificates of Local Cert Issuer)");
        goto Cleanup;
    }
    Field(pLine, L"extra", extra.psz != NULL ? extra.psz : L"");

Cleanup:
    if (pCert != NULL)
    {
        (VOID)CertFreeCertificateContext(pCert);
    }
    NkFree(extra.psz);
    return hr;
}

// read-only, and only when it exists: reading never creates a store
static HCERTSTORE OpenMachineStore(_In_z_ PCWSTR szStore)
{
    HCERTSTORE hStore = CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, 0,
        CERT_SYSTEM_STORE_LOCAL_MACHINE | CERT_STORE_READONLY_FLAG | CERT_STORE_OPEN_EXISTING_FLAG, szStore);

    if (hStore == NULL)
    {
        NK_TRACE(NkTraceWarning, L"CertOpenStore(LocalMachine\\%s) failed: 0x%08X", szStore, (DWORD)NkHrLast());
    }
    return hStore;
}

_Must_inspect_result_
static HRESULT ProbeCertificates(_Inout_ NK_TEXT* pLine, _Inout_ NK_LOCAL_STATE* pState)
{
    NK_SHA1_LIST list = { NULL, 0, 0 };
    HCERTSTORE hTrust = OpenMachineStore(NK_STORE_TRUST);
    HCERTSTORE hMy = OpenMachineStore(L"My");
    HRESULT hr = ProbeAcceptor(hMy, hTrust, pState->szHost, pLine, &list);

    if (FAILED(hr))
    {
        goto Cleanup;
    }
    hr = ProbeTrustStore(hTrust, &list, pLine, pState);

Cleanup:
    NkFree(list.rgSha1);
    if (hTrust != NULL)
    {
        (VOID)CertCloseStore(hTrust, 0);
    }
    if (hMy != NULL)
    {
        (VOID)CertCloseStore(hMy, 0);
    }
    return hr;
}

static VOID ProbeSettings(_Inout_ NK_TEXT* pLine, _Inout_ NK_LOCAL_STATE* pState)
{
    DWORD dw = 1;

    FieldDword(pLine, L"idp", NK_KEY_IDP, L"Enabled");
    FieldDword(pLine, L"onlineid", NK_KEY_PKU2U, L"AllowOnlineID");
    FieldDword(pLine, L"restrictedadmin", NK_KEY_LSA, L"DisableRestrictedAdmin");

    // Remote Desktop: the policy wins over the local setting
    pState->fRdpPolicy = NkRegReadMachineDword(NK_KEY_TS_POLICY, L"fDenyTSConnections", &dw);
    if (!pState->fRdpPolicy && !NkRegReadMachineDword(NK_KEY_TS, L"fDenyTSConnections", &dw))
    {
        dw = 1;
    }
    FieldBool(pLine, L"rdp", dw == 0);
    dw = 0;
    pState->fNlaPolicy = NkRegReadMachineDword(NK_KEY_TS_POLICY, L"UserAuthentication", &dw);
    if (!pState->fNlaPolicy && !NkRegReadMachineDword(NK_KEY_RDP_TCP, L"UserAuthentication", &dw))
    {
        dw = 0;
    }
    FieldBool(pLine, L"nla", dw == 1);
    // PowerShell remoting, set up with Remote Desktop; over the network, UAC gives
    // a local account other than the built-in administrator a filtered token
    // unless LocalAccountTokenFilterPolicy = 1
    FieldBool(pLine, L"winrm", NkProbeWinRmOn());
    FieldBool(pLine, L"remoteadmin", RemoteAdminOn());
    FieldDword(pLine, L"tokenfilter", NK_KEY_SYSTEM_POLICY, L"LocalAccountTokenFilterPolicy");
}

// the local account named as the crisis certificates
static VOID ProbeAccount(_Inout_ NK_TEXT* pLine, _In_ const NK_LOCAL_STATE* pState, _In_z_ PCWSTR szBuiltin)
{
    BOOL fAdmin = FALSE;
    PCWSTR szState = AccountState(pState->szAccount, &fAdmin);

    Field(pLine, L"account", pState->szAccount);
    Field(pLine, L"accountstate", szState);
    if (_wcsicmp(szState, L"absent") != 0 && _wcsicmp(szState, L"unknown") != 0)
    {
        FieldBool(pLine, L"accountadmin", fAdmin);
    }
    Field(pLine, L"builtinadmin", szBuiltin);
}

VOID NkLocalFree(_Inout_ NK_LOCAL_STATE* pState)
{
    NkFree(pState->pCerts);
    pState->pCerts = NULL;
    pState->cCerts = 0;
}

_Must_inspect_result_
HRESULT NkLocalProbe(_In_opt_ const NK_ROOT* pRoot, _In_opt_z_ PCWSTR szAccount, _Out_ NK_LOCAL_STATE* pState)
{
    NK_TEXT line = { NULL, 0, 0, S_OK };
    WCHAR szBuiltin[NK_MAX_ACCOUNT + 1];
    DWORD cchHost = 0;
    PCWSTR szChecked = NULL;
    HRESULT hr = S_OK;

    ZeroMemory(pState, sizeof(*pState));
    if (pRoot != NULL && pRoot->pCert != NULL)
    {
        hr = NkCertSha1Text(pRoot->pCert, pState->szRootSha1);
        if (FAILED(hr))
        {
            goto Cleanup;
        }
    }
    cchHost = ARRAYSIZE(pState->szHost);
    if (!GetComputerNameW(pState->szHost, &cchHost))
    {
        hr = NK_TRACE_HR(NkHrLast(), L"GetComputerNameW");
        goto Cleanup;
    }
    BuiltinAdministrator(szBuiltin, ARRAYSIZE(szBuiltin));
    if (szAccount != NULL && szAccount[0] != L'\0')
    {
        szChecked = szAccount;
    }
    else if (szBuiltin[0] != L'\0')
    {
        szChecked = szBuiltin;
    }
    else
    {
        szChecked = NK_DEFAULT_ACCOUNT;
    }
    hr = StringCchCopyW(pState->szAccount, ARRAYSIZE(pState->szAccount), szChecked);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"StringCchCopyW(account %s)", szChecked);
        goto Cleanup;
    }

    hr = ProbeHeader(&line, pState);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    hr = ProbeCertificates(&line, pState);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    ProbeSettings(&line, pState);
    ProbeAccount(&line, pState, szBuiltin);

    hr = line.hr;
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"NkTextAppend(report line)");
        goto Cleanup;
    }
    if (line.psz == NULL)
    {
        hr = NK_TRACE_HR(E_UNEXPECTED, L"empty report line");
        goto Cleanup;
    }
    hr = StringCchCopyW(pState->szLine, ARRAYSIZE(pState->szLine), line.psz);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"StringCchCopyW(report line, %Iu characters)", line.cch);
        goto Cleanup;
    }
    NK_TRACE(NkTraceVerbose, L"NKAUDIT:%s", pState->szLine);

Cleanup:
    NkFree(line.psz);
    if (FAILED(hr))
    {
        NkLocalFree(pState);
    }
    return hr;
}
