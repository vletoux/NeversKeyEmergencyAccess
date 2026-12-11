// PowerShell remoting turned on natively, as Enable-PSRemoting
// -SkipNetworkProfileCheck does: part of the "rdp" fix of Check this PC, so that
// the workstation can open a PowerShell session on the crisis card. NeversKey
// runs no PowerShell itself: a failure inside an inline script cannot be
// traced to its step.
//
// LocalAccountTokenFilterPolicy is left alone. Enable-PSRemoting may set it on
// a workgroup machine, but it weakens the UAC remote restrictions of every
// local administrator: it is the separate "tokenfilter" fix, which the window
// asks for with its reason.

#include "nk.h"
#include "check_internal.h"
#include <netfw.h>
#include <shlwapi.h>
#include <strsafe.h>

#pragma comment(lib, "shlwapi.lib")

#define NK_WINRM_SERVICE        L"WinRM"
#define NK_WINRM_START_MS       (60 * 1000)
#define NK_WINRM_LISTENER_URI   L"winrm/config/Listener?Address=*+Transport=HTTP"
#define NK_WINRM_LISTENER_XML   L"<p:Listener xmlns:p=\"http://schemas.microsoft.com/wbem/wsman/1/config/listener\"/>"
#define NK_WSMAN_PLUGIN_KEY     L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\WSMAN\\Plugin\\microsoft.powershell"

// WSMan.Automation: wsmandisp.h does not compile as C (IWSManSession has a
// method named Invoke, as IDispatch has), so the start of the two vtables used
// here is declared again, in the order of the SDK header.
typedef struct _NK_WSMAN NK_WSMAN;
typedef struct _NK_WSMAN_VTBL {
    HRESULT (STDMETHODCALLTYPE* QueryInterface)(_In_ NK_WSMAN* This, _In_ REFIID riid, _Outptr_ void** ppv);
    ULONG (STDMETHODCALLTYPE* AddRef)(_In_ NK_WSMAN* This);
    ULONG (STDMETHODCALLTYPE* Release)(_In_ NK_WSMAN* This);
    PVOID pfnGetTypeInfoCount;
    PVOID pfnGetTypeInfo;
    PVOID pfnGetIDsOfNames;
    PVOID pfnInvoke;
    HRESULT (STDMETHODCALLTYPE* CreateSession)(_In_ NK_WSMAN* This, _In_opt_ BSTR bstrConnection, _In_ long lFlags,
        _In_opt_ IDispatch* pOptions, _Outptr_ IDispatch** ppSession);
} NK_WSMAN_VTBL;
struct _NK_WSMAN {
    const NK_WSMAN_VTBL* lpVtbl;
};

typedef struct _NK_WSMAN_SESSION NK_WSMAN_SESSION;
typedef struct _NK_WSMAN_SESSION_VTBL {
    HRESULT (STDMETHODCALLTYPE* QueryInterface)(_In_ NK_WSMAN_SESSION* This, _In_ REFIID riid, _Outptr_ void** ppv);
    ULONG (STDMETHODCALLTYPE* AddRef)(_In_ NK_WSMAN_SESSION* This);
    ULONG (STDMETHODCALLTYPE* Release)(_In_ NK_WSMAN_SESSION* This);
    PVOID pfnGetTypeInfoCount;
    PVOID pfnGetTypeInfo;
    PVOID pfnGetIDsOfNames;
    PVOID pfnInvoke;
    HRESULT (STDMETHODCALLTYPE* Get)(_In_ NK_WSMAN_SESSION* This, _In_ VARIANT varUri, _In_ long lFlags, _Outptr_ BSTR* pbstrResource);
    PVOID pfnPut;
    HRESULT (STDMETHODCALLTYPE* Create)(_In_ NK_WSMAN_SESSION* This, _In_ VARIANT varUri, _In_ BSTR bstrResource, _In_ long lFlags,
        _Outptr_ BSTR* pbstrNewUri);
} NK_WSMAN_SESSION_VTBL;
struct _NK_WSMAN_SESSION {
    const NK_WSMAN_SESSION_VTBL* lpVtbl;
};

static const CLSID s_clsidWsMan = { 0xBCED617B, 0xEC03, 0x420B, { 0x85, 0x08, 0x97, 0x7D, 0xC7, 0xA6, 0x86, 0xBD } };
static const IID s_iidWsMan = { 0x190D8637, 0x5CD3, 0x496D, { 0xAD, 0x24, 0x69, 0x63, 0x6B, 0xB5, 0xA3, 0xB5 } };
static const IID s_iidWsManSession = { 0xFC84FC58, 0x1286, 0x40C4, { 0x9D, 0xA0, 0xC8, 0xEF, 0x6E, 0xC2, 0x41, 0xE0 } };
static const IID s_iidFwRule = { 0xAF230D27, 0xBABA, 0x4E42, { 0xAC, 0xED, 0xF5, 0x24, 0xF2, 0x2C, 0xFC, 0xE2 } };

// --- the session configuration ------------------------------------------------------------

// The session configuration microsoft.powershell registered and open to the
// network. PowerShell registers it when it is installed; Disable-PSRemoting
// denies the network in its security descriptor. Neither is repaired here:
// Register-PSSessionConfiguration is not emulated.
_Must_inspect_result_
static HRESULT CheckSessionConfiguration(VOID)
{
    PWSTR pszConfig = NULL;
    DWORD cbConfig = 0;
    HRESULT hr = S_OK;
    LSTATUS status = RegGetValueW(HKEY_LOCAL_MACHINE, NK_WSMAN_PLUGIN_KEY, L"ConfigXML", RRF_RT_REG_SZ, NULL, NULL, &cbConfig);

    if (status == ERROR_FILE_NOT_FOUND)
    {
        hr = NK_TRACE_WIN32(ERROR_NOT_FOUND,
            L"session configuration microsoft.powershell (HKLM\\%s): not registered, run Enable-PSRemoting on this machine", NK_WSMAN_PLUGIN_KEY);
        goto Cleanup;
    }
    if (status != ERROR_SUCCESS)
    {
        hr = NK_TRACE_WIN32(status, L"RegGetValueW(HKLM\\%s, ConfigXML, size)", NK_WSMAN_PLUGIN_KEY);
        goto Cleanup;
    }
    pszConfig = (PWSTR)NkAlloc((SIZE_T)cbConfig + sizeof(WCHAR));
    if (pszConfig == NULL)
    {
        hr = NK_TRACE_HR(E_OUTOFMEMORY, L"NkAlloc(%lu bytes)", cbConfig);
        goto Cleanup;
    }
    status = RegGetValueW(HKEY_LOCAL_MACHINE, NK_WSMAN_PLUGIN_KEY, L"ConfigXML", RRF_RT_REG_SZ, NULL, pszConfig, &cbConfig);
    if (status != ERROR_SUCCESS)
    {
        hr = NK_TRACE_WIN32(status, L"RegGetValueW(HKLM\\%s, ConfigXML)", NK_WSMAN_PLUGIN_KEY);
        goto Cleanup;
    }
    pszConfig[cbConfig / sizeof(WCHAR)] = L'\0';
    if (StrStrIW(pszConfig, L"Enabled=\"false\"") != NULL)
    {
        hr = NK_TRACE_WIN32(ERROR_SERVICE_DISABLED,
            L"session configuration microsoft.powershell: disabled, run Enable-PSRemoting on this machine");
        goto Cleanup;
    }
    if (StrStrIW(pszConfig, L"(D;;GA;;;NU)") != NULL || StrStrIW(pszConfig, L"(D;;GA;;;WD)") != NULL)
    {
        hr = NK_TRACE_HR(E_ACCESSDENIED, L"session configuration microsoft.powershell: network access denied (Disable-PSRemoting), run "
            L"Enable-PSRemoting on this machine");
        goto Cleanup;
    }

Cleanup:
    NkFree(pszConfig);
    return hr;
}

// --- the service ------------------------------------------------------------------------------

_Must_inspect_result_
static HRESULT WaitRunning(_In_ SC_HANDLE hService)
{
    SERVICE_STATUS status = { 0 };
    ULONGLONG ullDeadline = GetTickCount64() + NK_WINRM_START_MS;
    HRESULT hr = S_OK;

    for (;;)
    {
        if (!QueryServiceStatus(hService, &status))
        {
            hr = NK_TRACE_HR(NkHrLast(), L"QueryServiceStatus(%s)", NK_WINRM_SERVICE);
            goto Cleanup;
        }
        if (status.dwCurrentState == SERVICE_RUNNING)
        {
            goto Cleanup;
        }
        if (status.dwCurrentState == SERVICE_STOPPED)
        {
            hr = NK_TRACE_WIN32(status.dwWin32ExitCode != 0 ? status.dwWin32ExitCode : ERROR_SERVICE_NOT_ACTIVE,
                L"service %s stopped while starting", NK_WINRM_SERVICE);
            goto Cleanup;
        }
        if (GetTickCount64() > ullDeadline)
        {
            hr = NK_TRACE_WIN32(ERROR_SERVICE_REQUEST_TIMEOUT, L"service %s not running after %u s (state %lu)",
                NK_WINRM_SERVICE, NK_WINRM_START_MS / 1000, status.dwCurrentState);
            goto Cleanup;
        }
        Sleep(250);
    }

Cleanup:
    return hr;
}

// automatic (delayed start), as Enable-PSRemoting sets it, and started
_Must_inspect_result_
static HRESULT StartWinRm(VOID)
{
    SC_HANDLE hScm = NULL;
    SC_HANDLE hService = NULL;
    SERVICE_DELAYED_AUTO_START_INFO delayed = { TRUE };
    HRESULT hr = S_OK;

    hScm = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT);
    if (hScm == NULL)
    {
        hr = NK_TRACE_HR(NkHrLast(), L"OpenSCManagerW");
        goto Cleanup;
    }
    hService = OpenServiceW(hScm, NK_WINRM_SERVICE, SERVICE_CHANGE_CONFIG | SERVICE_START | SERVICE_QUERY_STATUS);
    if (hService == NULL)
    {
        hr = NK_TRACE_HR(NkHrLast(), L"OpenServiceW(%s)", NK_WINRM_SERVICE);
        goto Cleanup;
    }
    if (!ChangeServiceConfigW(hService, SERVICE_NO_CHANGE, SERVICE_AUTO_START, SERVICE_NO_CHANGE, NULL, NULL, NULL, NULL, NULL, NULL, NULL))
    {
        hr = NK_TRACE_HR(NkHrLast(), L"ChangeServiceConfigW(%s, SERVICE_AUTO_START)", NK_WINRM_SERVICE);
        goto Cleanup;
    }
    if (!ChangeServiceConfig2W(hService, SERVICE_CONFIG_DELAYED_AUTO_START_INFO, &delayed))
    {
        hr = NK_TRACE_HR(NkHrLast(), L"ChangeServiceConfig2W(%s, delayed start)", NK_WINRM_SERVICE);
        goto Cleanup;
    }
    if (!StartServiceW(hService, 0, NULL) && GetLastError() != ERROR_SERVICE_ALREADY_RUNNING)
    {
        hr = NK_TRACE_HR(NkHrLast(), L"StartServiceW(%s)", NK_WINRM_SERVICE);
        goto Cleanup;
    }
    hr = WaitRunning(hService);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    NK_TRACE(NkTraceInfo, L"service %s automatic and running", NK_WINRM_SERVICE);

Cleanup:
    if (hService != NULL)
    {
        (VOID)CloseServiceHandle(hService);
    }
    if (hScm != NULL)
    {
        (VOID)CloseServiceHandle(hScm);
    }
    return hr;
}

// --- the listener --------------------------------------------------------------------------

// HTTP on every address, created only when absent (winrm/config/Listener of the local WinRM)
_Must_inspect_result_
static HRESULT CreateListener(VOID)
{
    NK_WSMAN* pWsMan = NULL;
    IDispatch* pDispatch = NULL;
    NK_WSMAN_SESSION* pSession = NULL;
    BSTR bstrConnection = NULL;
    BSTR bstrResource = NULL;
    BSTR bstrXml = NULL;
    BSTR bstrResult = NULL;
    VARIANT varUri;
    HRESULT hr = S_OK;

    VariantInit(&varUri);
    hr = CoCreateInstance(&s_clsidWsMan, NULL, CLSCTX_INPROC_SERVER, &s_iidWsMan, (void**)&pWsMan);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"CoCreateInstance(WSMan.Automation)");
        goto Cleanup;
    }
    bstrConnection = SysAllocString(L"");
    varUri.vt = VT_BSTR;
    varUri.bstrVal = SysAllocString(NK_WINRM_LISTENER_URI);
    bstrXml = SysAllocString(NK_WINRM_LISTENER_XML);
    if (bstrConnection == NULL || varUri.bstrVal == NULL || bstrXml == NULL)
    {
        hr = NK_TRACE_HR(E_OUTOFMEMORY, L"SysAllocString(listener)");
        goto Cleanup;
    }
    hr = pWsMan->lpVtbl->CreateSession(pWsMan, bstrConnection, 0, NULL, &pDispatch);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"IWSMan::CreateSession(local)");
        goto Cleanup;
    }
    hr = pDispatch->lpVtbl->QueryInterface(pDispatch, &s_iidWsManSession, (void**)&pSession);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"QueryInterface(IWSManSession)");
        goto Cleanup;
    }
    hr = pSession->lpVtbl->Get(pSession, varUri, 0, &bstrResource);
    if (SUCCEEDED(hr))
    {
        NK_TRACE(NkTraceInfo, L"WinRM listener %s already there", NK_WINRM_LISTENER_URI);
        goto Cleanup;
    }
    NK_TRACE(NkTraceVerbose, L"IWSManSession::Get(%s): 0x%08X, created", NK_WINRM_LISTENER_URI, (DWORD)hr);
    hr = pSession->lpVtbl->Create(pSession, varUri, bstrXml, 0, &bstrResult);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"IWSManSession::Create(%s)", NK_WINRM_LISTENER_URI);
        goto Cleanup;
    }
    NK_TRACE(NkTraceInfo, L"WinRM listener %s created", NK_WINRM_LISTENER_URI);

Cleanup:
    SysFreeString(bstrResult);
    SysFreeString(bstrResource);
    SysFreeString(bstrXml);
    SysFreeString(bstrConnection);
    (VOID)VariantClear(&varUri);
    if (pSession != NULL)
    {
        (VOID)pSession->lpVtbl->Release(pSession);
    }
    if (pDispatch != NULL)
    {
        (VOID)pDispatch->lpVtbl->Release(pDispatch);
    }
    if (pWsMan != NULL)
    {
        (VOID)pWsMan->lpVtbl->Release(pWsMan);
    }
    return hr;
}

// --- the firewall --------------------------------------------------------------------------

// A rule of the Windows Remote Management group that applies to public
// networks answers the local subnet only, as -SkipNetworkProfileCheck asks.
_Must_inspect_result_
static HRESULT LimitPublicRule(_In_ INetFwRule* pRule)
{
    BSTR bstrGroup = NULL;
    BSTR bstrAddresses = NULL;
    BSTR bstrSubnet = NULL;
    long lProfiles = 0;
    HRESULT hr = pRule->lpVtbl->get_Grouping(pRule, &bstrGroup);

    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"INetFwRule::get_Grouping");
        goto Cleanup;
    }
    if (bstrGroup == NULL || _wcsicmp(bstrGroup, NK_FW_GROUP_WINRM) != 0)
    {
        goto Cleanup;
    }
    hr = pRule->lpVtbl->get_Profiles(pRule, &lProfiles);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"INetFwRule::get_Profiles");
        goto Cleanup;
    }
    if ((lProfiles & NET_FW_PROFILE2_PUBLIC) == 0)
    {
        goto Cleanup;
    }
    hr = pRule->lpVtbl->get_RemoteAddresses(pRule, &bstrAddresses);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"INetFwRule::get_RemoteAddresses");
        goto Cleanup;
    }
    if (bstrAddresses != NULL && wcscmp(bstrAddresses, L"*") != 0)
    {
        goto Cleanup;
    }
    bstrSubnet = SysAllocString(L"LocalSubnet");
    if (bstrSubnet == NULL)
    {
        hr = NK_TRACE_HR(E_OUTOFMEMORY, L"SysAllocString(LocalSubnet)");
        goto Cleanup;
    }
    hr = pRule->lpVtbl->put_RemoteAddresses(pRule, bstrSubnet);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"INetFwRule::put_RemoteAddresses(LocalSubnet)");
        goto Cleanup;
    }

Cleanup:
    SysFreeString(bstrSubnet);
    SysFreeString(bstrAddresses);
    SysFreeString(bstrGroup);
    return hr;
}

_Must_inspect_result_
static HRESULT LimitPublicRules(_In_ INetFwPolicy2* pPolicy)
{
    INetFwRules* pRules = NULL;
    IUnknown* pUnknown = NULL;
    IEnumVARIANT* pEnum = NULL;
    VARIANT var;
    ULONG cFetched = 0;
    HRESULT hr = pPolicy->lpVtbl->get_Rules(pPolicy, &pRules);

    VariantInit(&var);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"INetFwPolicy2::get_Rules");
        goto Cleanup;
    }
    hr = pRules->lpVtbl->get__NewEnum(pRules, &pUnknown);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"INetFwRules::get__NewEnum");
        goto Cleanup;
    }
    hr = pUnknown->lpVtbl->QueryInterface(pUnknown, &IID_IEnumVARIANT, (void**)&pEnum);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"QueryInterface(IEnumVARIANT)");
        goto Cleanup;
    }
    while ((hr = pEnum->lpVtbl->Next(pEnum, 1, &var, &cFetched)) == S_OK && cFetched == 1)
    {
        INetFwRule* pRule = NULL;
        if (var.vt == VT_DISPATCH && var.pdispVal != NULL &&
            SUCCEEDED(var.pdispVal->lpVtbl->QueryInterface(var.pdispVal, &s_iidFwRule, (void**)&pRule)))
        {
            hr = LimitPublicRule(pRule);
            (VOID)pRule->lpVtbl->Release(pRule);
        }
        (VOID)VariantClear(&var);
        if (FAILED(hr))
        {
            goto Cleanup;
        }
    }
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"IEnumVARIANT::Next(firewall rules)");
        goto Cleanup;
    }
    hr = S_OK;

Cleanup:
    (VOID)VariantClear(&var);
    if (pEnum != NULL)
    {
        (VOID)pEnum->lpVtbl->Release(pEnum);
    }
    if (pUnknown != NULL)
    {
        (VOID)pUnknown->lpVtbl->Release(pUnknown);
    }
    if (pRules != NULL)
    {
        (VOID)pRules->lpVtbl->Release(pRules);
    }
    return hr;
}

// the Windows Remote Management rules on for every profile, the public one limited to the local subnet
_Must_inspect_result_
static HRESULT OpenFirewall(VOID)
{
    INetFwPolicy2* pPolicy = NULL;
    BSTR bstrGroup = NULL;
    HRESULT hr = CoCreateInstance(&s_clsidNkFwPolicy2, NULL, CLSCTX_INPROC_SERVER, &s_iidNkFwPolicy2, (void**)&pPolicy);

    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"CoCreateInstance(HNetCfg.FwPolicy2)");
        goto Cleanup;
    }
    bstrGroup = SysAllocString(NK_FW_GROUP_WINRM);
    if (bstrGroup == NULL)
    {
        hr = NK_TRACE_HR(E_OUTOFMEMORY, L"SysAllocString(%s)", NK_FW_GROUP_WINRM);
        goto Cleanup;
    }
    hr = pPolicy->lpVtbl->EnableRuleGroup(pPolicy, NET_FW_PROFILE2_ALL, bstrGroup, VARIANT_TRUE);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"INetFwPolicy2::EnableRuleGroup(%s)", NK_FW_GROUP_WINRM);
        goto Cleanup;
    }
    hr = LimitPublicRules(pPolicy);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    NK_TRACE(NkTraceInfo, L"firewall rules of Windows Remote Management enabled");

Cleanup:
    SysFreeString(bstrGroup);
    if (pPolicy != NULL)
    {
        (VOID)pPolicy->lpVtbl->Release(pPolicy);
    }
    return hr;
}

// --- remoting ------------------------------------------------------------------------------

_Must_inspect_result_
HRESULT NkFixEnableRemoting(VOID)
{
    HRESULT hr = S_OK;
    HRESULT hrInit = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);

    if (FAILED(hrInit) && hrInit != RPC_E_CHANGED_MODE)
    {
        hr = NK_TRACE_HR(hrInit, L"CoInitializeEx");
        goto Cleanup;
    }
    // checked first: nothing changes on a machine where remoting cannot work
    hr = CheckSessionConfiguration();
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    hr = StartWinRm();
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    hr = CreateListener();
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    hr = OpenFirewall();
    if (FAILED(hr))
    {
        goto Cleanup;
    }

Cleanup:
    if (SUCCEEDED(hrInit))
    {
        CoUninitialize();
    }
    return hr;
}
