// Connect (architecture section 12): prepares the administrator workstation
// for a target and launches mstsc /restrictedadmin, with the crisis card in
// the EIDVirtual reader and a PIV minidriver registered for it: LSASS opens the
// card itself through the smart card key storage provider, so the in-process
// hook used to issue the card does not help here. Elevation is needed only for
// the machine changes (root, local IdP, acceptor); once they are in place the
// user steps run without it. The card itself is found by connect_card.c.
//
// Every change is recorded first, machine changes in
// %ProgramData%\NeversKey\connect.state, user changes in
// %LOCALAPPDATA%\NeversKey\connect.state, so that "connect --cleanup" puts
// the workstation back as it was. One exception: the service name of the
// WinRM client (spn_prefix = WSMAN) stays.

#include "nk.h"
#include "connect_internal.h"
#include <winsock2.h>
#include <ws2tcpip.h>
#include <wincred.h>
#define SECURITY_WIN32
#include <sspi.h>
#include <shlobj.h>
#include <shellapi.h>
#include <strsafe.h>

#pragma comment(lib, "secur32.lib")
#pragma comment(lib, "ws2_32.lib")

#define NK_LOCAL_IDP_KEY L"SOFTWARE\\Microsoft\\IdentityStore\\LoadParameters\\{6D0F37E4-4FAC-4E44-9C07-6B8343FE4953}"
#define NK_PKU2U_KEY L"SYSTEM\\CurrentControlSet\\Control\\Lsa\\pku2u"
#define NK_TRUST_STORE L"Local Cert Issuer"
#define NK_TRUST_DEFAULT_KEY L"SOFTWARE\\Microsoft\\SystemCertificates\\Local Cert Issuer"
#define NK_WSMAN_CLIENT_KEY L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\WSMAN\\Client"
#define NK_WINRM_POLICY_KEY L"SOFTWARE\\Policies\\Microsoft\\Windows\\WinRM\\Client"
#define NK_SPN_PREFIX_VALUE L"spn_prefix"
#define NK_SPN_PREFIX_WSMAN L"WSMAN"
#define NK_TRUSTED_HOSTS_MAX 2048
#define NK_STATE_LINE_MAX (NK_TRUSTED_HOSTS_MAX + 64)
#define NK_MAX_TOKEN 65536
#define NK_MAX_STAND_INS 3
#define NK_ELEVATION_HINT L"this needs elevation (Fix in the window, or connect --machine-only as an administrator)"

// --- steps ----------------------------------------------------------------------------

VOID NkConnectStepEx(_In_ NK_CONNECT_RUN* pRun, _In_ NK_STEP_STATUS status, _In_ HRESULT hr, _In_z_ PCSTR szFunction, _In_ int iLine,
    _In_z_ _Printf_format_string_ PCWSTR szFormat, ...)
{
    WCHAR sz[768];
    WCHAR szCode[16];
    NK_TRACE_LEVEL level = NkTraceInfo;
    va_list args;

    va_start(args, szFormat);
    // text shown to the user: cut rather than lost
    (VOID)StringCchVPrintfW(sz, ARRAYSIZE(sz), szFormat, args);
    va_end(args);
    if (status == NkStepWarning)
    {
        level = NkTraceWarning;
    }
    else if (status == NkStepFailed)
    {
        level = NkTraceError;
        if (FAILED(hr))
        {
            // the code goes before the final period of the sentence
            size_t cch = wcslen(sz);
            BOOL fPeriod = cch > 0 && sz[cch - 1] == L'.';
            if (fPeriod)
            {
                sz[cch - 1] = L'\0';
            }
            (VOID)StringCchPrintfW(szCode, ARRAYSIZE(szCode), L" (0x%08X)", (DWORD)hr);
            (VOID)StringCchCatW(sz, ARRAYSIZE(sz), szCode);
            if (fPeriod)
            {
                (VOID)StringCchCatW(sz, ARRAYSIZE(sz), L".");
            }
        }
    }
    NkTraceEx(level, szFunction, iLine, L"step: %s", sz);
    if (pRun->pfnStep != NULL)
    {
        pRun->pfnStep(pRun->pvContext, status, sz);
    }
}

// --- state -----------------------------------------------------------------------

_Must_inspect_result_
static HRESULT StatePath(_In_ BOOL fUser, _Out_writes_z_(MAX_PATH) PWSTR szPath, _In_ BOOL fCreate)
{
    PWSTR pszFolder = NULL;
    HRESULT hr = S_OK;

    szPath[0] = L'\0';
    hr = SHGetKnownFolderPath(fUser ? &FOLDERID_LocalAppData : &FOLDERID_ProgramData, 0, NULL, &pszFolder);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"SHGetKnownFolderPath(%s)", fUser ? L"LocalAppData" : L"ProgramData");
        goto Cleanup;
    }
    hr = StringCchPrintfW(szPath, MAX_PATH, L"%s\\NeversKey", pszFolder);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"StringCchPrintfW(%s\\NeversKey)", pszFolder);
        goto Cleanup;
    }
    if (fCreate && !CreateDirectoryW(szPath, NULL) && GetLastError() != ERROR_ALREADY_EXISTS)
    {
        hr = NK_TRACE_HR(NkHrLast(), L"CreateDirectoryW(%s)", szPath);
        goto Cleanup;
    }
    hr = StringCchCatW(szPath, MAX_PATH, L"\\connect.state");
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"StringCchCatW(%s, connect.state)", szPath);
        goto Cleanup;
    }

Cleanup:
    CoTaskMemFree(pszFolder);
    if (FAILED(hr))
    {
        szPath[0] = L'\0';
    }
    return hr;
}

static BOOL IsUserKey(_In_z_ PCWSTR szKey)
{
    return wcscmp(szKey, L"usercert") == 0 || wcscmp(szKey, L"credman") == 0;
}

// Appends "key=value" to the state, before the change it describes.
_Must_inspect_result_
static HRESULT Record(_In_z_ PCWSTR szKey, _In_z_ PCWSTR szValue)
{
    WCHAR szPath[MAX_PATH];
    WCHAR szLine[NK_STATE_LINE_MAX];
    PSTR psz = NULL;
    DWORD cb = 0;
    DWORD cbWritten = 0;
    HANDLE hFile = INVALID_HANDLE_VALUE;
    HRESULT hr = StatePath(IsUserKey(szKey), szPath, TRUE);

    if (FAILED(hr))
    {
        goto Cleanup;
    }
    hr = StringCchPrintfW(szLine, ARRAYSIZE(szLine), L"%s=%s\r\n", szKey, szValue);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"StringCchPrintfW(state line %s)", szKey);
        goto Cleanup;
    }
    hr = NkUtf8FromWide(szLine, &psz, &cb, FALSE);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"NkUtf8FromWide(state line %s)", szKey);
        psz = NULL;
        goto Cleanup;
    }
    hFile = CreateFileW(szPath, FILE_APPEND_DATA, FILE_SHARE_READ, NULL, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hFile == INVALID_HANDLE_VALUE)
    {
        hr = NK_TRACE_HR(NkHrLast(), L"CreateFileW(%s)", szPath);
        goto Cleanup;
    }
    if (!WriteFile(hFile, psz, cb, &cbWritten, NULL) || cbWritten != cb)
    {
        hr = NK_TRACE_HR(NkHrLast(), L"WriteFile(%s, %lu of %lu bytes)", szPath, cbWritten, cb);
        goto Cleanup;
    }
    if (!FlushFileBuffers(hFile))
    {
        hr = NK_TRACE_HR(NkHrLast(), L"FlushFileBuffers(%s)", szPath);
        goto Cleanup;
    }
    NK_TRACE(NkTraceVerbose, L"recorded %s=%s", szKey, szValue);

Cleanup:
    if (hFile != INVALID_HANDLE_VALUE)
    {
        (VOID)CloseHandle(hFile);
    }
    NkFree(psz);
    return hr;
}

// One state file, NULL when there is none.
_Must_inspect_result_
static HRESULT ReadStateFile(_In_ BOOL fUser, _Outptr_result_maybenull_z_ PWSTR* ppszState)
{
    WCHAR szPath[MAX_PATH];
    PWSTR pszState = NULL;
    HRESULT hr = StatePath(fUser, szPath, FALSE);

    *ppszState = NULL;
    if (FAILED(hr) || !NkFileExists(szPath))
    {
        goto Cleanup;
    }
    hr = NkReadTextFile(szPath, &pszState);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"NkReadTextFile(%s)", szPath);
        pszState = NULL;
        goto Cleanup;
    }
    *ppszState = pszState;

Cleanup:
    return hr;
}

// Both state files, one after the other; NULL when there is none.
_Must_inspect_result_
static HRESULT ReadState(_Outptr_result_maybenull_z_ PWSTR* ppszState)
{
    PWSTR pszMachine = NULL;
    PWSTR pszUser = NULL;
    PWSTR pszBoth = NULL;
    size_t cch = 0;
    HRESULT hr = ReadStateFile(FALSE, &pszMachine);

    *ppszState = NULL;
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    hr = ReadStateFile(TRUE, &pszUser);
    if (FAILED(hr) || (pszMachine == NULL && pszUser == NULL))
    {
        goto Cleanup;
    }
    cch = 3;
    if (pszMachine != NULL)
    {
        cch += wcslen(pszMachine);
    }
    if (pszUser != NULL)
    {
        cch += wcslen(pszUser);
    }
    pszBoth = (PWSTR)NkAlloc(cch * sizeof(WCHAR));
    if (pszBoth == NULL)
    {
        hr = NK_TRACE_HR(E_OUTOFMEMORY, L"NkAlloc(%Iu characters)", cch);
        goto Cleanup;
    }
    hr = StringCchPrintfW(pszBoth, cch, L"%s\r\n%s", pszMachine != NULL ? pszMachine : L"", pszUser != NULL ? pszUser : L"");
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"StringCchPrintfW(state, %Iu characters)", cch);
        goto Cleanup;
    }
    *ppszState = pszBoth;
    pszBoth = NULL;

Cleanup:
    NkFree(pszBoth);
    NkFree(pszMachine);
    NkFree(pszUser);
    return hr;
}

// a line "key=value" of the state, or "key=..." when szValue is NULL
static BOOL StateHas(_In_opt_z_ PCWSTR pszState, _In_z_ PCWSTR szKey, _In_opt_z_ PCWSTR szValue)
{
    WCHAR szLine[NK_STATE_LINE_MAX];
    BOOL fHas = FALSE;
    HRESULT hr = S_OK;

    if (pszState == NULL)
    {
        goto Cleanup;
    }
    if (szValue != NULL)
    {
        hr = StringCchPrintfW(szLine, ARRAYSIZE(szLine), L"%s=%s\r", szKey, szValue);
    }
    else
    {
        hr = StringCchPrintfW(szLine, ARRAYSIZE(szLine), L"%s=", szKey);
    }
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"StringCchPrintfW(state line %s)", szKey);
        goto Cleanup;
    }
    for (PCWSTR p = wcsstr(pszState, szLine); p != NULL && !fHas; p = wcsstr(p + 1, szLine))
    {
        fHas = (p == pszState || p[-1] == L'\n');
    }

Cleanup:
    return fHas;
}

BOOL NkIsElevated(VOID)
{
    HANDLE hToken = NULL;
    TOKEN_ELEVATION elevation = { 0 };
    DWORD cb = 0;
    BOOL fElevated = FALSE;

    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &hToken))
    {
        NK_TRACE_HR(NkHrLast(), L"OpenProcessToken(TOKEN_QUERY)");
        hToken = NULL;
        goto Cleanup;
    }
    if (!GetTokenInformation(hToken, TokenElevation, &elevation, sizeof(elevation), &cb))
    {
        NK_TRACE_HR(NkHrLast(), L"GetTokenInformation(TokenElevation)");
        goto Cleanup;
    }
    fElevated = elevation.TokenIsElevated != 0;

Cleanup:
    if (hToken != NULL)
    {
        (VOID)CloseHandle(hToken);
    }
    return fElevated;
}

// --- trust ------------------------------------------------------------------------

VOID NkFormatThumbprint(_In_z_ PCWSTR szHex, _Out_writes_z_(cch) PWSTR sz, _In_ DWORD cch)
{
    DWORD j = 0;

    if (cch == 0)
    {
        return;
    }
    for (DWORD i = 0; szHex[i] != L'\0' && j + 2 < cch; i++)
    {
        if (i > 0 && i % 4 == 0)
        {
            sz[j++] = L' ';
        }
        sz[j++] = (WCHAR)towupper(szHex[i]);
    }
    sz[j] = L'\0';
}

// a thumbprint given, as typed or copied: spaces, colons, dashes and the
// left-to-right mark that Windows copies with it ignored
static BOOL SameThumbprint(_In_z_ PCWSTR szGiven, _In_z_ PCWSTR szHex)
{
    size_t j = 0;
    BOOL fSame = TRUE;

    for (PCWSTR p = szGiven; *p != L'\0' && fSame; p++)
    {
        if (*p == L' ' || *p == L':' || *p == L'-' || *p == 0x200E)
        {
            continue;
        }
        fSame = szHex[j] != L'\0' && towupper(*p) == towupper(szHex[j]);
        j++;
    }
    return fSame && j > 0 && szHex[j] == L'\0';
}

VOID NkTrustAskInit(_Out_ NK_TRUST_ASK* pAsk, _In_ NK_TRUST_KIND kind, _In_opt_z_ PCWSTR szHost, _In_ PCCERT_CONTEXT pCert)
{
    ZeroMemory(pAsk, sizeof(*pAsk));
    pAsk->Kind = kind;
    pAsk->szHost = szHost;
    pAsk->pCert = pCert;
    // on failure (traced) the thumbprint stays empty: it then matches no thumbprint
    // given, and the person is shown none to compare
    if (FAILED(NkCertSha1Text(pCert, pAsk->szSha1)))
    {
        pAsk->szSha1[0] = L'\0';
    }
    if (FAILED(NkCertSha256Text(pCert, pAsk->szSha256)))
    {
        pAsk->szSha256[0] = L'\0';
    }
}

// Whether pCert may become trusted: S_OK, else NK_E_NOT_TRUSTED (the step says why).
_Must_inspect_result_
static HRESULT ValidateTrust(_In_ NK_CONNECT_RUN* pRun, _In_ NK_TRUST_KIND kind, _In_opt_z_ PCWSTR szHost, _In_ PCCERT_CONTEXT pCert,
    _In_opt_z_ PCWSTR szPrevious)
{
    const NK_TRUST* pTrust = pRun->pTrust;
    NK_TRUST_ASK ask;
    WCHAR szName[NK_MAX_NAME + 1];
    WCHAR szWhat[NK_MAX_NAME + NK_MAX_HOST + 48];
    PCWSTR szGiven = NULL;
    HRESULT hr = S_OK;

    NkTrustAskInit(&ask, kind, szHost, pCert);
    if (ask.szSha1[0] == L'\0' || ask.szSha256[0] == L'\0')
    {
        hr = NK_E_NOT_TRUSTED;
        NK_STEP_FAILED(pRun, hr, L"The thumbprint of the certificate could not be computed: nothing was pinned.");
        goto Cleanup;
    }
    if (szPrevious != NULL && _wcsicmp(szPrevious, ask.szSha1) != 0)
    {
        hr = StringCchCopyW(ask.szPrevious, ARRAYSIZE(ask.szPrevious), szPrevious);
        if (FAILED(hr))
        {
            NK_TRACE_HR(hr, L"StringCchCopyW(previous thumbprint %.64s)", szPrevious);
            goto Cleanup;
        }
    }
    if (CertGetNameStringW(pCert, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, NULL, szName, ARRAYSIZE(szName)) <= 1)
    {
        szName[0] = L'\0';
    }
    // text shown to the user: cut rather than lost
    if (kind == NkTrustRoot)
    {
        (VOID)StringCchPrintfW(szWhat, ARRAYSIZE(szWhat), L"The root \"%s\"", szName);
        szGiven = (pTrust != NULL) ? pTrust->szRootThumbprint : NULL;
    }
    else
    {
        (VOID)StringCchPrintfW(szWhat, ARRAYSIZE(szWhat), L"The acceptor certificate of %s", szHost != NULL ? szHost : L"the target");
        szGiven = (pTrust != NULL) ? pTrust->szThumbprint : NULL;
    }
    if (szGiven != NULL)
    {
        if (SameThumbprint(szGiven, ask.szSha1) || SameThumbprint(szGiven, ask.szSha256))
        {
            NK_STEP(pRun, NkStepOk, L"%s has the thumbprint given (%s).", szWhat, ask.szSha1);
            goto Cleanup;
        }
        hr = NK_E_NOT_TRUSTED;
        NK_STEP_FAILED(pRun, hr, L"%s does not have the thumbprint given: refused (SHA-1 %s, SHA-256 %s).", szWhat, ask.szSha1, ask.szSha256);
        goto Cleanup;
    }
    if (pTrust == NULL || pTrust->pfnAsk == NULL)
    {
        hr = NK_E_NOT_TRUSTED;
        NK_STEP_FAILED(pRun, hr, L"%s (SHA-1 %s) was not validated: run this interactively, or give the thumbprint you checked (%s).", szWhat,
            ask.szSha1, kind == NkTrustRoot ? L"--root-thumbprint" : L"--thumbprint");
        goto Cleanup;
    }
    if (!pTrust->pfnAsk(pTrust->pvAsk, &ask))
    {
        hr = NK_E_NOT_TRUSTED;
        NK_STEP_FAILED(pRun, hr, L"%s was not trusted: nothing was pinned.", szWhat);
        goto Cleanup;
    }
    NK_STEP(pRun, NkStepOk, L"%s validated (SHA-1 %s).", szWhat, ask.szSha1);

Cleanup:
    return hr;
}

_Success_(return != FALSE)
static BOOL HexToBytes(_In_z_ PCWSTR sz, _Out_writes_bytes_(cb) PBYTE pb, _In_ DWORD cb)
{
    BOOL fOk = wcslen(sz) == (size_t)cb * 2;

    for (DWORD i = 0; i < cb && fOk; i++)
    {
        WCHAR rgchPair[3] = { sz[2 * i], sz[2 * i + 1], 0 };
        PWSTR pEnd = NULL;
        unsigned long ulByte = wcstoul(rgchPair, &pEnd, 16);
        fOk = (pEnd == rgchPair + 2);
        pb[i] = (BYTE)ulByte;
    }
    return fOk;
}

// LocalMachine "Local Cert Issuer": every physical store (GPO included); adds
// go to the .Default store, which LSASS watches. Read-only without elevation:
// enough to see that nothing is missing.
_Must_inspect_result_
static HRESULT OpenTrustStore(_Outptr_ HCERTSTORE* phStore)
{
    DWORD dwFlags = CERT_SYSTEM_STORE_LOCAL_MACHINE;
    HRESULT hr = S_OK;

    if (!NkIsElevated())
    {
        dwFlags |= CERT_STORE_READONLY_FLAG | CERT_STORE_OPEN_EXISTING_FLAG;
    }
    *phStore = CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, 0, dwFlags, NK_TRUST_STORE);
    if (*phStore == NULL)
    {
        hr = NK_TRACE_HR(NkHrLast(), L"CertOpenStore(LocalMachine\\%s, 0x%08X)", NK_TRUST_STORE, dwFlags);
    }
    return hr;
}

// read-only, only if it exists: NULL otherwise, and nothing is there
static HCERTSTORE OpenTrustStoreReadOnly(VOID)
{
    HCERTSTORE hStore = CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, 0,
        CERT_SYSTEM_STORE_LOCAL_MACHINE | CERT_STORE_READONLY_FLAG | CERT_STORE_OPEN_EXISTING_FLAG, NK_TRUST_STORE);

    if (hStore == NULL)
    {
        NK_TRACE(NkTraceVerbose, L"CertOpenStore(LocalMachine\\%s, read-only) failed: 0x%08X", NK_TRUST_STORE, (DWORD)NkHrLast());
    }
    return hStore;
}

static PCCERT_CONTEXT FindBySha1(_In_ HCERTSTORE hStore, _In_z_ PCWSTR szSha1)
{
    BYTE rgbSha1[20];
    PCCERT_CONTEXT pCert = NULL;

    if (!HexToBytes(szSha1, rgbSha1, sizeof(rgbSha1)))
    {
        NK_TRACE_HR(E_INVALIDARG, L"SHA-1 %.64s", szSha1);
        goto Cleanup;
    }
    CRYPT_HASH_BLOB blob = { sizeof(rgbSha1), rgbSha1 };
    pCert = CertFindCertificateInStore(hStore, X509_ASN_ENCODING, 0, CERT_FIND_SHA1_HASH, &blob, NULL);

Cleanup:
    return pCert;
}

// Adds a certificate to Local Cert Issuer unless it is there; recorded under szKey.
_Must_inspect_result_
static HRESULT TrustCertificate(_In_ HCERTSTORE hStore, _In_ PCCERT_CONTEXT pCert, _In_z_ PCWSTR szKey, _Out_ BOOL* pfAdded)
{
    WCHAR szSha1[NK_SHA1_HEX_CCH];
    PCCERT_CONTEXT pFound = NULL;
    HRESULT hr = S_OK;

    *pfAdded = FALSE;
    hr = NkCertSha1Text(pCert, szSha1);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    pFound = FindBySha1(hStore, szSha1);
    if (pFound != NULL)
    {
        goto Cleanup;
    }
    if (!NkIsElevated())
    {
        hr = NK_TRACE_WIN32(ERROR_ELEVATION_REQUIRED, L"certificate %s added to %s", szSha1, NK_TRUST_STORE);
        goto Cleanup;
    }
    hr = Record(szKey, szSha1);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    if (!CertAddEncodedCertificateToStore(hStore, X509_ASN_ENCODING, pCert->pbCertEncoded, pCert->cbCertEncoded, CERT_STORE_ADD_NEW, NULL))
    {
        hr = NK_TRACE_HR(NkHrLast(), L"CertAddEncodedCertificateToStore(%s, %s)", NK_TRUST_STORE, szSha1);
        goto Cleanup;
    }
    *pfAdded = TRUE;
    NK_TRACE(NkTraceInfo, L"%s %s added to %s", szKey, szSha1, NK_TRUST_STORE);

Cleanup:
    if (pFound != NULL)
    {
        (VOID)CertFreeCertificateContext(pFound);
    }
    return hr;
}

// Previous value of a DWORD ("absent" or the number), recorded once, then 1.
_Must_inspect_result_
static HRESULT SetDword(_In_opt_z_ PCWSTR pszState, _In_z_ PCWSTR szStateKey, _In_z_ PCWSTR szKey, _In_z_ PCWSTR szValue, _Out_ BOOL* pfChanged)
{
    DWORD dw = 0;
    WCHAR szPrevious[16];
    HRESULT hr = S_OK;
    // a value that cannot be read is recorded as absent: the cleanup deletes it
    const BOOL fPresent = NkRegReadMachineDword(szKey, szValue, &dw);

    *pfChanged = FALSE;
    if (fPresent && dw == 1)
    {
        goto Cleanup;
    }
    if (fPresent)
    {
        hr = StringCchPrintfW(szPrevious, ARRAYSIZE(szPrevious), L"%lu", dw);
    }
    else
    {
        hr = StringCchCopyW(szPrevious, ARRAYSIZE(szPrevious), L"absent");
    }
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"StringCchPrintfW(previous %s)", szValue);
        goto Cleanup;
    }
    if (!NkIsElevated())
    {
        hr = NK_TRACE_WIN32(ERROR_ELEVATION_REQUIRED, L"HKLM\\%s %s = 1", szKey, szValue);
        goto Cleanup;
    }
    if (!StateHas(pszState, szStateKey, NULL))
    {
        hr = Record(szStateKey, szPrevious);
        if (FAILED(hr))
        {
            goto Cleanup;
        }
    }
    hr = NkRegWriteMachineDword(szKey, szValue, 1);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    *pfChanged = TRUE;

Cleanup:
    return hr;
}

_Must_inspect_result_
static HRESULT RestoreDword(_In_z_ PCWSTR szKey, _In_z_ PCWSTR szValue, _In_z_ PCWSTR szPrevious)
{
    LSTATUS status = ERROR_SUCCESS;
    HRESULT hr = S_OK;

    if (_wcsicmp(szPrevious, L"absent") == 0)
    {
        status = RegDeleteKeyValueW(HKEY_LOCAL_MACHINE, szKey, szValue);
        if (status != ERROR_SUCCESS && status != ERROR_FILE_NOT_FOUND)
        {
            hr = NK_TRACE_WIN32(status, L"RegDeleteKeyValueW(HKLM\\%s, %s)", szKey, szValue);
        }
    }
    else
    {
        hr = NkRegWriteMachineDword(szKey, szValue, (DWORD)wcstoul(szPrevious, NULL, 10));
    }
    return hr;
}

static BOOL DwordIsOne(_In_z_ PCWSTR szKey, _In_z_ PCWSTR szValue)
{
    DWORD dw = 0;

    return NkRegReadMachineDword(szKey, szValue, &dw) && dw == 1;
}

// --- credentials ------------------------------------------------------------------------

// The user store entry bound to the card container, as certificate propagation
// writes it: the base smart card CSP, which LSASS uses to open the card.
_Must_inspect_result_
static HRESULT SaveUserCertificate(_In_opt_z_ PCWSTR pszState, _In_ const NK_FOUND_CARD* pCard)
{
    WCHAR szSha1[NK_SHA1_HEX_CCH];
    HCERTSTORE hMy = NULL;
    PCCERT_CONTEXT pExisting = NULL;
    PCCERT_CONTEXT pStored = NULL;
    CRYPT_KEY_PROV_INFO info = { 0 };
    HRESULT hr = S_OK;

    // the TPM entry is already bound to its key (token.c)
    if (pCard->fTpm)
    {
        goto Cleanup;
    }
    hr = NkCertSha1Text(pCard->pCert, szSha1);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    hMy = CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, 0, CERT_SYSTEM_STORE_CURRENT_USER, L"My");
    if (hMy == NULL)
    {
        hr = NK_TRACE_HR(NkHrLast(), L"CertOpenStore(CurrentUser\\My)");
        goto Cleanup;
    }
    // recorded only when this run adds it: a certificate already there stays at the cleanup
    if (!StateHas(pszState, L"usercert", szSha1))
    {
        pExisting = FindBySha1(hMy, szSha1);
        if (pExisting == NULL)
        {
            hr = Record(L"usercert", szSha1);
            if (FAILED(hr))
            {
                goto Cleanup;
            }
        }
    }
    if (!CertAddEncodedCertificateToStore(hMy, X509_ASN_ENCODING, pCard->pCert->pbCertEncoded, pCard->pCert->cbCertEncoded,
        CERT_STORE_ADD_REPLACE_EXISTING, &pStored))
    {
        hr = NK_TRACE_HR(NkHrLast(), L"CertAddEncodedCertificateToStore(CurrentUser\\My, %s)", szSha1);
        goto Cleanup;
    }
    info.pwszContainerName = (LPWSTR)pCard->szContainer;
    info.pwszProvName = (LPWSTR)MS_SCARD_PROV_W;
    info.dwProvType = PROV_RSA_FULL;
    info.dwKeySpec = pCard->dwKeySpec;
    if (!CertSetCertificateContextProperty(pStored, CERT_KEY_PROV_INFO_PROP_ID, 0, &info))
    {
        hr = NK_TRACE_HR(NkHrLast(), L"CertSetCertificateContextProperty(%s, container %s)", szSha1, pCard->szContainer);
        goto Cleanup;
    }

Cleanup:
    if (pStored != NULL)
    {
        (VOID)CertFreeCertificateContext(pStored);
    }
    if (pExisting != NULL)
    {
        (VOID)CertFreeCertificateContext(pExisting);
    }
    if (hMy != NULL)
    {
        (VOID)CertCloseStore(hMy, 0);
    }
    return hr;
}

// The credman entry PKU2U looks up under the host name, without PIN.
_Must_inspect_result_
static HRESULT SaveHostCredential(_In_opt_z_ PCWSTR pszState, _In_ const NK_FOUND_CARD* pCard, _In_z_ PCWSTR szHost)
{
    BYTE rgbSha1[20];
    DWORD cbSha1 = sizeof(rgbSha1);
    PWSTR pszMarshaled = NULL;
    CERT_CREDENTIAL_INFO certInfo = { sizeof(certInfo) };
    CREDENTIALW cred = { 0 };
    HRESULT hr = S_OK;

    if (!CertGetCertificateContextProperty(pCard->pCert, CERT_SHA1_HASH_PROP_ID, rgbSha1, &cbSha1))
    {
        hr = NK_TRACE_HR(NkHrLast(), L"CertGetCertificateContextProperty(CERT_SHA1_HASH_PROP_ID)");
        goto Cleanup;
    }
    CopyMemory(certInfo.rgbHashOfCert, rgbSha1, sizeof(certInfo.rgbHashOfCert));
    if (!CredMarshalCredentialW(CertCredential, &certInfo, &pszMarshaled))
    {
        hr = NK_TRACE_HR(NkHrLast(), L"CredMarshalCredentialW");
        pszMarshaled = NULL;
        goto Cleanup;
    }
    if (!StateHas(pszState, L"credman", szHost))
    {
        hr = Record(L"credman", szHost);
        if (FAILED(hr))
        {
            goto Cleanup;
        }
    }
    cred.Type = CRED_TYPE_DOMAIN_CERTIFICATE;
    cred.TargetName = (LPWSTR)szHost;
    cred.UserName = pszMarshaled;
    cred.Persist = CRED_PERSIST_LOCAL_MACHINE;
    if (!CredWriteW(&cred, 0))
    {
        hr = NK_TRACE_HR(NkHrLast(), L"CredWriteW(%s, certificate)", szHost);
        goto Cleanup;
    }

Cleanup:
    if (pszMarshaled != NULL)
    {
        CredFree(pszMarshaled);
    }
    return hr;
}

// A saved Remote Desktop credential makes mstsc pass explicit credentials,
// which no PKU2U provider maps: the logon would then ask for a password.
static BOOL HasSavedRdpCredential(_In_z_ PCWSTR szHost)
{
    WCHAR szTarget[NK_MAX_HOST + 16];
    PCREDENTIALW pCred = NULL;
    BOOL fFound = FALSE;
    HRESULT hr = StringCchPrintfW(szTarget, ARRAYSIZE(szTarget), L"TERMSRV/%s", szHost);

    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"StringCchPrintfW(TERMSRV/%s)", szHost);
        goto Cleanup;
    }
    for (DWORD dwType = CRED_TYPE_GENERIC; dwType <= CRED_TYPE_DOMAIN_CERTIFICATE && !fFound; dwType++)
    {
        if (CredReadW(szTarget, dwType, 0, &pCred))
        {
            CredFree(pCred);
            fFound = TRUE;
        }
        else if (GetLastError() != ERROR_NOT_FOUND)
        {
            NK_TRACE(NkTraceWarning, L"CredReadW(%s, type %lu) failed: 0x%08X", szTarget, dwType, (DWORD)NkHrLast());
        }
    }

Cleanup:
    return fFound;
}

// First token of the PKU2U exchange, through Negotiate restricted to it, as
// mstsc starts it: shows before mstsc what the client side lacks.
_Must_inspect_result_
static HRESULT Prime(_In_z_ PCWSTR szHost)
{
    WCHAR szSpn[NK_MAX_HOST + 16];
    CredHandle hCred = { 0 };
    CtxtHandle hContext = { 0 };
    BOOL fCred = FALSE;
    TimeStamp expiry;
    ULONG ulAttributes = 0;
    SecBuffer out = { NK_MAX_TOKEN, SECBUFFER_TOKEN, NULL };
    SecBufferDesc outDesc = { SECBUFFER_VERSION, 1, &out };
    SECURITY_STATUS status = SEC_E_OK;
    HRESULT hr = StringCchPrintfW(szSpn, ARRAYSIZE(szSpn), L"TERMSRV/%s", szHost);

    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"StringCchPrintfW(TERMSRV/%s)", szHost);
        goto Cleanup;
    }
    out.pvBuffer = NkAlloc(NK_MAX_TOKEN);
    if (out.pvBuffer == NULL)
    {
        hr = NK_TRACE_HR(E_OUTOFMEMORY, L"NkAlloc(%u bytes)", NK_MAX_TOKEN);
        goto Cleanup;
    }
    hr = NkAcquirePku2uCredentials(&hCred);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    fCred = TRUE;
    status = InitializeSecurityContextW(&hCred, NULL, szSpn, ISC_REQ_CONNECTION, 0, SECURITY_NATIVE_DREP, NULL, 0, &hContext, &outDesc,
        &ulAttributes, &expiry);
    if (status != SEC_I_CONTINUE_NEEDED && status != SEC_E_OK)
    {
        hr = NK_TRACE_HR((HRESULT)status, L"InitializeSecurityContextW(%s)", szSpn);
        goto Cleanup;
    }
    (VOID)DeleteSecurityContext(&hContext);

Cleanup:
    if (fCred)
    {
        (VOID)FreeCredentialsHandle(&hCred);
    }
    NkFree(out.pvBuffer);
    return hr;
}

// --- launches -------------------------------------------------------------------------------

// ShellExecuteW gives a value of 32 or less on failure: the matching error
static HRESULT HrFromShellExecute(_In_ INT_PTR iResult)
{
    HRESULT hr = S_OK;

    switch (iResult)
    {
    case 0:
    case SE_ERR_OOM:
        hr = E_OUTOFMEMORY;
        break;
    case SE_ERR_SHARE:
        hr = HRESULT_FROM_WIN32(ERROR_SHARING_VIOLATION);
        break;
    case SE_ERR_ASSOCINCOMPLETE:
    case SE_ERR_NOASSOC:
        hr = HRESULT_FROM_WIN32(ERROR_NO_ASSOCIATION);
        break;
    case SE_ERR_DDETIMEOUT:
    case SE_ERR_DDEFAIL:
    case SE_ERR_DDEBUSY:
        hr = HRESULT_FROM_WIN32(ERROR_DDE_FAIL);
        break;
    case SE_ERR_DLLNOTFOUND:
        hr = HRESULT_FROM_WIN32(ERROR_MOD_NOT_FOUND);
        break;
    default:
        // ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND, ERROR_BAD_FORMAT, SE_ERR_ACCESSDENIED: Win32 codes already
        hr = HRESULT_FROM_WIN32((DWORD)iResult);
        break;
    }
    return hr;
}

_Must_inspect_result_
static HRESULT SystemPath(_In_z_ PCWSTR szFile, _Out_writes_z_(MAX_PATH) PWSTR szPath)
{
    HRESULT hr = S_OK;

    szPath[0] = L'\0';
    if (GetSystemDirectoryW(szPath, MAX_PATH) == 0)
    {
        hr = NK_TRACE_HR(NkHrLast(), L"GetSystemDirectoryW");
        goto Cleanup;
    }
    hr = StringCchCatW(szPath, MAX_PATH, szFile);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"StringCchCatW(%s, %s)", szPath, szFile);
        goto Cleanup;
    }

Cleanup:
    if (FAILED(hr))
    {
        szPath[0] = L'\0';
    }
    return hr;
}

// The program is interactive: its window belongs to the user, its output is
// not captured and its end is not waited for; its pid goes to the trace.
_Must_inspect_result_
static HRESULT LaunchProcess(_In_z_ PCWSTR szExe, _Inout_z_ PWSTR szCommand, _In_ DWORD dwCreationFlags)
{
    STARTUPINFOW si = { sizeof(si) };
    PROCESS_INFORMATION pi = { 0 };
    HRESULT hr = S_OK;

    if (!CreateProcessW(szExe, szCommand, NULL, NULL, FALSE, dwCreationFlags, NULL, NULL, &si, &pi))
    {
        hr = NK_TRACE_HR(NkHrLast(), L"CreateProcessW(%s)", szCommand);
        goto Cleanup;
    }
    NK_TRACE(NkTraceInfo, L"started, pid %lu: %s", pi.dwProcessId, szCommand);

Cleanup:
    if (pi.hThread != NULL)
    {
        (VOID)CloseHandle(pi.hThread);
    }
    if (pi.hProcess != NULL)
    {
        (VOID)CloseHandle(pi.hProcess);
    }
    return hr;
}

_Must_inspect_result_
static HRESULT LaunchMstsc(_In_z_ PCWSTR szHost)
{
    WCHAR szMstsc[MAX_PATH];
    WCHAR szCommand[MAX_PATH + NK_MAX_HOST + 40];
    HRESULT hr = SystemPath(L"\\mstsc.exe", szMstsc);

    if (FAILED(hr))
    {
        goto Cleanup;
    }
    hr = StringCchPrintfW(szCommand, ARRAYSIZE(szCommand), L"\"%s\" /v:%s /restrictedadmin", szMstsc, szHost);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"StringCchPrintfW(command line of mstsc, %s)", szHost);
        goto Cleanup;
    }
    hr = LaunchProcess(szMstsc, szCommand, 0);

Cleanup:
    return hr;
}

// PowerShell remoting on the crisis card, in a console of the user: WinRM finds
// the card through the same credential as mstsc and sends it by Negotiate
// (PKU2U); there is no Kerberos, so the target must be in TrustedHosts.
_Must_inspect_result_
static HRESULT LaunchPowerShell(_In_z_ PCWSTR szHost)
{
    WCHAR szPowerShell[MAX_PATH];
    WCHAR szCommand[MAX_PATH + 3 * NK_MAX_HOST + 200];
    HRESULT hr = SystemPath(L"\\WindowsPowerShell\\v1.0\\powershell.exe", szPowerShell);

    if (FAILED(hr))
    {
        goto Cleanup;
    }
    hr = StringCchPrintfW(szCommand, ARRAYSIZE(szCommand), L"\"%s\" -NoExit -NoLogo -NoProfile -Command \"$Host.UI.RawUI.WindowTitle = "
        L"'NeversKey - %s'; Enter-PSSession -ComputerName %s -Authentication Negotiate\"", szPowerShell, szHost, szHost);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"StringCchPrintfW(command line of PowerShell, %s)", szHost);
        goto Cleanup;
    }
    hr = LaunchProcess(szPowerShell, szCommand, CREATE_NEW_CONSOLE);

Cleanup:
    return hr;
}

_Must_inspect_result_
static HRESULT LaunchShell(_In_z_ PCWSTR szFile, _In_opt_z_ PCWSTR szParameters)
{
    HRESULT hr = S_OK;
    INT_PTR iResult = (INT_PTR)ShellExecuteW(NULL, L"open", szFile, szParameters, NULL, SW_SHOWNORMAL);

    if (iResult <= 32)
    {
        hr = NK_TRACE_HR(HrFromShellExecute(iResult), L"ShellExecuteW(%s %s): %Id", szFile, szParameters != NULL ? szParameters : L"", iResult);
        goto Cleanup;
    }
    NK_TRACE(NkTraceInfo, L"opened: %s %s", szFile, szParameters != NULL ? szParameters : L"");

Cleanup:
    return hr;
}

// Files and Computer Management: SMB, RPC and DCOM find the card through the
// same credential, with nothing else on the workstation.
_Must_inspect_result_
static HRESULT LaunchFiles(_In_z_ PCWSTR szHost)
{
    WCHAR szShare[NK_MAX_HOST + 8];
    HRESULT hr = StringCchPrintfW(szShare, ARRAYSIZE(szShare), L"\\\\%s\\C$", szHost);

    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"StringCchPrintfW(\\\\%s\\C$)", szHost);
        goto Cleanup;
    }
    hr = LaunchShell(szShare, NULL);

Cleanup:
    return hr;
}

_Must_inspect_result_
static HRESULT LaunchManage(_In_z_ PCWSTR szHost)
{
    WCHAR szArgs[NK_MAX_HOST + 40];
    HRESULT hr = StringCchPrintfW(szArgs, ARRAYSIZE(szArgs), L"compmgmt.msc /computer=%s", szHost);

    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"StringCchPrintfW(compmgmt.msc /computer=%s)", szHost);
        goto Cleanup;
    }
    hr = LaunchShell(L"mmc.exe", szArgs);

Cleanup:
    return hr;
}

// --- TrustedHosts of WinRM ------------------------------------------------------------------

// TrustedHosts: names separated by commas; "*" and "*.suffix" are wildcards
static BOOL ListHasHost(_In_z_ PCWSTR szList, _In_z_ PCWSTR szHost)
{
    WCHAR szCopy[NK_TRUSTED_HOSTS_MAX];
    PWSTR pContext = NULL;
    size_t cchHost = wcslen(szHost);
    BOOL fHas = FALSE;
    HRESULT hr = StringCchCopyW(szCopy, ARRAYSIZE(szCopy), szList);

    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"StringCchCopyW(TrustedHosts, %Iu characters)", wcslen(szList));
        goto Cleanup;
    }
    for (PWSTR p = wcstok_s(szCopy, L",", &pContext); p != NULL && !fHas; p = wcstok_s(NULL, L",", &pContext))
    {
        while (*p == L' ')
        {
            p++;
        }
        size_t cch = wcslen(p);
        while (cch > 0 && p[cch - 1] == L' ')
        {
            p[--cch] = L'\0';
        }
        if (wcscmp(p, L"*") == 0 || _wcsicmp(p, szHost) == 0)
        {
            fHas = TRUE;
        }
        else if (cch > 1 && p[0] == L'*' && cchHost >= cch - 1 && _wcsicmp(szHost + cchHost - (cch - 1), p + 1) == 0)
        {
            fHas = TRUE;
        }
    }

Cleanup:
    return fHas;
}

// the list the WinRM client uses: the one of a policy when it sets one
_Must_inspect_result_
static HRESULT ReadTrustedHosts(_Out_writes_z_(cch) PWSTR sz, _In_ DWORD cch, _Out_ BOOL* pfPolicy)
{
    DWORD dw = 0;
    DWORD cb = sizeof(dw);
    HRESULT hr = S_OK;
    LSTATUS status = RegGetValueW(HKEY_LOCAL_MACHINE, NK_WINRM_POLICY_KEY, L"TrustedHosts", RRF_RT_REG_DWORD, NULL, &dw, &cb);

    sz[0] = L'\0';
    *pfPolicy = status == ERROR_SUCCESS && dw == 1;
    cb = (DWORD)(cch * sizeof(WCHAR));
    if (*pfPolicy)
    {
        status = RegGetValueW(HKEY_LOCAL_MACHINE, NK_WINRM_POLICY_KEY, L"TrustedHostsList", RRF_RT_REG_SZ, NULL, sz, &cb);
    }
    else
    {
        status = RegGetValueW(HKEY_LOCAL_MACHINE, NK_WSMAN_CLIENT_KEY, L"trusted_hosts", RRF_RT_REG_SZ, NULL, sz, &cb);
    }
    if (status == ERROR_FILE_NOT_FOUND)
    {
        sz[0] = L'\0';
    }
    else if (status != ERROR_SUCCESS)
    {
        sz[0] = L'\0';
        hr = NK_TRACE_WIN32(status, L"RegGetValueW(TrustedHosts of WinRM, %s)", *pfPolicy ? L"policy" : L"client");
    }
    sz[cch - 1] = L'\0';
    return hr;
}

BOOL NkConnectTrustsHost(_In_z_ PCWSTR szHost)
{
    WCHAR szList[NK_TRUSTED_HOSTS_MAX];
    BOOL fPolicy = FALSE;
    BOOL fTrusts = FALSE;

    if (SUCCEEDED(ReadTrustedHosts(szList, ARRAYSIZE(szList), &fPolicy)))
    {
        fTrusts = ListHasHost(szList, szHost);
    }
    return fTrusts;
}

// elevated: the host added to TrustedHosts, the list before the first one kept for the cleanup
_Must_inspect_result_
static HRESULT AddTrustedHost(_In_ NK_CONNECT_RUN* pRun, _In_opt_z_ PCWSTR pszState, _In_z_ PCWSTR szHost)
{
    WCHAR szList[NK_TRUSTED_HOSTS_MAX];
    WCHAR szNew[NK_TRUSTED_HOSTS_MAX + NK_MAX_HOST + 2];
    BOOL fPolicy = FALSE;
    LSTATUS status = ERROR_SUCCESS;
    HRESULT hr = ReadTrustedHosts(szList, ARRAYSIZE(szList), &fPolicy);

    if (FAILED(hr))
    {
        // never written over a list that could not be read
        NK_STEP_FAILED(pRun, hr, L"TrustedHosts of WinRM could not be read: %s was not added.", szHost);
        goto Cleanup;
    }
    if (ListHasHost(szList, szHost))
    {
        NK_STEP(pRun, NkStepOk, L"%s already in TrustedHosts of WinRM.", szHost);
        goto Cleanup;
    }
    if (fPolicy)
    {
        hr = HRESULT_FROM_WIN32(ERROR_ACCESS_DISABLED_BY_POLICY);
        NK_STEP_FAILED(pRun, hr, L"TrustedHosts of WinRM is set by a policy without %s: add it in the policy (WinRM Client, Trusted Hosts).", szHost);
        goto Cleanup;
    }
    if (!StateHas(pszState, L"trustedhosts", NULL))
    {
        hr = Record(L"trustedhosts", szList);
        if (FAILED(hr))
        {
            NK_STEP_FAILED(pRun, hr, L"%s could not be added to TrustedHosts of WinRM.", szHost);
            goto Cleanup;
        }
    }
    hr = StringCchPrintfW(szNew, ARRAYSIZE(szNew), L"%s%s%s", szList, szList[0] != L'\0' ? L"," : L"", szHost);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"StringCchPrintfW(TrustedHosts + %s)", szHost);
        NK_STEP_FAILED(pRun, hr, L"%s could not be added to TrustedHosts of WinRM.", szHost);
        goto Cleanup;
    }
    status = RegSetKeyValueW(HKEY_LOCAL_MACHINE, NK_WSMAN_CLIENT_KEY, L"trusted_hosts", REG_SZ, szNew, (DWORD)((wcslen(szNew) + 1) * sizeof(WCHAR)));
    if (status != ERROR_SUCCESS)
    {
        hr = NK_TRACE_WIN32(status, L"RegSetKeyValueW(HKLM\\%s, trusted_hosts)", NK_WSMAN_CLIENT_KEY);
        if (status == ERROR_ACCESS_DENIED)
        {
            NK_STEP_FAILED(pRun, hr, L"%s must be added to TrustedHosts of WinRM: this needs elevation.", szHost);
        }
        else
        {
            NK_STEP_FAILED(pRun, hr, L"%s could not be added to TrustedHosts of WinRM.", szHost);
        }
        goto Cleanup;
    }
    NK_STEP(pRun, NkStepOk, L"%s added to TrustedHosts of WinRM, for PowerShell remoting (undone at the end of the crisis).", szHost);

Cleanup:
    return hr;
}

_Must_inspect_result_
static HRESULT RestoreTrustedHosts(_In_z_ PCWSTR szPrevious)
{
    LSTATUS status = ERROR_SUCCESS;
    HRESULT hr = S_OK;

    if (szPrevious[0] == L'\0')
    {
        status = RegDeleteKeyValueW(HKEY_LOCAL_MACHINE, NK_WSMAN_CLIENT_KEY, L"trusted_hosts");
    }
    else
    {
        status = RegSetKeyValueW(HKEY_LOCAL_MACHINE, NK_WSMAN_CLIENT_KEY, L"trusted_hosts", REG_SZ, szPrevious,
            (DWORD)((wcslen(szPrevious) + 1) * sizeof(WCHAR)));
    }
    if (status != ERROR_SUCCESS && status != ERROR_FILE_NOT_FOUND)
    {
        hr = NK_TRACE_WIN32(status, L"TrustedHosts of WinRM restored to \"%s\"", szPrevious);
    }
    return hr;
}

// --- service name of the WinRM client ------------------------------------------------------

// The WinRM client names the service HTTP/<host> unless spn_prefix says
// otherwise (Microsoft KB 4549715). PKU2U starts an exchange for WSMAN/<host>
// and refuses HTTP/<host>: without this value, PowerShell remoting from
// Windows 10, Windows Server 2019 and Windows Server 2022 fails. The value is
// a client-wide setting that also suits Kerberos once the WSMAN/ names are
// registered, so it is left in place at the end of the crisis.

// the value as the WinRM client reads it: empty when absent
_Must_inspect_result_
static HRESULT ReadSpnPrefix(_Out_writes_z_(cch) PWSTR sz, _In_ DWORD cch)
{
    DWORD cb = cch * (DWORD)sizeof(WCHAR);
    HRESULT hr = S_OK;
    LSTATUS status = RegGetValueW(HKEY_LOCAL_MACHINE, NK_WSMAN_CLIENT_KEY, NK_SPN_PREFIX_VALUE, RRF_RT_REG_SZ, NULL, sz, &cb);

    if (status == ERROR_FILE_NOT_FOUND)
    {
        sz[0] = L'\0';
    }
    else if (status != ERROR_SUCCESS)
    {
        sz[0] = L'\0';
        hr = NK_TRACE_WIN32(status, L"RegGetValueW(HKLM\\%s, %s)", NK_WSMAN_CLIENT_KEY, NK_SPN_PREFIX_VALUE);
    }
    sz[cch - 1] = L'\0';
    return hr;
}

static BOOL SpnPrefixMissing(VOID)
{
    WCHAR sz[64];

    return SUCCEEDED(ReadSpnPrefix(sz, ARRAYSIZE(sz))) && sz[0] == L'\0';
}

// elevated when the value is missing; a value set by someone else is reported and kept,
// as TrustedHosts set by a policy is
_Must_inspect_result_
static HRESULT ConnectSpnPrefix(_In_ NK_CONNECT_RUN* pRun)
{
    WCHAR sz[64];
    LSTATUS status = ERROR_SUCCESS;
    HRESULT hr = ReadSpnPrefix(sz, ARRAYSIZE(sz));

    if (FAILED(hr))
    {
        // never written over a value that could not be read; Remote Desktop does not need it
        NK_STEP(pRun, NkStepWarning, L"The service name of the WinRM client (spn_prefix) could not be read: left as it is, "
            L"PowerShell remoting may fail from this workstation.");
        hr = S_OK;
        goto Cleanup;
    }
    if (_wcsicmp(sz, NK_SPN_PREFIX_WSMAN) == 0)
    {
        NK_TRACE(NkTraceInfo, L"HKLM\\%s %s already \"%s\"", NK_WSMAN_CLIENT_KEY, NK_SPN_PREFIX_VALUE, sz);
        NK_STEP(pRun, NkStepOk, L"Service name of the WinRM client already WSMAN.");
        goto Cleanup;
    }
    if (sz[0] != L'\0')
    {
        NK_TRACE(NkTraceWarning, L"HKLM\\%s %s = \"%s\", kept", NK_WSMAN_CLIENT_KEY, NK_SPN_PREFIX_VALUE, sz);
        NK_STEP(pRun, NkStepWarning, L"The service name of the WinRM client is set to %s (spn_prefix): left as it is, PowerShell remoting "
            L"needs WSMAN.", sz);
        goto Cleanup;
    }
    if (!NkIsElevated())
    {
        hr = NK_TRACE_WIN32(ERROR_ELEVATION_REQUIRED, L"HKLM\\%s %s = %s", NK_WSMAN_CLIENT_KEY, NK_SPN_PREFIX_VALUE, NK_SPN_PREFIX_WSMAN);
        NK_STEP_FAILED(pRun, hr, L"The service name of the WinRM client must be set to WSMAN: " NK_ELEVATION_HINT L".");
        goto Cleanup;
    }
    status = RegSetKeyValueW(HKEY_LOCAL_MACHINE, NK_WSMAN_CLIENT_KEY, NK_SPN_PREFIX_VALUE, REG_SZ, NK_SPN_PREFIX_WSMAN,
        (DWORD)sizeof(NK_SPN_PREFIX_WSMAN));
    if (status != ERROR_SUCCESS)
    {
        hr = NK_TRACE_WIN32(status, L"RegSetKeyValueW(HKLM\\%s, %s, %s)", NK_WSMAN_CLIENT_KEY, NK_SPN_PREFIX_VALUE, NK_SPN_PREFIX_WSMAN);
        NK_STEP_FAILED(pRun, hr, L"The service name of the WinRM client could not be set to WSMAN.");
        goto Cleanup;
    }
    NK_TRACE(NkTraceInfo, L"HKLM\\%s %s: absent -> \"%s\"", NK_WSMAN_CLIENT_KEY, NK_SPN_PREFIX_VALUE, NK_SPN_PREFIX_WSMAN);
    NK_STEP(pRun, NkStepOk, L"Service name of the WinRM client set to WSMAN, for PowerShell remoting (kept after the crisis).");

Cleanup:
    return hr;
}

// --- machines added ----------------------------------------------------------------------------

static BOOL IsHostName(_In_z_ PCWSTR sz)
{
    size_t cch = wcslen(sz);
    BOOL fHost = cch > 0 && cch <= NK_MAX_HOST;

    for (size_t i = 0; i < cch && fHost; i++)
    {
        WCHAR c = sz[i];
        fHost = (c >= L'a' && c <= L'z') || (c >= L'A' && c <= L'Z') || (c >= L'0' && c <= L'9') || c == L'-' || c == L'_' || c == L'.';
    }
    return fHost;
}

BOOL NkHostIsIpAddress(_In_z_ PCWSTR szHost)
{
    IN_ADDR v4 = { 0 };
    IN6_ADDR v6 = { 0 };

    // InetPtonW needs no WSAStartup: it only parses
    return InetPtonW(AF_INET, szHost, &v4) == 1 || InetPtonW(AF_INET6, szHost, &v6) == 1;
}

// acceptor=<host>:<SHA-1> in the machine state: the machines added on this
// workstation; the last line of a host wins (added again after a renewal)
_Success_(return != FALSE)
static BOOL FindAddedAcceptor(_In_opt_z_ PCWSTR pszState, _In_z_ PCWSTR szHost, _Out_writes_z_(NK_SHA1_HEX_CCH) PWSTR szSha1)
{
    size_t cchHost = wcslen(szHost);
    BOOL fFound = FALSE;

    szSha1[0] = L'\0';
    for (PCWSTR p = pszState; p != NULL && *p != L'\0'; )
    {
        PCWSTR pEnd = wcspbrk(p, L"\r\n");
        size_t cch = (pEnd != NULL) ? (size_t)(pEnd - p) : wcslen(p);
        if (cch == 9 + cchHost + 1 + 40 && wcsncmp(p, L"acceptor=", 9) == 0 && _wcsnicmp(p + 9, szHost, cchHost) == 0 && p[9 + cchHost] == L':' &&
            SUCCEEDED(StringCchCopyNW(szSha1, NK_SHA1_HEX_CCH, p + 9 + cchHost + 1, 40)))
        {
            fFound = TRUE;
        }
        p += cch;
        while (*p == L'\r' || *p == L'\n')
        {
            p++;
        }
    }
    if (!fFound)
    {
        szSha1[0] = L'\0';
    }
    return fFound;
}

_Must_inspect_result_
HRESULT NkConnectMachineChanges(_In_z_ PCWSTR szCertFile, _In_opt_ PFN_NK_STEP pfnChange, _In_opt_ PVOID pvContext, _Out_ DWORD* pcChanges)
{
    NK_CONNECT_RUN run = { pfnChange, pvContext, NULL };
    NK_ROOT root = { 0 };
    WCHAR szName[NK_MAX_NAME + 1];
    WCHAR szSha1[NK_SHA1_HEX_CCH];
    HCERTSTORE hTrust = NULL;
    PCCERT_CONTEXT pFound = NULL;
    HRESULT hr = S_OK;

    *pcChanges = 0;
    hr = NkLoadRootCertificateFile(szCertFile, &root);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"NkLoadRootCertificateFile(%s)", szCertFile);
        goto Cleanup;
    }
    hr = NkCertSha1Text(root.pCert, szSha1);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    hTrust = OpenTrustStoreReadOnly();
    if (hTrust != NULL)
    {
        pFound = FindBySha1(hTrust, szSha1);
    }
    if (pFound == NULL)
    {
        NkRootName(&root, szName, ARRAYSIZE(szName));
        NK_STEP(&run, NkStepWarning, L"Add the root \"%s\" to Local Cert Issuer.", szName);
        (*pcChanges)++;
    }
    if (!DwordIsOne(NK_LOCAL_IDP_KEY, L"Enabled"))
    {
        NK_STEP(&run, NkStepWarning, L"Enable the local identity provider (Enabled = 1).");
        (*pcChanges)++;
    }
    if (!DwordIsOne(NK_PKU2U_KEY, L"AllowOnlineID"))
    {
        NK_STEP(&run, NkStepWarning, L"Allow PKU2U online identities (AllowOnlineID = 1).");
        (*pcChanges)++;
    }
    if (SpnPrefixMissing())
    {
        NK_STEP(&run, NkStepWarning, L"Set the service name of the WinRM client to WSMAN (spn_prefix).");
        (*pcChanges)++;
    }

Cleanup:
    if (pFound != NULL)
    {
        (VOID)CertFreeCertificateContext(pFound);
    }
    if (hTrust != NULL)
    {
        (VOID)CertCloseStore(hTrust, 0);
    }
    NkFreeRoot(&root);
    return hr;
}

// --- connect, step by step ------------------------------------------------------------------

_Must_inspect_result_
static HRESULT RetrieveAcceptor(_In_ NK_CONNECT_RUN* pRun, _In_ HCERTSTORE hTrust, _In_z_ PCWSTR szHost, _In_ BOOL fWinRmOnly,
    _In_opt_z_ PCWSTR szPrevious);

// 1. the crisis card
_Must_inspect_result_
static HRESULT ConnectCard(_In_ NK_CONNECT_RUN* pRun, _In_ const NK_ROOT* pRoot, _Out_ NK_FOUND_CARD* pCard, _Out_writes_z_(cchAccount) PWSTR szAccount,
    _In_ DWORD cchAccount)
{
    WCHAR szUntil[32];
    HRESULT hr = S_OK;

    szAccount[0] = L'\0';
    hr = NkConnectFindCard(pRun, pRoot, pCard);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    if (CertGetNameStringW(pCard->pCert, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, NULL, szAccount, cchAccount) <= 1)
    {
        szAccount[0] = L'\0';
    }
    hr = NkFileTimeText(&pCard->pCert->pCertInfo->NotAfter, NK_TIME_LOCAL | NK_TIME_MINUTES, szUntil, ARRAYSIZE(szUntil));
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    NK_STEP(pRun, NkStepOk, L"Crisis card for \"%s\", valid until %s, in %s; its key signs without PIN.", szAccount, szUntil, pCard->szReader);

Cleanup:
    return hr;
}

// the other certificates of Local Cert Issuer: the root and the acceptors connect pinned are expected
static VOID ListOtherCertificates(_In_ NK_CONNECT_RUN* pRun, _In_ HCERTSTORE hTrust, _In_z_ PCWSTR szRootSha1, _In_opt_z_ PCWSTR pszState)
{
    PCCERT_CONTEXT pOther = NULL;
    WCHAR szOther[NK_SHA1_HEX_CCH];
    WCHAR szName[128];

    while ((pOther = CertEnumCertificatesInStore(hTrust, pOther)) != NULL)
    {
        if (FAILED(NkCertSha1Text(pOther, szOther)) || _wcsicmp(szOther, szRootSha1) == 0 || StateHas(pszState, L"pinned", szOther))
        {
            continue;
        }
        if (CertGetNameStringW(pOther, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, NULL, szName, ARRAYSIZE(szName)) <= 1)
        {
            szName[0] = L'\0';
        }
        NK_STEP(pRun, NkStepWarning, L"Other certificate in Local Cert Issuer of this machine%s: %s (%s).", NkHasCaRights(pOther) ? L", a logon CA" : L"",
            szName, szOther);
    }
}

// 2. the root, where the local IdP of this machine looks for it; validated by someone before it is added
_Must_inspect_result_
static HRESULT ConnectRoot(_In_ NK_CONNECT_RUN* pRun, _In_ const NK_ROOT* pRoot, _In_opt_z_ PCWSTR pszState, _Outptr_ HCERTSTORE* phTrust,
    _Out_ BOOL* pfAdded)
{
    WCHAR szRootSha1[NK_SHA1_HEX_CCH];
    PCCERT_CONTEXT pThere = NULL;
    HRESULT hr = S_OK;

    *pfAdded = FALSE;
    hr = OpenTrustStore(phTrust);
    if (FAILED(hr))
    {
        *phTrust = NULL;
        if (NkIsElevated())
        {
            NK_STEP_FAILED(pRun, hr, L"Local Cert Issuer could not be opened.");
        }
        else
        {
            NK_STEP_FAILED(pRun, hr, L"Local Cert Issuer does not exist on this machine: " NK_ELEVATION_HINT L".");
        }
        goto Cleanup;
    }
    hr = NkCertSha1Text(pRoot->pCert, szRootSha1);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    pThere = FindBySha1(*phTrust, szRootSha1);
    if (pThere == NULL && NkIsElevated())
    {
        hr = ValidateTrust(pRun, NkTrustRoot, NULL, pRoot->pCert, NULL);
        if (FAILED(hr))
        {
            goto Cleanup;
        }
    }
    hr = TrustCertificate(*phTrust, pRoot->pCert, L"rootadded", pfAdded);
    if (hr == HRESULT_FROM_WIN32(ERROR_ELEVATION_REQUIRED))
    {
        NK_STEP_FAILED(pRun, hr, L"The root must be added to Local Cert Issuer: " NK_ELEVATION_HINT L".");
        goto Cleanup;
    }
    if (FAILED(hr))
    {
        NK_STEP_FAILED(pRun, hr, L"The root could not be added to Local Cert Issuer.");
        goto Cleanup;
    }
    NK_STEP(pRun, NkStepOk, L"%s", *pfAdded ? L"Root added to Local Cert Issuer." : L"Root already in Local Cert Issuer.");
    ListOtherCertificates(pRun, *phTrust, szRootSha1, pszState);

Cleanup:
    if (pThere != NULL)
    {
        (VOID)CertFreeCertificateContext(pThere);
    }
    return hr;
}

// 3. the local IdP and PKU2U online identities
_Must_inspect_result_
static HRESULT ConnectSettings(_In_ NK_CONNECT_RUN* pRun, _In_opt_z_ PCWSTR pszState)
{
    BOOL fIdp = FALSE;
    BOOL fOnlineId = FALSE;
    HRESULT hr = SetDword(pszState, L"enabled", NK_LOCAL_IDP_KEY, L"Enabled", &fIdp);

    if (SUCCEEDED(hr))
    {
        hr = SetDword(pszState, L"onlineid", NK_PKU2U_KEY, L"AllowOnlineID", &fOnlineId);
    }
    if (hr == HRESULT_FROM_WIN32(ERROR_ELEVATION_REQUIRED))
    {
        NK_STEP_FAILED(pRun, hr, L"The local identity provider and PKU2U online identities must be enabled: " NK_ELEVATION_HINT L".");
        goto Cleanup;
    }
    if (FAILED(hr))
    {
        NK_STEP_FAILED(pRun, hr, L"The local identity provider or PKU2U online identities could not be enabled.");
        goto Cleanup;
    }
    if (fIdp || fOnlineId)
    {
        NK_STEP(pRun, NkStepOk, L"Local identity provider and PKU2U online identities enabled.");
    }
    else
    {
        NK_STEP(pRun, NkStepOk, L"Local identity provider and PKU2U online identities already enabled.");
    }

Cleanup:
    return hr;
}

// 4. the card, as the credential for the target
_Must_inspect_result_
static HRESULT ConnectCredential(_In_ NK_CONNECT_RUN* pRun, _In_opt_z_ PCWSTR pszState, _In_ const NK_FOUND_CARD* pCard, _In_z_ PCWSTR szHost,
    _In_ DWORD dwFlags)
{
    HRESULT hr = S_OK;

    if ((dwFlags & (NK_CONNECT_POWERSHELL | NK_CONNECT_FILES | NK_CONNECT_MANAGE)) == 0 && HasSavedRdpCredential(szHost))
    {
        hr = HRESULT_FROM_WIN32(ERROR_ALREADY_EXISTS);
        NK_STEP_FAILED(pRun, hr, L"A saved Remote Desktop credential for %s would make mstsc send a password: delete it (cmdkey /delete:TERMSRV/%s).",
            szHost, szHost);
        goto Cleanup;
    }
    hr = SaveUserCertificate(pszState, pCard);
    if (SUCCEEDED(hr))
    {
        hr = SaveHostCredential(pszState, pCard, szHost);
    }
    if (FAILED(hr))
    {
        NK_STEP_FAILED(pRun, hr, L"The card could not be saved as the credential for %s.", szHost);
        goto Cleanup;
    }
    NK_STEP(pRun, NkStepOk, L"Card saved as the credential for %s, without PIN.", szHost);

Cleanup:
    return hr;
}

// 5. the acceptor of the target: added once, read from the target itself
_Must_inspect_result_
static HRESULT ConnectAcceptor(_In_ NK_CONNECT_RUN* pRun, _In_ HCERTSTORE hTrust, _In_opt_z_ PCWSTR pszState, _In_z_ PCWSTR szHost, _In_ DWORD dwFlags,
    _Inout_ BOOL* pfTrustChanged)
{
    WCHAR szPrevious[NK_SHA1_HEX_CCH];
    PCCERT_CONTEXT pPinned = NULL;
    BOOL fWasAdded = FindAddedAcceptor(pszState, szHost, szPrevious);
    HRESULT hr = S_OK;

    if (!fWasAdded)
    {
        szPrevious[0] = L'\0';
    }
    if ((dwFlags & NK_CONNECT_RETRIEVE) == 0 && fWasAdded)
    {
        pPinned = FindBySha1(hTrust, szPrevious);
    }
    if (pPinned != NULL)
    {
        NK_STEP(pRun, NkStepOk, L"Acceptor certificate of %s pinned (%s).", szHost, szPrevious);
        goto Cleanup;
    }
    if (!NkIsElevated())
    {
        hr = HRESULT_FROM_WIN32(ERROR_ELEVATION_REQUIRED);
        NK_STEP_FAILED(pRun, hr, L"%s is not added yet: Add it (elevated: its acceptor certificate is read from it and pinned).", szHost);
        goto Cleanup;
    }
    hr = RetrieveAcceptor(pRun, hTrust, szHost, (dwFlags & NK_CONNECT_WINRM) != 0, fWasAdded ? szPrevious : NULL);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    *pfTrustChanged = TRUE;

Cleanup:
    if (pPinned != NULL)
    {
        (VOID)CertFreeCertificateContext(pPinned);
    }
    return hr;
}

// 6. priming: the first PKU2U exchange after a boot or a change fails, the second goes through
_Must_inspect_result_
static HRESULT ConnectPrime(_In_ NK_CONNECT_RUN* pRun, _In_z_ PCWSTR szHost)
{
    WCHAR szError[256];
    HRESULT hr = Prime(szHost);

    if (FAILED(hr))
    {
        hr = Prime(szHost);
    }
    if (FAILED(hr))
    {
        NkFormatError(hr, szError, ARRAYSIZE(szError));
        NK_STEP_FAILED(pRun, hr, L"PKU2U cannot start an exchange for %s: %s The root may not be loaded by LSASS yet: restart this machine once.",
            szHost, szError);
        goto Cleanup;
    }
    NK_STEP(pRun, NkStepOk, L"PKU2U starts an exchange for %s.", szHost);

Cleanup:
    return hr;
}

// over the network, UAC gives a local administrator other than the built-in one a filtered token
static VOID WarnFilteredToken(_In_ NK_CONNECT_RUN* pRun, _In_z_ PCWSTR szHost, _In_z_ PCWSTR szAccount, _In_ BOOL fPowerShell)
{
    if (_wcsicmp(szAccount, NK_DEFAULT_ACCOUNT) == 0)
    {
        return;
    }
    if (fPowerShell)
    {
        NK_STEP(pRun, NkStepWarning, L"PowerShell remoting as \"%s\": if %s answers Access is denied, it needs the built-in Administrator "
            L"as crisis account, or LocalAccountTokenFilterPolicy = 1.", szAccount, szHost);
    }
    else
    {
        NK_STEP(pRun, NkStepWarning, L"As \"%s\": if %s answers Access is denied, it needs the built-in Administrator as crisis account, "
            L"or LocalAccountTokenFilterPolicy = 1.", szAccount, szHost);
    }
}

_Must_inspect_result_
static HRESULT ConnectPowerShell(_In_ NK_CONNECT_RUN* pRun, _In_z_ PCWSTR szHost, _In_z_ PCWSTR szAccount, _In_ BOOL fLaunch)
{
    HRESULT hr = S_OK;

    if (!NkConnectTrustsHost(szHost))
    {
        hr = HRESULT_FROM_WIN32(ERROR_ELEVATION_REQUIRED);
        NK_STEP_FAILED(pRun, hr, L"%s is not in TrustedHosts of WinRM: " NK_ELEVATION_HINT L".", szHost);
        goto Cleanup;
    }
    NK_STEP(pRun, NkStepOk, L"%s is in TrustedHosts of WinRM.", szHost);
    WarnFilteredToken(pRun, szHost, szAccount, TRUE);
    if (!fLaunch)
    {
        goto Cleanup;
    }
    hr = LaunchPowerShell(szHost);
    if (FAILED(hr))
    {
        NK_STEP_FAILED(pRun, hr, L"PowerShell could not be started.");
        goto Cleanup;
    }
    NK_STEP(pRun, NkStepOk, L"PowerShell started: Enter-PSSession %s. End the crisis (connect --cleanup) once it is over.", szHost);

Cleanup:
    return hr;
}

_Must_inspect_result_
static HRESULT ConnectFilesOrManage(_In_ NK_CONNECT_RUN* pRun, _In_z_ PCWSTR szHost, _In_z_ PCWSTR szAccount, _In_ BOOL fFiles, _In_ BOOL fLaunch)
{
    HRESULT hr = S_OK;

    WarnFilteredToken(pRun, szHost, szAccount, FALSE);
    if (!fLaunch)
    {
        goto Cleanup;
    }
    if (fFiles)
    {
        hr = LaunchFiles(szHost);
        if (FAILED(hr))
        {
            NK_STEP_FAILED(pRun, hr, L"The Explorer could not be opened.");
            goto Cleanup;
        }
        NK_STEP(pRun, NkStepOk, L"Explorer opened on \\\\%s\\C$. End the crisis (connect --cleanup) once it is over.", szHost);
    }
    else
    {
        hr = LaunchManage(szHost);
        if (FAILED(hr))
        {
            NK_STEP_FAILED(pRun, hr, L"Computer Management could not be started.");
            goto Cleanup;
        }
        NK_STEP(pRun, NkStepOk, L"Computer Management of %s started (its Event Viewer does not work this way: read the events through WMI). "
            L"End the crisis (connect --cleanup) once it is over.", szHost);
    }

Cleanup:
    return hr;
}

// 7. PowerShell remoting, the files or Computer Management, else mstsc
_Must_inspect_result_
static HRESULT ConnectLaunch(_In_ NK_CONNECT_RUN* pRun, _In_z_ PCWSTR szHost, _In_z_ PCWSTR szAccount, _In_ DWORD dwFlags)
{
    BOOL fLaunch = (dwFlags & NK_CONNECT_LAUNCH) != 0;
    HRESULT hr = S_OK;

    if ((dwFlags & NK_CONNECT_POWERSHELL) != 0)
    {
        hr = ConnectPowerShell(pRun, szHost, szAccount, fLaunch);
        goto Cleanup;
    }
    if ((dwFlags & (NK_CONNECT_FILES | NK_CONNECT_MANAGE)) != 0)
    {
        hr = ConnectFilesOrManage(pRun, szHost, szAccount, (dwFlags & NK_CONNECT_FILES) != 0, fLaunch);
        goto Cleanup;
    }
    if (!fLaunch)
    {
        goto Cleanup;
    }
    hr = LaunchMstsc(szHost);
    if (FAILED(hr))
    {
        NK_STEP_FAILED(pRun, hr, L"mstsc could not be started.");
        goto Cleanup;
    }
    NK_STEP(pRun, NkStepOk, L"mstsc /v:%s /restrictedadmin started. End the crisis (connect --cleanup) once it is over.", szHost);

Cleanup:
    return hr;
}

// LSASS reads Local Cert Issuer at its first PKU2U use after a boot and sees
// later changes only if the .Default store existed then, which it then watches
static VOID TrustWarning(_In_ NK_CONNECT_RUN* pRun, _In_ BOOL fTrustChanged, _In_ BOOL fWatched)
{
    if (!fTrustChanged)
    {
        return;
    }
    if (fWatched)
    {
        NK_STEP(pRun, NkStepWarning, L"Local Cert Issuer changed: if the logon fails, restart this machine once and connect again.");
    }
    else
    {
        NK_STEP(pRun, NkStepWarning, L"Local Cert Issuer did not exist: if PKU2U was used since this machine started, restart it once and connect again.");
    }
}

static BOOL DefaultStoreExists(VOID)
{
    HKEY hDefault = NULL;
    LSTATUS status = RegOpenKeyExW(HKEY_LOCAL_MACHINE, NK_TRUST_DEFAULT_KEY, 0, KEY_READ, &hDefault);

    if (status == ERROR_SUCCESS)
    {
        (VOID)RegCloseKey(hDefault);
    }
    else if (status != ERROR_FILE_NOT_FOUND)
    {
        NK_TRACE(NkTraceWarning, L"RegOpenKeyExW(HKLM\\%s) failed: %ld", NK_TRUST_DEFAULT_KEY, status);
    }
    return status == ERROR_SUCCESS;
}

_Must_inspect_result_
HRESULT NkRunConnect(_In_z_ PCWSTR szCertFile, _In_opt_z_ PCWSTR szHost, _In_ DWORD dwFlags, _In_opt_ const NK_TRUST* pTrust,
    _In_opt_ PFN_NK_STEP pfnStep, _In_opt_ PVOID pvContext)
{
    NK_CONNECT_RUN run = { pfnStep, pvContext, pTrust };
    NK_ROOT root = { 0 };
    NK_FOUND_CARD card = { 0 };
    HCERTSTORE hTrust = NULL;
    PWSTR pszState = NULL;
    WCHAR szAccount[NK_MAX_ACCOUNT + 1] = L"";
    BOOL fMachineOnly = (dwFlags & NK_CONNECT_MACHINE_ONLY) != 0;
    BOOL fPowerShell = (dwFlags & NK_CONNECT_POWERSHELL) != 0;
    BOOL fWatched = FALSE;
    BOOL fTrustChanged = FALSE;
    HRESULT hr = S_OK;

    // an IP address: the machine is added and its credential is saved under its name only
    if (szHost != NULL && NkHostIsIpAddress(szHost))
    {
        hr = NK_E_USAGE;
        NK_STEP_FAILED(&run, hr, L"%.80s is an IP address: type the name of the machine (the name Check this PC shows on it). A crisis "
            L"logon by IP address is not possible.", szHost);
        goto Cleanup;
    }
    if ((!fMachineOnly || (fPowerShell && szHost != NULL)) && (szHost == NULL || !IsHostName(szHost)))
    {
        hr = NK_TRACE_HR(NK_E_USAGE, L"connect to host \"%.80s\"", szHost != NULL ? szHost : L"");
        goto Cleanup;
    }
    hr = NkLoadRootCertificateFile(szCertFile, &root);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"NkLoadRootCertificateFile(%s)", szCertFile);
        goto Cleanup;
    }
    hr = ReadState(&pszState);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    if (!fMachineOnly)
    {
        hr = ConnectCard(&run, &root, &card, szAccount, ARRAYSIZE(szAccount));
        if (FAILED(hr))
        {
            goto Cleanup;
        }
    }
    // read before the root is added, which may create the store
    fWatched = DefaultStoreExists();
    hr = ConnectRoot(&run, &root, pszState, &hTrust, &fTrustChanged);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    hr = ConnectSettings(&run, pszState);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    hr = ConnectSpnPrefix(&run);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    if (fMachineOnly || szHost == NULL)
    {
        // and the host PowerShell remoting goes to
        if (fPowerShell && szHost != NULL)
        {
            hr = AddTrustedHost(&run, pszState, szHost);
            if (FAILED(hr))
            {
                goto Cleanup;
            }
        }
        TrustWarning(&run, fTrustChanged, fWatched);
        goto Cleanup;
    }
    hr = ConnectCredential(&run, pszState, &card, szHost, dwFlags);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    hr = ConnectAcceptor(&run, hTrust, pszState, szHost, dwFlags, &fTrustChanged);
    if (FAILED(hr) || (dwFlags & NK_CONNECT_RETRIEVE) != 0)
    {
        goto Cleanup;
    }
    hr = ConnectPrime(&run, szHost);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    hr = ConnectLaunch(&run, szHost, szAccount, dwFlags);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    TrustWarning(&run, fTrustChanged, fWatched);

Cleanup:
    NkConnectFreeCard(&card);
    if (hTrust != NULL)
    {
        (VOID)CertCloseStore(hTrust, 0);
    }
    NkFree(pszState);
    NkFreeRoot(&root);
    return hr;
}

// --- cleanup --------------------------------------------------------------------------------

_Must_inspect_result_
static HRESULT RemoveBySha1(_In_ HCERTSTORE hStore, _In_z_ PCWSTR szSha1)
{
    HRESULT hr = S_OK;
    PCCERT_CONTEXT pCert = FindBySha1(hStore, szSha1);

    if (pCert == NULL)
    {
        goto Cleanup;
    }
    // frees the context, even on failure
    if (!CertDeleteCertificateFromStore(pCert))
    {
        hr = NK_TRACE_HR(NkHrLast(), L"CertDeleteCertificateFromStore(%s)", szSha1);
        goto Cleanup;
    }

Cleanup:
    return hr;
}

// what a cleanup line says, done or not; a failed line also carries its code (NK_STEP_RESULT)
static PCWSTR Undone(_In_ HRESULT hr, _In_ BOOL fRestore)
{
    PCWSTR sz = NULL;

    if (SUCCEEDED(hr))
    {
        sz = fRestore ? L"restored" : L"removed";
    }
    else
    {
        sz = fRestore ? L"NOT restored" : L"NOT removed";
    }
    return sz;
}

typedef struct _NK_CLEANUP_STORES {
    HCERTSTORE hTrust;          // machine state: Local Cert Issuer
    HRESULT hrTrust;
    HCERTSTORE hMy;             // user state: CurrentUser\My
    HRESULT hrMy;
} NK_CLEANUP_STORES;

// One line of a state file undone; S_FALSE: not a line of a change.
_Must_inspect_result_
static HRESULT UndoLine(_In_ NK_CONNECT_RUN* pRun, _In_ const NK_CLEANUP_STORES* pStores, _In_z_ PCWSTR szKey, _In_z_ PCWSTR szValue)
{
    HRESULT hr = S_OK;

    if (wcscmp(szKey, L"credman") == 0)
    {
        if (!CredDeleteW(szValue, CRED_TYPE_DOMAIN_CERTIFICATE, 0) && GetLastError() != ERROR_NOT_FOUND)
        {
            hr = NK_TRACE_HR(NkHrLast(), L"CredDeleteW(%s)", szValue);
        }
        NK_STEP_RESULT(pRun, hr, L"Certificate credential for %s %s.", szValue, Undone(hr, FALSE));
    }
    else if (wcscmp(szKey, L"usercert") == 0)
    {
        hr = (pStores->hMy != NULL) ? RemoveBySha1(pStores->hMy, szValue) : pStores->hrMy;
        NK_STEP_RESULT(pRun, hr, L"Crisis certificate %s %s from the user store.", szValue, Undone(hr, FALSE));
    }
    else if (wcscmp(szKey, L"pinned") == 0 || wcscmp(szKey, L"rootadded") == 0)
    {
        hr = (pStores->hTrust != NULL) ? RemoveBySha1(pStores->hTrust, szValue) : pStores->hrTrust;
        NK_STEP_RESULT(pRun, hr, L"%s %s %s from Local Cert Issuer.", szKey[0] == L'p' ? L"Acceptor certificate" : L"Root", szValue, Undone(hr, FALSE));
    }
    else if (wcscmp(szKey, L"enabled") == 0)
    {
        hr = RestoreDword(NK_LOCAL_IDP_KEY, L"Enabled", szValue);
        NK_STEP_RESULT(pRun, hr, L"Local identity provider %s (%s).", Undone(hr, TRUE), szValue);
    }
    else if (wcscmp(szKey, L"onlineid") == 0)
    {
        hr = RestoreDword(NK_PKU2U_KEY, L"AllowOnlineID", szValue);
        NK_STEP_RESULT(pRun, hr, L"PKU2U online identities %s (%s).", Undone(hr, TRUE), szValue);
    }
    else if (wcscmp(szKey, L"trustedhosts") == 0)
    {
        hr = RestoreTrustedHosts(szValue);
        NK_STEP_RESULT(pRun, hr, L"TrustedHosts of WinRM %s (%s).", Undone(hr, TRUE), szValue[0] != L'\0' ? szValue : L"empty");
    }
    else
    {
        // acceptor=: which machines were added, nothing to undo
        hr = S_FALSE;
    }
    return hr;
}

// Undoes the changes of one state file; it is deleted once all are undone.
_Must_inspect_result_
static HRESULT CleanupStateFile(_In_ NK_CONNECT_RUN* pRun, _In_ BOOL fUser, _Inout_ BOOL* pfAny)
{
    NK_CLEANUP_STORES stores = { NULL, S_OK, NULL, S_OK };
    PWSTR pszState = NULL;
    PWSTR pContext = NULL;
    WCHAR szPath[MAX_PATH];
    HRESULT hrAll = S_OK;
    HRESULT hr = StatePath(fUser, szPath, FALSE);

    if (FAILED(hr))
    {
        goto Cleanup;
    }
    hr = ReadStateFile(fUser, &pszState);
    if (FAILED(hr) || pszState == NULL)
    {
        goto Cleanup;
    }
    *pfAny = TRUE;
    if (fUser)
    {
        stores.hMy = CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, 0, CERT_SYSTEM_STORE_CURRENT_USER, L"My");
        if (stores.hMy == NULL)
        {
            stores.hrMy = NK_TRACE_HR(NkHrLast(), L"CertOpenStore(CurrentUser\\My)");
        }
    }
    else
    {
        stores.hrTrust = OpenTrustStore(&stores.hTrust);
        if (FAILED(stores.hrTrust))
        {
            stores.hTrust = NULL;
        }
    }
    for (PWSTR pLine = wcstok_s(pszState, L"\r\n", &pContext); pLine != NULL; pLine = wcstok_s(NULL, L"\r\n", &pContext))
    {
        PWSTR pValue = wcschr(pLine, L'=');
        if (pValue == NULL)
        {
            continue;
        }
        *pValue++ = L'\0';
        HRESULT hrLine = UndoLine(pRun, &stores, pLine, pValue);
        if (FAILED(hrLine) && SUCCEEDED(hrAll))
        {
            hrAll = hrLine;
        }
    }
    hr = hrAll;
    // kept when something could not be undone, for another try
    if (SUCCEEDED(hr) && !DeleteFileW(szPath))
    {
        hr = NK_TRACE_HR(NkHrLast(), L"DeleteFileW(%s)", szPath);
        goto Cleanup;
    }

Cleanup:
    if (stores.hTrust != NULL)
    {
        (VOID)CertCloseStore(stores.hTrust, 0);
    }
    if (stores.hMy != NULL)
    {
        (VOID)CertCloseStore(stores.hMy, 0);
    }
    NkFree(pszState);
    return hr;
}

_Must_inspect_result_
HRESULT NkRunConnectCleanup(_In_ BOOL fUserOnly, _In_opt_ PFN_NK_STEP pfnStep, _In_opt_ PVOID pvContext)
{
    NK_CONNECT_RUN run = { pfnStep, pvContext, NULL };
    BOOL fAny = fUserOnly && NkConnectHasMachineState();
    HRESULT hrMachine = S_OK;
    HRESULT hrUser = CleanupStateFile(&run, TRUE, &fAny);

    if (!fUserOnly)
    {
        // not elevated: the machine changes are left as they are, not half undone
        if (!NkIsElevated() && NkConnectHasMachineState())
        {
            fAny = TRUE;
            hrMachine = HRESULT_FROM_WIN32(ERROR_ELEVATION_REQUIRED);
        }
        else
        {
            hrMachine = CleanupStateFile(&run, FALSE, &fAny);
        }
    }
    if (hrMachine == HRESULT_FROM_WIN32(ERROR_ELEVATION_REQUIRED) || hrMachine == E_ACCESSDENIED || hrMachine == HRESULT_FROM_WIN32(ERROR_ACCESS_DENIED))
    {
        NK_STEP_FAILED(&run, hrMachine, L"Undoing the machine changes needs elevation (End the crisis in the window asks for it, or connect --cleanup "
            L"as an administrator).");
    }
    if (!fAny)
    {
        NK_STEP(&run, NkStepOk, L"Nothing to clean up.");
    }
    return FAILED(hrUser) ? hrUser : hrMachine;
}

BOOL NkConnectHasMachineState(VOID)
{
    WCHAR szPath[MAX_PATH];
    BOOL fHas = FALSE;

    if (SUCCEEDED(StatePath(FALSE, szPath, FALSE)))
    {
        fHas = NkFileExists(szPath);
    }
    return fHas;
}

// --- retrieve server PKU2U certificate ------------------------------------------------------

// A stand-in for the workstation's Local Cert Issuer, named like the issuer of
// the acceptor: the target presents a certificate only when the workstation
// announces its issuer name in the PKU2U exchange. Self-signed without CA
// rights, so that pinned it cannot issue logons; its key is not kept.
_Must_inspect_result_
static HRESULT MakeStandIn(_In_ PCERT_NAME_BLOB pName, _Outptr_ PCCERT_CONTEXT* ppCert)
{
    NCRYPT_PROV_HANDLE hProvider = 0;
    NCRYPT_KEY_HANDLE hKey = 0;
    CRYPT_BIT_BLOB usage = { 0 };
    BYTE bUsage = CERT_DIGITAL_SIGNATURE_KEY_USAGE;
    CERT_EXTENSION extension = { szOID_KEY_USAGE, TRUE };
    CERT_EXTENSIONS extensions = { 1, &extension };
    // SHA-1 is the default, and a trust anchor signed with it is not announced
    CRYPT_ALGORITHM_IDENTIFIER algorithm = { szOID_RSA_SHA256RSA };
    SYSTEMTIME start;
    SYSTEMTIME end;
    FILETIME ft;
    ULARGE_INTEGER uli;
    DWORD dwBits = 2048;
    PCCERT_CONTEXT pSelf = NULL;
    HRESULT hr = S_OK;

    *ppCert = NULL;
    usage.cbData = 1;
    usage.pbData = &bUsage;
    if (!CryptEncodeObjectEx(X509_ASN_ENCODING, X509_KEY_USAGE, &usage, CRYPT_ENCODE_ALLOC_FLAG, NULL, &extension.Value.pbData,
        &extension.Value.cbData))
    {
        hr = NK_TRACE_HR(NkHrLast(), L"CryptEncodeObjectEx(key usage)");
        extension.Value.pbData = NULL;
        goto Cleanup;
    }
    // an ephemeral key: no name, nothing left on disk
    hr = (HRESULT)NCryptOpenStorageProvider(&hProvider, MS_KEY_STORAGE_PROVIDER, 0);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"NCryptOpenStorageProvider(%s)", MS_KEY_STORAGE_PROVIDER);
        hProvider = 0;
        goto Cleanup;
    }
    hr = (HRESULT)NCryptCreatePersistedKey(hProvider, &hKey, BCRYPT_RSA_ALGORITHM, NULL, 0, 0);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"NCryptCreatePersistedKey(ephemeral)");
        hKey = 0;
        goto Cleanup;
    }
    hr = (HRESULT)NCryptSetProperty(hKey, NCRYPT_LENGTH_PROPERTY, (PBYTE)&dwBits, sizeof(dwBits), 0);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"NCryptSetProperty(NCRYPT_LENGTH_PROPERTY, %lu)", dwBits);
        goto Cleanup;
    }
    hr = (HRESULT)NCryptFinalizeKey(hKey, 0);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"NCryptFinalizeKey(ephemeral)");
        goto Cleanup;
    }
    // valid from an hour ago (clocks apart) for two days
    GetSystemTimeAsFileTime(&ft);
    uli.LowPart = ft.dwLowDateTime;
    uli.HighPart = ft.dwHighDateTime;
    uli.QuadPart -= 3600ULL * 10000000ULL;
    ft.dwLowDateTime = uli.LowPart;
    ft.dwHighDateTime = uli.HighPart;
    if (!FileTimeToSystemTime(&ft, &start))
    {
        hr = NK_TRACE_HR(NkHrLast(), L"FileTimeToSystemTime(start)");
        goto Cleanup;
    }
    uli.QuadPart += 2 * 24 * 3600ULL * 10000000ULL;
    ft.dwLowDateTime = uli.LowPart;
    ft.dwHighDateTime = uli.HighPart;
    if (!FileTimeToSystemTime(&ft, &end))
    {
        hr = NK_TRACE_HR(NkHrLast(), L"FileTimeToSystemTime(end)");
        goto Cleanup;
    }
    pSelf = CertCreateSelfSignCertificate(hKey, pName, CERT_CREATE_SELFSIGN_NO_KEY_INFO, NULL, &algorithm, &start, &end, &extensions);
    if (pSelf == NULL)
    {
        hr = NK_TRACE_HR(NkHrLast(), L"CertCreateSelfSignCertificate(stand-in)");
        goto Cleanup;
    }
    // a copy without the key handle, which goes with the key
    *ppCert = CertCreateCertificateContext(X509_ASN_ENCODING, pSelf->pbCertEncoded, pSelf->cbCertEncoded);
    if (*ppCert == NULL)
    {
        hr = NK_TRACE_HR(NkHrLast(), L"CertCreateCertificateContext(stand-in)");
        goto Cleanup;
    }

Cleanup:
    if (pSelf != NULL)
    {
        (VOID)CertFreeCertificateContext(pSelf);
    }
    if (hKey != 0)
    {
        (VOID)NCryptFreeObject(hKey);
    }
    if (hProvider != 0)
    {
        (VOID)NCryptFreeObject(hProvider);
    }
    if (extension.Value.pbData != NULL)
    {
        (VOID)LocalFree(extension.Value.pbData);
    }
    return hr;
}

// CN=<first label>: the name the enrolment script gives its acceptor. The
// acceptor matches issuer names byte for byte: PrintableString (CertStrToName,
// TermService) or UTF8String (New-SelfSignedCertificate, the enrolment script).
_Must_inspect_result_
static HRESULT ShortName(_In_z_ PCWSTR szName, _In_ BOOL fUtf8, _Out_ CERT_NAME_BLOB* pBlob)
{
    WCHAR szX500[NK_MAX_HOST + 8];
    DWORD dwType = CERT_X500_NAME_STR;
    HRESULT hr = StringCchPrintfW(szX500, ARRAYSIZE(szX500), L"CN=\"%s\"", szName);

    pBlob->cbData = 0;
    pBlob->pbData = NULL;
    if (fUtf8)
    {
        dwType |= CERT_NAME_STR_FORCE_UTF8_DIR_STR_FLAG;
    }
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"StringCchPrintfW(CN=%s)", szName);
        goto Cleanup;
    }
    PWSTR pDot = wcschr(szX500, L'.');
    if (pDot != NULL)
    {
        pDot[0] = L'"';
        pDot[1] = L'\0';
    }
    if (!CertStrToNameW(X509_ASN_ENCODING, szX500, dwType, NULL, NULL, &pBlob->cbData, NULL))
    {
        hr = NK_TRACE_HR(NkHrLast(), L"CertStrToNameW(%s, size)", szX500);
        goto Cleanup;
    }
    pBlob->pbData = (PBYTE)NkAlloc(pBlob->cbData);
    if (pBlob->pbData == NULL)
    {
        hr = NK_TRACE_HR(E_OUTOFMEMORY, L"NkAlloc(%lu bytes)", pBlob->cbData);
        goto Cleanup;
    }
    if (!CertStrToNameW(X509_ASN_ENCODING, szX500, dwType, NULL, pBlob->pbData, &pBlob->cbData, NULL))
    {
        hr = NK_TRACE_HR(NkHrLast(), L"CertStrToNameW(%s)", szX500);
        goto Cleanup;
    }

Cleanup:
    if (FAILED(hr))
    {
        NkFree(pBlob->pbData);
        pBlob->pbData = NULL;
        pBlob->cbData = 0;
    }
    return hr;
}

// the names the acceptor may have as issuer, and what pins them for the exchange
typedef struct _NK_STAND_INS {
    CERT_NAME_BLOB rgShortName[2];
    PCERT_NAME_BLOB rgpName[NK_MAX_STAND_INS];
    DWORD cNames;
    PCCERT_CONTEXT rgpStandIn[NK_MAX_STAND_INS];
} NK_STAND_INS;

static VOID FreeStandIns(_Inout_ NK_STAND_INS* pStandIns)
{
    for (DWORD i = 0; i < NK_MAX_STAND_INS; i++)
    {
        if (pStandIns->rgpStandIn[i] != NULL)
        {
            (VOID)CertFreeCertificateContext(pStandIns->rgpStandIn[i]);
            pStandIns->rgpStandIn[i] = NULL;
        }
    }
    NkFree(pStandIns->rgShortName[0].pbData);
    NkFree(pStandIns->rgShortName[1].pbData);
    pStandIns->rgShortName[0].pbData = NULL;
    pStandIns->rgShortName[1].pbData = NULL;
}

// The target answers; the subject of its TLS certificate (the machine's own
// name, the issuer of the acceptor when it is that certificate) and
// CN=<computer name> in both encodings, as the enrolment script names its acceptor.
_Must_inspect_result_
static HRESULT CollectNames(_In_ NK_CONNECT_RUN* pRun, _In_ const NK_TRANSPORT* pTransport, _In_z_ PCWSTR szHost, _Inout_ NK_STAND_INS* pStandIns)
{
    WCHAR szName[256];
    WCHAR szSha1[NK_SHA1_HEX_CCH];
    WCHAR szCn[NK_MAX_HOST + 1] = L"";
    HRESULT hr = S_OK;
    PCCERT_CONTEXT pTls = NkTransportTlsCertificate(pTransport);

    if (pTls != NULL)
    {
        if (CertGetNameStringW(pTls, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, NULL, szName, ARRAYSIZE(szName)) <= 1)
        {
            szName[0] = L'\0';
        }
        hr = NkCertSha1Text(pTls, szSha1);
        if (FAILED(hr))
        {
            goto Cleanup;
        }
        NK_STEP(pRun, NkStepOk, L"Remote Desktop of %s answers, TLS certificate %s (%s).", szHost, szName, szSha1);
        pStandIns->rgpName[pStandIns->cNames++] = &pTls->pCertInfo->Subject;
        if (CertGetNameStringW(pTls, CERT_NAME_ATTR_TYPE, 0, szOID_COMMON_NAME, szCn, ARRAYSIZE(szCn)) <= 1)
        {
            szCn[0] = L'\0';
        }
    }
    else
    {
        NK_STEP(pRun, NkStepOk, L"WinRM of %s answers.", szHost);
        hr = StringCchCopyW(szCn, ARRAYSIZE(szCn), szHost);
        if (FAILED(hr))
        {
            NK_TRACE_HR(hr, L"StringCchCopyW(%s)", szHost);
            goto Cleanup;
        }
    }
    for (DWORD e = 0; e < ARRAYSIZE(pStandIns->rgShortName) && szCn[0] != L'\0'; e++)
    {
        // a name that cannot be encoded is only one fewer name to try
        if (FAILED(ShortName(szCn, e == 1, &pStandIns->rgShortName[e])))
        {
            continue;
        }
        BOOL fKnown = FALSE;
        for (DWORD i = 0; i < pStandIns->cNames && !fKnown; i++)
        {
            fKnown = CertCompareCertificateName(X509_ASN_ENCODING, pStandIns->rgpName[i], &pStandIns->rgShortName[e]);
        }
        if (!fKnown && pStandIns->cNames < NK_MAX_STAND_INS)
        {
            pStandIns->rgpName[pStandIns->cNames++] = &pStandIns->rgShortName[e];
        }
    }

Cleanup:
    return hr;
}

// The stand-ins removed once the exchange is over. They are recorded as pinned
// in the state, so a failure here is undone by the cleanup; it is shown, not hidden.
_Must_inspect_result_
static HRESULT UnpinStandIns(_In_ NK_CONNECT_RUN* pRun, _In_ HCERTSTORE hTrust, _In_ const NK_STAND_INS* pStandIns)
{
    WCHAR szSha1[NK_SHA1_HEX_CCH];
    HRESULT hrAll = S_OK;

    for (DWORD i = 0; i < pStandIns->cNames; i++)
    {
        if (pStandIns->rgpStandIn[i] == NULL)
        {
            continue;
        }
        HRESULT hr = NkCertSha1Text(pStandIns->rgpStandIn[i], szSha1);
        if (SUCCEEDED(hr))
        {
            hr = RemoveBySha1(hTrust, szSha1);
        }
        if (FAILED(hr))
        {
            NK_STEP_FAILED(pRun, hr, L"The stand-in certificate %s is still in Local Cert Issuer: End the crisis (connect --cleanup) removes it.", szSha1);
            if (SUCCEEDED(hrAll))
            {
                hrAll = hr;
            }
        }
    }
    return hrAll;
}

// the acceptor read from the target: no CA rights, validated, recorded as added, pinned
_Must_inspect_result_
static HRESULT PinAcceptor(_In_ NK_CONNECT_RUN* pRun, _In_ HCERTSTORE hTrust, _In_z_ PCWSTR szHost, _In_ PCCERT_CONTEXT pAcceptor,
    _In_opt_z_ PCWSTR szPrevious)
{
    WCHAR szName[256];
    WCHAR szSha1[NK_SHA1_HEX_CCH];
    WCHAR szLine[NK_MAX_HOST + 48];
    BOOL fAdded = FALSE;
    HRESULT hr = NkCertSha1Text(pAcceptor, szSha1);

    if (FAILED(hr))
    {
        goto Cleanup;
    }
    if (CertGetNameStringW(pAcceptor, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, NULL, szName, ARRAYSIZE(szName)) <= 1)
    {
        szName[0] = L'\0';
    }
    NK_STEP(pRun, NkStepOk, L"Acceptor certificate of %s: %s, thumbprint %s; it signed the reply of the target.", szHost, szName, szSha1);
    // pinned, a certificate with CA rights would issue logons for every local account
    if (NkHasCaRights(pAcceptor))
    {
        hr = NK_E_ACCEPTOR_CA;
        NK_STEP_FAILED(pRun, hr, L"The certificate has CA rights: pinned, it would be a logon CA. Refused.");
        goto Cleanup;
    }
    hr = ValidateTrust(pRun, NkTrustAcceptor, szHost, pAcceptor, szPrevious);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    hr = StringCchPrintfW(szLine, ARRAYSIZE(szLine), L"%s:%s", szHost, szSha1);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"StringCchPrintfW(%s:%s)", szHost, szSha1);
    }
    if (SUCCEEDED(hr))
    {
        hr = Record(L"acceptor", szLine);
    }
    if (SUCCEEDED(hr))
    {
        hr = TrustCertificate(hTrust, pAcceptor, L"pinned", &fAdded);
    }
    if (FAILED(hr))
    {
        NK_STEP_FAILED(pRun, hr, L"The acceptor certificate of %s could not be pinned.", szHost);
        goto Cleanup;
    }
    NK_STEP(pRun, NkStepOk, L"%s added: its acceptor certificate is pinned.", szHost);

Cleanup:
    return hr;
}

// The way to the PKU2U exchange of the target: Remote Desktop, else WinRM. Both
// carry the same exchange, so the certificate read does not depend on the one
// that answers; Check this PC turns on both.
_Must_inspect_result_
static HRESULT OpenTransport(_In_ NK_CONNECT_RUN* pRun, _In_z_ PCWSTR szHost, _In_ BOOL fWinRmOnly,
    _Outptr_result_nullonfailure_ NK_TRANSPORT** ppTransport)
{
    WCHAR szError[256];
    HRESULT hr = S_OK;

    *ppTransport = NULL;
    if (!fWinRmOnly)
    {
        hr = NkTransportOpen(NkTransportRdp, szHost, ppTransport);
        if (SUCCEEDED(hr))
        {
            goto Cleanup;
        }
        *ppTransport = NULL;
        NkFormatError(hr, szError, ARRAYSIZE(szError));
        NK_STEP(pRun, NkStepWarning, L"%s: Remote Desktop with NLA does not answer on TCP 3389 (%s): trying WinRM.", szHost, szError);
    }
    hr = NkTransportOpen(NkTransportWinRm, szHost, ppTransport);
    if (FAILED(hr))
    {
        *ppTransport = NULL;
        if (fWinRmOnly)
        {
            NK_STEP_FAILED(pRun, hr, L"%s: WinRM does not answer on TCP 5985.", szHost);
        }
        else
        {
            NK_STEP_FAILED(pRun, hr, L"%s answers neither Remote Desktop with NLA (TCP 3389) nor WinRM (TCP 5985): run Check this PC "
                L"on it.", szHost);
        }
        goto Cleanup;
    }

Cleanup:
    return hr;
}

// The acceptor certificate of the target, read from its PKU2U reply, then
// pinned and recorded as added: stand-ins named like its issuer are pinned for
// the exchange only. The card is already saved for the target.
_Must_inspect_result_
static HRESULT RetrieveAcceptor(_In_ NK_CONNECT_RUN* pRun, _In_ HCERTSTORE hTrust, _In_z_ PCWSTR szHost, _In_ BOOL fWinRmOnly,
    _In_opt_z_ PCWSTR szPrevious)
{
    NK_TRANSPORT* pTransport = NULL;
    PCCERT_CONTEXT pAcceptor = NULL;
    NK_STAND_INS standIns;
    WCHAR szError[256];
    BOOL fAdded = FALSE;
    HRESULT hrUnpin = S_OK;
    HRESULT hr = S_OK;

    ZeroMemory(&standIns, sizeof(standIns));
    hr = OpenTransport(pRun, szHost, fWinRmOnly, &pTransport);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    hr = CollectNames(pRun, pTransport, szHost, &standIns);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    for (DWORD i = 0; i < standIns.cNames && SUCCEEDED(hr); i++)
    {
        hr = MakeStandIn(standIns.rgpName[i], &standIns.rgpStandIn[i]);
        if (SUCCEEDED(hr))
        {
            hr = TrustCertificate(hTrust, standIns.rgpStandIn[i], L"pinned", &fAdded);
        }
    }
    if (FAILED(hr))
    {
        NK_STEP_FAILED(pRun, hr, L"The stand-in certificates could not be pinned.");
        hrUnpin = UnpinStandIns(pRun, hTrust, &standIns);
        goto Cleanup;
    }

    // the exchange, stopped once the acceptor presented its certificate
    hr = NkRetrieveServerPku2uCertificate(pTransport, &pAcceptor);
    if (FAILED(hr))
    {
        pAcceptor = NULL;
    }
    hrUnpin = UnpinStandIns(pRun, hTrust, &standIns);
    if (FAILED(hr))
    {
        NkFormatError(hr, szError, ARRAYSIZE(szError));
        NK_STEP_FAILED(pRun, hr, L"%s presented no certificate (%s): no acceptor named like the machine, or this workstation's LSASS has "
            L"not read Local Cert Issuer since its last change (restart it).", szHost, szError);
        goto Cleanup;
    }
    if (FAILED(hrUnpin))
    {
        hr = hrUnpin;
        goto Cleanup;
    }
    hr = PinAcceptor(pRun, hTrust, szHost, pAcceptor, szPrevious);

Cleanup:
    // read on every path: a stand-in left pinned fails the run
    if (FAILED(hrUnpin) && SUCCEEDED(hr))
    {
        hr = hrUnpin;
    }
    FreeStandIns(&standIns);
    if (pAcceptor != NULL)
    {
        (VOID)CertFreeCertificateContext(pAcceptor);
    }
    NkTransportClose(pTransport);
    return hr;
}

_Must_inspect_result_
HRESULT NkRunRetrieveServerCertificate(_In_z_ PCWSTR szCertFile, _In_z_ PCWSTR szHost, _In_ BOOL fWinRm, _In_opt_z_ PCWSTR szOutFile,
    _In_opt_ const NK_TRUST* pTrust, _In_opt_ PFN_NK_STEP pfnStep, _In_opt_ PVOID pvContext)
{
    NK_CONNECT_RUN run = { pfnStep, pvContext, pTrust };
    PWSTR pszState = NULL;
    HCERTSTORE hTrust = NULL;
    PCCERT_CONTEXT pCert = NULL;
    WCHAR szSha1[NK_SHA1_HEX_CCH];
    HRESULT hr = S_OK;

    if (!NkIsElevated())
    {
        hr = HRESULT_FROM_WIN32(ERROR_ELEVATION_REQUIRED);
        NK_STEP_FAILED(&run, hr, L"Adding %s pins its acceptor certificate in Local Cert Issuer: this needs elevation.", szHost);
        goto Cleanup;
    }
    hr = NkRunConnect(szCertFile, szHost, NK_CONNECT_RETRIEVE | (fWinRm ? NK_CONNECT_WINRM : 0), pTrust, pfnStep, pvContext);
    if (FAILED(hr) || szOutFile == NULL)
    {
        goto Cleanup;
    }
    // the certificate just added, as pinned
    hr = ReadStateFile(FALSE, &pszState);
    if (SUCCEEDED(hr))
    {
        hr = OpenTrustStore(&hTrust);
    }
    if (SUCCEEDED(hr))
    {
        if (FindAddedAcceptor(pszState, szHost, szSha1))
        {
            pCert = FindBySha1(hTrust, szSha1);
        }
        if (pCert == NULL)
        {
            hr = NK_TRACE_WIN32(ERROR_NOT_FOUND, L"acceptor certificate of %s in Local Cert Issuer", szHost);
        }
    }
    if (SUCCEEDED(hr))
    {
        hr = NkWriteFileReplace(szOutFile, pCert->pbCertEncoded, pCert->cbCertEncoded);
        if (FAILED(hr))
        {
            NK_TRACE_HR(hr, L"NkWriteFileReplace(%s)", szOutFile);
        }
    }
    if (FAILED(hr))
    {
        NK_STEP_FAILED(&run, hr, L"%s could not be written.", szOutFile);
        goto Cleanup;
    }

Cleanup:
    if (pCert != NULL)
    {
        (VOID)CertFreeCertificateContext(pCert);
    }
    if (hTrust != NULL)
    {
        (VOID)CertCloseStore(hTrust, 0);
    }
    NkFree(pszState);
    return hr;
}

// a host of an acceptor= line, reported once at its first line, with the certificate added last
static VOID ReportMachine(_In_z_ PCWSTR pszState, _In_ PCWSTR pLine, _In_z_ PCWSTR szHost, _In_opt_ HCERTSTORE hTrust,
    _In_ PFN_NK_MACHINE pfnMachine, _In_opt_ PVOID pvContext)
{
    WCHAR szSha1[NK_SHA1_HEX_CCH];
    PCCERT_CONTEXT pCert = NULL;
    size_t cchHost = wcslen(szHost);
    BOOL fFirst = TRUE;

    for (PCWSTR q = wcsstr(pszState, L"acceptor="); q != NULL && q < pLine && fFirst; q = wcsstr(q + 9, L"acceptor="))
    {
        fFirst = !(_wcsnicmp(q + 9, szHost, cchHost) == 0 && q[9 + cchHost] == L':');
    }
    if (!fFirst || !FindAddedAcceptor(pszState, szHost, szSha1))
    {
        goto Cleanup;
    }
    if (hTrust != NULL)
    {
        pCert = FindBySha1(hTrust, szSha1);
    }
    pfnMachine(pvContext, szHost, szSha1, pCert != NULL);

Cleanup:
    if (pCert != NULL)
    {
        (VOID)CertFreeCertificateContext(pCert);
    }
}

_Must_inspect_result_
HRESULT NkConnectListMachines(_In_ PFN_NK_MACHINE pfnMachine, _In_opt_ PVOID pvContext)
{
    PWSTR pszState = NULL;
    HCERTSTORE hTrust = NULL;
    WCHAR szHost[NK_MAX_HOST + 1];
    HRESULT hr = ReadStateFile(FALSE, &pszState);

    if (FAILED(hr) || pszState == NULL)
    {
        goto Cleanup;
    }
    hTrust = OpenTrustStoreReadOnly();
    for (PCWSTR p = pszState; *p != L'\0'; )
    {
        PCWSTR pEnd = wcspbrk(p, L"\r\n");
        size_t cch = (pEnd != NULL) ? (size_t)(pEnd - p) : wcslen(p);
        PCWSTR pColon = NULL;
        if (cch > 9 && wcsncmp(p, L"acceptor=", 9) == 0)
        {
            pColon = wcschr(p + 9, L':');
        }
        if (pColon != NULL && pColon < p + cch && (size_t)(pColon - p - 9) <= NK_MAX_HOST &&
            SUCCEEDED(StringCchCopyNW(szHost, ARRAYSIZE(szHost), p + 9, (size_t)(pColon - p - 9))))
        {
            ReportMachine(pszState, p, szHost, hTrust, pfnMachine, pvContext);
        }
        p += cch;
        while (*p == L'\r' || *p == L'\n')
        {
            p++;
        }
    }

Cleanup:
    if (hTrust != NULL)
    {
        (VOID)CertCloseStore(hTrust, 0);
    }
    NkFree(pszState);
    return hr;
}
