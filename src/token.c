// A NeversKey whose key is born on the token and never leaves it: the TPM of
// the workstation, or a PIV card (YubiKey; the test build lets an EIDVirtual
// card in PIV mode stand for one). Three steps:
//
// 1. generate: TPM, a key of the Microsoft Platform Crypto Provider, not
//    exportable, without PIN; PIV, a key pair in slot 9E (card
//    authentication), PIN and touch policies "never", with the 9B management key.
// 2. request: the public key only, "NKKEY:" + Base45. Its code (a hash of
//    the request) is read out by phone: the vault signs this key and no other.
// 3. install: the certificate the vault sends back is checked against the
//    root and against the key, then bound to it: user store entry for the
//    TPM key, certificate object 5FC101 of the card for PIV.
//
// Nothing in the response is secret: it is a certificate.
//
// Request (little-endian): "NK", version 1, kind, identifier[16],
//   cbExponent (1), exponent, cbModulus (2), modulus.
// State of a token on this workstation (%LOCALAPPDATA%\NeversKey\token-<kind>.state):
//   the request, and whether it was written.
//
// This file holds the request, the state, the TPM and the dispatch by token
// kind; piv.c speaks to the PIV card.

#include "token_internal.h"
#include "card_internal.h"
#include <shlobj.h>
#include <strsafe.h>

#define NK_TPM_KEY_NAME         L"NeversKey crisis"
#define NK_TOKEN_KEY_BITS       2048
#define NK_KEY_REQUEST_VERSION  1
#define NK_STATE_MAGIC          0x534B4E   // "NKS"
#define NK_RSA_MIN_MODULUS      256        // RSA 2048 or more
// "NK", version, kind, identifier, cbExponent; then exponent, cbModulus (2), modulus
#define NK_KEY_REQUEST_MIN      (2 + 1 + 1 + 16 + 1)
#define NK_KEY_REQUEST_MAX      (NK_KEY_REQUEST_MIN + NK_RSA_MAX_EXPONENT + 2 + NK_RSA_MAX_MODULUS)

#pragma pack(push, 1)
typedef struct _NK_TOKEN_STATE {
    DWORD Magic;
    BYTE Kind;
    BYTE fRequested;
    BYTE Id[16];
    BYTE cbExponent;
    BYTE Exponent[NK_RSA_MAX_EXPONENT];
    WORD cbModulus;
    BYTE Modulus[NK_RSA_MAX_MODULUS];
    WCHAR szReader[MAX_PATH];
} NK_TOKEN_STATE;
#pragma pack(pop)

PCWSTR NkTokenKindName(_In_ BYTE kind)
{
    PCWSTR szName = L"?";

    switch (kind)
    {
    case NkTokenTpm:
        szName = L"tpm";
        break;
    case NkTokenPiv:
        szName = L"piv";
        break;
    case NkTokenUsb:
        szName = L"usb";
        break;
    default:
        break;
    }
    return szName;
}

// --- request ---------------------------------------------------------------------

_Must_inspect_result_
static HRESULT EncodeRequest(_In_ const NK_KEY_REQUEST* pRequest, _Out_writes_bytes_to_(cbMax, *pcb) BYTE* pb, _In_ DWORD cbMax, _Out_ DWORD* pcb)
{
    BYTE* p = pb;
    HRESULT hr = S_OK;

    *pcb = 0;
    if (pRequest->cbExponent > sizeof(pRequest->Exponent) || pRequest->cbModulus > sizeof(pRequest->Modulus) ||
        (ULONGLONG)NK_KEY_REQUEST_MIN + pRequest->cbExponent + 2 + pRequest->cbModulus > cbMax)
    {
        hr = NK_TRACE_HR(NK_E_BAD_FORMAT, L"key request: exponent of %lu bytes, modulus of %lu bytes", pRequest->cbExponent, pRequest->cbModulus);
        goto Cleanup;
    }
    *p++ = 'N';
    *p++ = 'K';
    *p++ = NK_KEY_REQUEST_VERSION;
    *p++ = pRequest->Kind;
    CopyMemory(p, pRequest->Id, sizeof(pRequest->Id));
    p += sizeof(pRequest->Id);
    *p++ = (BYTE)pRequest->cbExponent;
    CopyMemory(p, pRequest->Exponent, pRequest->cbExponent);
    p += pRequest->cbExponent;
    *p++ = (BYTE)(pRequest->cbModulus & 0xFF);
    *p++ = (BYTE)(pRequest->cbModulus >> 8);
    CopyMemory(p, pRequest->Modulus, pRequest->cbModulus);
    p += pRequest->cbModulus;
    *pcb = (DWORD)(p - pb);

Cleanup:
    return hr;
}

// NK_E_BAD_FORMAT when the data is no key request of a TPM or a PIV card
_Must_inspect_result_
static HRESULT DecodeRequest(_In_reads_bytes_(cb) const BYTE* pb, _In_ DWORD cb, _Out_ NK_KEY_REQUEST* pRequest)
{
    const BYTE* p = pb;
    const BYTE* pEnd = pb + cb;
    DWORD cbExponent = 0;
    DWORD cbModulus = 0;
    HRESULT hr = NK_E_BAD_FORMAT;

    ZeroMemory(pRequest, sizeof(*pRequest));
    if (cb < NK_KEY_REQUEST_MIN || p[0] != 'N' || p[1] != 'K' || p[2] != NK_KEY_REQUEST_VERSION || (p[3] != NkTokenTpm && p[3] != NkTokenPiv))
    {
        goto Cleanup;
    }
    pRequest->Kind = p[3];
    p += 4;
    CopyMemory(pRequest->Id, p, sizeof(pRequest->Id));
    p += sizeof(pRequest->Id);
    cbExponent = *p++;
    // the exponent, then the two bytes of the modulus length
    if (cbExponent < 1 || cbExponent > sizeof(pRequest->Exponent) || (SIZE_T)(pEnd - p) < (SIZE_T)cbExponent + 2)
    {
        goto Cleanup;
    }
    CopyMemory(pRequest->Exponent, p, cbExponent);
    pRequest->cbExponent = cbExponent;
    p += cbExponent;
    cbModulus = p[0] | ((DWORD)p[1] << 8);
    p += 2;
    // the most significant bit set: no leading zero, the size is the key size
    if (cbModulus < NK_RSA_MIN_MODULUS || cbModulus > sizeof(pRequest->Modulus) || (SIZE_T)(pEnd - p) != cbModulus || (p[0] & 0x80) == 0)
    {
        goto Cleanup;
    }
    CopyMemory(pRequest->Modulus, p, cbModulus);
    pRequest->cbModulus = cbModulus;
    hr = S_OK;

Cleanup:
    if (FAILED(hr))
    {
        ZeroMemory(pRequest, sizeof(*pRequest));
    }
    return hr;
}

_Must_inspect_result_
HRESULT NkReadKeyRequest(_In_z_ PCWSTR szPath, _Out_ NK_KEY_REQUEST* pRequest)
{
    BYTE rgbData[NK_KEY_REQUEST_MAX];
    DWORD cbData = 0;
    HRESULT hr = S_OK;

    ZeroMemory(pRequest, sizeof(*pRequest));
    hr = NkReadRequestText(szPath, NK_KEY_REQUEST_PREFIX, rgbData, sizeof(rgbData), &cbData);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    hr = DecodeRequest(rgbData, cbData, pRequest);
    if (FAILED(hr))
    {
        hr = NK_TRACE_HR(hr, L"key request %s (%lu bytes)", szPath, cbData);
        goto Cleanup;
    }
    hr = NkRequestCode(rgbData, cbData, pRequest->szCode);
    if (FAILED(hr))
    {
        goto Cleanup;
    }

Cleanup:
    if (FAILED(hr))
    {
        ZeroMemory(pRequest, sizeof(*pRequest));
    }
    return hr;
}

// the public key of a request as an ephemeral CNG key, for the vault to certify
_Must_inspect_result_
static HRESULT ImportRsaPublic(_In_ const NK_KEY_REQUEST* pRequest, _Out_ NCRYPT_PROV_HANDLE* phProvider, _Out_ NCRYPT_KEY_HANDLE* phKey)
{
    BYTE rgbBlob[sizeof(BCRYPT_RSAKEY_BLOB) + NK_RSA_MAX_EXPONENT + NK_RSA_MAX_MODULUS];
    BCRYPT_RSAKEY_BLOB header = { 0 };
    NCRYPT_PROV_HANDLE hProvider = 0;
    NCRYPT_KEY_HANDLE hKey = 0;
    DWORD cbBlob = 0;
    HRESULT hr = S_OK;

    *phProvider = 0;
    *phKey = 0;
    if (pRequest->cbModulus > NK_RSA_MAX_MODULUS || pRequest->cbExponent > NK_RSA_MAX_EXPONENT)
    {
        hr = NK_TRACE_HR(NK_E_BAD_FORMAT, L"key request: exponent of %lu bytes, modulus of %lu bytes", pRequest->cbExponent, pRequest->cbModulus);
        goto Cleanup;
    }
    header.Magic = BCRYPT_RSAPUBLIC_MAGIC;
    header.BitLength = pRequest->cbModulus * 8;
    header.cbPublicExp = pRequest->cbExponent;
    header.cbModulus = pRequest->cbModulus;
    ZeroMemory(rgbBlob, sizeof(rgbBlob));
    CopyMemory(rgbBlob, &header, sizeof(header));
    CopyMemory(rgbBlob + sizeof(header), pRequest->Exponent, pRequest->cbExponent);
    CopyMemory(rgbBlob + sizeof(header) + pRequest->cbExponent, pRequest->Modulus, pRequest->cbModulus);
    cbBlob = (DWORD)sizeof(header) + pRequest->cbExponent + pRequest->cbModulus;
    hr = NCryptOpenStorageProvider(&hProvider, MS_KEY_STORAGE_PROVIDER, 0);
    if (FAILED(hr))
    {
        hProvider = 0;
        hr = NK_TRACE_HR(hr, L"NCryptOpenStorageProvider(%s)", MS_KEY_STORAGE_PROVIDER);
        goto Cleanup;
    }
    hr = NCryptImportKey(hProvider, 0, BCRYPT_RSAPUBLIC_BLOB, NULL, &hKey, rgbBlob, cbBlob, 0);
    if (FAILED(hr))
    {
        hKey = 0;
        hr = NK_TRACE_HR(hr, L"NCryptImportKey(RSA public key of %lu bits)", header.BitLength);
        goto Cleanup;
    }
    *phProvider = hProvider;
    hProvider = 0;
    *phKey = hKey;
    hKey = 0;

Cleanup:
    if (hKey != 0)
    {
        (VOID)NCryptFreeObject(hKey);
    }
    if (hProvider != 0)
    {
        (VOID)NCryptFreeObject(hProvider);
    }
    return hr;
}

_Must_inspect_result_
HRESULT NkSignKeyRequest(_In_ const NK_ROOT* pRoot, _In_ const NK_KEY_REQUEST* pRequest, _In_z_ PCWSTR szAccount, _In_ DWORD dwHours,
    _Outptr_ PCCERT_CONTEXT* ppCert)
{
    NCRYPT_PROV_HANDLE hProvider = 0;
    NCRYPT_KEY_HANDLE hKey = 0;
    HRESULT hr = S_OK;

    *ppCert = NULL;
    hr = ImportRsaPublic(pRequest, &hProvider, &hKey);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    hr = NkIssueUserCertificate(pRoot, hKey, szAccount, dwHours, ppCert);
    if (FAILED(hr))
    {
        goto Cleanup;
    }

Cleanup:
    if (hKey != 0)
    {
        (VOID)NCryptFreeObject(hKey);
    }
    if (hProvider != 0)
    {
        (VOID)NCryptFreeObject(hProvider);
    }
    return hr;
}

// an RSA public key from its BCRYPT_RSAPUBLIC_BLOB
_Must_inspect_result_
static HRESULT PublicFromBlob(_In_reads_bytes_(cb) const BYTE* pb, _In_ DWORD cb, _Out_ NK_RSA_PUBLIC* pPublic)
{
    BCRYPT_RSAKEY_BLOB header = { 0 };
    HRESULT hr = S_OK;

    ZeroMemory(pPublic, sizeof(*pPublic));
    if (cb < sizeof(header))
    {
        hr = NK_TRACE_HR(NK_E_BAD_FORMAT, L"RSA public key blob of %lu bytes", cb);
        goto Cleanup;
    }
    CopyMemory(&header, pb, sizeof(header));
    if (header.Magic != BCRYPT_RSAPUBLIC_MAGIC || header.cbPublicExp > NK_RSA_MAX_EXPONENT || header.cbModulus > NK_RSA_MAX_MODULUS ||
        (ULONGLONG)sizeof(header) + header.cbPublicExp + header.cbModulus > cb)
    {
        hr = NK_TRACE_HR(NK_E_BAD_FORMAT, L"RSA public key blob: exponent of %lu bytes, modulus of %lu bytes", header.cbPublicExp, header.cbModulus);
        goto Cleanup;
    }
    CopyMemory(pPublic->Exponent, pb + sizeof(header), header.cbPublicExp);
    pPublic->cbExponent = header.cbPublicExp;
    CopyMemory(pPublic->Modulus, pb + sizeof(header) + header.cbPublicExp, header.cbModulus);
    pPublic->cbModulus = header.cbModulus;

Cleanup:
    return hr;
}

// the RSA public key of a certificate
_Must_inspect_result_
static HRESULT CertificatePublic(_In_ PCCERT_CONTEXT pCert, _Out_ NK_RSA_PUBLIC* pPublic)
{
    BCRYPT_KEY_HANDLE hKey = NULL;
    BYTE rgbBlob[sizeof(BCRYPT_RSAKEY_BLOB) + NK_RSA_MAX_EXPONENT + NK_RSA_MAX_MODULUS];
    ULONG cb = 0;
    HRESULT hr = S_OK;

    ZeroMemory(pPublic, sizeof(*pPublic));
    if (!CryptImportPublicKeyInfoEx2(X509_ASN_ENCODING, &pCert->pCertInfo->SubjectPublicKeyInfo, 0, NULL, &hKey))
    {
        hKey = NULL;
        hr = NK_TRACE_HR(NkHrLast(), L"CryptImportPublicKeyInfoEx2(key of the certificate)");
        goto Cleanup;
    }
    hr = NkHrFromNt(BCryptExportKey(hKey, NULL, BCRYPT_RSAPUBLIC_BLOB, rgbBlob, sizeof(rgbBlob), &cb, 0));
    if (FAILED(hr))
    {
        hr = NK_TRACE_HR(hr, L"BCryptExportKey(key of the certificate, RSA public)");
        goto Cleanup;
    }
    hr = PublicFromBlob(rgbBlob, cb, pPublic);

Cleanup:
    if (hKey != NULL)
    {
        (VOID)BCryptDestroyKey(hKey);
    }
    return hr;
}

// a crisis certificate of this root: signature, issuer, no CA rights; fTime: still valid
_Must_inspect_result_
static HRESULT CheckFromRoot(_In_ PCCERT_CONTEXT pCert, _In_ const NK_ROOT* pRoot, _In_ BOOL fTime)
{
    HRESULT hr = S_OK;

    if (!CertCompareCertificateName(X509_ASN_ENCODING, &pCert->pCertInfo->Issuer, &pRoot->pCert->pCertInfo->Subject) ||
        !CryptVerifyCertificateSignatureEx(0, X509_ASN_ENCODING, CRYPT_VERIFY_CERT_SIGN_SUBJECT_CERT, (void*)pCert,
            CRYPT_VERIFY_CERT_SIGN_ISSUER_CERT, (void*)pRoot->pCert, 0, NULL) || NkHasCaRights(pCert))
    {
        hr = NK_E_NOT_FROM_ROOT;
    }
    else if (fTime && CertVerifyTimeValidity(NULL, pCert->pCertInfo) > 0)
    {
        hr = CERT_E_EXPIRED;
    }
    return hr;
}

// --- state -------------------------------------------------------------------------

_Must_inspect_result_
static HRESULT StatePath(_In_ NK_TOKEN_KIND kind, _In_ BOOL fCreate, _Out_writes_z_(cch) PWSTR szPath, _In_ DWORD cch)
{
    PWSTR pszLocal = NULL;
    HRESULT hr = S_OK;

    szPath[0] = L'\0';
    hr = SHGetKnownFolderPath(&FOLDERID_LocalAppData, 0, NULL, &pszLocal);
    if (FAILED(hr))
    {
        hr = NK_TRACE_HR(hr, L"SHGetKnownFolderPath(LocalAppData)");
        goto Cleanup;
    }
    if (fCreate)
    {
        hr = StringCchPrintfW(szPath, cch, L"%s\\NeversKey", pszLocal);
        if (FAILED(hr))
        {
            hr = NK_TRACE_HR(hr, L"StringCchPrintfW(%s\\NeversKey)", pszLocal);
            goto Cleanup;
        }
        if (!CreateDirectoryW(szPath, NULL) && GetLastError() != ERROR_ALREADY_EXISTS)
        {
            hr = NK_TRACE_HR(NkHrLast(), L"CreateDirectoryW(%s)", szPath);
            goto Cleanup;
        }
    }
    hr = StringCchPrintfW(szPath, cch, L"%s\\NeversKey\\token-%s.state", pszLocal, NkTokenKindName((BYTE)kind));
    if (FAILED(hr))
    {
        hr = NK_TRACE_HR(hr, L"StringCchPrintfW(state file in %s)", pszLocal);
        goto Cleanup;
    }

Cleanup:
    CoTaskMemFree(pszLocal);
    if (FAILED(hr))
    {
        szPath[0] = L'\0';
    }
    return hr;
}

// The state of a token on this workstation; FALSE when there is none. An
// unreadable state counts as none: a new key is then generated.
_Success_(return != FALSE)
static BOOL ReadState(_In_ NK_TOKEN_KIND kind, _Out_ NK_TOKEN_STATE* pState)
{
    WCHAR szPath[MAX_PATH];
    PBYTE pb = NULL;
    DWORD cb = 0;
    BOOL fResult = FALSE;
    HRESULT hr = S_OK;

    ZeroMemory(pState, sizeof(*pState));
    hr = StatePath(kind, FALSE, szPath, ARRAYSIZE(szPath));
    if (FAILED(hr) || !NkFileExists(szPath))
    {
        goto Cleanup;
    }
    hr = NkReadFile(szPath, &pb, &cb);
    if (FAILED(hr))
    {
        NK_TRACE(NkTraceWarning, L"state file %s unreadable, ignored: 0x%08X", szPath, hr);
        goto Cleanup;
    }
    if (cb != sizeof(*pState))
    {
        NK_TRACE(NkTraceWarning, L"state file %s of %lu bytes, ignored", szPath, cb);
        goto Cleanup;
    }
    CopyMemory(pState, pb, sizeof(*pState));
    if (pState->Magic != NK_STATE_MAGIC || pState->Kind != (BYTE)kind || pState->cbModulus > sizeof(pState->Modulus) ||
        pState->cbExponent > sizeof(pState->Exponent))
    {
        NK_TRACE(NkTraceWarning, L"state file %s malformed, ignored", szPath);
        goto Cleanup;
    }
    pState->szReader[ARRAYSIZE(pState->szReader) - 1] = L'\0';
    fResult = TRUE;

Cleanup:
    NkFree(pb);
    if (!fResult)
    {
        ZeroMemory(pState, sizeof(*pState));
    }
    return fResult;
}

_Must_inspect_result_
static HRESULT WriteState(_In_ const NK_TOKEN_STATE* pState)
{
    WCHAR szPath[MAX_PATH];
    HRESULT hr = StatePath((NK_TOKEN_KIND)pState->Kind, TRUE, szPath, ARRAYSIZE(szPath));

    if (FAILED(hr))
    {
        goto Cleanup;
    }
    hr = NkWriteFileReplace(szPath, (const BYTE*)pState, sizeof(*pState));
    if (FAILED(hr))
    {
        goto Cleanup;
    }

Cleanup:
    return hr;
}

// best effort: a state left without its key is dropped by the next probe
static VOID DeleteState(_In_ NK_TOKEN_KIND kind)
{
    WCHAR szPath[MAX_PATH];

    if (SUCCEEDED(StatePath(kind, FALSE, szPath, ARRAYSIZE(szPath))) && !DeleteFileW(szPath) && GetLastError() != ERROR_FILE_NOT_FOUND &&
        GetLastError() != ERROR_PATH_NOT_FOUND)
    {
        NK_TRACE(NkTraceWarning, L"DeleteFileW(%s) failed: 0x%08X", szPath, NkHrLast());
    }
}

static VOID StateRequest(_In_ const NK_TOKEN_STATE* pState, _Out_ NK_KEY_REQUEST* pRequest)
{
    const DWORD cbExponent = min(pState->cbExponent, sizeof(pRequest->Exponent));
    const DWORD cbModulus = min(pState->cbModulus, sizeof(pRequest->Modulus));

    ZeroMemory(pRequest, sizeof(*pRequest));
    pRequest->Kind = pState->Kind;
    CopyMemory(pRequest->Id, pState->Id, sizeof(pRequest->Id));
    CopyMemory(pRequest->Exponent, pState->Exponent, cbExponent);
    pRequest->cbExponent = cbExponent;
    CopyMemory(pRequest->Modulus, pState->Modulus, cbModulus);
    pRequest->cbModulus = cbModulus;
}

_Must_inspect_result_
static HRESULT StateCode(_In_ const NK_TOKEN_STATE* pState, _Out_writes_z_(NK_REQUEST_CODE_CCH) PWSTR szCode)
{
    NK_KEY_REQUEST request;
    BYTE rgbData[NK_KEY_REQUEST_MAX];
    DWORD cb = 0;
    HRESULT hr = S_OK;

    szCode[0] = L'\0';
    StateRequest(pState, &request);
    hr = EncodeRequest(&request, rgbData, sizeof(rgbData), &cb);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    hr = NkRequestCode(rgbData, cb, szCode);

Cleanup:
    return hr;
}

// a new state for a public key just generated, written
_Must_inspect_result_
static HRESULT NewState(_In_ NK_TOKEN_KIND kind, _In_opt_z_ PCWSTR szReader, _In_ const NK_RSA_PUBLIC* pPublic, _Out_ NK_TOKEN_STATE* pState)
{
    const BYTE* pbModulus = pPublic->Modulus;
    DWORD cbModulus = min(pPublic->cbModulus, sizeof(pPublic->Modulus));
    const BYTE* pbExponent = pPublic->Exponent;
    DWORD cbExponent = min(pPublic->cbExponent, sizeof(pPublic->Exponent));
    HRESULT hr = S_OK;

    ZeroMemory(pState, sizeof(*pState));
    // leading zeros of the big-endian integers are not part of them
    while (cbModulus > 0 && pbModulus[0] == 0)
    {
        pbModulus++;
        cbModulus--;
    }
    while (cbExponent > 0 && pbExponent[0] == 0)
    {
        pbExponent++;
        cbExponent--;
    }
    if (cbModulus < NK_RSA_MIN_MODULUS || cbExponent < 1)
    {
        hr = NK_TRACE_HR(NK_E_BAD_FORMAT, L"public key of the %s token: modulus of %lu bytes, exponent of %lu bytes", NkTokenKindName((BYTE)kind),
            cbModulus, cbExponent);
        goto Cleanup;
    }
    pState->Magic = NK_STATE_MAGIC;
    pState->Kind = (BYTE)kind;
    CopyMemory(pState->Modulus, pbModulus, cbModulus);
    pState->cbModulus = (WORD)cbModulus;
    CopyMemory(pState->Exponent, pbExponent, cbExponent);
    pState->cbExponent = (BYTE)cbExponent;
    if (szReader != NULL)
    {
        hr = StringCchCopyW(pState->szReader, ARRAYSIZE(pState->szReader), szReader);
        if (FAILED(hr))
        {
            hr = NK_TRACE_HR(hr, L"StringCchCopyW(reader %s)", szReader);
            goto Cleanup;
        }
    }
    hr = NkHrFromNt(BCryptGenRandom(NULL, pState->Id, sizeof(pState->Id), BCRYPT_USE_SYSTEM_PREFERRED_RNG));
    if (FAILED(hr))
    {
        hr = NK_TRACE_HR(hr, L"BCryptGenRandom(request identifier)");
        goto Cleanup;
    }
    hr = WriteState(pState);

Cleanup:
    if (FAILED(hr))
    {
        ZeroMemory(pState, sizeof(*pState));
    }
    return hr;
}

_Must_inspect_result_
static HRESULT WriteRequestFile(_Inout_ NK_TOKEN_STATE* pState, _In_z_ PCWSTR szOutFile, _Out_ NK_REQUEST_RESULT* pResult)
{
    NK_KEY_REQUEST request;
    BYTE rgbData[NK_KEY_REQUEST_MAX];
    DWORD cb = 0;
    PSTR pszText = NULL;
    HRESULT hr = S_OK;

    ZeroMemory(pResult, sizeof(*pResult));
    if (NkFileExists(szOutFile))
    {
        hr = NK_TRACE_WIN32(ERROR_FILE_EXISTS, L"request file %s", szOutFile);
        goto Cleanup;
    }
    StateRequest(pState, &request);
    hr = EncodeRequest(&request, rgbData, sizeof(rgbData), &cb);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    hr = NkWriteRequestText(NK_KEY_REQUEST_PREFIX, rgbData, cb, szOutFile, &pszText);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    hr = NkRequestCode(rgbData, cb, pResult->szCode);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    pState->fRequested = TRUE;
    hr = WriteState(pState);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    NK_TRACE(NkTraceInfo, L"key request of the %s token written to %s, code %s", NkTokenKindName(pState->Kind), szOutFile, pResult->szCode);
    pResult->pszText = pszText;
    pszText = NULL;

Cleanup:
    NkFree(pszText);
    if (FAILED(hr))
    {
        pResult->szCode[0] = L'\0';
    }
    return hr;
}

// --- TPM ----------------------------------------------------------------------------

static BOOL IsKeyAbsent(_In_ HRESULT hr)
{
    return hr == NTE_BAD_KEYSET || hr == NTE_NO_KEY || hr == NTE_NOT_FOUND;
}

// No TPM, or a provider that does not work, is the absence of the TPM token:
// traced in detail only, the callers that need the TPM trace the failure.
_Must_inspect_result_
static HRESULT OpenTpm(_Out_ NCRYPT_PROV_HANDLE* phProvider)
{
    HRESULT hr = NCryptOpenStorageProvider(phProvider, MS_PLATFORM_CRYPTO_PROVIDER, 0);

    if (FAILED(hr))
    {
        *phProvider = 0;
        NK_TRACE(NkTraceVerbose, L"NCryptOpenStorageProvider(%s) failed: 0x%08X", MS_PLATFORM_CRYPTO_PROVIDER, hr);
    }
    return hr;
}

// the NeversKey key of the TPM; its absence is traced in detail only, as for OpenTpm
_Must_inspect_result_
static HRESULT OpenTpmKey(_Out_ NCRYPT_PROV_HANDLE* phProvider, _Out_ NCRYPT_KEY_HANDLE* phKey)
{
    NCRYPT_PROV_HANDLE hProvider = 0;
    NCRYPT_KEY_HANDLE hKey = 0;
    HRESULT hr = S_OK;

    *phProvider = 0;
    *phKey = 0;
    hr = OpenTpm(&hProvider);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    hr = NCryptOpenKey(hProvider, &hKey, NK_TPM_KEY_NAME, 0, NCRYPT_SILENT_FLAG);
    if (FAILED(hr))
    {
        hKey = 0;
        NK_TRACE(NkTraceVerbose, L"NCryptOpenKey(%s) failed: 0x%08X", NK_TPM_KEY_NAME, hr);
        goto Cleanup;
    }
    *phProvider = hProvider;
    hProvider = 0;
    *phKey = hKey;

Cleanup:
    if (hProvider != 0)
    {
        (VOID)NCryptFreeObject(hProvider);
    }
    return hr;
}

_Must_inspect_result_
static HRESULT TpmPublic(_In_ NCRYPT_KEY_HANDLE hKey, _Out_ NK_RSA_PUBLIC* pPublic)
{
    BYTE rgbBlob[sizeof(BCRYPT_RSAKEY_BLOB) + NK_RSA_MAX_EXPONENT + NK_RSA_MAX_MODULUS];
    DWORD cb = 0;
    HRESULT hr = NCryptExportKey(hKey, 0, BCRYPT_RSAPUBLIC_BLOB, NULL, rgbBlob, sizeof(rgbBlob), &cb, NCRYPT_SILENT_FLAG);

    ZeroMemory(pPublic, sizeof(*pPublic));
    if (FAILED(hr))
    {
        hr = NK_TRACE_HR(hr, L"NCryptExportKey(%s, RSA public)", NK_TPM_KEY_NAME);
        goto Cleanup;
    }
    hr = PublicFromBlob(rgbBlob, cb, pPublic);

Cleanup:
    return hr;
}

_Must_inspect_result_
static HRESULT TpmGenerate(_Out_ NK_TOKEN_STATE* pState)
{
    NCRYPT_PROV_HANDLE hProvider = 0;
    NCRYPT_KEY_HANDLE hKey = 0;
    NK_RSA_PUBLIC pub;
    DWORD dwLength = NK_TOKEN_KEY_BITS;
    DWORD dwUsage = NCRYPT_ALLOW_SIGNING_FLAG | NCRYPT_ALLOW_DECRYPT_FLAG;
    HRESULT hr = S_OK;

    ZeroMemory(pState, sizeof(*pState));
    hr = OpenTpm(&hProvider);
    if (FAILED(hr))
    {
        hr = NK_TRACE_HR(hr, L"TPM of this PC");
        goto Cleanup;
    }
    // per user, not exportable (the default of the provider), no UI policy: no PIN
    hr = NCryptCreatePersistedKey(hProvider, &hKey, BCRYPT_RSA_ALGORITHM, NK_TPM_KEY_NAME, 0, NCRYPT_OVERWRITE_KEY_FLAG);
    if (FAILED(hr))
    {
        hKey = 0;
        hr = NK_TRACE_HR(hr, L"NCryptCreatePersistedKey(%s)", NK_TPM_KEY_NAME);
        goto Cleanup;
    }
    hr = NCryptSetProperty(hKey, NCRYPT_LENGTH_PROPERTY, (PBYTE)&dwLength, sizeof(dwLength), 0);
    if (FAILED(hr))
    {
        hr = NK_TRACE_HR(hr, L"NCryptSetProperty(%s, %lu bits)", NCRYPT_LENGTH_PROPERTY, dwLength);
        goto Cleanup;
    }
    hr = NCryptSetProperty(hKey, NCRYPT_KEY_USAGE_PROPERTY, (PBYTE)&dwUsage, sizeof(dwUsage), 0);
    if (FAILED(hr))
    {
        hr = NK_TRACE_HR(hr, L"NCryptSetProperty(%s, 0x%08X)", NCRYPT_KEY_USAGE_PROPERTY, dwUsage);
        goto Cleanup;
    }
    hr = NCryptFinalizeKey(hKey, NCRYPT_SILENT_FLAG);
    if (FAILED(hr))
    {
        hr = NK_TRACE_HR(hr, L"NCryptFinalizeKey(%s)", NK_TPM_KEY_NAME);
        goto Cleanup;
    }
    hr = TpmPublic(hKey, &pub);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    hr = NewState(NkTokenTpm, NULL, &pub, pState);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    NK_TRACE(NkTraceInfo, L"new key %s in the TPM", NK_TPM_KEY_NAME);

Cleanup:
    if (FAILED(hr) && hKey != 0)
    {
        // a key half made, or without its state, is not left in the TPM
        HRESULT hrDelete = NCryptDeleteKey(hKey, 0);
        if (SUCCEEDED(hrDelete))
        {
            // the deletion freed the handle
            hKey = 0;
        }
        else
        {
            NK_TRACE(NkTraceWarning, L"NCryptDeleteKey(%s) failed: 0x%08X", NK_TPM_KEY_NAME, hrDelete);
        }
    }
    if (hKey != 0)
    {
        (VOID)NCryptFreeObject(hKey);
    }
    if (hProvider != 0)
    {
        (VOID)NCryptFreeObject(hProvider);
    }
    return hr;
}

// the name of a certificate for the trace
static VOID CertificateName(_In_ PCCERT_CONTEXT pCert, _Out_writes_z_(cch) PWSTR sz, _In_ DWORD cch)
{
    if (CertGetNameStringW(pCert, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, NULL, sz, cch) <= 1)
    {
        (VOID)StringCchCopyW(sz, cch, L"?");
    }
}

// whether a user store entry is bound to the TPM key of NeversKey
_Must_inspect_result_
static HRESULT IsTpmCertificate(_In_ PCCERT_CONTEXT pCert, _Out_ BOOL* pfTpm)
{
    CRYPT_KEY_PROV_INFO* pInfo = NULL;
    DWORD cb = 0;
    HRESULT hr = S_OK;

    *pfTpm = FALSE;
    if (!CertGetCertificateContextProperty(pCert, CERT_KEY_PROV_INFO_PROP_ID, NULL, &cb))
    {
        hr = NkHrLast();
        if (hr == CRYPT_E_NOT_FOUND)
        {
            // no key bound to this entry
            hr = S_OK;
        }
        else
        {
            hr = NK_TRACE_HR(hr, L"CertGetCertificateContextProperty(CERT_KEY_PROV_INFO_PROP_ID, size)");
        }
        goto Cleanup;
    }
    pInfo = (CRYPT_KEY_PROV_INFO*)NkAlloc(cb);
    if (pInfo == NULL)
    {
        hr = NK_TRACE_HR(E_OUTOFMEMORY, L"NkAlloc(%lu bytes)", cb);
        goto Cleanup;
    }
    if (!CertGetCertificateContextProperty(pCert, CERT_KEY_PROV_INFO_PROP_ID, pInfo, &cb))
    {
        hr = NK_TRACE_HR(NkHrLast(), L"CertGetCertificateContextProperty(CERT_KEY_PROV_INFO_PROP_ID)");
        goto Cleanup;
    }
    *pfTpm = pInfo->pwszContainerName != NULL && pInfo->pwszProvName != NULL && wcscmp(pInfo->pwszContainerName, NK_TPM_KEY_NAME) == 0 &&
        wcscmp(pInfo->pwszProvName, MS_PLATFORM_CRYPTO_PROVIDER) == 0;

Cleanup:
    NkFree(pInfo);
    return hr;
}

// the user store entries bound to the TPM key
typedef HRESULT (*PFN_NK_TPM_CERT)(_In_ PCCERT_CONTEXT pCert, _In_opt_ PVOID pvContext);

// Every entry is handled, whatever happens to the others; the first failure is
// the result.
_Must_inspect_result_
static HRESULT ForEachTpmCertificate(_In_ HCERTSTORE hMy, _In_ PFN_NK_TPM_CERT pfn, _In_opt_ PVOID pvContext)
{
    PCCERT_CONTEXT pCert = NULL;
    DWORD dwError = ERROR_SUCCESS;
    HRESULT hr = S_OK;

    // the enumeration frees the context it is given
    while ((pCert = CertEnumCertificatesInStore(hMy, pCert)) != NULL)
    {
        BOOL fTpm = FALSE;
        HRESULT hrEntry = IsTpmCertificate(pCert, &fTpm);

        if (SUCCEEDED(hrEntry) && fTpm)
        {
            hrEntry = pfn(pCert, pvContext);
        }
        if (FAILED(hrEntry) && SUCCEEDED(hr))
        {
            hr = hrEntry;
        }
    }
    dwError = GetLastError();
    if (dwError != ERROR_SUCCESS && dwError != (DWORD)CRYPT_E_NOT_FOUND && dwError != ERROR_NO_MORE_FILES)
    {
        HRESULT hrEnum = NK_TRACE_HR(NkHrLast(), L"CertEnumCertificatesInStore(My)");
        if (SUCCEEDED(hr))
        {
            hr = hrEnum;
        }
    }
    return hr;
}

typedef struct _NK_TPM_FIND {
    const NK_ROOT* pRoot;
    PCCERT_CONTEXT pBest;
} NK_TPM_FIND;

static HRESULT FindTpmCertificate(_In_ PCCERT_CONTEXT pCert, _In_opt_ PVOID pvContext)
{
    NK_TPM_FIND* pFind = (NK_TPM_FIND*)pvContext;

    if (pFind == NULL || (pFind->pRoot != NULL && FAILED(CheckFromRoot(pCert, pFind->pRoot, FALSE))))
    {
        goto Cleanup;
    }
    // the one valid the longest
    if (pFind->pBest == NULL || CompareFileTime(&pCert->pCertInfo->NotAfter, &pFind->pBest->pCertInfo->NotAfter) > 0)
    {
        if (pFind->pBest != NULL)
        {
            (VOID)CertFreeCertificateContext(pFind->pBest);
        }
        pFind->pBest = CertDuplicateCertificateContext(pCert);
    }

Cleanup:
    return S_OK;
}

static HRESULT DeleteTpmCertificate(_In_ PCCERT_CONTEXT pCert, _In_opt_ PVOID pvContext)
{
    WCHAR szName[128];
    HRESULT hr = S_OK;

    UNREFERENCED_PARAMETER(pvContext);
    CertificateName(pCert, szName, ARRAYSIZE(szName));
    // the deletion frees the context it is given: a duplicate, so that the enumeration goes on with pCert
    if (!CertDeleteCertificateFromStore(CertDuplicateCertificateContext(pCert)))
    {
        hr = NkHrLast();
        if (hr == CRYPT_E_NOT_FOUND)
        {
            // already gone: the end of crisis is done again
            hr = S_OK;
        }
        else
        {
            hr = NK_TRACE_HR(hr, L"CertDeleteCertificateFromStore(%s)", szName);
        }
        goto Cleanup;
    }
    NK_TRACE(NkTraceInfo, L"certificate %s deleted from the user store", szName);

Cleanup:
    return hr;
}

_Must_inspect_result_
static HRESULT OpenMy(_Out_ HCERTSTORE* phMy)
{
    HRESULT hr = S_OK;

    *phMy = CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, 0, CERT_SYSTEM_STORE_CURRENT_USER, L"My");
    if (*phMy == NULL)
    {
        hr = NK_TRACE_HR(NkHrLast(), L"CertOpenStore(CurrentUser\\My)");
    }
    return hr;
}

// the entry of this root bound to the TPM key valid the longest; *ppCert NULL when there is none
_Must_inspect_result_
static HRESULT FindBestTpmCertificate(_In_opt_ const NK_ROOT* pRoot, _Outptr_result_maybenull_ PCCERT_CONTEXT* ppCert)
{
    HCERTSTORE hMy = NULL;
    NK_TPM_FIND find = { pRoot, NULL };
    HRESULT hr = S_OK;

    *ppCert = NULL;
    hr = OpenMy(&hMy);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    hr = ForEachTpmCertificate(hMy, FindTpmCertificate, &find);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    *ppCert = find.pBest;
    find.pBest = NULL;

Cleanup:
    if (find.pBest != NULL)
    {
        (VOID)CertFreeCertificateContext(find.pBest);
    }
    if (hMy != NULL)
    {
        (VOID)CertCloseStore(hMy, 0);
    }
    return hr;
}

_Must_inspect_result_
static HRESULT TpmInstall(_In_ PCCERT_CONTEXT pCert)
{
    HCERTSTORE hMy = NULL;
    PCCERT_CONTEXT pStored = NULL;
    CRYPT_KEY_PROV_INFO info = { 0 };
    HRESULT hr = OpenMy(&hMy);

    if (FAILED(hr))
    {
        goto Cleanup;
    }
    if (!CertAddEncodedCertificateToStore(hMy, X509_ASN_ENCODING, pCert->pbCertEncoded, pCert->cbCertEncoded, CERT_STORE_ADD_REPLACE_EXISTING,
        &pStored))
    {
        pStored = NULL;
        hr = NK_TRACE_HR(NkHrLast(), L"CertAddEncodedCertificateToStore(CurrentUser\\My)");
        goto Cleanup;
    }
    info.pwszContainerName = (LPWSTR)NK_TPM_KEY_NAME;
    info.pwszProvName = (LPWSTR)MS_PLATFORM_CRYPTO_PROVIDER;
    info.dwFlags = NCRYPT_SILENT_FLAG;
    if (!CertSetCertificateContextProperty(pStored, CERT_KEY_PROV_INFO_PROP_ID, 0, &info))
    {
        hr = NK_TRACE_HR(NkHrLast(), L"CertSetCertificateContextProperty(CERT_KEY_PROV_INFO_PROP_ID, %s)", NK_TPM_KEY_NAME);
        goto Cleanup;
    }
    NK_TRACE(NkTraceInfo, L"certificate bound to the TPM key %s in the user store", NK_TPM_KEY_NAME);

Cleanup:
    if (pStored != NULL)
    {
        (VOID)CertFreeCertificateContext(pStored);
    }
    if (hMy != NULL)
    {
        (VOID)CertCloseStore(hMy, 0);
    }
    return hr;
}

// --- probe ---------------------------------------------------------------------------------

// a certificate of the root found on the token
static VOID ProbeCertificate(_Inout_ NK_TOKEN_INFO* pInfo, _In_ PCCERT_CONTEXT pCert)
{
    pInfo->fCard = TRUE;
    NkDescribeCertificate(pCert, &pInfo->Card);
    pInfo->fExpired = CertVerifyTimeValidity(NULL, pCert->pCertInfo) != 0;
}

// a key generated, waiting for its certificate
static VOID ProbePending(_Inout_ NK_TOKEN_INFO* pInfo, _In_ const NK_TOKEN_STATE* pState)
{
    pInfo->fPending = pState->fRequested;
    // the code is only shown: the request can still be written without it
    if (FAILED(StateCode(pState, pInfo->szCode)))
    {
        pInfo->szCode[0] = L'\0';
    }
}

// the TPM present, its version in the detail ("TPM 2.0")
_Success_(return != FALSE)
static BOOL TpmDescribe(_Inout_ NK_TOKEN_INFO* pInfo)
{
    NCRYPT_PROV_HANDLE hProvider = 0;
    WCHAR szPlatform[256];
    DWORD cb = 0;
    PCWSTR pVersion = NULL;
    BOOL fPresent = FALSE;
    HRESULT hr = OpenTpm(&hProvider);

    if (FAILED(hr))
    {
        goto Cleanup;
    }
    fPresent = TRUE;
    pInfo->fPresent = TRUE;
    (VOID)StringCchCopyW(pInfo->szName, ARRAYSIZE(pInfo->szName), L"TPM of this PC");
    (VOID)StringCchCopyW(pInfo->szDetail, ARRAYSIZE(pInfo->szDetail), L"TPM");
    hr = NCryptGetProperty(hProvider, NCRYPT_PCP_PLATFORM_TYPE_PROPERTY, (PBYTE)szPlatform, sizeof(szPlatform) - sizeof(WCHAR), &cb, 0);
    if (FAILED(hr))
    {
        NK_TRACE(NkTraceWarning, L"NCryptGetProperty(%s) failed: 0x%08X", NCRYPT_PCP_PLATFORM_TYPE_PROPERTY, hr);
        goto Cleanup;
    }
    szPlatform[min(cb / sizeof(WCHAR), ARRAYSIZE(szPlatform) - 1)] = L'\0';
    // "TPM-Version:2.0 -Level:0-Revision:1.59-VendorId:0x..."
    pVersion = wcsstr(szPlatform, L"TPM-Version:");
    if (pVersion != NULL)
    {
        WCHAR szVersion[8] = L"";
        (VOID)StringCchCopyNW(szVersion, ARRAYSIZE(szVersion), pVersion + 12, 3);
        (VOID)StringCchPrintfW(pInfo->szDetail, ARRAYSIZE(pInfo->szDetail), L"TPM %s", szVersion);
    }

Cleanup:
    if (hProvider != 0)
    {
        (VOID)NCryptFreeObject(hProvider);
    }
    return fPresent;
}

// The TPM key and its state reconciled. A key without its state (an end of
// crisis interrupted) gets a new state, so that its request can still be made;
// a state without its key (TPM cleared, end of crisis elsewhere) is dropped.
// *pfState: pState holds the state of the key.
static VOID TpmReconcile(_Inout_ NK_TOKEN_INFO* pInfo, _Out_ NK_TOKEN_STATE* pState, _Out_ BOOL* pfState)
{
    NCRYPT_PROV_HANDLE hProvider = 0;
    NCRYPT_KEY_HANDLE hKey = 0;
    NK_RSA_PUBLIC pub;
    HRESULT hr = S_OK;

    *pfState = ReadState(NkTokenTpm, pState);
    hr = OpenTpmKey(&hProvider, &hKey);
    if (FAILED(hr))
    {
        if (*pfState && IsKeyAbsent(hr))
        {
            DeleteState(NkTokenTpm);
            ZeroMemory(pState, sizeof(*pState));
            *pfState = FALSE;
        }
        goto Cleanup;
    }
    pInfo->fKey = TRUE;
    if (!*pfState)
    {
        hr = TpmPublic(hKey, &pub);
        if (SUCCEEDED(hr))
        {
            hr = NewState(NkTokenTpm, NULL, &pub, pState);
        }
        *pfState = SUCCEEDED(hr);
    }

Cleanup:
    if (hKey != 0)
    {
        (VOID)NCryptFreeObject(hKey);
    }
    if (hProvider != 0)
    {
        (VOID)NCryptFreeObject(hProvider);
    }
}

static VOID TpmProbe(_In_opt_ const NK_ROOT* pRoot, _Inout_ NK_TOKEN_INFO* pInfo)
{
    NK_TOKEN_STATE state;
    BOOL fState = FALSE;
    PCCERT_CONTEXT pCert = NULL;

    if (!TpmDescribe(pInfo))
    {
        goto Cleanup;
    }
    TpmReconcile(pInfo, &state, &fState);
    if (!pInfo->fKey)
    {
        goto Cleanup;
    }
    // the store unreadable (traced where it fails) shows the key without its certificate
    if (SUCCEEDED(FindBestTpmCertificate(pRoot, &pCert)) && pCert != NULL)
    {
        ProbeCertificate(pInfo, pCert);
    }
    if (fState && !pInfo->fCard)
    {
        ProbePending(pInfo, &state);
    }

Cleanup:
    if (pCert != NULL)
    {
        (VOID)CertFreeCertificateContext(pCert);
    }
}

static VOID PivProbe(_In_opt_ const NK_ROOT* pRoot, _Inout_ NK_TOKEN_INFO* pInfo)
{
    PCCERT_CONTEXT pCert = NULL;
    NK_TOKEN_STATE state;

    if (FAILED(NkPivReadCertificate(pInfo->szReader, ARRAYSIZE(pInfo->szReader), &pCert)))
    {
        goto Cleanup;
    }
    pInfo->fPresent = TRUE;
    NkPivName(pInfo->szReader, pInfo->szName, ARRAYSIZE(pInfo->szName));
    (VOID)StringCchCopyW(pInfo->szDetail, ARRAYSIZE(pInfo->szDetail), L"PIV, slot 9E");
    if (pCert != NULL && (pRoot == NULL || SUCCEEDED(CheckFromRoot(pCert, pRoot, FALSE))))
    {
        pInfo->fKey = TRUE;
        ProbeCertificate(pInfo, pCert);
    }
    if (!pInfo->fCard && ReadState(NkTokenPiv, &state) && wcscmp(state.szReader, pInfo->szReader) == 0)
    {
        pInfo->fKey = TRUE;
        ProbePending(pInfo, &state);
    }

Cleanup:
    if (pCert != NULL)
    {
        (VOID)CertFreeCertificateContext(pCert);
    }
}

// --- end of crisis -------------------------------------------------------------------------

_Must_inspect_result_
static HRESULT TpmDeleteKey(VOID)
{
    NCRYPT_PROV_HANDLE hProvider = 0;
    NCRYPT_KEY_HANDLE hKey = 0;
    HRESULT hr = OpenTpmKey(&hProvider, &hKey);

    if (IsKeyAbsent(hr))
    {
        // already gone: the end of crisis is done again
        hr = S_OK;
        goto Cleanup;
    }
    if (FAILED(hr))
    {
        hr = NK_TRACE_HR(hr, L"key %s of the TPM", NK_TPM_KEY_NAME);
        goto Cleanup;
    }
    hr = NCryptDeleteKey(hKey, 0);
    if (FAILED(hr))
    {
        if (IsKeyAbsent(hr))
        {
            hr = S_OK;
        }
        else
        {
            hr = NK_TRACE_HR(hr, L"NCryptDeleteKey(%s)", NK_TPM_KEY_NAME);
        }
        goto Cleanup;
    }
    // the deletion freed the handle
    hKey = 0;
    NK_TRACE(NkTraceInfo, L"key %s deleted from the TPM", NK_TPM_KEY_NAME);

Cleanup:
    if (hKey != 0)
    {
        (VOID)NCryptFreeObject(hKey);
    }
    if (hProvider != 0)
    {
        (VOID)NCryptFreeObject(hProvider);
    }
    return hr;
}

// The certificates bound to the key and the key itself deleted. Each part is
// attempted whatever happens to the other, and what is already absent is not
// a failure: the end can be done again after a failure. The first failure is
// the result, so that "deleted" is never shown while something is left.
_Must_inspect_result_
static HRESULT TpmEnd(VOID)
{
    HCERTSTORE hMy = NULL;
    HRESULT hrKey = S_OK;
    HRESULT hr = OpenMy(&hMy);

    if (SUCCEEDED(hr))
    {
        hr = ForEachTpmCertificate(hMy, DeleteTpmCertificate, NULL);
    }
    hrKey = TpmDeleteKey();
    if (SUCCEEDED(hrKey))
    {
        DeleteState(NkTokenTpm);
    }
    else if (SUCCEEDED(hr))
    {
        hr = hrKey;
    }

    if (hMy != NULL)
    {
        (VOID)CertCloseStore(hMy, 0);
    }
    return hr;
}

// --- dispatch by token kind -----------------------------------------------------------------

_Must_inspect_result_
static HRESULT PivGenerateState(_In_reads_bytes_opt_(NK_PIV_ADMIN_KEY_LEN) const BYTE* pbManagementKey, _Out_ NK_TOKEN_STATE* pState)
{
    WCHAR szReader[MAX_PATH];
    NK_RSA_PUBLIC pub;
    HRESULT hr = S_OK;

    ZeroMemory(pState, sizeof(*pState));
    hr = NkPivGenerate(pbManagementKey, szReader, ARRAYSIZE(szReader), &pub);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    hr = NewState(NkTokenPiv, szReader, &pub, pState);

Cleanup:
    return hr;
}

_Must_inspect_result_
static HRESULT PivEndState(_In_reads_bytes_opt_(NK_PIV_ADMIN_KEY_LEN) const BYTE* pbManagementKey)
{
    HRESULT hr = NkPivEnd(pbManagementKey);

    if (SUCCEEDED(hr))
    {
        DeleteState(NkTokenPiv);
    }
    return hr;
}

_Must_inspect_result_
HRESULT NkTokenProbe(_In_ NK_TOKEN_KIND kind, _In_opt_ const NK_ROOT* pRoot, _Out_ NK_TOKEN_INFO* pInfo)
{
    HRESULT hr = S_OK;

    ZeroMemory(pInfo, sizeof(*pInfo));
    pInfo->Kind = kind;
    if (kind == NkTokenTpm)
    {
        TpmProbe(pRoot, pInfo);
    }
    else if (kind == NkTokenPiv)
    {
        PivProbe(pRoot, pInfo);
    }
    else
    {
        hr = NK_TRACE_HR(NK_E_USAGE, L"probe of token kind %d", (int)kind);
    }
    return hr;
}

_Must_inspect_result_
HRESULT NkTokenGenerate(_In_ NK_TOKEN_KIND kind, _In_reads_bytes_opt_(NK_PIV_ADMIN_KEY_LEN) const BYTE* pbManagementKey)
{
    NK_TOKEN_STATE state;
    HRESULT hr = S_OK;

    if (kind == NkTokenTpm)
    {
        hr = TpmGenerate(&state);
    }
    else if (kind == NkTokenPiv)
    {
        hr = PivGenerateState(pbManagementKey, &state);
    }
    else
    {
        hr = NK_TRACE_HR(NK_E_USAGE, L"key generation on token kind %d", (int)kind);
    }
    return hr;
}

_Must_inspect_result_
HRESULT NkTokenRequest(_In_ NK_TOKEN_KIND kind, _In_z_ PCWSTR szOutFile, _Out_ NK_REQUEST_RESULT* pResult)
{
    NK_TOKEN_STATE state;
    HRESULT hr = S_OK;

    ZeroMemory(pResult, sizeof(*pResult));
    if (!ReadState(kind, &state))
    {
        hr = NK_TRACE_HR(NK_E_NO_REQUEST, L"no key generated on the %s token", NkTokenKindName((BYTE)kind));
        goto Cleanup;
    }
    hr = WriteRequestFile(&state, szOutFile, pResult);

Cleanup:
    return hr;
}

// the certificate sent back by the vault: DER, or Base64 / PEM, read as a root certificate is
_Must_inspect_result_
static HRESULT LoadResponseCertificate(_In_z_ PCWSTR szCertFile, _Outptr_ PCCERT_CONTEXT* ppCert)
{
    PBYTE pb = NULL;
    DWORD cb = 0;
    NK_ROOT any = { 0 };
    HRESULT hr = S_OK;

    *ppCert = NULL;
    hr = NkReadFile(szCertFile, &pb, &cb);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    hr = NkLoadRootCertificate(pb, cb, &any);
    if (FAILED(hr))
    {
        hr = NK_TRACE_HR(hr, L"certificate %s", szCertFile);
        goto Cleanup;
    }
    *ppCert = CertDuplicateCertificateContext(any.pCert);

Cleanup:
    NkFreeRoot(&any);
    NkFree(pb);
    return hr;
}

// the certificate is one of the root, still valid, and of the key of the token
_Must_inspect_result_
static HRESULT CheckResponse(_In_ PCCERT_CONTEXT pCert, _In_ const NK_ROOT* pRoot, _In_ const NK_TOKEN_STATE* pState)
{
    NK_RSA_PUBLIC pub;
    HRESULT hr = CheckFromRoot(pCert, pRoot, TRUE);

    if (FAILED(hr))
    {
        hr = NK_TRACE_HR(hr, L"certificate of the %s token: not of this root, or expired", NkTokenKindName(pState->Kind));
        goto Cleanup;
    }
    hr = CertificatePublic(pCert, &pub);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    if (pub.cbModulus != pState->cbModulus || memcmp(pub.Modulus, pState->Modulus, pub.cbModulus) != 0)
    {
        hr = NK_TRACE_HR(NK_E_KEY_MISMATCH, L"certificate of another key than the one of the %s token", NkTokenKindName(pState->Kind));
        goto Cleanup;
    }

Cleanup:
    return hr;
}

_Must_inspect_result_
HRESULT NkTokenInstall(_In_ NK_TOKEN_KIND kind, _In_z_ PCWSTR szCertFile, _In_z_ PCWSTR szRootCertFile,
    _In_reads_bytes_opt_(NK_PIV_ADMIN_KEY_LEN) const BYTE* pbManagementKey, _Out_ NK_CARD_INFO* pCard)
{
    NK_TOKEN_STATE state;
    NK_ROOT root = { 0 };
    PCCERT_CONTEXT pCert = NULL;
    HRESULT hr = S_OK;

    ZeroMemory(pCard, sizeof(*pCard));
    if (!ReadState(kind, &state))
    {
        hr = NK_TRACE_HR(NK_E_NO_REQUEST, L"no key generated on the %s token", NkTokenKindName((BYTE)kind));
        goto Cleanup;
    }
    hr = NkLoadRootCertificateFile(szRootCertFile, &root);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    hr = LoadResponseCertificate(szCertFile, &pCert);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    hr = CheckResponse(pCert, &root, &state);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    if (kind == NkTokenTpm)
    {
        hr = TpmInstall(pCert);
    }
    else
    {
        hr = NkPivWriteCertificate(state.szReader, pbManagementKey, pCert);
    }
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    NkDescribeCertificate(pCert, pCard);
    DeleteState(kind);

Cleanup:
    if (pCert != NULL)
    {
        (VOID)CertFreeCertificateContext(pCert);
    }
    NkFreeRoot(&root);
    return hr;
}

_Must_inspect_result_
HRESULT NkTokenEnd(_In_ NK_TOKEN_KIND kind, _In_reads_bytes_opt_(NK_PIV_ADMIN_KEY_LEN) const BYTE* pbManagementKey)
{
    HRESULT hr = S_OK;

    if (kind == NkTokenTpm)
    {
        hr = TpmEnd();
    }
    else if (kind == NkTokenPiv)
    {
        hr = PivEndState(pbManagementKey);
    }
    else
    {
        hr = NK_TRACE_HR(NK_E_USAGE, L"end of crisis on token kind %d", (int)kind);
    }
    return hr;
}

// The TPM key bound to a user store entry from this root, for connect: the
// entry, its container and that it signs without UI.
_Must_inspect_result_
HRESULT NkTokenFindTpmCertificate(_In_ const NK_ROOT* pRoot, _Outptr_ PCCERT_CONTEXT* ppCert)
{
    PCCERT_CONTEXT pCert = NULL;
    HRESULT hr = FindBestTpmCertificate(pRoot, &pCert);

    *ppCert = NULL;
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    if (pCert == NULL)
    {
        // connect then looks for a card: not an error by itself
        hr = (HRESULT)SCARD_E_NO_SMARTCARD;
        NK_TRACE(NkTraceVerbose, L"no TPM certificate of this root in the user store");
        goto Cleanup;
    }
    *ppCert = pCert;
    pCert = NULL;

Cleanup:
    if (pCert != NULL)
    {
        (VOID)CertFreeCertificateContext(pCert);
    }
    return hr;
}

_Must_inspect_result_
HRESULT NkTokenOpenTpmKey(_Out_ NCRYPT_PROV_HANDLE* phProvider, _Out_ NCRYPT_KEY_HANDLE* phKey)
{
    HRESULT hr = OpenTpmKey(phProvider, phKey);

    if (FAILED(hr))
    {
        hr = NK_TRACE_HR(hr, L"key %s of the TPM", NK_TPM_KEY_NAME);
    }
    return hr;
}

PCWSTR NkTpmKeyName(VOID)
{
    return NK_TPM_KEY_NAME;
}
