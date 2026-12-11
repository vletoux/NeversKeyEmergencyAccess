// Root key and certificate (CNG), and the crisis certificates the root signs.
// The private key only exists as an ephemeral key of the Microsoft Software KSP:
// never persisted in a key container.

#include "nk.h"
#include "cert_format.h"
#include "version.h"
#include <strsafe.h>

#define NK_SERIAL_BYTES 16
// RSA 8192 bits, above any root key
#define NK_MAX_MODULUS_BYTES 1024
// 10 minutes before now, for machines whose clock is late
#define NK_CLOCK_SKEW (10LL * 60 * 10000000)
#define NK_FILETIME_PER_SECOND 10000000ULL

// NeversKey marking, in the form AD CS gives to its own templates and issuance
// policies (1.3.6.1.4.1.311.21.8.<6 random arcs>.<2 random arcs>), drawn once:
// certlm.msc shows the certificates as made by NeversKey, template version =
// version (major.minor) of the NeversKey that made them
#define NK_OID_ARC "1.3.6.1.4.1.311.21.8.3840272.4802507.1638820.5585073.1528787.6340709"
#define NK_OID_TEMPLATE_ROOT NK_OID_ARC ".844.30505871"
#define NK_OID_TEMPLATE_USER NK_OID_ARC ".979.54528241"
#define NK_OID_POLICY NK_OID_ARC ".267.80804580"
// certification practice statement: the "Issuer Statement" button of the certificate dialog
#define NK_CPS_URL "https://www.mysmartlogon.com"

// The encoded parts of a certificate being built. The blobs are allocated by
// CryptEncodeObjectEx (LocalFree), the public key by NkAlloc: FreeCertParts.
typedef struct _NK_CERT_PARTS {
    CRYPT_DATA_BLOB Name;
    PCERT_PUBLIC_KEY_INFO pPublicKey;
    CRYPT_DATA_BLOB Basic;
    CRYPT_DATA_BLOB Usage;
    CRYPT_DATA_BLOB Eku;
    CRYPT_DATA_BLOB Ski;
    CRYPT_DATA_BLOB Aki;
    CRYPT_DATA_BLOB Template;
    CRYPT_DATA_BLOB Policies;
} NK_CERT_PARTS;

static VOID FreeCertParts(_Inout_ NK_CERT_PARTS* pParts)
{
    (VOID)LocalFree(pParts->Name.pbData);
    NkFree(pParts->pPublicKey);
    (VOID)LocalFree(pParts->Basic.pbData);
    (VOID)LocalFree(pParts->Usage.pbData);
    (VOID)LocalFree(pParts->Eku.pbData);
    (VOID)LocalFree(pParts->Ski.pbData);
    (VOID)LocalFree(pParts->Aki.pbData);
    (VOID)LocalFree(pParts->Template.pbData);
    (VOID)LocalFree(pParts->Policies.pbData);
    ZeroMemory(pParts, sizeof(*pParts));
}

_Must_inspect_result_
static HRESULT ComputeThumbprint(_Inout_ NK_ROOT* pRoot)
{
    DWORD cb = sizeof(pRoot->Thumbprint);
    HRESULT hr = S_OK;

    if (!CryptHashCertificate2(BCRYPT_SHA256_ALGORITHM, 0, NULL, pRoot->pCert->pbCertEncoded, pRoot->pCert->cbCertEncoded,
        pRoot->Thumbprint, &cb))
    {
        hr = NK_TRACE_HR(NkHrLast(), L"CryptHashCertificate2(SHA-256 of the root)");
    }
    return hr;
}

_Must_inspect_result_
static HRESULT EncodeObject(_In_z_ LPCSTR szType, _In_ const void* pv, _Out_ CRYPT_DATA_BLOB* pBlob)
{
    HRESULT hr = S_OK;

    pBlob->pbData = NULL;
    pBlob->cbData = 0;
    if (!CryptEncodeObjectEx(X509_ASN_ENCODING, szType, pv, CRYPT_ENCODE_ALLOC_FLAG, NULL, &pBlob->pbData, &pBlob->cbData))
    {
        hr = NK_TRACE_HR(NkHrLast(), L"CryptEncodeObjectEx(%S)", IS_INTRESOURCE(szType) ? "(predefined type)" : szType);
        pBlob->pbData = NULL;
        pBlob->cbData = 0;
    }
    return hr;
}

// certificate template (OID, version) and certificate policies (NeversKey policy,
// CPS URL) extensions, both non critical; deterministic, as the root must be
// rebuilt byte for byte
_Must_inspect_result_
static HRESULT EncodeMarking(_In_z_ LPCSTR szTemplate, _In_ WORD wMajor, _In_ WORD wMinor, _Inout_ NK_CERT_PARTS* pParts)
{
    CRYPT_DATA_BLOB cps = { 0 };
    HRESULT hr = S_OK;

    CERT_TEMPLATE_EXT templateInfo = { (LPSTR)szTemplate, wMajor, TRUE, wMinor };
    hr = EncodeObject(X509_CERTIFICATE_TEMPLATE, &templateInfo, &pParts->Template);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    CERT_NAME_VALUE url = { CERT_RDN_IA5_STRING, { sizeof(NK_CPS_URL) - 1, (BYTE*)NK_CPS_URL } };
    hr = EncodeObject(X509_NAME_VALUE, &url, &cps);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    CERT_POLICY_QUALIFIER_INFO qualifier = { szOID_PKIX_POLICY_QUALIFIER_CPS, { cps.cbData, cps.pbData } };
    CERT_POLICY_INFO policy = { NK_OID_POLICY, 1, &qualifier };
    CERT_POLICIES_INFO policies = { 1, &policy };
    hr = EncodeObject(X509_CERT_POLICIES, &policies, &pParts->Policies);
    if (FAILED(hr))
    {
        goto Cleanup;
    }

Cleanup:
    (VOID)LocalFree(cps.pbData);
    return hr;
}

// CN=<name> (UTF-8), the public key of hKey, basic constraints, key usage and
// the subject key identifier (SHA-1 of the public key)
_Must_inspect_result_ _When_(SUCCEEDED(return), _At_(pParts->pPublicKey, _Post_notnull_))
static HRESULT EncodeSubjectParts(_In_z_ PCWSTR szName, _In_ NCRYPT_KEY_HANDLE hKey, _In_ BOOL fCa, _In_ BYTE bUsage,
    _Inout_ NK_CERT_PARTS* pParts)
{
    DWORD cbPublicKey = 0;
    BYTE skiHash[20];
    DWORD cbSkiHash = sizeof(skiHash);
    HRESULT hr = S_OK;

    CERT_RDN_ATTR attr = { szOID_COMMON_NAME, CERT_RDN_UTF8_STRING, { 0, (BYTE*)szName } };
    CERT_RDN rdn = { 1, &attr };
    CERT_NAME_INFO nameInfo = { 1, &rdn };
    hr = EncodeObject(X509_UNICODE_NAME, &nameInfo, &pParts->Name);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    // the public key only: a card key gives it without PIN
    if (!CryptExportPublicKeyInfo(hKey, 0, X509_ASN_ENCODING, NULL, &cbPublicKey))
    {
        hr = NK_TRACE_HR(NkHrLast(), L"CryptExportPublicKeyInfo(size)");
        goto Cleanup;
    }
    pParts->pPublicKey = (PCERT_PUBLIC_KEY_INFO)NkAlloc(cbPublicKey);
    if (pParts->pPublicKey == NULL)
    {
        hr = NK_TRACE_HR(E_OUTOFMEMORY, L"NkAlloc(%lu bytes)", cbPublicKey);
        goto Cleanup;
    }
    if (!CryptExportPublicKeyInfo(hKey, 0, X509_ASN_ENCODING, pParts->pPublicKey, &cbPublicKey))
    {
        hr = NK_TRACE_HR(NkHrLast(), L"CryptExportPublicKeyInfo");
        goto Cleanup;
    }
    CERT_BASIC_CONSTRAINTS2_INFO basicInfo = { fCa, fCa, 0 };
    hr = EncodeObject(X509_BASIC_CONSTRAINTS2, &basicInfo, &pParts->Basic);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    CRYPT_BIT_BLOB usageBlob = { 1, &bUsage, 0 };
    hr = EncodeObject(X509_KEY_USAGE, &usageBlob, &pParts->Usage);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    if (!CryptHashCertificate2(BCRYPT_SHA1_ALGORITHM, 0, NULL, pParts->pPublicKey->PublicKey.pbData, pParts->pPublicKey->PublicKey.cbData,
        skiHash, &cbSkiHash))
    {
        hr = NK_TRACE_HR(NkHrLast(), L"CryptHashCertificate2(SHA-1 of the public key)");
        goto Cleanup;
    }
    CRYPT_DATA_BLOB skiBlob = { cbSkiHash, skiHash };
    hr = EncodeObject(szOID_SUBJECT_KEY_IDENTIFIER, &skiBlob, &pParts->Ski);
    if (FAILED(hr))
    {
        goto Cleanup;
    }

Cleanup:
    return hr;
}

// signs pInfo with hSigner (SHA-256 RSA, PKCS #1 v1.5)
_Must_inspect_result_
static HRESULT SignCertificate(_In_ NCRYPT_KEY_HANDLE hSigner, _In_ CERT_INFO* pInfo, _Outptr_ PCCERT_CONTEXT* ppCert)
{
    CRYPT_ALGORITHM_IDENTIFIER signature = { szOID_RSA_SHA256RSA, { 0, NULL } };
    PBYTE pbCert = NULL;
    DWORD cbCert = 0;
    HRESULT hr = S_OK;

    *ppCert = NULL;
    if (!CryptSignAndEncodeCertificate(hSigner, 0, X509_ASN_ENCODING, X509_CERT_TO_BE_SIGNED, pInfo, &signature, NULL, NULL, &cbCert))
    {
        hr = NK_TRACE_HR(NkHrLast(), L"CryptSignAndEncodeCertificate(size)");
        goto Cleanup;
    }
    pbCert = (PBYTE)NkAlloc(cbCert);
    if (pbCert == NULL)
    {
        hr = NK_TRACE_HR(E_OUTOFMEMORY, L"NkAlloc(%lu bytes)", cbCert);
        goto Cleanup;
    }
    if (!CryptSignAndEncodeCertificate(hSigner, 0, X509_ASN_ENCODING, X509_CERT_TO_BE_SIGNED, pInfo, &signature, NULL, pbCert, &cbCert))
    {
        hr = NK_TRACE_HR(NkHrLast(), L"CryptSignAndEncodeCertificate");
        goto Cleanup;
    }
    *ppCert = CertCreateCertificateContext(X509_ASN_ENCODING, pbCert, cbCert);
    if (*ppCert == NULL)
    {
        hr = NK_TRACE_HR(NkHrLast(), L"CertCreateCertificateContext(%lu bytes)", cbCert);
        goto Cleanup;
    }

Cleanup:
    NkFree(pbCert);
    return hr;
}

_Must_inspect_result_
static HRESULT AddYears(_In_ const FILETIME* pFrom, _In_ DWORD dwYears, _Out_ FILETIME* pTo)
{
    SYSTEMTIME st;
    HRESULT hr = S_OK;

    ZeroMemory(pTo, sizeof(*pTo));
    if (!FileTimeToSystemTime(pFrom, &st))
    {
        hr = NK_TRACE_HR(NkHrLast(), L"FileTimeToSystemTime");
        goto Cleanup;
    }
    st.wYear = (WORD)(st.wYear + dwYears);
    if (st.wMonth == 2 && st.wDay == 29)
    {
        st.wDay = 28;
    }
    if (!SystemTimeToFileTime(&st, pTo))
    {
        hr = NK_TRACE_HR(NkHrLast(), L"SystemTimeToFileTime(year %u)", st.wYear);
        goto Cleanup;
    }

Cleanup:
    return hr;
}

// a random positive serial: a negative one breaks CMS decryption of the cards
// (the integer blob is little-endian, its last byte is the most significant one)
_Must_inspect_result_
static HRESULT NewSerial(_Out_writes_bytes_all_(NK_SERIAL_BYTES) BYTE* pbSerial)
{
    HRESULT hr = NkHrFromNt(BCryptGenRandom(NULL, pbSerial, NK_SERIAL_BYTES, BCRYPT_USE_SYSTEM_PREFERRED_RNG));
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"BCryptGenRandom(serial)");
    }
    pbSerial[NK_SERIAL_BYTES - 1] = (BYTE)((pbSerial[NK_SERIAL_BYTES - 1] & 0x7F) | 0x40);
    return hr;
}

// new root: random positive serial, valid from a little before now
_Must_inspect_result_
static HRESULT NewRootParams(_In_z_ PCWSTR szName, _In_ DWORD dwYears, _Out_ NK_ROOT_PARAMS* pParams)
{
    FILETIME now;
    ULARGE_INTEGER t;
    HRESULT hr = S_OK;

    ZeroMemory(pParams, sizeof(*pParams));
    hr = StringCchCopyW(pParams->szName, ARRAYSIZE(pParams->szName), szName);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"root name %s: longer than %d characters", szName, NK_MAX_NAME);
        goto Cleanup;
    }
    hr = NewSerial(pParams->Serial);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    GetSystemTimeAsFileTime(&now);
    // whole seconds: the certificate holds no more, and a rebuilt one must be identical
    t.LowPart = now.dwLowDateTime;
    t.HighPart = now.dwHighDateTime;
    t.QuadPart -= t.QuadPart % NK_FILETIME_PER_SECOND;
    now.dwLowDateTime = t.LowPart;
    now.dwHighDateTime = t.HighPart;
    t.QuadPart -= NK_CLOCK_SKEW;
    pParams->NotBefore.dwLowDateTime = t.LowPart;
    pParams->NotBefore.dwHighDateTime = t.HighPart;
    hr = AddYears(&now, dwYears, &pParams->NotAfter);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    pParams->Profile = NK_ROOT_PROFILE_MARKED;
    pParams->TemplateMajor = NK_VERSION_MAJOR;
    pParams->TemplateMinor = NK_VERSION_MINOR;

Cleanup:
    return hr;
}

// the certificate is a function of the key and of the parameters only: PKCS #1
// v1.5 signatures are deterministic, so a root rebuilt from its primes and its
// parameters has the same certificate, byte for byte
_Must_inspect_result_
static HRESULT BuildRootCertificate(_In_ NCRYPT_KEY_HANDLE hKey, _In_ const NK_ROOT_PARAMS* pParams, _Outptr_ PCCERT_CONTEXT* ppCert)
{
    NK_CERT_PARTS parts = { 0 };
    BYTE serial[NK_SERIAL_BYTES];
    HRESULT hr = S_OK;

    *ppCert = NULL;
    hr = EncodeSubjectParts(pParams->szName, hKey, TRUE,
        CERT_KEY_CERT_SIGN_KEY_USAGE | CERT_CRL_SIGN_KEY_USAGE | CERT_DIGITAL_SIGNATURE_KEY_USAGE, &parts);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    // the roots made before the marking (profile 0) are rebuilt without it
    if (pParams->Profile >= NK_ROOT_PROFILE_MARKED)
    {
        hr = EncodeMarking(NK_OID_TEMPLATE_ROOT, pParams->TemplateMajor, pParams->TemplateMinor, &parts);
        if (FAILED(hr))
        {
            goto Cleanup;
        }
    }

    // no CDP, no AIA: Kerberos PKINIT checks revocation, and a CDP that an
    // offline target cannot reach makes the logon fail
    CERT_EXTENSION extensions[5] = {
        { szOID_BASIC_CONSTRAINTS2, TRUE, { parts.Basic.cbData, parts.Basic.pbData } },
        { szOID_KEY_USAGE, TRUE, { parts.Usage.cbData, parts.Usage.pbData } },
        { szOID_SUBJECT_KEY_IDENTIFIER, FALSE, { parts.Ski.cbData, parts.Ski.pbData } },
        { szOID_CERTIFICATE_TEMPLATE, FALSE, { parts.Template.cbData, parts.Template.pbData } },
        { szOID_CERT_POLICIES, FALSE, { parts.Policies.cbData, parts.Policies.pbData } },
    };

    CopyMemory(serial, pParams->Serial, sizeof(serial));
    CERT_INFO info = { 0 };
    info.dwVersion = CERT_V3;
    info.SerialNumber.cbData = sizeof(serial);
    info.SerialNumber.pbData = serial;
    info.SignatureAlgorithm.pszObjId = szOID_RSA_SHA256RSA;
    info.Issuer.cbData = parts.Name.cbData;
    info.Issuer.pbData = parts.Name.pbData;
    info.Subject = info.Issuer;
    info.NotBefore = pParams->NotBefore;
    info.NotAfter = pParams->NotAfter;
    info.SubjectPublicKeyInfo = *parts.pPublicKey;
    info.cExtension = pParams->Profile >= NK_ROOT_PROFILE_MARKED ? ARRAYSIZE(extensions) : 3;
    info.rgExtension = extensions;
    hr = SignCertificate(hKey, &info, ppCert);
    if (FAILED(hr))
    {
        goto Cleanup;
    }

Cleanup:
    FreeCertParts(&parts);
    return hr;
}

// Imports a private key blob as an ephemeral key, exportable again so that a
// reloaded root can write new backups (Shamir, new passphrase).
_Must_inspect_result_
static HRESULT ImportExportableKey(_In_reads_bytes_(cbPrivate) PBYTE pbPrivate, _In_ DWORD cbPrivate, _Out_ NCRYPT_KEY_HANDLE* phKey)
{
    NCRYPT_PROV_HANDLE hProvider = 0;
    NCRYPT_KEY_HANDLE hKey = 0;
    DWORD dwExport = NCRYPT_ALLOW_EXPORT_FLAG | NCRYPT_ALLOW_PLAINTEXT_EXPORT_FLAG;
    HRESULT hr = S_OK;

    *phKey = 0;
    hr = NCryptOpenStorageProvider(&hProvider, MS_KEY_STORAGE_PROVIDER, 0);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"NCryptOpenStorageProvider(%s)", MS_KEY_STORAGE_PROVIDER);
        goto Cleanup;
    }
    hr = NCryptImportKey(hProvider, 0, BCRYPT_RSAPRIVATE_BLOB, NULL, &hKey, pbPrivate, cbPrivate, NCRYPT_DO_NOT_FINALIZE_FLAG);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"NCryptImportKey(RSA private key)");
        goto Cleanup;
    }
    hr = NCryptSetProperty(hKey, NCRYPT_EXPORT_POLICY_PROPERTY, (PBYTE)&dwExport, sizeof(dwExport), 0);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"NCryptSetProperty(%s)", NCRYPT_EXPORT_POLICY_PROPERTY);
        goto Cleanup;
    }
    hr = NCryptFinalizeKey(hKey, 0);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"NCryptFinalizeKey");
        goto Cleanup;
    }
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

// a new RSA key, ephemeral (no name: nothing written to the machine key
// folders), its primes exportable once for the backups
_Must_inspect_result_
static HRESULT CreateRootKey(_In_ DWORD dwKeyBits, _Out_ NCRYPT_KEY_HANDLE* phKey)
{
    NCRYPT_PROV_HANDLE hProvider = 0;
    NCRYPT_KEY_HANDLE hKey = 0;
    DWORD dwExport = NCRYPT_ALLOW_EXPORT_FLAG | NCRYPT_ALLOW_PLAINTEXT_EXPORT_FLAG;
    HRESULT hr = S_OK;

    *phKey = 0;
    hr = NCryptOpenStorageProvider(&hProvider, MS_KEY_STORAGE_PROVIDER, 0);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"NCryptOpenStorageProvider(%s)", MS_KEY_STORAGE_PROVIDER);
        goto Cleanup;
    }
    hr = NCryptCreatePersistedKey(hProvider, &hKey, BCRYPT_RSA_ALGORITHM, NULL, 0, 0);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"NCryptCreatePersistedKey(RSA, ephemeral)");
        goto Cleanup;
    }
    hr = NCryptSetProperty(hKey, NCRYPT_LENGTH_PROPERTY, (PBYTE)&dwKeyBits, sizeof(dwKeyBits), 0);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"NCryptSetProperty(%s, %lu)", NCRYPT_LENGTH_PROPERTY, dwKeyBits);
        goto Cleanup;
    }
    hr = NCryptSetProperty(hKey, NCRYPT_EXPORT_POLICY_PROPERTY, (PBYTE)&dwExport, sizeof(dwExport), 0);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"NCryptSetProperty(%s)", NCRYPT_EXPORT_POLICY_PROPERTY);
        goto Cleanup;
    }
    hr = NCryptFinalizeKey(hKey, 0);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"NCryptFinalizeKey(RSA %lu)", dwKeyBits);
        goto Cleanup;
    }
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
HRESULT NkCreateRoot(_In_z_ PCWSTR szName, _In_ DWORD dwKeyBits, _In_ DWORD dwYears, _Out_ NK_ROOT* pRoot)
{
    NCRYPT_KEY_HANDLE hKey = 0;
    NK_ROOT_PARAMS params;
    HRESULT hr = S_OK;

    ZeroMemory(pRoot, sizeof(*pRoot));
    hr = NewRootParams(szName, dwYears, &params);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    hr = CreateRootKey(dwKeyBits, &hKey);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    hr = BuildRootCertificate(hKey, &params, &pRoot->pCert);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    hr = ComputeThumbprint(pRoot);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    pRoot->hKey = hKey;
    hKey = 0;
    NK_TRACE(NkTraceInfo, L"root created: %s, RSA %lu, %lu years", szName, dwKeyBits, dwYears);

Cleanup:
    if (hKey != 0)
    {
        (VOID)NCryptFreeObject(hKey);
    }
    if (FAILED(hr))
    {
        NkFreeRoot(pRoot);
    }
    return hr;
}

_Must_inspect_result_
HRESULT NkLoadRootCertificate(_In_reads_bytes_(cb) const BYTE* pb, _In_ DWORD cb, _Out_ NK_ROOT* pRoot)
{
    PBYTE pbDer = NULL;
    DWORD cbDer = 0;
    HRESULT hr = S_OK;

    ZeroMemory(pRoot, sizeof(*pRoot));
    // DER, or Base64 / PEM as exported by certmgr
    if (cb > 0 && pb[0] != 0x30)
    {
        if (!CryptStringToBinaryA((LPCSTR)pb, cb, CRYPT_STRING_BASE64_ANY, NULL, &cbDer, NULL, NULL))
        {
            hr = NK_TRACE_HR(NK_E_BAD_FORMAT, L"root certificate: neither DER nor Base64 (CryptStringToBinaryA 0x%08X)", (DWORD)NkHrLast());
            goto Cleanup;
        }
        pbDer = (PBYTE)NkAlloc(cbDer);
        if (pbDer == NULL)
        {
            hr = NK_TRACE_HR(E_OUTOFMEMORY, L"NkAlloc(%lu bytes)", cbDer);
            goto Cleanup;
        }
        if (!CryptStringToBinaryA((LPCSTR)pb, cb, CRYPT_STRING_BASE64_ANY, pbDer, &cbDer, NULL, NULL))
        {
            hr = NK_TRACE_HR(NK_E_BAD_FORMAT, L"root certificate: Base64 (CryptStringToBinaryA 0x%08X)", (DWORD)NkHrLast());
            goto Cleanup;
        }
        pb = pbDer;
        cb = cbDer;
    }
    pRoot->pCert = CertCreateCertificateContext(X509_ASN_ENCODING, pb, cb);
    if (pRoot->pCert == NULL)
    {
        hr = NK_TRACE_HR(NK_E_BAD_FORMAT, L"root certificate: CertCreateCertificateContext(%lu bytes) 0x%08X", cb, (DWORD)NkHrLast());
        goto Cleanup;
    }
    hr = ComputeThumbprint(pRoot);
    if (FAILED(hr))
    {
        goto Cleanup;
    }

Cleanup:
    NkFree(pbDer);
    if (FAILED(hr))
    {
        NkFreeRoot(pRoot);
    }
    return hr;
}

_Must_inspect_result_
HRESULT NkLoadRootCertificateFile(_In_z_ PCWSTR szPath, _Out_ NK_ROOT* pRoot)
{
    PBYTE pb = NULL;
    DWORD cb = 0;
    HRESULT hr = S_OK;

    ZeroMemory(pRoot, sizeof(*pRoot));
    hr = NkReadFile(szPath, &pb, &cb);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"root certificate %s", szPath);
        goto Cleanup;
    }
    hr = NkLoadRootCertificate(pb, cb, pRoot);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"root certificate %s", szPath);
        goto Cleanup;
    }

Cleanup:
    NkFree(pb);
    return hr;
}

// the private key blob of hKey, in locked memory
_Must_inspect_result_
static HRESULT ExportPrivateBlob(_In_ NCRYPT_KEY_HANDLE hKey, _Outptr_result_bytebuffer_(*pcbBlob) PBYTE* ppbBlob, _Out_ DWORD* pcbBlob)
{
    PBYTE pbBlob = NULL;
    DWORD cbBlob = 0;
    HRESULT hr = S_OK;

    *ppbBlob = NULL;
    *pcbBlob = 0;
    hr = NCryptExportKey(hKey, 0, BCRYPT_RSAPRIVATE_BLOB, NULL, NULL, 0, &cbBlob, 0);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"NCryptExportKey(RSA private blob, size)");
        goto Cleanup;
    }
    pbBlob = (PBYTE)NkSecureAlloc(cbBlob);
    if (pbBlob == NULL)
    {
        hr = E_OUTOFMEMORY;
        goto Cleanup;
    }
    hr = NCryptExportKey(hKey, 0, BCRYPT_RSAPRIVATE_BLOB, NULL, pbBlob, cbBlob, &cbBlob, 0);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"NCryptExportKey(RSA private blob)");
        goto Cleanup;
    }
    if (cbBlob < sizeof(BCRYPT_RSAKEY_BLOB))
    {
        hr = NK_TRACE_HR(NK_E_BAD_FORMAT, L"RSA private blob of %lu bytes", cbBlob);
        goto Cleanup;
    }
    *ppbBlob = pbBlob;
    *pcbBlob = cbBlob;
    pbBlob = NULL;

Cleanup:
    NkSecureFree(pbBlob, cbBlob);
    return hr;
}

// public blob of hPublic: header, exponent, modulus (big-endian)
_Must_inspect_result_
static HRESULT ExportPublicBlob(_In_ BCRYPT_KEY_HANDLE hPublic, _Outptr_result_bytebuffer_(*pcbBlob) PBYTE* ppbBlob, _Out_ DWORD* pcbBlob)
{
    PBYTE pbBlob = NULL;
    DWORD cbBlob = 0;
    HRESULT hr = S_OK;

    *ppbBlob = NULL;
    *pcbBlob = 0;
    hr = NkHrFromNt(BCryptExportKey(hPublic, NULL, BCRYPT_RSAPUBLIC_BLOB, NULL, 0, &cbBlob, 0));
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"BCryptExportKey(RSA public blob, size)");
        goto Cleanup;
    }
    pbBlob = (PBYTE)NkAlloc(cbBlob);
    if (pbBlob == NULL)
    {
        hr = NK_TRACE_HR(E_OUTOFMEMORY, L"NkAlloc(%lu bytes)", cbBlob);
        goto Cleanup;
    }
    hr = NkHrFromNt(BCryptExportKey(hPublic, NULL, BCRYPT_RSAPUBLIC_BLOB, pbBlob, cbBlob, &cbBlob, 0));
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"BCryptExportKey(RSA public blob)");
        goto Cleanup;
    }
    const BCRYPT_RSAKEY_BLOB* pHeader = (const BCRYPT_RSAKEY_BLOB*)pbBlob;
    if (cbBlob < sizeof(BCRYPT_RSAKEY_BLOB) || (ULONGLONG)sizeof(BCRYPT_RSAKEY_BLOB) + pHeader->cbPublicExp + pHeader->cbModulus > cbBlob)
    {
        hr = NK_TRACE_HR(NK_E_BAD_FORMAT, L"RSA public blob of %lu bytes", cbBlob);
        goto Cleanup;
    }
    *ppbBlob = pbBlob;
    *pcbBlob = cbBlob;
    pbBlob = NULL;

Cleanup:
    NkFree(pbBlob);
    return hr;
}

// The private blob of the root from its public key and p: q = n / p, exact,
// and fitting in half of the modulus like p.
_Must_inspect_result_
static HRESULT PrivateBlobFromPrime(_In_reads_bytes_(cbPublic) const BYTE* pbPublic, _In_ DWORD cbPublic, _In_reads_bytes_(cbP) const BYTE* pbP,
    _In_ DWORD cbP, _Outptr_result_bytebuffer_(*pcbPrivate) PBYTE* ppbPrivate, _Out_ DWORD* pcbPrivate)
{
    const BCRYPT_RSAKEY_BLOB* pPublicHeader = (const BCRYPT_RSAKEY_BLOB*)pbPublic;
    const BYTE* pbExponent = pbPublic + sizeof(BCRYPT_RSAKEY_BLOB);
    const BYTE* pbModulus = pbExponent + pPublicHeader->cbPublicExp;
    DWORD cbExponent = pPublicHeader->cbPublicExp;
    DWORD cbModulus = pPublicHeader->cbModulus;
    DWORD cbHalf = 0;
    DWORD cbLead = 0;
    PBYTE pbQ = NULL;
    PBYTE pbPrivate = NULL;
    DWORD cbPrivate = 0;
    PBYTE pbPadding = NULL;
    BCRYPT_RSAKEY_BLOB header = { 0 };
    NK_WRITER writer;
    HRESULT hr = S_OK;

    *ppbPrivate = NULL;
    *pcbPrivate = 0;
    if ((ULONGLONG)sizeof(BCRYPT_RSAKEY_BLOB) + cbExponent + cbModulus > cbPublic || cbModulus == 0 || cbModulus > NK_MAX_MODULUS_BYTES ||
        cbExponent > NK_MAX_MODULUS_BYTES)
    {
        hr = NK_TRACE_HR(NK_E_BAD_FORMAT, L"RSA public blob of %lu bytes, modulus of %lu bytes", cbPublic, cbModulus);
        goto Cleanup;
    }
    cbHalf = (cbModulus + 1) / 2;
    if (cbP == 0 || cbP > cbHalf)
    {
        hr = NK_TRACE_HR(NK_E_KEY_MISMATCH, L"prime of %lu bytes for a modulus of %lu bytes", cbP, cbModulus);
        goto Cleanup;
    }
    pbQ = (PBYTE)NkSecureAlloc(cbModulus);
    if (pbQ == NULL)
    {
        hr = NK_TRACE_HR(E_OUTOFMEMORY, L"NkSecureAlloc(%lu bytes)", cbModulus);
        goto Cleanup;
    }
    if (!NkBigDivideExact(pbModulus, cbModulus, pbP, cbP, pbQ))
    {
        hr = NK_TRACE_HR(NK_E_KEY_MISMATCH, L"the prime of the backup does not divide the modulus of the root");
        goto Cleanup;
    }
    // q has the size of n: its leading cbModulus - cbHalf bytes must be zero
    // (cbLead < cbModulus, stated in the loop for the analysis)
    cbLead = cbModulus / 2;
    for (DWORD i = 0; i < cbLead && i < cbModulus; i++)
    {
        if (pbQ[i] != 0)
        {
            hr = NK_TRACE_HR(NK_E_KEY_MISMATCH, L"the second prime is longer than half of the modulus");
            goto Cleanup;
        }
    }

    // bounded by NK_MAX_MODULUS_BYTES: no overflow
    cbPrivate = (DWORD)sizeof(BCRYPT_RSAKEY_BLOB) + cbExponent + cbModulus + 2 * cbHalf;
    pbPrivate = (PBYTE)NkSecureAlloc(cbPrivate);
    if (pbPrivate == NULL)
    {
        hr = NK_TRACE_HR(E_OUTOFMEMORY, L"NkSecureAlloc(%lu bytes)", cbPrivate);
        goto Cleanup;
    }
    header.Magic = BCRYPT_RSAPRIVATE_MAGIC;
    header.BitLength = pPublicHeader->BitLength;
    header.cbPublicExp = cbExponent;
    header.cbModulus = cbModulus;
    header.cbPrime1 = cbHalf;
    header.cbPrime2 = cbHalf;
    NkWriterInit(&writer, pbPrivate, cbPrivate, L"RSA private blob");
    NkWriterPut(&writer, &header, sizeof(header));
    NkWriterPut(&writer, pbExponent, cbExponent);
    NkWriterPut(&writer, pbModulus, cbModulus);
    // p left-padded to cbHalf
    hr = NkWriterReserve(&writer, cbHalf - cbP, &pbPadding);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    ZeroMemory(pbPadding, cbHalf - cbP);
    NkWriterPut(&writer, pbP, cbP);
    NkWriterPut(&writer, pbQ + cbLead, cbHalf);
    hr = NkWriterEnd(&writer);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    *ppbPrivate = pbPrivate;
    *pcbPrivate = cbPrivate;
    pbPrivate = NULL;

Cleanup:
    NkSecureFree(pbQ, cbModulus);
    NkSecureFree(pbPrivate, cbPrivate);
    return hr;
}

// a signature of the private key verifies with the public key
_Must_inspect_result_
static HRESULT CheckKeyPair(_In_ NCRYPT_KEY_HANDLE hKey, _In_ BCRYPT_KEY_HANDLE hPublic)
{
    BYTE hash[32];
    BYTE signature[1024];
    DWORD cbSignature = 0;
    BCRYPT_PKCS1_PADDING_INFO padding = { BCRYPT_SHA256_ALGORITHM };
    HRESULT hr = S_OK;

    hr = NkHrFromNt(BCryptGenRandom(NULL, hash, sizeof(hash), BCRYPT_USE_SYSTEM_PREFERRED_RNG));
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"BCryptGenRandom(test hash)");
        goto Cleanup;
    }
    hr = NCryptSignHash(hKey, &padding, hash, sizeof(hash), signature, sizeof(signature), &cbSignature, BCRYPT_PAD_PKCS1);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"NCryptSignHash(test hash)");
        goto Cleanup;
    }
    NTSTATUS status = BCryptVerifySignature(hPublic, &padding, hash, sizeof(hash), signature, cbSignature, BCRYPT_PAD_PKCS1);
    if (status != 0)
    {
        hr = NK_TRACE_HR(NK_E_KEY_MISMATCH, L"BCryptVerifySignature 0x%08X: the private key is not the one of the certificate",
            (DWORD)status);
        goto Cleanup;
    }

Cleanup:
    return hr;
}

_Must_inspect_result_
HRESULT NkImportFromPrime(_Inout_ NK_ROOT* pRoot, _In_reads_bytes_(cbP) const BYTE* pbP, _In_ DWORD cbP)
{
    BCRYPT_KEY_HANDLE hPublic = NULL;
    NCRYPT_KEY_HANDLE hKey = 0;
    PBYTE pbPublic = NULL;
    DWORD cbPublic = 0;
    PBYTE pbPrivate = NULL;
    DWORD cbPrivate = 0;
    HRESULT hr = S_OK;

    if (!CryptImportPublicKeyInfoEx2(X509_ASN_ENCODING, &pRoot->pCert->pCertInfo->SubjectPublicKeyInfo, 0, NULL, &hPublic))
    {
        hr = NK_TRACE_HR(NkHrLast(), L"CryptImportPublicKeyInfoEx2(root)");
        goto Cleanup;
    }
    hr = ExportPublicBlob(hPublic, &pbPublic, &cbPublic);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    hr = PrivateBlobFromPrime(pbPublic, cbPublic, pbP, cbP, &pbPrivate, &cbPrivate);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    hr = ImportExportableKey(pbPrivate, cbPrivate, &hKey);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    hr = CheckKeyPair(hKey, hPublic);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    if (pRoot->hKey != 0)
    {
        (VOID)NCryptFreeObject(pRoot->hKey);
    }
    pRoot->hKey = hKey;
    hKey = 0;

Cleanup:
    if (hKey != 0)
    {
        (VOID)NCryptFreeObject(hKey);
    }
    if (hPublic != NULL)
    {
        (VOID)BCryptDestroyKey(hPublic);
    }
    NkFree(pbPublic);
    NkSecureFree(pbPrivate, cbPrivate);
    return hr;
}

// p || q, each cbPrime bytes: what the printed backups hold
_Must_inspect_result_
HRESULT NkExportPrimes(_In_ NCRYPT_KEY_HANDLE hKey, _Outptr_result_bytebuffer_(2 * *pcbPrime) PBYTE* ppbPQ, _Out_ DWORD* pcbPrime)
{
    PBYTE pbBlob = NULL;
    DWORD cbBlob = 0;
    PBYTE pbPQ = NULL;
    DWORD cbPrime = 0;
    HRESULT hr = S_OK;

    *ppbPQ = NULL;
    *pcbPrime = 0;
    hr = ExportPrivateBlob(hKey, &pbBlob, &cbBlob);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    // header, public exponent, modulus, prime1, prime2 (all big-endian)
    const BCRYPT_RSAKEY_BLOB* pHeader = (const BCRYPT_RSAKEY_BLOB*)pbBlob;
    ULONGLONG cbOffset = (ULONGLONG)sizeof(BCRYPT_RSAKEY_BLOB) + pHeader->cbPublicExp + pHeader->cbModulus;
    cbPrime = pHeader->cbPrime1;
    if (cbPrime == 0 || pHeader->cbPrime2 != cbPrime || (ULONGLONG)2 * cbPrime != pHeader->cbModulus ||
        cbOffset + (ULONGLONG)2 * cbPrime > cbBlob)
    {
        hr = NK_TRACE_HR(NK_E_BAD_FORMAT, L"RSA private blob: primes of %lu and %lu bytes, modulus of %lu bytes", pHeader->cbPrime1,
            pHeader->cbPrime2, pHeader->cbModulus);
        cbPrime = 0;
        goto Cleanup;
    }
    pbPQ = (PBYTE)NkSecureAlloc((SIZE_T)2 * cbPrime);
    if (pbPQ == NULL)
    {
        hr = E_OUTOFMEMORY;
        cbPrime = 0;
        goto Cleanup;
    }
    CopyMemory(pbPQ, pbBlob + cbOffset, (SIZE_T)2 * cbPrime);
    *ppbPQ = pbPQ;
    *pcbPrime = cbPrime;

Cleanup:
    NkSecureFree(pbBlob, cbBlob);
    return hr;
}

_Must_inspect_result_
HRESULT NkGetRootParams(_In_ const NK_ROOT* pRoot, _Out_ NK_ROOT_PARAMS* pParams)
{
    const CERT_INFO* pInfo = pRoot->pCert->pCertInfo;
    CERT_TEMPLATE_EXT* pTemplate = NULL;
    DWORD cbTemplate = 0;
    HRESULT hr = S_OK;

    ZeroMemory(pParams, sizeof(*pParams));
    if (pInfo->SerialNumber.cbData != NK_SERIAL_BYTES)
    {
        hr = NK_TRACE_HR(NK_E_BAD_FORMAT, L"root serial of %lu bytes: not a NeversKey root", pInfo->SerialNumber.cbData);
        goto Cleanup;
    }
    CopyMemory(pParams->Serial, pInfo->SerialNumber.pbData, NK_SERIAL_BYTES);
    pParams->NotBefore = pInfo->NotBefore;
    pParams->NotAfter = pInfo->NotAfter;
    NkRootName(pRoot, pParams->szName, ARRAYSIZE(pParams->szName));
    // template extension: a marked root, with the version that made it
    PCERT_EXTENSION pExtension = CertFindExtension(szOID_CERTIFICATE_TEMPLATE, pInfo->cExtension, pInfo->rgExtension);
    if (pExtension == NULL)
    {
        goto Cleanup;
    }
    if (!CryptDecodeObjectEx(X509_ASN_ENCODING, X509_CERTIFICATE_TEMPLATE, pExtension->Value.pbData, pExtension->Value.cbData,
        CRYPT_DECODE_ALLOC_FLAG, NULL, &pTemplate, &cbTemplate))
    {
        hr = NK_TRACE_HR(NkHrLast(), L"CryptDecodeObjectEx(certificate template of the root)");
        goto Cleanup;
    }
    // a root that a backup could not rebuild
    if (strcmp(pTemplate->pszObjId, NK_OID_TEMPLATE_ROOT) != 0 || pTemplate->dwMajorVersion > 0xFFFF || !pTemplate->fMinorVersion ||
        pTemplate->dwMinorVersion > 0xFFFF)
    {
        hr = NK_TRACE_HR(NK_E_BAD_FORMAT, L"root template %S: not a NeversKey root", pTemplate->pszObjId);
        goto Cleanup;
    }
    pParams->Profile = NK_ROOT_PROFILE_MARKED;
    pParams->TemplateMajor = (WORD)pTemplate->dwMajorVersion;
    pParams->TemplateMinor = (WORD)pTemplate->dwMinorVersion;

Cleanup:
    (VOID)LocalFree(pTemplate);
    return hr;
}

// the private blob of a root from its two primes (e = 65537, as CNG makes them)
_Must_inspect_result_
static HRESULT PrivateBlobFromPrimes(_In_reads_bytes_(2 * cbPrime) const BYTE* pbPQ, _In_range_(1, NK_SHARE_MAX_BYTES / 2) DWORD cbPrime,
    _Outptr_result_bytebuffer_(*pcbPrivate) PBYTE* ppbPrivate, _Out_ DWORD* pcbPrivate)
{
    static const BYTE exponent[] = { 0x01, 0x00, 0x01 };
    DWORD cbModulus = 2 * cbPrime;
    DWORD cbPrivate = (DWORD)sizeof(BCRYPT_RSAKEY_BLOB) + (DWORD)sizeof(exponent) + cbModulus + cbModulus;
    PBYTE pbPrivate = NULL;
    HRESULT hr = S_OK;

    *ppbPrivate = NULL;
    *pcbPrivate = 0;
    pbPrivate = (PBYTE)NkSecureAlloc(cbPrivate);
    if (pbPrivate == NULL)
    {
        hr = E_OUTOFMEMORY;
        goto Cleanup;
    }
    BCRYPT_RSAKEY_BLOB* pHeader = (BCRYPT_RSAKEY_BLOB*)pbPrivate;
    pHeader->Magic = BCRYPT_RSAPRIVATE_MAGIC;
    pHeader->BitLength = cbModulus * 8;
    pHeader->cbPublicExp = sizeof(exponent);
    pHeader->cbModulus = cbModulus;
    pHeader->cbPrime1 = cbPrime;
    pHeader->cbPrime2 = cbPrime;
    PBYTE pbOut = pbPrivate + sizeof(BCRYPT_RSAKEY_BLOB);
    CopyMemory(pbOut, exponent, sizeof(exponent));
    pbOut += sizeof(exponent);
    NkBigMultiply(pbPQ, cbPrime, pbPQ + cbPrime, cbPrime, pbOut);
    // a modulus of the announced size, as every NeversKey root has
    if ((pbOut[0] & 0x80) == 0)
    {
        hr = NK_TRACE_HR(NK_E_KEY_MISMATCH, L"the primes of the backup give a modulus shorter than %lu bits", cbModulus * 8);
        goto Cleanup;
    }
    pbOut += cbModulus;
    CopyMemory(pbOut, pbPQ, cbModulus);
    *ppbPrivate = pbPrivate;
    *pcbPrivate = cbPrivate;
    pbPrivate = NULL;

Cleanup:
    NkSecureFree(pbPrivate, cbPrivate);
    return hr;
}

// the root from a printed backup: key from its primes, certificate rebuilt from
// the parameters
_Must_inspect_result_
HRESULT NkRootFromPrimes(_In_ const NK_ROOT_PARAMS* pParams, _In_reads_bytes_(2 * cbPrime) const BYTE* pbPQ, _In_ DWORD cbPrime,
    _Out_ NK_ROOT* pRoot)
{
    NCRYPT_KEY_HANDLE hKey = 0;
    PBYTE pbPrivate = NULL;
    DWORD cbPrivate = 0;
    HRESULT hr = S_OK;

    ZeroMemory(pRoot, sizeof(*pRoot));
    if (cbPrime == 0 || cbPrime > NK_SHARE_MAX_BYTES / 2)
    {
        hr = NK_TRACE_HR(NK_E_BAD_FORMAT, L"primes of %lu bytes", cbPrime);
        goto Cleanup;
    }
    hr = PrivateBlobFromPrimes(pbPQ, cbPrime, &pbPrivate, &cbPrivate);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    hr = ImportExportableKey(pbPrivate, cbPrivate, &hKey);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    hr = BuildRootCertificate(hKey, pParams, &pRoot->pCert);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    hr = ComputeThumbprint(pRoot);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    hr = NkCheckKeyWithCertificate(hKey, pRoot->pCert);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    pRoot->hKey = hKey;
    hKey = 0;

Cleanup:
    if (hKey != 0)
    {
        (VOID)NCryptFreeObject(hKey);
    }
    NkSecureFree(pbPrivate, cbPrivate);
    if (FAILED(hr))
    {
        NkFreeRoot(pRoot);
    }
    return hr;
}

// thumbprint of the root as Windows shows it (SHA-1, certificate dialog, certlm.msc, registry key)
VOID NkRootThumbprint(_In_ const NK_ROOT* pRoot, _Out_writes_z_(cch) PWSTR sz, _In_range_(>, 0) DWORD cch)
{
    WCHAR szSha1[NK_SHA1_HEX_CCH];
    HRESULT hr = S_OK;

    sz[0] = L'\0';
    if (pRoot->pCert == NULL)
    {
        goto Cleanup;
    }
    hr = NkCertSha1Text(pRoot->pCert, szSha1);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    // an identifier: a thumbprint cut short would name another certificate
    hr = StringCchCopyW(sz, cch, szSha1);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"StringCchCopyW(thumbprint of the root, %lu characters)", cch);
        sz[0] = L'\0';
        goto Cleanup;
    }

Cleanup:
    return;
}

_Must_inspect_result_
HRESULT NkCheckKeyWithCertificate(_In_ NCRYPT_KEY_HANDLE hKey, _In_ PCCERT_CONTEXT pCert)
{
    BCRYPT_KEY_HANDLE hPublic = NULL;
    HRESULT hr = S_OK;

    if (!CryptImportPublicKeyInfoEx2(X509_ASN_ENCODING, &pCert->pCertInfo->SubjectPublicKeyInfo, 0, NULL, &hPublic))
    {
        hr = NK_TRACE_HR(NkHrLast(), L"CryptImportPublicKeyInfoEx2");
        goto Cleanup;
    }
    hr = CheckKeyPair(hKey, hPublic);
    if (FAILED(hr))
    {
        goto Cleanup;
    }

Cleanup:
    if (hPublic != NULL)
    {
        (VOID)BCryptDestroyKey(hPublic);
    }
    return hr;
}

// extended key usage (smart card logon, client authentication) and authority
// key identifier (the subject key identifier of the root, its extension or the
// SHA-1 of its key) of a crisis certificate
_Must_inspect_result_
static HRESULT EncodeUserExtensions(_In_ const NK_ROOT* pRoot, _Inout_ NK_CERT_PARTS* pParts)
{
    BYTE rootKeyId[64];
    DWORD cbRootKeyId = sizeof(rootKeyId);
    HRESULT hr = S_OK;

    LPSTR rgUsage[] = { szOID_KP_SMARTCARD_LOGON, szOID_PKIX_KP_CLIENT_AUTH };
    CERT_ENHKEY_USAGE ekuInfo = { ARRAYSIZE(rgUsage), rgUsage };
    hr = EncodeObject(X509_ENHANCED_KEY_USAGE, &ekuInfo, &pParts->Eku);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    if (!CertGetCertificateContextProperty(pRoot->pCert, CERT_KEY_IDENTIFIER_PROP_ID, rootKeyId, &cbRootKeyId))
    {
        hr = NK_TRACE_HR(NkHrLast(), L"CertGetCertificateContextProperty(key identifier of the root)");
        goto Cleanup;
    }
    CERT_AUTHORITY_KEY_ID2_INFO akiInfo = { 0 };
    akiInfo.KeyId.cbData = cbRootKeyId;
    akiInfo.KeyId.pbData = rootKeyId;
    hr = EncodeObject(X509_AUTHORITY_KEY_ID2, &akiInfo, &pParts->Aki);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    hr = EncodeMarking(NK_OID_TEMPLATE_USER, NK_VERSION_MAJOR, NK_VERSION_MINOR, pParts);
    if (FAILED(hr))
    {
        goto Cleanup;
    }

Cleanup:
    return hr;
}

// from a little before now (clocks of the targets late) to dwHours after now
static VOID CrisisValidity(_In_ DWORD dwHours, _Out_ FILETIME* pNotBefore, _Out_ FILETIME* pNotAfter)
{
    FILETIME now;
    ULARGE_INTEGER t;

    GetSystemTimeAsFileTime(&now);
    t.LowPart = now.dwLowDateTime;
    t.HighPart = now.dwHighDateTime;
    t.QuadPart -= NK_CLOCK_SKEW;
    pNotBefore->dwLowDateTime = t.LowPart;
    pNotBefore->dwHighDateTime = t.HighPart;
    t.QuadPart += NK_CLOCK_SKEW + (ULONGLONG)dwHours * 3600 * NK_FILETIME_PER_SECOND;
    pNotAfter->dwLowDateTime = t.LowPart;
    pNotAfter->dwHighDateTime = t.HighPart;
}

_Must_inspect_result_
HRESULT NkIssueUserCertificate(_In_ const NK_ROOT* pRoot, _In_ NCRYPT_KEY_HANDLE hSubjectKey, _In_z_ PCWSTR szAccount,
    _In_ DWORD dwHours, _Outptr_ PCCERT_CONTEXT* ppCert)
{
    NK_CERT_PARTS parts = { 0 };
    BYTE serial[NK_SERIAL_BYTES];
    PCCERT_CONTEXT pCert = NULL;
    HRESULT hr = S_OK;

    *ppCert = NULL;
    if (pRoot->hKey == 0)
    {
        hr = NK_TRACE_HR(NK_E_USAGE, L"crisis certificate for %s: the root key is not loaded", szAccount);
        goto Cleanup;
    }
    // CN = local account name: the local identity provider maps the certificate
    // to the local account of that name
    hr = EncodeSubjectParts(szAccount, hSubjectKey, FALSE, CERT_DIGITAL_SIGNATURE_KEY_USAGE | CERT_KEY_ENCIPHERMENT_KEY_USAGE, &parts);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    hr = NewSerial(serial);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    hr = EncodeUserExtensions(pRoot, &parts);
    if (FAILED(hr))
    {
        goto Cleanup;
    }

    // no CDP, no AIA: Kerberos PKINIT checks revocation, and a CDP that an
    // offline target cannot reach makes the logon fail
    CERT_EXTENSION extensions[7] = {
        { szOID_BASIC_CONSTRAINTS2, TRUE, { parts.Basic.cbData, parts.Basic.pbData } },
        { szOID_KEY_USAGE, TRUE, { parts.Usage.cbData, parts.Usage.pbData } },
        { szOID_ENHANCED_KEY_USAGE, FALSE, { parts.Eku.cbData, parts.Eku.pbData } },
        { szOID_SUBJECT_KEY_IDENTIFIER, FALSE, { parts.Ski.cbData, parts.Ski.pbData } },
        { szOID_AUTHORITY_KEY_IDENTIFIER2, FALSE, { parts.Aki.cbData, parts.Aki.pbData } },
        { szOID_CERTIFICATE_TEMPLATE, FALSE, { parts.Template.cbData, parts.Template.pbData } },
        { szOID_CERT_POLICIES, FALSE, { parts.Policies.cbData, parts.Policies.pbData } },
    };

    CERT_INFO info = { 0 };
    info.dwVersion = CERT_V3;
    info.SerialNumber.cbData = sizeof(serial);
    info.SerialNumber.pbData = serial;
    info.SignatureAlgorithm.pszObjId = szOID_RSA_SHA256RSA;
    info.Issuer = pRoot->pCert->pCertInfo->Subject;
    info.Subject.cbData = parts.Name.cbData;
    info.Subject.pbData = parts.Name.pbData;
    CrisisValidity(dwHours, &info.NotBefore, &info.NotAfter);
    info.SubjectPublicKeyInfo = *parts.pPublicKey;
    info.cExtension = ARRAYSIZE(extensions);
    info.rgExtension = extensions;
    hr = SignCertificate(pRoot->hKey, &info, &pCert);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    // signed by the root as expected
    if (!CryptVerifyCertificateSignatureEx(0, X509_ASN_ENCODING, CRYPT_VERIFY_CERT_SIGN_SUBJECT_CERT, (void*)pCert,
        CRYPT_VERIFY_CERT_SIGN_ISSUER_CERT, (void*)pRoot->pCert, 0, NULL))
    {
        hr = NK_TRACE_HR(NkHrLast(), L"CryptVerifyCertificateSignatureEx(crisis certificate of %s)", szAccount);
        goto Cleanup;
    }
    *ppCert = pCert;
    pCert = NULL;

Cleanup:
    if (pCert != NULL)
    {
        (VOID)CertFreeCertificateContext(pCert);
    }
    FreeCertParts(&parts);
    return hr;
}

VOID NkFreeRoot(_Inout_ NK_ROOT* pRoot)
{
    if (pRoot->hKey != 0)
    {
        (VOID)NCryptFreeObject(pRoot->hKey);
    }
    if (pRoot->pCert != NULL)
    {
        (VOID)CertFreeCertificateContext(pRoot->pCert);
    }
    ZeroMemory(pRoot, sizeof(*pRoot));
}

VOID NkRootName(_In_ const NK_ROOT* pRoot, _Out_writes_z_(cch) PWSTR sz, _In_range_(>, 0) DWORD cch)
{
    sz[0] = L'\0';
    if (pRoot->pCert != NULL)
    {
        // always terminated; an empty name when the certificate has none
        (VOID)CertGetNameStringW(pRoot->pCert, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, NULL, sz, cch);
    }
}
