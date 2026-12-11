// The acceptor certificate of this machine, made natively: the "acceptor" fix
// of Check this PC. It mirrors scripts\Enroll.ps1, the enrolment script
// exported for the machines that do not run NeversKey (Intune, GPO): same
// deployment settings, same certificate, same order, same idempotence. A
// change to one is made to the other.
//
// The acceptor certificate is the one PKU2U presents to the administrator
// workstation. Self-signed, without CA rights, it is pinned in Local Cert
// Issuer so that its chain ends in that store, where a certificate without CA
// rights cannot issue logons. The root never leaves the safe for this.

#include "nk.h"
#include "check_internal.h"
#include <objbase.h>
#include <aclapi.h>
#include <strsafe.h>

#define NK_ACCEPTOR_RENEW_DAYS  30
#define NK_ACCEPTOR_YEARS       2
#define NK_ACCEPTOR_KEY_BITS    2048
#define NK_FILETIME_DAY         (24ULL * 3600ULL * 10000000ULL)
#define NK_FILETIME_MINUTE      (60ULL * 10000000ULL)
// .Default: the physical store LSASS watches, where the certificate API adds
#define NK_TRUST_DEFAULT_STORE  NK_STORE_TRUST L"\\.Default"
// The EventLog service authenticates the remote Event Viewer itself, so PKU2U
// opens the acceptor key in that service's name. Only its service SID reads
// the key: LOCAL SERVICE as a whole would also let Remote Registry
// authenticate the performance counters itself, and PDH would no longer fall
// back to the registry path that works.
#define NK_EVENTLOG_ACCOUNT     L"NT SERVICE\\EventLog"

static ULONGLONG FileTimeValue(_In_ const FILETIME* pft)
{
    ULARGE_INTEGER uli;

    uli.LowPart = pft->dwLowDateTime;
    uli.HighPart = pft->dwHighDateTime;
    return uli.QuadPart;
}

static BOOL IsPinned(_In_ PCCERT_CONTEXT pCert)
{
    PCCERT_CONTEXT pFound = NULL;
    HCERTSTORE hTrust = CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, 0,
        CERT_SYSTEM_STORE_LOCAL_MACHINE | CERT_STORE_READONLY_FLAG | CERT_STORE_OPEN_EXISTING_FLAG, NK_STORE_TRUST);

    if (hTrust == NULL)
    {
        // the store does not exist yet
        goto Cleanup;
    }
    pFound = CertFindCertificateInStore(hTrust, X509_ASN_ENCODING, 0, CERT_FIND_EXISTING, pCert, NULL);

Cleanup:
    if (pFound != NULL)
    {
        (VOID)CertFreeCertificateContext(pFound);
    }
    if (hTrust != NULL)
    {
        (VOID)CertCloseStore(hTrust, 0);
    }
    return pFound != NULL;
}

// the certificate alone, without its key properties, in the .Default physical store
_Must_inspect_result_
static HRESULT Pin(_In_ PCCERT_CONTEXT pCert)
{
    HRESULT hr = S_OK;
    HCERTSTORE hStore = CertOpenStore(CERT_STORE_PROV_PHYSICAL_W, 0, 0, CERT_SYSTEM_STORE_LOCAL_MACHINE, NK_TRUST_DEFAULT_STORE);

    if (hStore == NULL)
    {
        hr = NK_TRACE_HR(NkHrLast(), L"CertOpenStore(LocalMachine\\%s)", NK_TRUST_DEFAULT_STORE);
        goto Cleanup;
    }
    if (!CertAddEncodedCertificateToStore(hStore, X509_ASN_ENCODING, pCert->pbCertEncoded, pCert->cbCertEncoded, CERT_STORE_ADD_USE_EXISTING,
        NULL))
    {
        hr = NK_TRACE_HR(NkHrLast(), L"CertAddEncodedCertificateToStore(%s)", NK_TRUST_DEFAULT_STORE);
        goto Cleanup;
    }

Cleanup:
    if (hStore != NULL)
    {
        (VOID)CertCloseStore(hStore, 0);
    }
    return hr;
}

// every copy of the certificate removed from Local Cert Issuer, whatever its physical store
_Must_inspect_result_
static HRESULT Unpin(_In_ PCCERT_CONTEXT pCert)
{
    PCCERT_CONTEXT pFound = NULL;
    HRESULT hr = S_OK;
    HCERTSTORE hTrust = CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, 0, CERT_SYSTEM_STORE_LOCAL_MACHINE | CERT_STORE_OPEN_EXISTING_FLAG,
        NK_STORE_TRUST);

    if (hTrust == NULL)
    {
        // no store, nothing pinned
        goto Cleanup;
    }
    while ((pFound = CertFindCertificateInStore(hTrust, X509_ASN_ENCODING, 0, CERT_FIND_EXISTING, pCert, NULL)) != NULL)
    {
        // frees the context, even on failure
        BOOL fDeleted = CertDeleteCertificateFromStore(pFound);
        pFound = NULL;
        if (!fDeleted)
        {
            hr = NK_TRACE_HR(NkHrLast(), L"CertDeleteCertificateFromStore(%s)", NK_STORE_TRUST);
            goto Cleanup;
        }
    }

Cleanup:
    if (hTrust != NULL)
    {
        (VOID)CertCloseStore(hTrust, 0);
    }
    return hr;
}

// a certificate of LocalMachine\My removed with its key
_Must_inspect_result_
static HRESULT DeleteWithKey(_In_ PCCERT_CONTEXT pCert)
{
    NCRYPT_KEY_HANDLE hKey = 0;
    DWORD dwKeySpec = 0;
    BOOL fFree = FALSE;
    HRESULT hr = S_OK;

    if (CryptAcquireCertificatePrivateKey(pCert, CRYPT_ACQUIRE_ONLY_NCRYPT_KEY_FLAG | CRYPT_ACQUIRE_SILENT_FLAG, NULL, &hKey, &dwKeySpec, &fFree))
    {
        SECURITY_STATUS status = NCryptDeleteKey(hKey, 0);
        if (status != ERROR_SUCCESS)
        {
            hr = NK_TRACE_HR((HRESULT)status, L"NCryptDeleteKey(acceptor key)");
            goto Cleanup;
        }
        // NCryptDeleteKey freed the handle
        hKey = 0;
    }
    else
    {
        // the key is already gone: the certificate still goes
        NK_TRACE(NkTraceWarning, L"CryptAcquireCertificatePrivateKey(acceptor) failed: 0x%08X, certificate removed without its key", (DWORD)NkHrLast());
    }
    // frees the duplicate, even on failure
    if (!CertDeleteCertificateFromStore(CertDuplicateCertificateContext(pCert)))
    {
        hr = NK_TRACE_HR(NkHrLast(), L"CertDeleteCertificateFromStore(LocalMachine\\My)");
        goto Cleanup;
    }

Cleanup:
    if (hKey != 0 && fFree)
    {
        (VOID)NCryptFreeObject(hKey);
    }
    return hr;
}

// Expired acceptors: unpinned, removed with their key. One at a time, the
// enumeration starting again after each removal.
_Must_inspect_result_
static HRESULT RemoveExpired(_In_ HCERTSTORE hMy, _In_ ULONGLONG ullNow)
{
    PCCERT_CONTEXT pCert = NULL;
    PCCERT_CONTEXT pExpired = NULL;
    WCHAR szSha1[NK_SHA1_HEX_CCH];
    HRESULT hr = S_OK;

    for (;;)
    {
        while ((pCert = CertEnumCertificatesInStore(hMy, pCert)) != NULL)
        {
            if (NkProbeIsAcceptor(pCert) && FileTimeValue(&pCert->pCertInfo->NotAfter) < ullNow)
            {
                pExpired = CertDuplicateCertificateContext(pCert);
                break;
            }
        }
        if (pCert != NULL)
        {
            (VOID)CertFreeCertificateContext(pCert);
            pCert = NULL;
        }
        if (pExpired == NULL)
        {
            break;
        }
        hr = NkCertSha1Text(pExpired, szSha1);
        if (FAILED(hr))
        {
            goto Cleanup;
        }
        hr = Unpin(pExpired);
        if (FAILED(hr))
        {
            goto Cleanup;
        }
        hr = DeleteWithKey(pExpired);
        if (FAILED(hr))
        {
            goto Cleanup;
        }
        NK_TRACE(NkTraceInfo, L"expired acceptor %s removed", szSha1);
        (VOID)CertFreeCertificateContext(pExpired);
        pExpired = NULL;
    }

Cleanup:
    if (pExpired != NULL)
    {
        (VOID)CertFreeCertificateContext(pExpired);
    }
    return hr;
}

// the newest acceptor with its key, without CA rights, valid beyond the renewal delay; NULL if none
static PCCERT_CONTEXT FindCurrent(_In_ HCERTSTORE hMy, _In_ ULONGLONG ullRenew)
{
    PCCERT_CONTEXT pCert = NULL;
    PCCERT_CONTEXT pCurrent = NULL;

    while ((pCert = CertEnumCertificatesInStore(hMy, pCert)) != NULL)
    {
        if (!NkProbeIsAcceptor(pCert) || FileTimeValue(&pCert->pCertInfo->NotAfter) <= ullRenew || !NkProbeHasPrivateKey(pCert) ||
            NkHasCaRights(pCert))
        {
            continue;
        }
        if (pCurrent != NULL && CompareFileTime(&pCert->pCertInfo->NotAfter, &pCurrent->pCertInfo->NotAfter) <= 0)
        {
            continue;
        }
        if (pCurrent != NULL)
        {
            (VOID)CertFreeCertificateContext(pCurrent);
        }
        pCurrent = CertDuplicateCertificateContext(pCert);
    }
    return pCurrent;
}

// --- a new acceptor -----------------------------------------------------------------------

// the encoded extensions of the acceptor (LocalFree each pbData)
typedef struct _NK_ACCEPTOR_EXTENSIONS {
    CERT_EXTENSION rgExtension[4];
    CERT_EXTENSIONS Extensions;
} NK_ACCEPTOR_EXTENSIONS;

_Must_inspect_result_
static HRESULT EncodeExtension(_In_z_ PCSTR szOid, _In_ BOOL fCritical, _In_ LPCSTR szStructType, _In_ const void* pvStruct,
    _Out_ CERT_EXTENSION* pExtension)
{
    HRESULT hr = S_OK;

    pExtension->pszObjId = (LPSTR)szOid;
    pExtension->fCritical = fCritical;
    pExtension->Value.cbData = 0;
    pExtension->Value.pbData = NULL;
    if (!CryptEncodeObjectEx(X509_ASN_ENCODING, szStructType, pvStruct, CRYPT_ENCODE_ALLOC_FLAG, NULL, &pExtension->Value.pbData,
        &pExtension->Value.cbData))
    {
        hr = NK_TRACE_HR(NkHrLast(), L"CryptEncodeObjectEx(%S)", szOid);
        pExtension->Value.pbData = NULL;
    }
    return hr;
}

static VOID FreeExtensions(_Inout_ NK_ACCEPTOR_EXTENSIONS* pExtensions)
{
    for (DWORD i = 0; i < ARRAYSIZE(pExtensions->rgExtension); i++)
    {
        if (pExtensions->rgExtension[i].Value.pbData != NULL)
        {
            (VOID)LocalFree(pExtensions->rgExtension[i].Value.pbData);
            pExtensions->rgExtension[i].Value.pbData = NULL;
        }
    }
}

// As New-SelfSignedCertificate in Enroll.ps1: key usage digital signature and
// key encipherment, server and client authentication, basic constraints
// without CA rights, the host name as DNS name.
_Must_inspect_result_
static HRESULT EncodeExtensions(_In_z_ PCWSTR szHost, _Out_ NK_ACCEPTOR_EXTENSIONS* pExtensions)
{
    BYTE bUsage = CERT_DIGITAL_SIGNATURE_KEY_USAGE | CERT_KEY_ENCIPHERMENT_KEY_USAGE;
    CRYPT_BIT_BLOB usage = { 1, &bUsage, 0 };
    LPSTR rgszEku[] = { szOID_PKIX_KP_SERVER_AUTH, szOID_PKIX_KP_CLIENT_AUTH };
    CERT_ENHKEY_USAGE eku = { ARRAYSIZE(rgszEku), rgszEku };
    CERT_BASIC_CONSTRAINTS2_INFO constraints = { FALSE, FALSE, 0 };
    CERT_ALT_NAME_ENTRY dnsName;
    CERT_ALT_NAME_INFO altName = { 1, &dnsName };
    HRESULT hr = S_OK;

    ZeroMemory(pExtensions, sizeof(*pExtensions));
    dnsName.dwAltNameChoice = CERT_ALT_NAME_DNS_NAME;
    dnsName.pwszDNSName = (LPWSTR)szHost;
    hr = EncodeExtension(szOID_KEY_USAGE, TRUE, X509_KEY_USAGE, &usage, &pExtensions->rgExtension[0]);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    hr = EncodeExtension(szOID_ENHANCED_KEY_USAGE, FALSE, X509_ENHANCED_KEY_USAGE, &eku, &pExtensions->rgExtension[1]);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    hr = EncodeExtension(szOID_BASIC_CONSTRAINTS2, FALSE, X509_BASIC_CONSTRAINTS2, &constraints, &pExtensions->rgExtension[2]);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    hr = EncodeExtension(szOID_SUBJECT_ALT_NAME2, FALSE, X509_ALTERNATE_NAME, &altName, &pExtensions->rgExtension[3]);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    pExtensions->Extensions.cExtension = ARRAYSIZE(pExtensions->rgExtension);
    pExtensions->Extensions.rgExtension = pExtensions->rgExtension;

Cleanup:
    if (FAILED(hr))
    {
        FreeExtensions(pExtensions);
    }
    return hr;
}

// CN=<host> in UTF8String, as New-SelfSignedCertificate encodes it (NkFree)
_Must_inspect_result_
static HRESULT EncodeSubject(_In_z_ PCWSTR szHost, _Out_ CERT_NAME_BLOB* pName)
{
    WCHAR szX500[NK_MAX_HOST + 8];
    const DWORD dwType = CERT_X500_NAME_STR | CERT_NAME_STR_FORCE_UTF8_DIR_STR_FLAG;
    HRESULT hr = StringCchPrintfW(szX500, ARRAYSIZE(szX500), L"CN=\"%s\"", szHost);

    pName->cbData = 0;
    pName->pbData = NULL;
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"StringCchPrintfW(CN=%s)", szHost);
        goto Cleanup;
    }
    if (!CertStrToNameW(X509_ASN_ENCODING, szX500, dwType, NULL, NULL, &pName->cbData, NULL))
    {
        hr = NK_TRACE_HR(NkHrLast(), L"CertStrToNameW(%s, size)", szX500);
        goto Cleanup;
    }
    pName->pbData = (PBYTE)NkAlloc(pName->cbData);
    if (pName->pbData == NULL)
    {
        hr = NK_TRACE_HR(E_OUTOFMEMORY, L"NkAlloc(%lu bytes)", pName->cbData);
        goto Cleanup;
    }
    if (!CertStrToNameW(X509_ASN_ENCODING, szX500, dwType, NULL, pName->pbData, &pName->cbData, NULL))
    {
        hr = NK_TRACE_HR(NkHrLast(), L"CertStrToNameW(%s)", szX500);
        goto Cleanup;
    }

Cleanup:
    if (FAILED(hr))
    {
        NkFree(pName->pbData);
        pName->pbData = NULL;
        pName->cbData = 0;
    }
    return hr;
}

// A machine key of the software key storage provider (the TPM is not used: the
// script uses it only on request), RSA 2048, not exportable, with a new name.
_Must_inspect_result_
static HRESULT CreateKey(_Out_writes_z_(cchName) PWSTR szName, _In_ DWORD cchName, _Out_ NCRYPT_PROV_HANDLE* phProvider,
    _Out_ NCRYPT_KEY_HANDLE* phKey)
{
    GUID guid;
    WCHAR szGuid[40];
    DWORD dwBits = NK_ACCEPTOR_KEY_BITS;
    HRESULT hr = S_OK;

    szName[0] = L'\0';
    *phProvider = 0;
    *phKey = 0;
    hr = CoCreateGuid(&guid);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"CoCreateGuid");
        goto Cleanup;
    }
    if (StringFromGUID2(&guid, szGuid, ARRAYSIZE(szGuid)) == 0)
    {
        hr = NK_TRACE_HR(E_UNEXPECTED, L"StringFromGUID2");
        goto Cleanup;
    }
    hr = StringCchPrintfW(szName, cchName, L"NeversKey acceptor %s", szGuid);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"StringCchPrintfW(key name)");
        goto Cleanup;
    }
    hr = (HRESULT)NCryptOpenStorageProvider(phProvider, MS_KEY_STORAGE_PROVIDER, 0);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"NCryptOpenStorageProvider(%s)", MS_KEY_STORAGE_PROVIDER);
        goto Cleanup;
    }
    hr = (HRESULT)NCryptCreatePersistedKey(*phProvider, phKey, BCRYPT_RSA_ALGORITHM, szName, 0, NCRYPT_MACHINE_KEY_FLAG);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"NCryptCreatePersistedKey(%s, machine)", szName);
        goto Cleanup;
    }
    hr = (HRESULT)NCryptSetProperty(*phKey, NCRYPT_LENGTH_PROPERTY, (PBYTE)&dwBits, sizeof(dwBits), 0);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"NCryptSetProperty(NCRYPT_LENGTH_PROPERTY, %lu)", dwBits);
        goto Cleanup;
    }
    hr = (HRESULT)NCryptFinalizeKey(*phKey, 0);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"NCryptFinalizeKey(%s)", szName);
        goto Cleanup;
    }

Cleanup:
    return hr;
}

// valid from ten minutes ago, for two years
_Must_inspect_result_
static HRESULT Validity(_Out_ SYSTEMTIME* pStart, _Out_ SYSTEMTIME* pEnd)
{
    FILETIME ft;
    ULARGE_INTEGER uli;
    HRESULT hr = S_OK;

    ZeroMemory(pStart, sizeof(*pStart));
    ZeroMemory(pEnd, sizeof(*pEnd));
    GetSystemTimeAsFileTime(&ft);
    uli.LowPart = ft.dwLowDateTime;
    uli.HighPart = ft.dwHighDateTime;
    uli.QuadPart -= 10 * NK_FILETIME_MINUTE;
    ft.dwLowDateTime = uli.LowPart;
    ft.dwHighDateTime = uli.HighPart;
    if (!FileTimeToSystemTime(&ft, pStart))
    {
        hr = NK_TRACE_HR(NkHrLast(), L"FileTimeToSystemTime");
        goto Cleanup;
    }
    GetSystemTime(pEnd);
    pEnd->wYear = (WORD)(pEnd->wYear + NK_ACCEPTOR_YEARS);
    if (pEnd->wMonth == 2 && pEnd->wDay == 29)
    {
        pEnd->wDay = 28;
    }

Cleanup:
    return hr;
}

// The certificate signed by its own key, stored in LocalMachine\My with its
// friendly name; never kept if it has CA rights.
_Must_inspect_result_
static HRESULT NewAcceptor(_In_ HCERTSTORE hMy, _In_z_ PCWSTR szHost, _Outptr_ PCCERT_CONTEXT* ppCert)
{
    WCHAR szKeyName[96];
    NCRYPT_PROV_HANDLE hProvider = 0;
    NCRYPT_KEY_HANDLE hKey = 0;
    NK_ACCEPTOR_EXTENSIONS extensions = { 0 };
    CERT_NAME_BLOB subject = { 0, NULL };
    CRYPT_KEY_PROV_INFO provInfo = { 0 };
    CRYPT_ALGORITHM_IDENTIFIER algorithm = { szOID_RSA_SHA256RSA };
    CRYPT_DATA_BLOB friendly = { sizeof(NK_FRIENDLY_ACCEPTOR), (PBYTE)NK_FRIENDLY_ACCEPTOR };
    SYSTEMTIME start;
    SYSTEMTIME end;
    PCCERT_CONTEXT pSelf = NULL;
    PCCERT_CONTEXT pStored = NULL;
    BOOL fKeep = FALSE;
    HRESULT hr = S_OK;

    *ppCert = NULL;
    hr = CreateKey(szKeyName, ARRAYSIZE(szKeyName), &hProvider, &hKey);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    hr = EncodeSubject(szHost, &subject);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    hr = EncodeExtensions(szHost, &extensions);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    hr = Validity(&start, &end);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    provInfo.pwszContainerName = szKeyName;
    provInfo.pwszProvName = (LPWSTR)MS_KEY_STORAGE_PROVIDER;
    provInfo.dwFlags = NCRYPT_MACHINE_KEY_FLAG;
    pSelf = CertCreateSelfSignCertificate(hKey, &subject, 0, &provInfo, &algorithm, &start, &end, &extensions.Extensions);
    if (pSelf == NULL)
    {
        hr = NK_TRACE_HR(NkHrLast(), L"CertCreateSelfSignCertificate(CN=%s)", szHost);
        goto Cleanup;
    }
    if (!CertAddCertificateContextToStore(hMy, pSelf, CERT_STORE_ADD_NEW, &pStored))
    {
        hr = NK_TRACE_HR(NkHrLast(), L"CertAddCertificateContextToStore(LocalMachine\\My)");
        goto Cleanup;
    }
    fKeep = TRUE;
    if (!CertSetCertificateContextProperty(pStored, CERT_FRIENDLY_NAME_PROP_ID, 0, &friendly))
    {
        hr = NK_TRACE_HR(NkHrLast(), L"CertSetCertificateContextProperty(CERT_FRIENDLY_NAME_PROP_ID)");
        goto Cleanup;
    }
    if (NkHasCaRights(pStored))
    {
        // pinned, it would be a logon CA
        hr = NK_TRACE_HR(NK_E_ACCEPTOR_CA, L"new acceptor certificate with CA rights");
        goto Cleanup;
    }
    *ppCert = pStored;
    pStored = NULL;

Cleanup:
    if (pStored != NULL)
    {
        // stored but not usable: removed with its key, as the script does
        if (FAILED(DeleteWithKey(pStored)))
        {
            NK_TRACE(NkTraceWarning, L"the unusable acceptor certificate stays in LocalMachine\\My");
        }
        (VOID)CertFreeCertificateContext(pStored);
    }
    if (hKey != 0 && !fKeep)
    {
        // never stored: its key goes too
        if (NCryptDeleteKey(hKey, 0) == ERROR_SUCCESS)
        {
            hKey = 0;
        }
        else
        {
            NK_TRACE(NkTraceWarning, L"NCryptDeleteKey(%s) failed: the key stays", szKeyName);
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
    if (pSelf != NULL)
    {
        (VOID)CertFreeCertificateContext(pSelf);
    }
    FreeExtensions(&extensions);
    NkFree(subject.pbData);
    return hr;
}

// --- the key read by the EventLog service ----------------------------------------------

_Must_inspect_result_
static HRESULT EventLogSid(_Outptr_ PSID* ppSid)
{
    WCHAR szDomain[64];
    DWORD cchDomain = ARRAYSIZE(szDomain);
    DWORD cbSid = 0;
    SID_NAME_USE use;
    PSID pSid = NULL;
    HRESULT hr = S_OK;

    *ppSid = NULL;
    // sizing call: fails with ERROR_INSUFFICIENT_BUFFER and sets cbSid
    (VOID)LookupAccountNameW(NULL, NK_EVENTLOG_ACCOUNT, NULL, &cbSid, szDomain, &cchDomain, &use);
    if (cbSid == 0)
    {
        hr = NK_TRACE_HR(NkHrLast(), L"LookupAccountNameW(%s)", NK_EVENTLOG_ACCOUNT);
        goto Cleanup;
    }
    pSid = NkAlloc(cbSid);
    if (pSid == NULL)
    {
        hr = NK_TRACE_HR(E_OUTOFMEMORY, L"NkAlloc(%lu)", cbSid);
        goto Cleanup;
    }
    cchDomain = ARRAYSIZE(szDomain);
    if (!LookupAccountNameW(NULL, NK_EVENTLOG_ACCOUNT, pSid, &cbSid, szDomain, &cchDomain, &use))
    {
        hr = NK_TRACE_HR(NkHrLast(), L"LookupAccountNameW(%s)", NK_EVENTLOG_ACCOUNT);
        goto Cleanup;
    }
    *ppSid = pSid;
    pSid = NULL;

Cleanup:
    NkFree(pSid);
    return hr;
}

// whether the DACL lets pSid read
_Must_inspect_result_
static HRESULT DaclAllowsRead(_In_ PACL pDacl, _In_ PSID pSid, _Out_ BOOL* pfRead)
{
    HRESULT hr = S_OK;

    *pfRead = FALSE;
    for (DWORD i = 0; i < pDacl->AceCount; i++)
    {
        ACCESS_ALLOWED_ACE* pAce = NULL;
        if (!GetAce(pDacl, i, (LPVOID*)&pAce))
        {
            hr = NK_TRACE_HR(NkHrLast(), L"GetAce(%lu)", i);
            goto Cleanup;
        }
        if (pAce->Header.AceType != ACCESS_ALLOWED_ACE_TYPE || (pAce->Header.AceFlags & INHERIT_ONLY_ACE) != 0)
        {
            continue;
        }
        if ((pAce->Mask & (GENERIC_READ | FILE_READ_DATA)) != 0 && EqualSid(pSid, (PSID)&pAce->SidStart))
        {
            *pfRead = TRUE;
            goto Cleanup;
        }
    }

Cleanup:
    return hr;
}

_Must_inspect_result_
HRESULT NkSdWithReadAccess(_In_ PSECURITY_DESCRIPTOR pSd, _In_ PSID pSid, _Outptr_result_maybenull_ PSECURITY_DESCRIPTOR* ppSdNew,
    _Out_ DWORD* pcbSdNew)
{
    PACL pDacl = NULL;
    BOOL fPresent = FALSE;
    BOOL fDefaulted = FALSE;
    BOOL fRead = FALSE;
    EXPLICIT_ACCESS_W access;
    PACL pNewDacl = NULL;
    SECURITY_DESCRIPTOR sdAbsolute;
    SECURITY_DESCRIPTOR_CONTROL control = 0;
    DWORD dwRevision = 0;
    PSECURITY_DESCRIPTOR pSdNew = NULL;
    DWORD cbSdNew = 0;
    DWORD dwError = ERROR_SUCCESS;
    HRESULT hr = S_OK;

    *ppSdNew = NULL;
    *pcbSdNew = 0;
    if (!GetSecurityDescriptorDacl(pSd, &fPresent, &pDacl, &fDefaulted))
    {
        hr = NK_TRACE_HR(NkHrLast(), L"GetSecurityDescriptorDacl");
        goto Cleanup;
    }
    if (!fPresent || pDacl == NULL)
    {
        // no DACL: everyone reads already
        goto Cleanup;
    }
    hr = DaclAllowsRead(pDacl, pSid, &fRead);
    if (FAILED(hr) || fRead)
    {
        goto Cleanup;
    }
    // read, as icacls /grant <account>:R gives
    ZeroMemory(&access, sizeof(access));
    access.grfAccessPermissions = FILE_GENERIC_READ;
    access.grfAccessMode = GRANT_ACCESS;
    access.grfInheritance = NO_INHERITANCE;
    access.Trustee.TrusteeForm = TRUSTEE_IS_SID;
    access.Trustee.TrusteeType = TRUSTEE_IS_WELL_KNOWN_GROUP;
    access.Trustee.ptstrName = (LPWSTR)pSid;
    dwError = SetEntriesInAclW(1, &access, pDacl, &pNewDacl);
    if (dwError != ERROR_SUCCESS)
    {
        hr = NK_TRACE_WIN32(dwError, L"SetEntriesInAclW");
        goto Cleanup;
    }
    if (!InitializeSecurityDescriptor(&sdAbsolute, SECURITY_DESCRIPTOR_REVISION))
    {
        hr = NK_TRACE_HR(NkHrLast(), L"InitializeSecurityDescriptor");
        goto Cleanup;
    }
    if (!SetSecurityDescriptorDacl(&sdAbsolute, TRUE, pNewDacl, FALSE))
    {
        hr = NK_TRACE_HR(NkHrLast(), L"SetSecurityDescriptorDacl");
        goto Cleanup;
    }
    // a protected DACL stays protected: without the flag, the next change of
    // the key ACL would let the Keys folder add its inherited entries
    // (Everyone read)
    if (!GetSecurityDescriptorControl(pSd, &control, &dwRevision))
    {
        hr = NK_TRACE_HR(NkHrLast(), L"GetSecurityDescriptorControl");
        goto Cleanup;
    }
    if (!SetSecurityDescriptorControl(&sdAbsolute, SE_DACL_PROTECTED, (SECURITY_DESCRIPTOR_CONTROL)(control & SE_DACL_PROTECTED)))
    {
        hr = NK_TRACE_HR(NkHrLast(), L"SetSecurityDescriptorControl(SE_DACL_PROTECTED)");
        goto Cleanup;
    }
    // sizing call: fails with ERROR_INSUFFICIENT_BUFFER and sets cbSdNew
    (VOID)MakeSelfRelativeSD(&sdAbsolute, NULL, &cbSdNew);
    if (cbSdNew == 0)
    {
        hr = NK_TRACE_HR(NkHrLast(), L"MakeSelfRelativeSD(size)");
        goto Cleanup;
    }
    pSdNew = NkAlloc(cbSdNew);
    if (pSdNew == NULL)
    {
        hr = NK_TRACE_HR(E_OUTOFMEMORY, L"NkAlloc(%lu)", cbSdNew);
        goto Cleanup;
    }
    if (!MakeSelfRelativeSD(&sdAbsolute, pSdNew, &cbSdNew))
    {
        hr = NK_TRACE_HR(NkHrLast(), L"MakeSelfRelativeSD");
        goto Cleanup;
    }
    *ppSdNew = pSdNew;
    *pcbSdNew = cbSdNew;
    pSdNew = NULL;

Cleanup:
    NkFree(pSdNew);
    if (pNewDacl != NULL)
    {
        (VOID)LocalFree(pNewDacl);
    }
    return hr;
}

_Must_inspect_result_
HRESULT NkAcceptorEventLogAccess(_In_ PCCERT_CONTEXT pCert, _In_ BOOL fGrant, _Out_ BOOL* pfReadable)
{
    NCRYPT_KEY_HANDLE hKey = 0;
    DWORD dwKeySpec = 0;
    BOOL fFreeKey = FALSE;
    PSID pSid = NULL;
    PSECURITY_DESCRIPTOR pSd = NULL;
    DWORD cbSd = 0;
    PSECURITY_DESCRIPTOR pSdNew = NULL;
    DWORD cbSdNew = 0;
    HRESULT hr = S_OK;

    *pfReadable = FALSE;
    hr = EventLogSid(&pSid);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    if (!CryptAcquireCertificatePrivateKey(pCert, CRYPT_ACQUIRE_ONLY_NCRYPT_KEY_FLAG | CRYPT_ACQUIRE_SILENT_FLAG, NULL, &hKey, &dwKeySpec,
        &fFreeKey))
    {
        hr = NK_TRACE_HR(NkHrLast(), L"CryptAcquireCertificatePrivateKey(acceptor)");
        goto Cleanup;
    }
    hr = (HRESULT)NCryptGetProperty(hKey, NCRYPT_SECURITY_DESCR_PROPERTY, NULL, 0, &cbSd, DACL_SECURITY_INFORMATION);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"NCryptGetProperty(NCRYPT_SECURITY_DESCR_PROPERTY, size)");
        goto Cleanup;
    }
    pSd = NkAlloc(cbSd);
    if (pSd == NULL)
    {
        hr = NK_TRACE_HR(E_OUTOFMEMORY, L"NkAlloc(%lu)", cbSd);
        goto Cleanup;
    }
    hr = (HRESULT)NCryptGetProperty(hKey, NCRYPT_SECURITY_DESCR_PROPERTY, (PBYTE)pSd, cbSd, &cbSd, DACL_SECURITY_INFORMATION);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"NCryptGetProperty(NCRYPT_SECURITY_DESCR_PROPERTY)");
        goto Cleanup;
    }
    hr = NkSdWithReadAccess(pSd, pSid, &pSdNew, &cbSdNew);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    if (pSdNew == NULL)
    {
        *pfReadable = TRUE;
        goto Cleanup;
    }
    if (!fGrant)
    {
        goto Cleanup;
    }
    hr = (HRESULT)NCryptSetProperty(hKey, NCRYPT_SECURITY_DESCR_PROPERTY, (PBYTE)pSdNew, cbSdNew, DACL_SECURITY_INFORMATION);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"NCryptSetProperty(NCRYPT_SECURITY_DESCR_PROPERTY)");
        goto Cleanup;
    }
    *pfReadable = TRUE;
    NK_TRACE(NkTraceInfo, L"acceptor key readable by %s (remote Event Viewer)", NK_EVENTLOG_ACCOUNT);

Cleanup:
    NkFree(pSdNew);
    NkFree(pSd);
    if (hKey != 0 && fFreeKey)
    {
        (VOID)NCryptFreeObject(hKey);
    }
    NkFree(pSid);
    return hr;
}

// --- the fix -------------------------------------------------------------------------------

_Must_inspect_result_
HRESULT NkFixAcceptorCertificate(_In_ const NK_ROOT* pRoot)
{
    WCHAR szHost[NK_MAX_HOST + 1];
    DWORD cchHost = ARRAYSIZE(szHost);
    WCHAR szSha1[NK_SHA1_HEX_CCH];
    HCERTSTORE hMy = NULL;
    PCCERT_CONTEXT pCurrent = NULL;
    FILETIME ftNow;
    ULONGLONG ullNow = 0;
    BOOL fEventLog = FALSE;
    HRESULT hr = NkFixDeploymentSettings(pRoot);

    if (FAILED(hr))
    {
        goto Cleanup;
    }
    if (!GetComputerNameW(szHost, &cchHost))
    {
        hr = NK_TRACE_HR(NkHrLast(), L"GetComputerNameW");
        goto Cleanup;
    }
    hMy = CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, 0, CERT_SYSTEM_STORE_LOCAL_MACHINE, L"My");
    if (hMy == NULL)
    {
        hr = NK_TRACE_HR(NkHrLast(), L"CertOpenStore(LocalMachine\\My)");
        goto Cleanup;
    }
    GetSystemTimeAsFileTime(&ftNow);
    ullNow = FileTimeValue(&ftNow);
    hr = RemoveExpired(hMy, ullNow);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    // a renewal leaves the previous acceptor pinned until it expires: the
    // workstations that pinned it keep working
    pCurrent = FindCurrent(hMy, ullNow + NK_ACCEPTOR_RENEW_DAYS * NK_FILETIME_DAY);
    if (pCurrent == NULL)
    {
        hr = NewAcceptor(hMy, szHost, &pCurrent);
        if (FAILED(hr))
        {
            goto Cleanup;
        }
        hr = Pin(pCurrent);
    }
    else if (!IsPinned(pCurrent))
    {
        hr = Pin(pCurrent);
    }
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    hr = NkCertSha1Text(pCurrent, szSha1);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    NK_TRACE(NkTraceInfo, L"acceptor certificate of %s: %s, pinned", szHost, szSha1);
    // without it only the remote Event Viewer is lost: the fix still succeeds
    if (FAILED(NkAcceptorEventLogAccess(pCurrent, TRUE, &fEventLog)) || !fEventLog)
    {
        NK_TRACE(NkTraceWarning, L"the EventLog service cannot read the acceptor key: no remote Event Viewer");
    }

Cleanup:
    if (pCurrent != NULL)
    {
        (VOID)CertFreeCertificateContext(pCurrent);
    }
    if (hMy != NULL)
    {
        (VOID)CertCloseStore(hMy, 0);
    }
    return hr;
}
