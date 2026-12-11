// Crisis issuance onto an EIDVirtual card.
//
// The EIDVirtual library builds a PIV card in memory. The key is generated on
// that card in slot 9E (card authentication), which signs without PIN: PKU2U
// opens the key silently inside LSASS and has no PIN code at all. The root
// signs its certificate, written in the certificate object of 9E, and the
// card leaves memory either written to a USB key plugged in here (encrypted
// for that device), or sealed for the remote workstation that sent the
// request (card_request.c).
//
// Every issuance is written to the issuance log before the certificate leaves
// (card written, card sealed, certificate of a key request written): an
// issuance that cannot be logged does not happen. When the output fails after
// the line was written, a second line records the failure.

#include "card_internal.h"
#include <strsafe.h>
#include <evntrace.h>

#define NK_CARD_KEY_BITS 2048

_Must_inspect_result_
static HRESULT CheckAccount(_In_z_ PCWSTR szAccount)
{
    static const WCHAR forbidden[] = L"\"/\\[]:;|=,+*?<>@";
    size_t cch = wcslen(szAccount);
    HRESULT hr = S_OK;

    // SAM account names: 20 characters, no trailing period
    if (cch == 0 || cch > NK_MAX_ACCOUNT || szAccount[cch - 1] == L'.')
    {
        hr = NK_TRACE_HR(NK_E_BAD_ACCOUNT, L"account name %s: empty, longer than %d characters or ending with a period", szAccount,
            NK_MAX_ACCOUNT);
        goto Cleanup;
    }
    for (size_t i = 0; i < cch; i++)
    {
        if (szAccount[i] < 0x20 || wcschr(forbidden, szAccount[i]) != NULL)
        {
            hr = NK_TRACE_HR(NK_E_BAD_ACCOUNT, L"account name %s: character 0x%04X not allowed", szAccount, (UINT)szAccount[i]);
            goto Cleanup;
        }
    }

Cleanup:
    return hr;
}

_Must_inspect_result_
HRESULT NkDescribeDrive(_In_ WCHAR letter, _Out_writes_z_(cch) PWSTR sz, _In_range_(>, 0) DWORD cch)
{
    EIDV_DEVICE_ID id;
    WCHAR szDrive[3] = { letter, L':', L'\0' };
    HRESULT hr = S_OK;

    sz[0] = L'\0';
    hr = EidvGetDeviceId(szDrive, &id);
    if (FAILED(hr))
    {
        // drives that are not USB keys fail here when the drives are listed
        NK_TRACE(NkTraceVerbose, L"EidvGetDeviceId(%s) failed: 0x%08X", szDrive, (DWORD)hr);
        goto Cleanup;
    }
    hr = StringCchPrintfW(sz, cch, L"%s  %S %S", szDrive, id.Vendor, id.Product);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"StringCchPrintfW(description of %s)", szDrive);
        goto Cleanup;
    }

Cleanup:
    return hr;
}

// --- card ---------------------------------------------------------------------

// The public key of the card as an ephemeral CNG key, for the certificate.
_Must_inspect_result_
static HRESULT ImportPublicKey(_In_reads_bytes_(cbBlob) const BYTE* pbBlob, _In_ DWORD cbBlob, _Out_ NCRYPT_PROV_HANDLE* phProvider,
    _Out_ NCRYPT_KEY_HANDLE* phKey)
{
    NCRYPT_PROV_HANDLE hProvider = 0;
    NCRYPT_KEY_HANDLE hKey = 0;
    HRESULT hr = S_OK;

    *phProvider = 0;
    *phKey = 0;
    hr = NCryptOpenStorageProvider(&hProvider, MS_KEY_STORAGE_PROVIDER, 0);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"NCryptOpenStorageProvider(%s)", MS_KEY_STORAGE_PROVIDER);
        goto Cleanup;
    }
    hr = NCryptImportKey(hProvider, 0, BCRYPT_RSAPUBLIC_BLOB, NULL, &hKey, (PBYTE)pbBlob, cbBlob, 0);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"NCryptImportKey(public key of the card, %lu bytes)", cbBlob);
        goto Cleanup;
    }
    *phProvider = hProvider;
    *phKey = hKey;
    hProvider = 0;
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

// Generates the key in slot 9E and stores the certificate next to it.
_Must_inspect_result_
static HRESULT ProvisionCard(_In_ EIDV_CARD* pCard, _In_ const NK_ROOT* pRoot, _In_z_ PCWSTR szAccount, _In_ DWORD dwHours,
    _Outptr_ PCCERT_CONTEXT* ppCert)
{
    PBYTE pbPublicKey = NULL;
    DWORD cbPublicKey = 0;
    NCRYPT_PROV_HANDLE hProvider = 0;
    NCRYPT_KEY_HANDLE hKey = 0;
    PCCERT_CONTEXT pCert = NULL;
    HRESULT hr = S_OK;

    *ppCert = NULL;
    hr = EidvPivGenerateKey(pCard, EIDV_PIV_SLOT_CARD_AUTH, NK_CARD_KEY_BITS, &pbPublicKey, &cbPublicKey);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"EidvPivGenerateKey(9E, RSA %d)", NK_CARD_KEY_BITS);
        goto Cleanup;
    }
    hr = ImportPublicKey(pbPublicKey, cbPublicKey, &hProvider, &hKey);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    hr = NkIssueUserCertificate(pRoot, hKey, szAccount, dwHours, &pCert);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    hr = EidvPivPutCertificate(pCard, EIDV_PIV_SLOT_CARD_AUTH, pCert->pbCertEncoded, pCert->cbCertEncoded);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"EidvPivPutCertificate(9E)");
        goto Cleanup;
    }
    *ppCert = pCert;
    pCert = NULL;

Cleanup:
    if (hKey != 0)
    {
        (VOID)NCryptFreeObject(hKey);
    }
    if (hProvider != 0)
    {
        (VOID)NCryptFreeObject(hProvider);
    }
    EidvFree(pbPublicKey, cbPublicKey);
    if (pCert != NULL)
    {
        (VOID)CertFreeCertificateContext(pCert);
    }
    return hr;
}

// PKCS #1 v1.5 block of a SHA-256 digest (RFC 8017, 9.2), for a raw RSA
// operation of the card.
static VOID PadSha256(_In_reads_bytes_(32) const BYTE* pbHash, _Out_writes_bytes_all_(cbBlock) PBYTE pbBlock,
    _In_range_(19 + 32 + 11, MAXDWORD) DWORD cbBlock)
{
    static const BYTE digestInfo[] = { 0x30, 0x31, 0x30, 0x0D, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01,
        0x05, 0x00, 0x04, 0x20 };
    DWORD cbT = sizeof(digestInfo) + 32;
    pbBlock[0] = 0x00;
    pbBlock[1] = 0x01;
    FillMemory(pbBlock + 2, cbBlock - cbT - 3, 0xFF);
    pbBlock[cbBlock - cbT - 1] = 0x00;
    CopyMemory(pbBlock + cbBlock - cbT, digestInfo, sizeof(digestInfo));
    CopyMemory(pbBlock + cbBlock - 32, pbHash, 32);
}

// The 9E key signs without PIN, as LSASS will make it sign, and the
// signature verifies with the public key of the certificate.
_Must_inspect_result_
static HRESULT CheckCardKey(_In_ EIDV_CARD* pCard, _In_ PCCERT_CONTEXT pCert)
{
    BYTE hash[32];
    BYTE block[NK_CARD_KEY_BITS / 8];
    PBYTE pbSignature = NULL;
    DWORD cbSignature = 0;
    BCRYPT_KEY_HANDLE hPublic = NULL;
    BCRYPT_PKCS1_PADDING_INFO padding = { BCRYPT_SHA256_ALGORITHM };
    HRESULT hr = S_OK;

    hr = NkHrFromNt(BCryptGenRandom(NULL, hash, sizeof(hash), BCRYPT_USE_SYSTEM_PREFERRED_RNG));
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"BCryptGenRandom(test hash)");
        goto Cleanup;
    }
    PadSha256(hash, block, sizeof(block));
    hr = EidvPivSign(pCard, EIDV_PIV_SLOT_CARD_AUTH, block, sizeof(block), &pbSignature, &cbSignature);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"EidvPivSign(9E, without PIN)");
        goto Cleanup;
    }
    if (!CryptImportPublicKeyInfoEx2(X509_ASN_ENCODING, &pCert->pCertInfo->SubjectPublicKeyInfo, 0, NULL, &hPublic))
    {
        hr = NK_TRACE_HR(NkHrLast(), L"CryptImportPublicKeyInfoEx2(crisis certificate)");
        goto Cleanup;
    }
    NTSTATUS status = BCryptVerifySignature(hPublic, &padding, hash, sizeof(hash), pbSignature, cbSignature, BCRYPT_PAD_PKCS1);
    if (!BCRYPT_SUCCESS(status))
    {
        hr = NK_TRACE_HR(NK_E_KEY_MISMATCH, L"BCryptVerifySignature 0x%08X: the 9E key is not the key of the certificate", (DWORD)status);
        goto Cleanup;
    }

Cleanup:
    if (hPublic != NULL)
    {
        (VOID)BCryptDestroyKey(hPublic);
    }
    EidvFree(pbSignature, cbSignature);
    return hr;
}

_Must_inspect_result_
HRESULT NkCardCheck(_In_ EIDV_CARD* pCard, _In_ PCCERT_CONTEXT pCert)
{
    EIDV_APPLET applet = EidvAppletGids;
    PBYTE pbCert = NULL;
    DWORD cbCert = 0;
    HRESULT hr = S_OK;

    hr = EidvCardGetApplet(pCard, &applet);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"EidvCardGetApplet");
        goto Cleanup;
    }
    if (applet != EidvAppletPiv)
    {
        hr = NK_TRACE_HR(NK_E_BAD_FORMAT, L"card applet %d: not PIV", (int)applet);
        goto Cleanup;
    }
    hr = EidvPivGetCertificate(pCard, EIDV_PIV_SLOT_CARD_AUTH, &pbCert, &cbCert);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"EidvPivGetCertificate(9E)");
        goto Cleanup;
    }
    if (cbCert != pCert->cbCertEncoded || memcmp(pbCert, pCert->pbCertEncoded, cbCert) != 0)
    {
        hr = NK_TRACE_HR(NK_E_KEY_MISMATCH, L"the 9E certificate of the card is not the one issued");
        goto Cleanup;
    }
    hr = CheckCardKey(pCard, pCert);
    if (FAILED(hr))
    {
        goto Cleanup;
    }

Cleanup:
    EidvFree(pbCert, cbCert);
    return hr;
}

#ifdef NK_TEST_HOOKS
// Test build only (NkTestHooks): NEVERSKEY_TEST_DEVICE="vendor|product|revision|serial"
// stands for the USB key, and the "drive" is then a folder.
_Must_inspect_result_
static HRESULT TestDevice(_In_z_ PCWSTR szFolder, _Inout_ NK_CARD_TARGET* pTarget, _Out_ BOOL* pfTest)
{
    WCHAR szValue[4 * 64];
    PSTR fields[4] = { pTarget->Id.Vendor, pTarget->Id.Product, pTarget->Id.Revision, pTarget->Id.Serial };
    HRESULT hr = S_OK;

    *pfTest = FALSE;
    DWORD cchValue = GetEnvironmentVariableW(L"NEVERSKEY_TEST_DEVICE", szValue, ARRAYSIZE(szValue));
    if (cchValue == 0)
    {
        goto Cleanup;
    }
    if (cchValue >= ARRAYSIZE(szValue))
    {
        hr = NK_TRACE_WIN32(ERROR_INSUFFICIENT_BUFFER, L"NEVERSKEY_TEST_DEVICE: %lu characters", cchValue);
        goto Cleanup;
    }
    PWSTR p = szValue;
    for (DWORD i = 0; i < ARRAYSIZE(fields); i++)
    {
        PWSTR pEnd = wcschr(p, L'|');
        if (pEnd != NULL)
        {
            *pEnd = L'\0';
        }
        if (WideCharToMultiByte(CP_ACP, 0, p, -1, fields[i], EIDV_ID_MAX, NULL, NULL) == 0)
        {
            hr = NK_TRACE_HR(NkHrLast(), L"WideCharToMultiByte(NEVERSKEY_TEST_DEVICE field %lu)", i);
            goto Cleanup;
        }
        p = (pEnd != NULL) ? pEnd + 1 : p + wcslen(p);
    }
    hr = StringCchCopyW(pTarget->szFolder, ARRAYSIZE(pTarget->szFolder), szFolder);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"StringCchCopyW(test device folder %s)", szFolder);
        goto Cleanup;
    }
    NK_TRACE(NkTraceWarning, L"test device in folder %s", szFolder);
    *pfTest = TRUE;

Cleanup:
    return hr;
}
#else
// the shipped executables always read the identity of the real USB key
_Must_inspect_result_
static HRESULT TestDevice(_In_z_ PCWSTR szFolder, _Inout_ NK_CARD_TARGET* pTarget, _Out_ BOOL* pfTest)
{
    UNREFERENCED_PARAMETER(szFolder);
    UNREFERENCED_PARAMETER(pTarget);
    *pfTest = FALSE;
    return S_OK;
}
#endif

_Must_inspect_result_
HRESULT NkCardTarget(_In_z_ PCWSTR szDrive, _In_ BOOL fOverwrite, _Out_ NK_CARD_TARGET* pTarget)
{
    BOOL fTest = FALSE;
    HRESULT hr = S_OK;

    ZeroMemory(pTarget, sizeof(*pTarget));
    hr = TestDevice(szDrive, pTarget, &fTest);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    if (!fTest)
    {
        hr = EidvGetDeviceId(szDrive, &pTarget->Id);
        if (FAILED(hr))
        {
            NK_TRACE_HR(hr, L"EidvGetDeviceId(%s): the identity of the USB key", szDrive);
            goto Cleanup;
        }
        hr = StringCchPrintfW(pTarget->szDrive, ARRAYSIZE(pTarget->szDrive), L"%c:", (WCHAR)towupper(szDrive[0]));
        if (FAILED(hr))
        {
            NK_TRACE_HR(hr, L"StringCchPrintfW(drive of %s)", szDrive);
            goto Cleanup;
        }
        hr = StringCchPrintfW(pTarget->szFolder, ARRAYSIZE(pTarget->szFolder), L"%s\\", pTarget->szDrive);
        if (FAILED(hr))
        {
            NK_TRACE_HR(hr, L"StringCchPrintfW(root folder of %s)", pTarget->szDrive);
            goto Cleanup;
        }
    }
    hr = NkPathCombine(pTarget->szContainerFile, ARRAYSIZE(pTarget->szContainerFile), pTarget->szFolder, EIDV_CONTAINER_FILE);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"NkPathCombine(%s, %s)", pTarget->szFolder, EIDV_CONTAINER_FILE);
        goto Cleanup;
    }
    // an existing card on that key is replaced only on request
    if (NkFileExists(pTarget->szContainerFile) && !fOverwrite)
    {
        hr = NK_TRACE_WIN32(ERROR_FILE_EXISTS, L"%s: a card is already there", pTarget->szContainerFile);
        goto Cleanup;
    }

Cleanup:
    return hr;
}

_Must_inspect_result_
HRESULT NkCardWrite(_In_ EIDV_CARD* pCard, _In_ const NK_CARD_TARGET* pTarget, _In_ PCCERT_CONTEXT pCert, _Out_ BOOL* pfLoaded)
{
    EIDV_CARD* pWritten = NULL;
    BOOL fUsb = pTarget->szDrive[0] != L'\0';
    BOOL fSaved = FALSE;
    HRESULT hr = S_OK;

    *pfLoaded = FALSE;
    // the EIDVirtual reader of this machine, if any, holds the volume of the
    // card it presents: released before writing (best effort)
    if (fUsb)
    {
        HRESULT hrEject = EidvReaderEject();
        if (FAILED(hrEject))
        {
            NK_TRACE(NkTraceWarning, L"EidvReaderEject failed: 0x%08X (no EIDVirtual reader on this machine?)", (DWORD)hrEject);
        }
    }
    // hardened: the card file gives nothing but the 9E key without a PIN
    hr = EidvCardHarden(pCard);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"EidvCardHarden");
        goto Cleanup;
    }
    hr = EidvCardSave(pCard, &pTarget->Id, pTarget->szFolder);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"EidvCardSave(%s)", pTarget->szFolder);
        goto Cleanup;
    }
    fSaved = TRUE;
    // reloaded as the reader will: decrypted with the identity of the device
    hr = EidvCardLoad(&pTarget->Id, pTarget->szFolder, &pWritten);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"EidvCardLoad(%s): the card written cannot be read back", pTarget->szFolder);
        goto Cleanup;
    }
    hr = NkCardCheck(pWritten, pCert);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    if (fUsb)
    {
        HRESULT hrSwallow = EidvReaderSwallow(pTarget->szDrive);
        *pfLoaded = SUCCEEDED(hrSwallow);
        if (FAILED(hrSwallow))
        {
            NK_TRACE(NkTraceInfo, L"EidvReaderSwallow(%s) failed: 0x%08X, the card is presented once the key is plugged in again",
                pTarget->szDrive, (DWORD)hrSwallow);
        }
    }

Cleanup:
    EidvCardFree(pWritten);
    if (FAILED(hr) && fSaved)
    {
        // an unusable card is not left behind
        if (!DeleteFileW(pTarget->szContainerFile))
        {
            NK_TRACE(NkTraceWarning, L"DeleteFileW(%s) failed: 0x%08X, an unusable card is left on the key", pTarget->szContainerFile,
                (DWORD)NkHrLast());
        }
    }
    return hr;
}

// --- traces of the EIDVirtual library ----------------------------------------------

// The library passes on its levels TRACE_LEVEL_CRITICAL to TRACE_LEVEL_INFO and
// drops its verbose lines itself. Its info lines come once per APDU (instruction
// name, PIN verified or not, tries left): verbose for NeversKey. At these levels
// it traces APDU headers and status words, never their data: no key, PIN or
// management key reaches the trace.
static VOID WINAPI ForwardCardTrace(_In_ UCHAR level, _In_z_ PCWSTR szMessage)
{
    NK_TRACE_LEVEL traceLevel = NkTraceVerbose;

    if (level <= TRACE_LEVEL_ERROR)
    {
        traceLevel = NkTraceError;
    }
    else if (level == TRACE_LEVEL_WARNING)
    {
        traceLevel = NkTraceWarning;
    }
    NkTraceEx(traceLevel, "EIDVirtual", 0, L"%s", szMessage);
}

VOID NkCardTraceStart(VOID)
{
    EidvSetTrace(ForwardCardTrace);
}

VOID NkCardTraceStop(VOID)
{
    EidvSetTrace(NULL);
}

// --- issuance ------------------------------------------------------------------------

_Must_inspect_result_
static HRESULT FormatUtc(_In_ const FILETIME* pft, _Out_writes_z_(cch) PWSTR sz, _In_range_(>, 0) DWORD cch)
{
    SYSTEMTIME st;
    HRESULT hr = S_OK;

    sz[0] = L'\0';
    if (!FileTimeToSystemTime(pft, &st))
    {
        hr = NK_TRACE_HR(NkHrLast(), L"FileTimeToSystemTime");
        goto Cleanup;
    }
    hr = StringCchPrintfW(sz, cch, L"%04u-%02u-%02uT%02u:%02uZ", st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"StringCchPrintfW(date)");
        goto Cleanup;
    }

Cleanup:
    return hr;
}

_Must_inspect_result_
static HRESULT DescribeCertificate(_In_ PCCERT_CONTEXT pCert, _Out_ NK_CARD_INFO* pInfo)
{
    DWORD cbThumbprint = sizeof(pInfo->Thumbprint);
    HRESULT hr = S_OK;

    ZeroMemory(pInfo, sizeof(*pInfo));
    if (CertGetNameStringW(pCert, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, NULL, pInfo->szAccount, ARRAYSIZE(pInfo->szAccount)) <= 1)
    {
        NK_TRACE(NkTraceWarning, L"crisis certificate without a subject name");
    }
    pInfo->NotBefore = pCert->pCertInfo->NotBefore;
    pInfo->NotAfter = pCert->pCertInfo->NotAfter;
    const CRYPT_INTEGER_BLOB* pSerial = &pCert->pCertInfo->SerialNumber;
    pInfo->cbSerial = min(pSerial->cbData, (DWORD)sizeof(pInfo->Serial));
    for (DWORD i = 0; i < pInfo->cbSerial; i++)
    {
        // little-endian blob, shown most significant byte first
        pInfo->Serial[i] = pSerial->pbData[pSerial->cbData - 1 - i];
    }
    if (!CryptHashCertificate2(BCRYPT_SHA256_ALGORITHM, 0, NULL, pCert->pbCertEncoded, pCert->cbCertEncoded, pInfo->Thumbprint, &cbThumbprint))
    {
        hr = NK_TRACE_HR(NkHrLast(), L"CryptHashCertificate2(SHA-256 of the crisis certificate)");
        ZeroMemory(pInfo->Thumbprint, sizeof(pInfo->Thumbprint));
        goto Cleanup;
    }

Cleanup:
    return hr;
}

VOID NkDescribeCertificate(_In_ PCCERT_CONTEXT pCert, _Out_ NK_CARD_INFO* pInfo)
{
    HRESULT hr = DescribeCertificate(pCert, pInfo);
    if (FAILED(hr))
    {
        // traced at the origin: the callers show what could be read
        NK_TRACE(NkTraceWarning, L"certificate described without its thumbprint");
    }
}

// PIN of the card: PIV wants one (6 to 8 digits), nobody types it.
_Must_inspect_result_
static HRESULT RandomPin(_Out_writes_z_(EIDV_PIV_PIN_MAX + 1) PSTR szPin)
{
    BYTE random[EIDV_PIV_PIN_MAX];
    HRESULT hr = S_OK;

    SecureZeroMemory(szPin, EIDV_PIV_PIN_MAX + 1);
    hr = NkHrFromNt(BCryptGenRandom(NULL, random, sizeof(random), BCRYPT_USE_SYSTEM_PREFERRED_RNG));
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"BCryptGenRandom(PIN)");
        goto Cleanup;
    }
    for (DWORD i = 0; i < EIDV_PIV_PIN_MAX; i++)
    {
        // 250 = 25 * 10: no bias
        while (random[i] >= 250)
        {
            hr = NkHrFromNt(BCryptGenRandom(NULL, &random[i], 1, BCRYPT_USE_SYSTEM_PREFERRED_RNG));
            if (FAILED(hr))
            {
                NK_TRACE_HR(hr, L"BCryptGenRandom(PIN digit)");
                goto Cleanup;
            }
        }
        szPin[i] = (CHAR)('0' + random[i] % 10);
    }
    szPin[EIDV_PIV_PIN_MAX] = '\0';

Cleanup:
    SecureZeroMemory(random, sizeof(random));
    if (FAILED(hr))
    {
        SecureZeroMemory(szPin, EIDV_PIV_PIN_MAX + 1);
    }
    return hr;
}

_Must_inspect_result_
HRESULT NkRunIssue(_In_ const NK_ISSUE_PARAMS* pParams, _Out_ NK_ISSUE_RESULT* pResult)
{
    NK_ROOT root = { 0 };
    WCHAR szLogDir[MAX_PATH];
    HRESULT hr = S_OK;

    ZeroMemory(pResult, sizeof(*pResult));
    // the issuance log lives on the ceremony medium: next to the root certificate or
    // the backup read, else (camera) in the current folder
    NkBackupFolder(pParams->szCertFile, &pParams->Source, szLogDir, ARRAYSIZE(szLogDir));
    // the request is read and checked before the root comes out
    hr = NkIssueCheck(pParams);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    hr = NkRunVerify(pParams->szCertFile, &pParams->Source, &root);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    hr = NkIssueWithRoot(&root, pParams, szLogDir, pResult);
    if (FAILED(hr))
    {
        goto Cleanup;
    }

Cleanup:
    NkFreeRoot(&root);
    return hr;
}

// *pfKey: a key request ("NKKEY:"), else a card request
_Must_inspect_result_
static HRESULT ReadRequestKind(_In_z_ PCWSTR szRequestFile, _Out_ BOOL* pfKey)
{
    PBYTE pb = NULL;
    DWORD cb = 0;
    HRESULT hr = S_OK;

    *pfKey = FALSE;
    hr = NkReadFile(szRequestFile, &pb, &cb);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"request %s", szRequestFile);
        goto Cleanup;
    }
    // NkReadFile allocates one more zeroed byte: the text is terminated
    PCSTR p = (PCSTR)pb;
    if (cb >= 3 && (BYTE)p[0] == 0xEF && (BYTE)p[1] == 0xBB && (BYTE)p[2] == 0xBF)
    {
        p += 3;
    }
    while (*p == ' ' || *p == '\r' || *p == '\n' || *p == '\t')
    {
        p++;
    }
    *pfKey = strncmp(p, NK_KEY_REQUEST_PREFIX, sizeof(NK_KEY_REQUEST_PREFIX) - 1) == 0;

Cleanup:
    NkFree(pb);
    return hr;
}

// the request read and its code compared with the one read out by phone
_Must_inspect_result_
static HRESULT CheckRequestFile(_In_ const NK_ISSUE_PARAMS* pParams)
{
    NK_REQUEST request;
    NK_KEY_REQUEST keyRequest;
    PCWSTR szCode = NULL;
    BOOL fKey = FALSE;
    HRESULT hr = S_OK;

    if (pParams->szResponseFile == NULL || pParams->szDrive != NULL)
    {
        hr = NK_TRACE_HR(NK_E_USAGE, L"issue for a request: the response file, and no drive");
        goto Cleanup;
    }
    hr = ReadRequestKind(pParams->szRequestFile, &fKey);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    if (fKey)
    {
        hr = NkReadKeyRequest(pParams->szRequestFile, &keyRequest);
        szCode = keyRequest.szCode;
    }
    else
    {
        hr = NkReadRequest(pParams->szRequestFile, &request);
        szCode = request.szCode;
    }
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"request %s", pParams->szRequestFile);
        goto Cleanup;
    }
    if (pParams->szRequestCode != NULL && !NkSameCode(pParams->szRequestCode, szCode))
    {
        hr = NK_TRACE_HR(NK_E_REQUEST_CODE, L"request %s: the code typed is not %s", pParams->szRequestFile, szCode);
        goto Cleanup;
    }
    if (NkFileExists(pParams->szResponseFile))
    {
        hr = NK_TRACE_WIN32(ERROR_FILE_EXISTS, L"%s already exists", pParams->szResponseFile);
        goto Cleanup;
    }

Cleanup:
    return hr;
}

// what an issuance can check without the root: the account, the validity, the
// request and its code, where the card or the certificate goes
_Must_inspect_result_
HRESULT NkIssueCheck(_In_ const NK_ISSUE_PARAMS* pParams)
{
    NK_CARD_TARGET target;
    HRESULT hr = S_OK;

    hr = CheckAccount(pParams->szAccount);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    if (pParams->dwHours < 1 || pParams->dwHours > NK_MAX_ISSUE_HOURS)
    {
        hr = NK_TRACE_HR(NK_E_USAGE, L"issue for %lu hours: 1 to %d", pParams->dwHours, NK_MAX_ISSUE_HOURS);
        goto Cleanup;
    }
    if (pParams->szRequestFile != NULL)
    {
        hr = CheckRequestFile(pParams);
        goto Cleanup;
    }
    if (pParams->szDrive == NULL)
    {
        hr = NK_TRACE_HR(NK_E_USAGE, L"issue: neither a drive nor a request");
        goto Cleanup;
    }
    hr = NkCardTarget(pParams->szDrive, pParams->fOverwrite, &target);
    if (FAILED(hr))
    {
        goto Cleanup;
    }

Cleanup:
    return hr;
}

// --- issuance log ---------------------------------------------------------------

// The issuance line, then the copy of the certificate next to the log, for the
// audit of the logons it allowed. szCard: where the certificate goes.
_Must_inspect_result_
static HRESULT LogIssuance(_In_ const NK_ROOT* pRoot, _In_ const NK_ISSUE_PARAMS* pParams, _In_ PCCERT_CONTEXT pCert, _In_z_ PCWSTR szCard,
    _In_z_ PCWSTR szLogDir, _Inout_ NK_ISSUE_RESULT* pResult)
{
    WCHAR szSerial[2 * sizeof(pResult->Card.Serial) + 1];
    WCHAR szCertHex[65];
    WCHAR szRootHex[65];
    WCHAR szNotAfter[32];
    WCHAR szLog[1024];
    WCHAR szFile[64];
    WCHAR szIssued[MAX_PATH];
    HRESULT hr = S_OK;

    hr = DescribeCertificate(pCert, &pResult->Card);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    NkHex(pResult->Card.Serial, pResult->Card.cbSerial, szSerial, ARRAYSIZE(szSerial));
    NkHex(pResult->Card.Thumbprint, sizeof(pResult->Card.Thumbprint), szCertHex, ARRAYSIZE(szCertHex));
    NkHex(pRoot->Thumbprint, sizeof(pRoot->Thumbprint), szRootHex, ARRAYSIZE(szRootHex));
    hr = FormatUtc(&pResult->Card.NotAfter, szNotAfter, ARRAYSIZE(szNotAfter));
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    hr = StringCchPrintfW(szLog, ARRAYSIZE(szLog), L"issue account=\"%s\" hours=%lu notafter=%s serial=%s sha256=%s root=%s card=%s",
        pParams->szAccount, pParams->dwHours, szNotAfter, szSerial, szCertHex, szRootHex, szCard);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"StringCchPrintfW(issuance log line, serial %s)", szSerial);
        goto Cleanup;
    }
    hr = NkAppendLog(szLogDir, szLog);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"issuance of %s refused: it cannot be written to the issuance log", szSerial);
        goto Cleanup;
    }
    hr = StringCchPrintfW(szFile, ARRAYSIZE(szFile), L"NeversKey-issued-%s.cer", szSerial);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"StringCchPrintfW(file of the issued certificate %s)", szSerial);
        goto Cleanup;
    }
    hr = NkPathCombine(szIssued, ARRAYSIZE(szIssued), szLogDir, szFile);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"NkPathCombine(%s, %s)", szLogDir, szFile);
        goto Cleanup;
    }
    hr = NkWriteNewFile(szIssued, pCert->pbCertEncoded, pCert->cbCertEncoded);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"copy of the issued certificate %s", szIssued);
        goto Cleanup;
    }
    hr = StringCchCopyW(pResult->szIssuedCertFile, ARRAYSIZE(pResult->szIssuedCertFile), szIssued);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"StringCchCopyW(%s)", szIssued);
        goto Cleanup;
    }

Cleanup:
    return hr;
}

// best effort: the line of an issuance whose output failed after it was logged
static VOID LogUndelivered(_In_z_ PCWSTR szLogDir, _In_ const NK_ISSUE_RESULT* pResult, _In_ HRESULT hrOutput)
{
    WCHAR szSerial[2 * sizeof(pResult->Card.Serial) + 1];
    WCHAR szLog[256];

    NkHex(pResult->Card.Serial, pResult->Card.cbSerial, szSerial, ARRAYSIZE(szSerial));
    HRESULT hr = StringCchPrintfW(szLog, ARRAYSIZE(szLog), L"issue-failed serial=%s error=0x%08X", szSerial, (DWORD)hrOutput);
    if (SUCCEEDED(hr))
    {
        hr = NkAppendLog(szLogDir, szLog);
    }
    if (FAILED(hr))
    {
        NK_TRACE(NkTraceWarning, L"the failure of the issuance %s (0x%08X) is not in the issuance log: 0x%08X", szSerial, (DWORD)hrOutput,
            (DWORD)hr);
    }
}

// the certificate of a key request: the key was generated on the requester's
// TPM or PIV card, only its certificate goes back (token.c)
_Must_inspect_result_
static HRESULT IssueForKeyRequest(_In_ const NK_ROOT* pRoot, _In_ const NK_ISSUE_PARAMS* pParams, _In_z_ PCWSTR szLogDir,
    _Inout_ NK_ISSUE_RESULT* pResult)
{
    NK_KEY_REQUEST request;
    PCCERT_CONTEXT pCert = NULL;
    WCHAR szCard[64];
    HRESULT hr = S_OK;

    hr = NkReadKeyRequest(pParams->szRequestFile, &request);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"key request %s", pParams->szRequestFile);
        goto Cleanup;
    }
    if (pParams->szRequestCode != NULL && !NkSameCode(pParams->szRequestCode, request.szCode))
    {
        hr = NK_TRACE_HR(NK_E_REQUEST_CODE, L"key request %s: the code typed is not %s", pParams->szRequestFile, request.szCode);
        goto Cleanup;
    }
    if (NkFileExists(pParams->szResponseFile))
    {
        hr = NK_TRACE_WIN32(ERROR_FILE_EXISTS, L"%s already exists", pParams->szResponseFile);
        goto Cleanup;
    }
    hr = StringCchCopyW(pResult->szRequestCode, ARRAYSIZE(pResult->szRequestCode), request.szCode);
    if (SUCCEEDED(hr))
    {
        hr = StringCchCopyW(pResult->szOutputFile, ARRAYSIZE(pResult->szOutputFile), pParams->szResponseFile);
    }
    if (SUCCEEDED(hr))
    {
        hr = StringCchPrintfW(szCard, ARRAYSIZE(szCard), L"%s request=%s", NkTokenKindName(request.Kind), request.szCode);
    }
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"StringCchCopyW(request %s, response %s)", request.szCode, pParams->szResponseFile);
        goto Cleanup;
    }
    hr = NkSignKeyRequest(pRoot, &request, pParams->szAccount, pParams->dwHours, &pCert);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    hr = LogIssuance(pRoot, pParams, pCert, szCard, szLogDir, pResult);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    // the certificate leaves the vault here, once logged
    hr = NkWriteNewFile(pParams->szResponseFile, pCert->pbCertEncoded, pCert->cbCertEncoded);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"response %s", pParams->szResponseFile);
        LogUndelivered(szLogDir, pResult, hr);
        goto Cleanup;
    }
    pResult->fKeyRequest = TRUE;

Cleanup:
    if (pCert != NULL)
    {
        (VOID)CertFreeCertificateContext(pCert);
    }
    return hr;
}

_Must_inspect_result_
static HRESULT CheckIssueParams(_In_ const NK_ROOT* pRoot, _In_ const NK_ISSUE_PARAMS* pParams)
{
    HRESULT hr = CheckAccount(pParams->szAccount);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    if (pParams->dwHours < 1 || pParams->dwHours > NK_MAX_ISSUE_HOURS || pRoot->hKey == 0)
    {
        hr = NK_TRACE_HR(NK_E_USAGE, L"issue for %lu hours (1 to %d), root key %s", pParams->dwHours, NK_MAX_ISSUE_HOURS,
            (pRoot->hKey != 0) ? L"loaded" : L"not loaded");
        goto Cleanup;
    }

Cleanup:
    return hr;
}

// a card for a remote workstation: its request read and checked, the response new
_Must_inspect_result_
static HRESULT PrepareRemote(_In_ const NK_ISSUE_PARAMS* pParams, _Out_ NK_REQUEST* pRequest, _Inout_ NK_ISSUE_RESULT* pResult)
{
    HRESULT hr = S_OK;

    ZeroMemory(pRequest, sizeof(*pRequest));
    if (pParams->szResponseFile == NULL || pParams->szDrive != NULL)
    {
        hr = NK_TRACE_HR(NK_E_USAGE, L"issue for a request: the response file, and no drive");
        goto Cleanup;
    }
    hr = NkReadRequest(pParams->szRequestFile, pRequest);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"request %s", pParams->szRequestFile);
        goto Cleanup;
    }
    if (pParams->szRequestCode != NULL && !NkSameCode(pParams->szRequestCode, pRequest->szCode))
    {
        hr = NK_TRACE_HR(NK_E_REQUEST_CODE, L"request %s: the code typed is not %s", pParams->szRequestFile, pRequest->szCode);
        goto Cleanup;
    }
    hr = StringCchCopyW(pResult->szRequestCode, ARRAYSIZE(pResult->szRequestCode), pRequest->szCode);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"StringCchCopyW(request code %s)", pRequest->szCode);
        goto Cleanup;
    }
    if (NkFileExists(pParams->szResponseFile))
    {
        hr = NK_TRACE_WIN32(ERROR_FILE_EXISTS, L"%s already exists", pParams->szResponseFile);
        goto Cleanup;
    }
    hr = StringCchCopyW(pResult->szOutputFile, ARRAYSIZE(pResult->szOutputFile), pParams->szResponseFile);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"StringCchCopyW(%s)", pParams->szResponseFile);
        goto Cleanup;
    }

Cleanup:
    return hr;
}

// a card for the USB key plugged in here
_Must_inspect_result_
static HRESULT PrepareUsb(_In_ const NK_ISSUE_PARAMS* pParams, _Out_ NK_CARD_TARGET* pTarget, _Inout_ NK_ISSUE_RESULT* pResult)
{
    HRESULT hr = S_OK;

    ZeroMemory(pTarget, sizeof(*pTarget));
    if (pParams->szDrive == NULL)
    {
        hr = NK_TRACE_HR(NK_E_USAGE, L"issue: neither a drive nor a request");
        goto Cleanup;
    }
    hr = NkCardTarget(pParams->szDrive, pParams->fOverwrite, pTarget);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    hr = StringCchCopyW(pResult->szOutputFile, ARRAYSIZE(pResult->szOutputFile), pTarget->szContainerFile);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"StringCchCopyW(%s)", pTarget->szContainerFile);
        goto Cleanup;
    }

Cleanup:
    return hr;
}

// a new PIV card in memory, its 9E key and the certificate of szAccount on it
_Must_inspect_result_
static HRESULT CreateCrisisCard(_In_ const NK_ROOT* pRoot, _In_ const NK_ISSUE_PARAMS* pParams, _Outptr_ EIDV_CARD** ppCard,
    _Outptr_ PCCERT_CONTEXT* ppCert)
{
    CHAR szPin[EIDV_PIV_PIN_MAX + 1];
    PBYTE pbAdminKey = NULL;
    EIDV_CARD* pCard = NULL;
    HRESULT hr = S_OK;

    *ppCard = NULL;
    *ppCert = NULL;
    SecureZeroMemory(szPin, sizeof(szPin));
    // random PIN and management key, never shown: a crisis card is not
    // administered, and its 9E key is used without PIN
    hr = RandomPin(szPin);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    pbAdminKey = (PBYTE)NkSecureAlloc(EIDV_ADMIN_KEY_LEN);
    if (pbAdminKey == NULL)
    {
        hr = E_OUTOFMEMORY;
        goto Cleanup;
    }
    hr = NkHrFromNt(BCryptGenRandom(NULL, pbAdminKey, EIDV_ADMIN_KEY_LEN, BCRYPT_USE_SYSTEM_PREFERRED_RNG));
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"BCryptGenRandom(management key)");
        goto Cleanup;
    }
    hr = EidvPivCardCreate(szPin, pbAdminKey, &pCard);
    NkSecureFree(pbAdminKey, EIDV_ADMIN_KEY_LEN);
    pbAdminKey = NULL;
    SecureZeroMemory(szPin, sizeof(szPin));
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"EidvPivCardCreate");
        goto Cleanup;
    }
    hr = ProvisionCard(pCard, pRoot, pParams->szAccount, pParams->dwHours, ppCert);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    *ppCard = pCard;
    pCard = NULL;

Cleanup:
    SecureZeroMemory(szPin, sizeof(szPin));
    NkSecureFree(pbAdminKey, EIDV_ADMIN_KEY_LEN);
    EidvCardFree(pCard);
    return hr;
}

_Must_inspect_result_
HRESULT NkIssueWithRoot(_In_ const NK_ROOT* pRoot, _In_ const NK_ISSUE_PARAMS* pParams, _In_z_ PCWSTR szLogDir, _Out_ NK_ISSUE_RESULT* pResult)
{
    NK_CARD_TARGET target;
    NK_REQUEST request;
    WCHAR szCard[64];
    EIDV_CARD* pCard = NULL;
    PCCERT_CONTEXT pCert = NULL;
    BOOL fRemote = pParams->szRequestFile != NULL;
    BOOL fKey = FALSE;
    HRESULT hr = S_OK;

    ZeroMemory(pResult, sizeof(*pResult));
    ZeroMemory(&target, sizeof(target));
    ZeroMemory(&request, sizeof(request));
    hr = CheckIssueParams(pRoot, pParams);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    if (fRemote && pParams->szResponseFile != NULL)
    {
        hr = ReadRequestKind(pParams->szRequestFile, &fKey);
        if (FAILED(hr))
        {
            goto Cleanup;
        }
    }
    if (fKey)
    {
        hr = IssueForKeyRequest(pRoot, pParams, szLogDir, pResult);
        goto Cleanup;
    }
    // where the card goes, checked before the card exists
    if (fRemote)
    {
        hr = PrepareRemote(pParams, &request, pResult);
    }
    else
    {
        hr = PrepareUsb(pParams, &target, pResult);
    }
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    if (fRemote)
    {
        hr = StringCchPrintfW(szCard, ARRAYSIZE(szCard), L"request=%s", request.szCode);
    }
    else
    {
        hr = StringCchCopyW(szCard, ARRAYSIZE(szCard), L"usb");
    }
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"StringCchPrintfW(destination of the card)");
        goto Cleanup;
    }
    hr = CreateCrisisCard(pRoot, pParams, &pCard, &pCert);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    hr = LogIssuance(pRoot, pParams, pCert, szCard, szLogDir, pResult);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    // the card leaves the vault here, once logged
    if (!fRemote)
    {
        hr = NkCardWrite(pCard, &target, pCert, &pResult->fReaderLoaded);
    }
    else if (pParams->szResponseFile != NULL)
    {
        hr = NkSealCard(&request, pCard, pCert, pParams->szResponseFile);
    }
    else
    {
        // PrepareRemote refused a request without a response file
        hr = NK_TRACE_HR(E_UNEXPECTED, L"sealed card without a response file");
    }
    if (FAILED(hr))
    {
        LogUndelivered(szLogDir, pResult, hr);
        goto Cleanup;
    }
    if (!fRemote)
    {
        // shown to the user only: a description cut short is harmless
        (VOID)StringCchPrintfW(pResult->szDevice, ARRAYSIZE(pResult->szDevice), L"%S %S", target.Id.Vendor, target.Id.Product);
    }

Cleanup:
    EidvCardFree(pCard);
    if (pCert != NULL)
    {
        (VOID)CertFreeCertificateContext(pCert);
    }
    return hr;
}
