// A crisis card for a workstation that has no link to the ceremony.
//
// 1. The remote workstation runs "request": an ephemeral ECDH P-256 key pair;
//    the private key stays there, protected by DPAPI for the current account.
//    The request only holds a random identifier and the public key: nothing
//    about the USB key, the machine or the organization. Its code (a hash of
//    the request) is read out by phone to the ceremony, so a request replaced
//    on the way is refused.
// 2. The ceremony issues the card and seals its state for that public key
//    (ECDH with an ephemeral key, SHA-256 KDF, AES-256-GCM): the response is
//    useless without the private key left on the workstation.
// 3. The workstation runs "install": the response is opened, the certificate
//    checked against the root, and the card written for the USB key plugged in
//    there. Its identity is only read there, locally. The pending key is then
//    deleted: a response installs once.
//
// Request text: "NKREQ:" + Base45 of "NR", version, identifier, X || Y.
// Response file (.nkcard), little-endian:
//   header (magic "NKCD", version, identifier, ephemeral X || Y, nonce, cbCipher)
//   ciphertext, tag; authenticated data = header + requester X || Y.
//   Plaintext: cbCert, certificate, cbState, card state (PIV, key in 9E).
//
// The card state holds the card keys: it, the private keys and the session
// keys are never traced and are wiped on every path.

#include "card_internal.h"
#include <shlobj.h>
#include <strsafe.h>

#define NK_REQUEST_PREFIX "NKREQ:"
#define NK_REQUEST_VERSION 1
#define NK_RESPONSE_VERSION 2
#define NK_EC_BYTES 32
#define NK_SESSION_KEY_BYTES 32
#define NK_MAX_RESPONSE (1024 * 1024)
#define NK_MAX_REQUEST_PREFIX 16      // NKREQ: and NKKEY:
#define NK_PENDING_EXTENSION L".nkpending"

static const char s_kdfLabel[] = "NeversKey card v1";

#pragma pack(push, 1)
typedef struct _NK_REQUEST_DATA {
    BYTE Magic[2];
    BYTE Version;
    BYTE Id[16];
    BYTE PublicKey[2 * NK_EC_BYTES];
} NK_REQUEST_DATA;

typedef struct _NK_RESPONSE_HEADER {
    BYTE Magic[4];
    WORD Version;
    WORD Reserved;
    BYTE Id[16];
    BYTE PublicKey[2 * NK_EC_BYTES];
    BYTE Nonce[12];
    DWORD cbCipher;
} NK_RESPONSE_HEADER;

// authenticated with the response: its header, and the public key of the request
typedef struct _NK_RESPONSE_AAD {
    NK_RESPONSE_HEADER Header;
    BYTE RequestKey[2 * NK_EC_BYTES];
} NK_RESPONSE_AAD;
#pragma pack(pop)

// an ECDH P-256 public key as CNG imports and exports it
typedef struct _NK_ECC_PUBLIC_BLOB {
    BCRYPT_ECCKEY_BLOB Header;
    BYTE XY[2 * NK_EC_BYTES];
} NK_ECC_PUBLIC_BLOB;

// --- ECDH --------------------------------------------------------------------

_Must_inspect_result_
static HRESULT NewEcdhKey(_Out_ BCRYPT_KEY_HANDLE* phKey)
{
    BCRYPT_KEY_HANDLE hKey = NULL;
    HRESULT hr = NkHrFromNt(BCryptGenerateKeyPair(BCRYPT_ECDH_P256_ALG_HANDLE, &hKey, 256, 0));

    *phKey = NULL;
    if (FAILED(hr))
    {
        hKey = NULL;
        hr = NK_TRACE_HR(hr, L"BCryptGenerateKeyPair(ECDH P-256)");
        goto Cleanup;
    }
    hr = NkHrFromNt(BCryptFinalizeKeyPair(hKey, 0));
    if (FAILED(hr))
    {
        hr = NK_TRACE_HR(hr, L"BCryptFinalizeKeyPair(ECDH P-256)");
        goto Cleanup;
    }
    *phKey = hKey;
    hKey = NULL;

Cleanup:
    if (hKey != NULL)
    {
        (VOID)BCryptDestroyKey(hKey);
    }
    return hr;
}

_Must_inspect_result_
static HRESULT ExportPublic(_In_ BCRYPT_KEY_HANDLE hKey, _Out_writes_bytes_all_(2 * NK_EC_BYTES) BYTE* pbXY)
{
    NK_ECC_PUBLIC_BLOB blob = { 0 };
    ULONG cb = 0;
    HRESULT hr = S_OK;

    ZeroMemory(pbXY, 2 * NK_EC_BYTES);
    hr = NkHrFromNt(BCryptExportKey(hKey, NULL, BCRYPT_ECCPUBLIC_BLOB, (PUCHAR)&blob, sizeof(blob), &cb, 0));
    if (FAILED(hr))
    {
        hr = NK_TRACE_HR(hr, L"BCryptExportKey(ECDH public)");
        goto Cleanup;
    }
    if (cb != sizeof(blob) || blob.Header.cbKey != NK_EC_BYTES)
    {
        hr = NK_TRACE_HR(NK_E_BAD_FORMAT, L"ECDH public blob of %lu bytes", cb);
        goto Cleanup;
    }
    CopyMemory(pbXY, blob.XY, sizeof(blob.XY));

Cleanup:
    return hr;
}

// AES-256 key of a response: SHA-256(label || shared secret || identifier)
_Must_inspect_result_
static HRESULT DeriveKey(_In_ BCRYPT_KEY_HANDLE hPrivate, _In_reads_bytes_(2 * NK_EC_BYTES) const BYTE* pbPeer, _In_reads_bytes_(16) const BYTE* pbId,
    _Out_writes_bytes_all_(NK_SESSION_KEY_BYTES) BYTE* pbKey)
{
    NK_ECC_PUBLIC_BLOB blob = { { BCRYPT_ECDH_PUBLIC_P256_MAGIC, NK_EC_BYTES } };
    BCRYPT_KEY_HANDLE hPeer = NULL;
    BCRYPT_SECRET_HANDLE hSecret = NULL;
    BCryptBuffer rgBuffer[3] = {
        { sizeof(BCRYPT_SHA256_ALGORITHM), KDF_HASH_ALGORITHM, (PVOID)BCRYPT_SHA256_ALGORITHM },
        { sizeof(s_kdfLabel) - 1, KDF_SECRET_PREPEND, (PVOID)s_kdfLabel },
        { 16, KDF_SECRET_APPEND, (PVOID)pbId },
    };
    BCryptBufferDesc list = { BCRYPTBUFFER_VERSION, ARRAYSIZE(rgBuffer), rgBuffer };
    ULONG cb = 0;
    HRESULT hr = S_OK;

    SecureZeroMemory(pbKey, NK_SESSION_KEY_BYTES);
    CopyMemory(blob.XY, pbPeer, sizeof(blob.XY));
    // a point off the curve is refused by the import
    hr = NkHrFromNt(BCryptImportKeyPair(BCRYPT_ECDH_P256_ALG_HANDLE, NULL, BCRYPT_ECCPUBLIC_BLOB, &hPeer, (PUCHAR)&blob, sizeof(blob), 0));
    if (FAILED(hr))
    {
        hPeer = NULL;
        hr = NK_TRACE_HR(NK_E_BAD_FORMAT, L"BCryptImportKeyPair(ECDH public of the peer) failed: 0x%08X", hr);
        goto Cleanup;
    }
    hr = NkHrFromNt(BCryptSecretAgreement(hPrivate, hPeer, &hSecret, 0));
    if (FAILED(hr))
    {
        hSecret = NULL;
        hr = NK_TRACE_HR(hr, L"BCryptSecretAgreement(ECDH P-256)");
        goto Cleanup;
    }
    hr = NkHrFromNt(BCryptDeriveKey(hSecret, BCRYPT_KDF_HASH, &list, pbKey, NK_SESSION_KEY_BYTES, &cb, 0));
    if (FAILED(hr))
    {
        hr = NK_TRACE_HR(hr, L"BCryptDeriveKey(KDF_HASH, SHA-256)");
        goto Cleanup;
    }
    if (cb != NK_SESSION_KEY_BYTES)
    {
        hr = NK_TRACE_HR(NK_E_BAD_FORMAT, L"BCryptDeriveKey gave %lu bytes", cb);
        goto Cleanup;
    }

Cleanup:
    if (FAILED(hr))
    {
        SecureZeroMemory(pbKey, NK_SESSION_KEY_BYTES);
    }
    if (hSecret != NULL)
    {
        (VOID)BCryptDestroySecret(hSecret);
    }
    if (hPeer != NULL)
    {
        (VOID)BCryptDestroyKey(hPeer);
    }
    return hr;
}

// --- request text, shared with token.c -----------------------------------------------

_Must_inspect_result_
HRESULT NkRequestCode(_In_reads_bytes_(cb) const BYTE* pb, _In_ DWORD cb, _Out_writes_z_(NK_REQUEST_CODE_CCH) PWSTR szCode)
{
    BYTE rgbHash[32];
    DWORD cbHash = sizeof(rgbHash);
    HRESULT hr = S_OK;

    szCode[0] = L'\0';
    if (!CryptHashCertificate2(BCRYPT_SHA256_ALGORITHM, 0, NULL, pb, cb, rgbHash, &cbHash))
    {
        hr = NK_TRACE_HR(NkHrLast(), L"CryptHashCertificate2(SHA-256 of a request)");
        goto Cleanup;
    }
    hr = StringCchPrintfW(szCode, NK_REQUEST_CODE_CCH, L"%02X%02X-%02X%02X-%02X%02X-%02X%02X", rgbHash[0], rgbHash[1], rgbHash[2], rgbHash[3],
        rgbHash[4], rgbHash[5], rgbHash[6], rgbHash[7]);
    if (FAILED(hr))
    {
        hr = NK_TRACE_HR(hr, L"StringCchPrintfW(request code)");
        goto Cleanup;
    }

Cleanup:
    if (FAILED(hr))
    {
        szCode[0] = L'\0';
    }
    return hr;
}

_Must_inspect_result_
HRESULT NkWriteRequestText(_In_z_ PCSTR szPrefix, _In_reads_bytes_(cb) const BYTE* pb, _In_ DWORD cb, _In_z_ PCWSTR szOutFile,
    _Outptr_result_z_ PSTR* ppszText)
{
    const SIZE_T cchPrefix = strlen(szPrefix);
    DWORD cchEncoded = 0;
    SIZE_T cchText = 0;
    SIZE_T cchBuffer = 0;
    PSTR pszText = NULL;
    HRESULT hr = S_OK;

    *ppszText = NULL;
    if (cb > NK_BASE45_MAX_BYTES || cchPrefix > NK_MAX_REQUEST_PREFIX)
    {
        hr = NK_TRACE_HR(E_INVALIDARG, L"NkWriteRequestText(%Iu characters of prefix, %lu bytes)", cchPrefix, cb);
        goto Cleanup;
    }
    // prefix, Base45, CR LF, NUL; bounded above: no overflow
    cchEncoded = NkBase45EncodedLength(cb) + 1;
    cchText = cchPrefix + cchEncoded - 1;
    cchBuffer = cchText + 3;
    pszText = (PSTR)NkAlloc(cchBuffer);
    if (pszText == NULL)
    {
        hr = NK_TRACE_HR(E_OUTOFMEMORY, L"NkAlloc(%Iu bytes)", cchBuffer);
        goto Cleanup;
    }
    CopyMemory(pszText, szPrefix, cchPrefix);
    hr = NkBase45Encode(pb, cb, pszText + cchPrefix, cchEncoded);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    pszText[cchText] = '\r';
    pszText[cchText + 1] = '\n';
    pszText[cchText + 2] = '\0';
    hr = NkWriteNewFile(szOutFile, (const BYTE*)pszText, (DWORD)(cchText + 2));
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    pszText[cchText] = '\0';
    *ppszText = pszText;
    pszText = NULL;

Cleanup:
    NkFree(pszText);
    return hr;
}

_Must_inspect_result_
HRESULT NkReadRequestText(_In_z_ PCWSTR szPath, _In_z_ PCSTR szPrefix, _Out_writes_bytes_to_(cbMax, *pcb) BYTE* pb, _In_ DWORD cbMax,
    _Out_ DWORD* pcb)
{
    const SIZE_T cchPrefix = strlen(szPrefix);
    PBYTE pbFile = NULL;
    DWORD cbFile = 0;
    PCSTR p = NULL;
    SIZE_T cch = 0;
    HRESULT hr = S_OK;

    *pcb = 0;
    hr = NkReadFile(szPath, &pbFile, &cbFile);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    // NkReadFile terminates the data; a UTF-8 BOM and line ends are tolerated
    p = (PCSTR)pbFile;
    if (cbFile >= 3 && (BYTE)p[0] == 0xEF && (BYTE)p[1] == 0xBB && (BYTE)p[2] == 0xBF)
    {
        p += 3;
    }
    while (*p == ' ' || *p == '\r' || *p == '\n' || *p == '\t')
    {
        p++;
    }
    cch = strlen(p);
    // not the spaces at the end: a space is a Base45 digit
    while (cch > 0 && (p[cch - 1] == '\r' || p[cch - 1] == '\n' || p[cch - 1] == '\t'))
    {
        cch--;
    }
    if (cch <= cchPrefix || strncmp(p, szPrefix, cchPrefix) != 0)
    {
        // the callers try the other kind of request: not an error yet
        hr = NK_E_BAD_FORMAT;
        NK_TRACE(NkTraceVerbose, L"%s does not start with %S", szPath, szPrefix);
        goto Cleanup;
    }
    if (!NkBase45Decode(p + cchPrefix, (DWORD)(cch - cchPrefix), pb, cbMax, pcb))
    {
        *pcb = 0;
        hr = NK_TRACE_HR(NK_E_BAD_FORMAT, L"Base45 of %s (%Iu characters)", szPath, cch - cchPrefix);
        goto Cleanup;
    }

Cleanup:
    NkFree(pbFile);
    return hr;
}

// --- request -------------------------------------------------------------------

// the folder of the pending keys of the requests made on this account
_Must_inspect_result_
static HRESULT PendingFolder(_In_ BOOL fCreate, _Out_writes_z_(cch) PWSTR szFolder, _In_ DWORD cch)
{
    PWSTR pszLocal = NULL;
    HRESULT hr = S_OK;

    szFolder[0] = L'\0';
    hr = SHGetKnownFolderPath(&FOLDERID_LocalAppData, 0, NULL, &pszLocal);
    if (FAILED(hr))
    {
        hr = NK_TRACE_HR(hr, L"SHGetKnownFolderPath(LocalAppData)");
        goto Cleanup;
    }
    hr = StringCchPrintfW(szFolder, cch, L"%s\\NeversKey", pszLocal);
    if (FAILED(hr))
    {
        hr = NK_TRACE_HR(hr, L"StringCchPrintfW(%s\\NeversKey)", pszLocal);
        goto Cleanup;
    }
    if (fCreate && !CreateDirectoryW(szFolder, NULL) && GetLastError() != ERROR_ALREADY_EXISTS)
    {
        hr = NK_TRACE_HR(NkHrLast(), L"CreateDirectoryW(%s)", szFolder);
        goto Cleanup;
    }

Cleanup:
    CoTaskMemFree(pszLocal);
    if (FAILED(hr))
    {
        szFolder[0] = L'\0';
    }
    return hr;
}

_Must_inspect_result_
static HRESULT PendingPath(_In_reads_bytes_(16) const BYTE* pbId, _In_ BOOL fCreateFolder, _Out_writes_z_(cch) PWSTR szPath, _In_ DWORD cch)
{
    WCHAR szFolder[MAX_PATH];
    WCHAR szFile[64];
    HRESULT hr = S_OK;

    szPath[0] = L'\0';
    hr = PendingFolder(fCreateFolder, szFolder, ARRAYSIZE(szFolder));
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    NkHex(pbId, 16, szFile, 33);
    hr = StringCchCatW(szFile, ARRAYSIZE(szFile), NK_PENDING_EXTENSION);
    if (FAILED(hr))
    {
        hr = NK_TRACE_HR(hr, L"StringCchCatW(%s)", szFile);
        goto Cleanup;
    }
    hr = NkPathCombine(szPath, cch, szFolder, szFile);
    if (FAILED(hr))
    {
        hr = NK_TRACE_HR(hr, L"NkPathCombine(%s, %s)", szFolder, szFile);
        goto Cleanup;
    }

Cleanup:
    if (FAILED(hr))
    {
        szPath[0] = L'\0';
    }
    return hr;
}

// The private key of a request waits on this machine, for this account only
// (DPAPI, the request identifier as entropy), in a new file.
_Must_inspect_result_
static HRESULT SavePendingKey(_In_ BCRYPT_KEY_HANDLE hKey, _In_reads_bytes_(16) const BYTE* pbId, _Out_writes_z_(cchPending) PWSTR szPending,
    _In_ DWORD cchPending)
{
    BYTE rgbPrivate[sizeof(BCRYPT_ECCKEY_BLOB) + 3 * NK_EC_BYTES];
    ULONG cbPrivate = 0;
    DATA_BLOB in = { 0 };
    DATA_BLOB entropy = { 16, (PBYTE)pbId };
    DATA_BLOB out = { 0 };
    HRESULT hr = S_OK;

    szPending[0] = L'\0';
    hr = NkHrFromNt(BCryptExportKey(hKey, NULL, BCRYPT_ECCPRIVATE_BLOB, rgbPrivate, sizeof(rgbPrivate), &cbPrivate, 0));
    if (FAILED(hr))
    {
        hr = NK_TRACE_HR(hr, L"BCryptExportKey(ECDH private)");
        goto Cleanup;
    }
    in.pbData = rgbPrivate;
    in.cbData = cbPrivate;
    if (!CryptProtectData(&in, L"NeversKey card request", &entropy, NULL, NULL, CRYPTPROTECT_UI_FORBIDDEN, &out))
    {
        out.pbData = NULL;
        hr = NK_TRACE_HR(NkHrLast(), L"CryptProtectData(pending key of a card request)");
        goto Cleanup;
    }
    hr = PendingPath(pbId, TRUE, szPending, cchPending);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    // the caller deletes a file written in part: its name is random, never an older file
    hr = NkWriteNewFile(szPending, out.pbData, out.cbData);
    if (FAILED(hr))
    {
        goto Cleanup;
    }

Cleanup:
    SecureZeroMemory(rgbPrivate, sizeof(rgbPrivate));
    if (out.pbData != NULL)
    {
        (VOID)LocalFree(out.pbData);
    }
    return hr;
}

_Must_inspect_result_
HRESULT NkRunRequest(_In_z_ PCWSTR szOutFile, _Out_ NK_REQUEST_RESULT* pResult)
{
    NK_REQUEST_DATA data = { { 'N', 'R' }, NK_REQUEST_VERSION };
    BCRYPT_KEY_HANDLE hKey = NULL;
    WCHAR szPending[MAX_PATH] = L"";
    PSTR pszText = NULL;
    HRESULT hr = S_OK;

    ZeroMemory(pResult, sizeof(*pResult));
    if (NkFileExists(szOutFile))
    {
        hr = NK_TRACE_WIN32(ERROR_FILE_EXISTS, L"request file %s", szOutFile);
        goto Cleanup;
    }
    hr = NkHrFromNt(BCryptGenRandom(NULL, data.Id, sizeof(data.Id), BCRYPT_USE_SYSTEM_PREFERRED_RNG));
    if (FAILED(hr))
    {
        hr = NK_TRACE_HR(hr, L"BCryptGenRandom(request identifier)");
        goto Cleanup;
    }
    hr = NewEcdhKey(&hKey);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    hr = ExportPublic(hKey, data.PublicKey);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    hr = SavePendingKey(hKey, data.Id, szPending, ARRAYSIZE(szPending));
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    hr = NkWriteRequestText(NK_REQUEST_PREFIX, (const BYTE*)&data, sizeof(data), szOutFile, &pszText);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    hr = NkRequestCode((const BYTE*)&data, sizeof(data), pResult->szCode);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    NK_TRACE(NkTraceInfo, L"card request written to %s, code %s", szOutFile, pResult->szCode);
    pResult->pszText = pszText;
    pszText = NULL;

Cleanup:
    if (hKey != NULL)
    {
        (VOID)BCryptDestroyKey(hKey);
    }
    NkFree(pszText);
    if (FAILED(hr))
    {
        // a pending key without its request would wait for nothing
        if (szPending[0] != L'\0' && !DeleteFileW(szPending))
        {
            NK_TRACE(NkTraceWarning, L"DeleteFileW(%s) failed: 0x%08X", szPending, NkHrLast());
        }
        pResult->szCode[0] = L'\0';
    }
    return hr;
}

_Must_inspect_result_
HRESULT NkReadRequest(_In_z_ PCWSTR szPath, _Out_ NK_REQUEST* pRequest)
{
    NK_REQUEST_DATA data;
    DWORD cbData = 0;
    HRESULT hr = S_OK;

    ZeroMemory(pRequest, sizeof(*pRequest));
    hr = NkReadRequestText(szPath, NK_REQUEST_PREFIX, (PBYTE)&data, sizeof(data), &cbData);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    if (cbData != sizeof(data) || data.Magic[0] != 'N' || data.Magic[1] != 'R' || data.Version != NK_REQUEST_VERSION)
    {
        hr = NK_TRACE_HR(NK_E_BAD_FORMAT, L"card request %s (%lu bytes)", szPath, cbData);
        goto Cleanup;
    }
    CopyMemory(pRequest->Id, data.Id, sizeof(data.Id));
    CopyMemory(pRequest->PublicKey, data.PublicKey, sizeof(data.PublicKey));
    hr = NkRequestCode((const BYTE*)&data, sizeof(data), pRequest->szCode);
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

// --- response ------------------------------------------------------------------

// Plaintext of a response: cbCert, certificate, cbState, card state. Secure
// memory: the card state holds the card keys.
_Must_inspect_result_
static HRESULT BuildPlain(_In_ PCCERT_CONTEXT pCert, _In_reads_bytes_(cbState) const BYTE* pbState, _In_ DWORD cbState,
    _Outptr_result_bytebuffer_(*pcbPlain) PBYTE* ppbPlain, _Out_ DWORD* pcbPlain)
{
    const ULONGLONG cbTotal = 2 * sizeof(DWORD) + (ULONGLONG)pCert->cbCertEncoded + cbState;
    DWORD cbPlain = 0;
    PBYTE pbPlain = NULL;
    NK_WRITER writer;
    HRESULT hr = S_OK;

    *ppbPlain = NULL;
    *pcbPlain = 0;
    if (cbTotal > NK_MAX_RESPONSE)
    {
        hr = NK_TRACE_HR(NK_E_BAD_FORMAT, L"response of %I64u bytes", cbTotal);
        goto Cleanup;
    }
    cbPlain = (DWORD)cbTotal;
    pbPlain = (PBYTE)NkSecureAlloc(cbPlain);
    if (pbPlain == NULL)
    {
        hr = NK_TRACE_HR(E_OUTOFMEMORY, L"NkSecureAlloc(%lu bytes)", cbPlain);
        goto Cleanup;
    }
    NkWriterInit(&writer, pbPlain, cbPlain, L"card response plaintext");
    NkWriterPut(&writer, &pCert->cbCertEncoded, sizeof(DWORD));
    NkWriterPut(&writer, pCert->pbCertEncoded, pCert->cbCertEncoded);
    NkWriterPut(&writer, &cbState, sizeof(DWORD));
    NkWriterPut(&writer, pbState, cbState);
    hr = NkWriterEnd(&writer);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    *ppbPlain = pbPlain;
    *pcbPlain = cbPlain;
    pbPlain = NULL;

Cleanup:
    NkSecureFree(pbPlain, cbPlain);
    return hr;
}

_Must_inspect_result_
HRESULT NkSealCard(_In_ const NK_REQUEST* pRequest, _In_ EIDV_CARD* pCard, _In_ PCCERT_CONTEXT pCert, _In_z_ PCWSTR szResponseFile)
{
    PBYTE pbState = NULL;
    DWORD cbState = 0;
    PBYTE pbPlain = NULL;
    DWORD cbPlain = 0;
    PBYTE pbFile = NULL;
    DWORD cbFile = 0;
    PBYTE pbCipher = NULL;
    PBYTE pbTag = NULL;
    NK_WRITER writer;
    BCRYPT_KEY_HANDLE hEphemeral = NULL;
    BYTE rgbKey[NK_SESSION_KEY_BYTES];
    NK_RESPONSE_AAD aad;
    NK_RESPONSE_HEADER header = { { 'N', 'K', 'C', 'D' }, NK_RESPONSE_VERSION };
    HRESULT hr = S_OK;

    SecureZeroMemory(rgbKey, sizeof(rgbKey));
    hr = EidvCardExport(pCard, &pbState, &cbState);
    if (FAILED(hr))
    {
        pbState = NULL;
        hr = NK_TRACE_HR(hr, L"EidvCardExport");
        goto Cleanup;
    }
    hr = BuildPlain(pCert, pbState, cbState, &pbPlain, &cbPlain);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    hr = NewEcdhKey(&hEphemeral);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    CopyMemory(header.Id, pRequest->Id, sizeof(header.Id));
    hr = ExportPublic(hEphemeral, header.PublicKey);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    hr = DeriveKey(hEphemeral, pRequest->PublicKey, pRequest->Id, rgbKey);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    hr = NkHrFromNt(BCryptGenRandom(NULL, header.Nonce, sizeof(header.Nonce), BCRYPT_USE_SYSTEM_PREFERRED_RNG));
    if (FAILED(hr))
    {
        hr = NK_TRACE_HR(hr, L"BCryptGenRandom(nonce)");
        goto Cleanup;
    }
    header.cbCipher = cbPlain;
    aad.Header = header;
    CopyMemory(aad.RequestKey, pRequest->PublicKey, sizeof(aad.RequestKey));

    // cbPlain is at most NK_MAX_RESPONSE: no overflow
    cbFile = (DWORD)sizeof(header) + cbPlain + NK_TAG_BYTES;
    pbFile = (PBYTE)NkAlloc(cbFile);
    if (pbFile == NULL)
    {
        hr = NK_TRACE_HR(E_OUTOFMEMORY, L"NkAlloc(%lu bytes)", cbFile);
        goto Cleanup;
    }
    NkWriterInit(&writer, pbFile, cbFile, L"sealed card response");
    NkWriterPut(&writer, &header, sizeof(header));
    hr = NkWriterReserve(&writer, cbPlain, &pbCipher);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    hr = NkWriterReserve(&writer, NK_TAG_BYTES, &pbTag);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    hr = NkWriterEnd(&writer);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    hr = NkAesGcm(TRUE, rgbKey, header.Nonce, (const BYTE*)&aad, sizeof(aad), pbPlain, pbCipher, cbPlain, pbTag);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    hr = NkWriteNewFile(szResponseFile, pbFile, cbFile);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    NK_TRACE(NkTraceInfo, L"sealed card written to %s", szResponseFile);

Cleanup:
    SecureZeroMemory(rgbKey, sizeof(rgbKey));
    if (hEphemeral != NULL)
    {
        (VOID)BCryptDestroyKey(hEphemeral);
    }
    NkSecureFree(pbPlain, cbPlain);
    if (pbState != NULL)
    {
        EidvFree(pbState, cbState);
    }
    NkFree(pbFile);
    return hr;
}

_Success_(return != FALSE)
static BOOL TakeDword(_In_reads_to_ptr_(pEnd) const BYTE* p, _In_ const BYTE* pEnd, _Out_ DWORD* pdw)
{
    BOOL fResult = FALSE;

    *pdw = 0;
    if ((SIZE_T)(pEnd - p) >= sizeof(DWORD))
    {
        CopyMemory(pdw, p, sizeof(DWORD));
        fResult = TRUE;
    }
    return fResult;
}

// The private key of a request made on this account. NK_E_NO_REQUEST when
// there is none: never made here, already installed, or made by another
// account or on another machine.
_Must_inspect_result_
static HRESULT LoadPendingKey(_In_reads_bytes_(16) const BYTE* pbId, _Out_writes_z_(cchPending) PWSTR szPending, _In_ DWORD cchPending,
    _Out_ BCRYPT_KEY_HANDLE* phKey)
{
    PBYTE pb = NULL;
    DWORD cb = 0;
    DATA_BLOB in = { 0 };
    DATA_BLOB entropy = { 16, (PBYTE)pbId };
    DATA_BLOB out = { 0 };
    HRESULT hr = S_OK;

    *phKey = NULL;
    hr = PendingPath(pbId, FALSE, szPending, cchPending);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    if (!NkFileExists(szPending))
    {
        hr = NK_TRACE_HR(NK_E_NO_REQUEST, L"no pending key %s", szPending);
        goto Cleanup;
    }
    hr = NkReadFile(szPending, &pb, &cb);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    in.pbData = pb;
    in.cbData = cb;
    if (!CryptUnprotectData(&in, NULL, &entropy, NULL, NULL, CRYPTPROTECT_UI_FORBIDDEN, &out))
    {
        out.pbData = NULL;
        hr = NK_TRACE_HR(NK_E_NO_REQUEST, L"CryptUnprotectData(%s) failed: 0x%08X, another account or machine", szPending, NkHrLast());
        goto Cleanup;
    }
    hr = NkHrFromNt(BCryptImportKeyPair(BCRYPT_ECDH_P256_ALG_HANDLE, NULL, BCRYPT_ECCPRIVATE_BLOB, phKey, out.pbData, out.cbData, 0));
    if (FAILED(hr))
    {
        *phKey = NULL;
        hr = NK_TRACE_HR(hr, L"BCryptImportKeyPair(pending key %s)", szPending);
        goto Cleanup;
    }

Cleanup:
    if (out.pbData != NULL)
    {
        SecureZeroMemory(out.pbData, out.cbData);
        (VOID)LocalFree(out.pbData);
    }
    NkFree(pb);
    return hr;
}

// The response file read whole, its header checked.
_Must_inspect_result_
static HRESULT ReadResponse(_In_z_ PCWSTR szResponseFile, _Outptr_result_bytebuffer_(*pcbFile) PBYTE* ppbFile, _Out_ DWORD* pcbFile,
    _Out_ NK_RESPONSE_HEADER* pHeader)
{
    PBYTE pbFile = NULL;
    DWORD cbFile = 0;
    HRESULT hr = S_OK;

    *ppbFile = NULL;
    *pcbFile = 0;
    ZeroMemory(pHeader, sizeof(*pHeader));
    hr = NkReadFile(szResponseFile, &pbFile, &cbFile);
    if (FAILED(hr))
    {
        pbFile = NULL;
        goto Cleanup;
    }
    if (cbFile < sizeof(*pHeader) + NK_TAG_BYTES)
    {
        hr = NK_TRACE_HR(NK_E_BAD_FORMAT, L"response %s of %lu bytes", szResponseFile, cbFile);
        goto Cleanup;
    }
    CopyMemory(pHeader, pbFile, sizeof(*pHeader));
    if (memcmp(pHeader->Magic, "NKCD", 4) != 0 || pHeader->Version != NK_RESPONSE_VERSION || pHeader->cbCipher > NK_MAX_RESPONSE ||
        (SIZE_T)cbFile != sizeof(*pHeader) + (SIZE_T)pHeader->cbCipher + NK_TAG_BYTES)
    {
        hr = NK_TRACE_HR(NK_E_BAD_FORMAT, L"response %s: header (version %u, %lu bytes of ciphertext, file of %lu bytes)", szResponseFile,
            pHeader->Version, pHeader->cbCipher, cbFile);
        goto Cleanup;
    }
    *ppbFile = pbFile;
    pbFile = NULL;
    *pcbFile = cbFile;

Cleanup:
    NkFree(pbFile);
    return hr;
}

// The plaintext of a response, opened with the pending key of its request
// (secure memory, NkSecureFree).
_Must_inspect_result_
static HRESULT OpenResponse(_In_reads_bytes_(cbFile) const BYTE* pbFile, _In_ DWORD cbFile, _In_ const NK_RESPONSE_HEADER* pHeader,
    _In_ BCRYPT_KEY_HANDLE hKey, _Outptr_result_bytebuffer_(*pcbPlain) PBYTE* ppbPlain, _Out_ DWORD* pcbPlain)
{
    BYTE rgbKey[NK_SESSION_KEY_BYTES];
    BYTE rgbTag[NK_TAG_BYTES];
    NK_RESPONSE_AAD aad;
    const DWORD cbPlain = pHeader->cbCipher;
    PBYTE pbPlain = NULL;
    HRESULT hr = S_OK;

    *ppbPlain = NULL;
    *pcbPlain = 0;
    SecureZeroMemory(rgbKey, sizeof(rgbKey));
    if ((SIZE_T)cbFile != sizeof(*pHeader) + (SIZE_T)cbPlain + NK_TAG_BYTES)
    {
        hr = NK_TRACE_HR(NK_E_BAD_FORMAT, L"response of %lu bytes for %lu bytes of ciphertext", cbFile, cbPlain);
        goto Cleanup;
    }
    aad.Header = *pHeader;
    hr = ExportPublic(hKey, aad.RequestKey);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    hr = DeriveKey(hKey, pHeader->PublicKey, pHeader->Id, rgbKey);
    if (FAILED(hr))
    {
        hr = NK_TRACE_HR(NK_E_BAD_RESPONSE, L"key of the response");
        goto Cleanup;
    }
    pbPlain = (PBYTE)NkSecureAlloc(cbPlain);
    if (pbPlain == NULL)
    {
        hr = NK_TRACE_HR(E_OUTOFMEMORY, L"NkSecureAlloc(%lu bytes)", cbPlain);
        goto Cleanup;
    }
    CopyMemory(rgbTag, pbFile + sizeof(*pHeader) + cbPlain, sizeof(rgbTag));
    hr = NkAesGcm(FALSE, rgbKey, pHeader->Nonce, (const BYTE*)&aad, sizeof(aad), pbFile + sizeof(*pHeader), pbPlain, cbPlain, rgbTag);
    if (FAILED(hr))
    {
        hr = NK_TRACE_HR(NK_E_BAD_RESPONSE, L"response not sealed for this request: 0x%08X", hr);
        goto Cleanup;
    }
    *ppbPlain = pbPlain;
    pbPlain = NULL;
    *pcbPlain = cbPlain;

Cleanup:
    SecureZeroMemory(rgbKey, sizeof(rgbKey));
    NkSecureFree(pbPlain, cbPlain);
    return hr;
}

// Plaintext: cbCert, certificate, cbState, card state. *ppbState points into
// the plaintext.
_Must_inspect_result_
static HRESULT ParsePlain(_In_reads_bytes_(cbPlain) const BYTE* pbPlain, _In_ DWORD cbPlain, _Outptr_ PCCERT_CONTEXT* ppCert,
    _Outptr_result_bytebuffer_(*pcbState) const BYTE** ppbState, _Out_ DWORD* pcbState)
{
    const BYTE* p = pbPlain;
    const BYTE* pEnd = pbPlain + cbPlain;
    DWORD cbCert = 0;
    DWORD cbState = 0;
    HRESULT hr = S_OK;

    *ppCert = NULL;
    *ppbState = NULL;
    *pcbState = 0;
    if (!TakeDword(p, pEnd, &cbCert) || (SIZE_T)(pEnd - p) - sizeof(DWORD) < cbCert)
    {
        hr = NK_TRACE_HR(NK_E_BAD_FORMAT, L"response: certificate of %lu bytes in %lu", cbCert, cbPlain);
        goto Cleanup;
    }
    p += sizeof(DWORD);
    *ppCert = CertCreateCertificateContext(X509_ASN_ENCODING, p, cbCert);
    if (*ppCert == NULL)
    {
        hr = NK_TRACE_HR(NK_E_BAD_FORMAT, L"CertCreateCertificateContext(certificate of the response) failed: 0x%08X", NkHrLast());
        goto Cleanup;
    }
    p += cbCert;
    if (!TakeDword(p, pEnd, &cbState) || (SIZE_T)(pEnd - p) - sizeof(DWORD) != cbState)
    {
        hr = NK_TRACE_HR(NK_E_BAD_FORMAT, L"response: card state of %lu bytes", cbState);
        goto Cleanup;
    }
    p += sizeof(DWORD);
    *ppbState = p;
    *pcbState = cbState;

Cleanup:
    if (FAILED(hr) && *ppCert != NULL)
    {
        (VOID)CertFreeCertificateContext(*ppCert);
        *ppCert = NULL;
    }
    return hr;
}

// only a card of this root, still valid, is written
_Must_inspect_result_
static HRESULT CheckCardCertificate(_In_ PCCERT_CONTEXT pCert, _In_ const NK_ROOT* pRoot)
{
    HRESULT hr = S_OK;

    if (!CryptVerifyCertificateSignatureEx(0, X509_ASN_ENCODING, CRYPT_VERIFY_CERT_SIGN_SUBJECT_CERT, (void*)pCert,
        CRYPT_VERIFY_CERT_SIGN_ISSUER_CERT, (void*)pRoot->pCert, 0, NULL) ||
        !CertCompareCertificateName(X509_ASN_ENCODING, &pCert->pCertInfo->Issuer, &pRoot->pCert->pCertInfo->Subject))
    {
        hr = NK_TRACE_HR(NK_E_NOT_FROM_ROOT, L"certificate of the response not issued by this root");
        goto Cleanup;
    }
    if (CertVerifyTimeValidity(NULL, pCert->pCertInfo) > 0)
    {
        hr = NK_TRACE_HR(CERT_E_EXPIRED, L"certificate of the response expired");
        goto Cleanup;
    }

Cleanup:
    return hr;
}

// the card of a response imported, checked and written for the USB key
_Must_inspect_result_
static HRESULT WriteCard(_In_reads_bytes_(cbState) const BYTE* pbState, _In_ DWORD cbState, _In_ PCCERT_CONTEXT pCert,
    _In_ const NK_CARD_TARGET* pTarget, _Out_ BOOL* pfLoaded)
{
    EIDV_CARD* pCard = NULL;
    HRESULT hr = EidvCardImport(pbState, cbState, &pCard);

    *pfLoaded = FALSE;
    if (FAILED(hr))
    {
        pCard = NULL;
        hr = NK_TRACE_HR(hr, L"EidvCardImport(%lu bytes)", cbState);
        goto Cleanup;
    }
    hr = NkCardCheck(pCard, pCert);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    hr = NkCardWrite(pCard, pTarget, pCert, pfLoaded);
    if (FAILED(hr))
    {
        goto Cleanup;
    }

Cleanup:
    EidvCardFree(pCard);
    return hr;
}

_Must_inspect_result_
HRESULT NkRunInstall(_In_z_ PCWSTR szResponseFile, _In_z_ PCWSTR szRootCertFile, _In_z_ PCWSTR szDrive, _In_ BOOL fOverwrite,
    _Out_ NK_INSTALL_RESULT* pResult)
{
    PBYTE pbFile = NULL;
    DWORD cbFile = 0;
    PBYTE pbPlain = NULL;
    DWORD cbPlain = 0;
    const BYTE* pbState = NULL;
    DWORD cbState = 0;
    NK_ROOT root = { 0 };
    NK_CARD_TARGET target;
    BCRYPT_KEY_HANDLE hKey = NULL;
    WCHAR szPending[MAX_PATH] = L"";
    PCCERT_CONTEXT pCert = NULL;
    NK_RESPONSE_HEADER header;
    HRESULT hr = S_OK;

    ZeroMemory(pResult, sizeof(*pResult));
    hr = NkLoadRootCertificateFile(szRootCertFile, &root);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    hr = ReadResponse(szResponseFile, &pbFile, &cbFile, &header);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    // where the card goes, checked before anything is opened
    hr = NkCardTarget(szDrive, fOverwrite, &target);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    hr = LoadPendingKey(header.Id, szPending, ARRAYSIZE(szPending), &hKey);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    hr = OpenResponse(pbFile, cbFile, &header, hKey, &pbPlain, &cbPlain);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    hr = ParsePlain(pbPlain, cbPlain, &pCert, &pbState, &cbState);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    hr = CheckCardCertificate(pCert, &root);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    hr = WriteCard(pbState, cbState, pCert, &target, &pResult->fReaderLoaded);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    hr = StringCchCopyW(pResult->szContainerFile, ARRAYSIZE(pResult->szContainerFile), target.szContainerFile);
    if (FAILED(hr))
    {
        hr = NK_TRACE_HR(hr, L"StringCchCopyW(%s)", target.szContainerFile);
        goto Cleanup;
    }
    NkDescribeCertificate(pCert, &pResult->Card);
    (VOID)StringCchPrintfW(pResult->szDevice, ARRAYSIZE(pResult->szDevice), L"%S %S", target.Id.Vendor, target.Id.Product);
    // a response installs once; a key left only lets the same card be installed again
    if (!DeleteFileW(szPending))
    {
        NK_TRACE(NkTraceWarning, L"DeleteFileW(%s) failed: 0x%08X", szPending, NkHrLast());
    }
    NK_TRACE(NkTraceInfo, L"card of the response %s written to %s", szResponseFile, target.szContainerFile);

Cleanup:
    if (hKey != NULL)
    {
        (VOID)BCryptDestroyKey(hKey);
    }
    if (pCert != NULL)
    {
        (VOID)CertFreeCertificateContext(pCert);
    }
    NkSecureFree(pbPlain, cbPlain);
    NkFree(pbFile);
    NkFreeRoot(&root);
    return hr;
}

// --- requests waiting on this workstation, card of a USB key ------------------------------

DWORD NkPendingCardRequests(_In_ BOOL fDelete)
{
    WCHAR szFolder[MAX_PATH];
    WCHAR szPattern[MAX_PATH];
    WIN32_FIND_DATAW find;
    HANDLE hFind = INVALID_HANDLE_VALUE;
    HRESULT hr = S_OK;
    DWORD c = 0;

    hr = PendingFolder(FALSE, szFolder, ARRAYSIZE(szFolder));
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    hr = StringCchPrintfW(szPattern, ARRAYSIZE(szPattern), L"%s\\*" NK_PENDING_EXTENSION, szFolder);
    if (FAILED(hr))
    {
        NK_TRACE(NkTraceWarning, L"StringCchPrintfW(pattern in %s) failed: 0x%08X", szFolder, hr);
        goto Cleanup;
    }
    hFind = FindFirstFileW(szPattern, &find);
    if (hFind == INVALID_HANDLE_VALUE)
    {
        // none: the folder may not even exist yet
        goto Cleanup;
    }
    do
    {
        WCHAR szPath[MAX_PATH];

        c++;
        if (!fDelete)
        {
            continue;
        }
        if (FAILED(NkPathCombine(szPath, ARRAYSIZE(szPath), szFolder, find.cFileName)))
        {
            NK_TRACE(NkTraceWarning, L"NkPathCombine(%s, %s) failed", szFolder, find.cFileName);
        }
        else if (!DeleteFileW(szPath))
        {
            NK_TRACE(NkTraceWarning, L"DeleteFileW(%s) failed: 0x%08X", szPath, NkHrLast());
        }
    } while (FindNextFileW(hFind, &find));

Cleanup:
    if (hFind != INVALID_HANDLE_VALUE)
    {
        (VOID)FindClose(hFind);
    }
    return c;
}

// whether a card certificate was issued by pRoot
static BOOL IsFromRoot(_In_ PCCERT_CONTEXT pCert, _In_ const NK_ROOT* pRoot)
{
    return CertCompareCertificateName(X509_ASN_ENCODING, &pCert->pCertInfo->Issuer, &pRoot->pCert->pCertInfo->Subject) &&
        CryptVerifyCertificateSignatureEx(0, X509_ASN_ENCODING, CRYPT_VERIFY_CERT_SIGN_SUBJECT_CERT, (void*)pCert, CRYPT_VERIFY_CERT_SIGN_ISSUER_CERT,
            (void*)pRoot->pCert, 0, NULL);
}

// whether a drive holds a card file, read before its card is loaded: the drive the
// window works with is the one with the card, not merely the first one listed
BOOL NkDriveHoldsCard(_In_ WCHAR letter)
{
    NK_CARD_TARGET target;
    WCHAR szDrive[3] = { letter, L':', L'\0' };
    HRESULT hr = NkCardTarget(szDrive, TRUE, &target);

    if (FAILED(hr))
    {
        NK_TRACE(NkTraceVerbose, L"NkCardTarget(%s) failed: 0x%08X", szDrive, (DWORD)hr);
        return FALSE;
    }
    return NkFileExists(target.szContainerFile);
}

// the card on the USB key of a drive: S_FALSE when there is none
_Must_inspect_result_
HRESULT NkUsbCardInfo(_In_ WCHAR letter, _In_opt_ const NK_ROOT* pRoot, _Out_ NK_CARD_INFO* pInfo, _Out_ BOOL* pfFromRoot)
{
    NK_CARD_TARGET target;
    WCHAR szDrive[3] = { letter, L':', L'\0' };
    EIDV_CARD* pCard = NULL;
    PBYTE pbCert = NULL;
    DWORD cbCert = 0;
    PCCERT_CONTEXT pCert = NULL;
    HRESULT hr = S_OK;

    ZeroMemory(pInfo, sizeof(*pInfo));
    *pfFromRoot = FALSE;
    hr = NkCardTarget(szDrive, TRUE, &target);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    if (!NkFileExists(target.szContainerFile))
    {
        hr = S_FALSE;
        goto Cleanup;
    }
    hr = EidvCardLoad(&target.Id, target.szFolder, &pCard);
    if (FAILED(hr))
    {
        pCard = NULL;
        hr = NK_TRACE_HR(hr, L"EidvCardLoad(%s)", target.szFolder);
        goto Cleanup;
    }
    hr = EidvPivGetCertificate(pCard, EIDV_PIV_SLOT_CARD_AUTH, &pbCert, &cbCert);
    if (FAILED(hr))
    {
        pbCert = NULL;
        hr = NK_TRACE_HR(hr, L"EidvPivGetCertificate(9E, card of %s)", target.szFolder);
        goto Cleanup;
    }
    pCert = CertCreateCertificateContext(X509_ASN_ENCODING, pbCert, cbCert);
    if (pCert == NULL)
    {
        hr = NK_TRACE_HR(NK_E_BAD_FORMAT, L"CertCreateCertificateContext(card of %s) failed: 0x%08X", target.szFolder, NkHrLast());
        goto Cleanup;
    }
    NkDescribeCertificate(pCert, pInfo);
    *pfFromRoot = (pRoot == NULL || IsFromRoot(pCert, pRoot));

Cleanup:
    if (pCert != NULL)
    {
        (VOID)CertFreeCertificateContext(pCert);
    }
    if (pbCert != NULL)
    {
        EidvFree(pbCert, cbCert);
    }
    EidvCardFree(pCard);
    return hr;
}

// end of crisis on a USB key: its card is deleted
_Must_inspect_result_
HRESULT NkUsbCardDelete(_In_ WCHAR letter)
{
    NK_CARD_TARGET target;
    WCHAR szDrive[3] = { letter, L':', L'\0' };
    HRESULT hr = NkCardTarget(szDrive, TRUE, &target);

    if (FAILED(hr))
    {
        goto Cleanup;
    }
    if (!NkFileExists(target.szContainerFile))
    {
        goto Cleanup;
    }
    // the reader holds the volume open while it carries the card; without a
    // reader the deletion goes on, and reports what keeps the file
    hr = EidvReaderEject();
    if (FAILED(hr))
    {
        NK_TRACE(NkTraceWarning, L"EidvReaderEject failed: 0x%08X", hr);
    }
    hr = S_OK;
    if (!DeleteFileW(target.szContainerFile))
    {
        hr = NK_TRACE_HR(NkHrLast(), L"DeleteFileW(%s)", target.szContainerFile);
        goto Cleanup;
    }
    NK_TRACE(NkTraceInfo, L"card %s deleted", target.szContainerFile);

Cleanup:
    return hr;
}

#ifdef NK_TEST_HOOKS
// Test build only: a PIV card that stands for a YubiKey (token.c): not hardened,
// PIN 123456, the default management key, slot 9E empty, on the USB key of a drive.
_Must_inspect_result_
HRESULT NkWriteTestPivCard(_In_z_ PCWSTR szDrive, _In_ BOOL fOverwrite)
{
    static const BYTE managementKey[EIDV_ADMIN_KEY_LEN] = { 1, 2, 3, 4, 5, 6, 7, 8, 1, 2, 3, 4, 5, 6, 7, 8, 1, 2, 3, 4, 5, 6, 7, 8 };
    NK_CARD_TARGET target;
    EIDV_CARD* pCard = NULL;
    HRESULT hr = S_OK;

    hr = NkCardTarget(szDrive, fOverwrite, &target);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    hr = EidvPivCardCreate("123456", managementKey, &pCard);
    if (FAILED(hr))
    {
        pCard = NULL;
        hr = NK_TRACE_HR(hr, L"EidvPivCardCreate");
        goto Cleanup;
    }
    // best effort: without the reader, the volume is not held
    hr = EidvReaderEject();
    if (FAILED(hr))
    {
        NK_TRACE(NkTraceWarning, L"EidvReaderEject failed: 0x%08X", hr);
    }
    hr = EidvCardSave(pCard, &target.Id, target.szFolder);
    if (FAILED(hr))
    {
        hr = NK_TRACE_HR(hr, L"EidvCardSave(%s)", target.szFolder);
        goto Cleanup;
    }
    if (target.szDrive[0] != L'\0')
    {
        // best effort: the card is on the key, the reader takes it at the next plug
        HRESULT hrSwallow = EidvReaderSwallow(target.szDrive);
        if (FAILED(hrSwallow))
        {
            NK_TRACE(NkTraceWarning, L"EidvReaderSwallow(%s) failed: 0x%08X", target.szDrive, hrSwallow);
        }
    }

Cleanup:
    EidvCardFree(pCard);
    return hr;
}
#endif // NK_TEST_HOOKS
