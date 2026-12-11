// Backups of the root private key.
//
// Only the first RSA prime p is stored: q = n / p, n and e come from the root
// certificate, which is public and kept with the deployment package. p is
// encrypted with AES-256-GCM, key = PBKDF2-HMAC-SHA256(passphrase, salt).
// The authenticated data binds the ciphertext to the header and to the SHA-256
// of the root certificate, so a backup cannot be paired with another root.
//
// Key file (.nkroot), little-endian:
//   header (magic "NKRT", version, kdf, iterations, salt, nonce)
//   cbCert, certificate DER, cbCipher, ciphertext, tag
//
// QR payload, "NK:" + Base45 of:
//   "NK", version, kind, iterations, root thumbprint (first 8 bytes), salt,
//   nonce, cbCipher (16 bits), root parameters, ciphertext of p || q, tag
// The printed code is the whole backup: the key comes from p and q, the
// certificate is rebuilt from the root parameters (serial, validity, name) and
// must have the thumbprint of the header. The authenticated data is everything
// before the ciphertext.

#include "nk.h"
#include <strsafe.h>

#define NK_KDF_PBKDF2_SHA256 1
#define NK_FILE_VERSION 1
// 3: root parameters with the certificate profile; 2 (read only): without it, plain root
#define NK_QR_VERSION 3
#define NK_QR_VERSION_PLAIN 2
#define NK_QR_KIND_ROOT_KEY 1
#define NK_QR_PREFIX "NK:"
#define NK_MAX_PRIME_BYTES 512

#pragma pack(push, 1)
typedef struct _NK_FILE_HEADER {
    BYTE Magic[4];
    WORD Version;
    WORD Kdf;
    DWORD Iterations;
    BYTE Salt[NK_SALT_BYTES];
    BYTE Nonce[NK_NONCE_BYTES];
} NK_FILE_HEADER;

typedef struct _NK_QR_HEADER {
    BYTE Magic[2];
    BYTE Version;
    BYTE Kind;
    DWORD Iterations;
    BYTE Thumbprint[NK_QR_THUMB_BYTES];
    BYTE Salt[NK_SALT_BYTES];
    BYTE Nonce[NK_NONCE_BYTES];
    WORD cbCipher;
} NK_QR_HEADER;
#pragma pack(pop)

#define NK_AAD_BYTES (sizeof(NK_FILE_HEADER) + 32)
#define NK_QR_MAX_PAYLOAD (sizeof(NK_QR_HEADER) + NK_ROOT_PARAMS_MAX + 2 * NK_MAX_PRIME_BYTES + NK_TAG_BYTES)

_Must_inspect_result_
HRESULT NkDeriveBackupKey(_In_z_ PCWSTR szPassphrase, _In_reads_bytes_(NK_SALT_BYTES) const BYTE* pbSalt, _In_ DWORD dwIterations,
    _Out_writes_bytes_all_(NK_KEY_BYTES) BYTE* pbKey)
{
    PSTR pszUtf8 = NULL;
    DWORD cbUtf8 = 0;
    HRESULT hr = S_OK;

    SecureZeroMemory(pbKey, NK_KEY_BYTES);
    hr = NkUtf8FromWide(szPassphrase, &pszUtf8, &cbUtf8, TRUE);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"NkUtf8FromWide(passphrase)");
        goto Cleanup;
    }
    hr = NkHrFromNt(BCryptDeriveKeyPBKDF2(BCRYPT_HMAC_SHA256_ALG_HANDLE, (PUCHAR)pszUtf8, cbUtf8, (PUCHAR)pbSalt, NK_SALT_BYTES,
        dwIterations, pbKey, NK_KEY_BYTES, 0));
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"BCryptDeriveKeyPBKDF2(%lu iterations)", dwIterations);
        SecureZeroMemory(pbKey, NK_KEY_BYTES);
        goto Cleanup;
    }

Cleanup:
    if (pszUtf8 != NULL)
    {
        NkSecureFree(pszUtf8, (SIZE_T)cbUtf8 + 1);
    }
    return hr;
}

_Must_inspect_result_
HRESULT NkAesGcm(_In_ BOOL fEncrypt, _In_reads_bytes_(NK_KEY_BYTES) const BYTE* pbKey, _In_reads_bytes_(NK_NONCE_BYTES) const BYTE* pbNonce,
    _In_reads_bytes_(cbAad) const BYTE* pbAad, _In_ DWORD cbAad, _In_reads_bytes_(cb) const BYTE* pbIn, _Out_writes_bytes_(cb) BYTE* pbOut, _In_ DWORD cb,
    _Inout_updates_bytes_(NK_TAG_BYTES) BYTE* pbTag)
{
    BCRYPT_KEY_HANDLE hKey = NULL;
    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO info;
    ULONG cbDone = 0;
    HRESULT hr = S_OK;

    hr = NkHrFromNt(BCryptGenerateSymmetricKey(BCRYPT_AES_GCM_ALG_HANDLE, &hKey, NULL, 0, (PUCHAR)pbKey, NK_KEY_BYTES, 0));
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"BCryptGenerateSymmetricKey(AES-GCM)");
        goto Cleanup;
    }
    BCRYPT_INIT_AUTH_MODE_INFO(info);
    info.pbNonce = (PUCHAR)pbNonce;
    info.cbNonce = NK_NONCE_BYTES;
    info.pbAuthData = (PUCHAR)pbAad;
    info.cbAuthData = cbAad;
    info.pbTag = pbTag;
    info.cbTag = NK_TAG_BYTES;
    if (fEncrypt)
    {
        hr = NkHrFromNt(BCryptEncrypt(hKey, (PUCHAR)pbIn, cb, &info, NULL, 0, pbOut, cb, &cbDone, 0));
        if (FAILED(hr))
        {
            NK_TRACE_HR(hr, L"BCryptEncrypt(AES-GCM, %lu bytes)", cb);
            goto Cleanup;
        }
    }
    else
    {
        // NK_E_BAD_PASSPHRASE when the tag does not match: wrong passphrase, or damaged data
        hr = NkHrFromNt(BCryptDecrypt(hKey, (PUCHAR)pbIn, cb, &info, NULL, 0, pbOut, cb, &cbDone, 0));
        if (FAILED(hr))
        {
            NK_TRACE_HR(hr, L"BCryptDecrypt(AES-GCM, %lu bytes)", cb);
            SecureZeroMemory(pbOut, cb);
            goto Cleanup;
        }
    }

Cleanup:
    if (hKey != NULL)
    {
        (VOID)BCryptDestroyKey(hKey);
    }
    return hr;
}

// header bytes followed by the full SHA-256 of the root certificate
static VOID BuildAad(_In_reads_bytes_(cbHeader) const BYTE* pbHeader, _In_ DWORD cbHeader, _In_ const NK_ROOT* pRoot,
    _Out_writes_bytes_all_(cbHeader + 32) BYTE* pbAad)
{
    CopyMemory(pbAad, pbHeader, cbHeader);
    CopyMemory(pbAad + cbHeader, pRoot->Thumbprint, sizeof(pRoot->Thumbprint));
}

_Must_inspect_result_
static HRESULT NewSaltAndNonce(_Out_writes_bytes_all_(NK_SALT_BYTES) BYTE* pbSalt, _Out_writes_bytes_all_(NK_NONCE_BYTES) BYTE* pbNonce)
{
    HRESULT hr = NkHrFromNt(BCryptGenRandom(NULL, pbSalt, NK_SALT_BYTES, BCRYPT_USE_SYSTEM_PREFERRED_RNG));
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"BCryptGenRandom(salt)");
        goto Cleanup;
    }
    hr = NkHrFromNt(BCryptGenRandom(NULL, pbNonce, NK_NONCE_BYTES, BCRYPT_USE_SYSTEM_PREFERRED_RNG));
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"BCryptGenRandom(nonce)");
        goto Cleanup;
    }

Cleanup:
    return hr;
}

_Must_inspect_result_
HRESULT NkWriteKeyFile(_In_z_ PCWSTR szPath, _In_ const NK_ROOT* pRoot, _In_reads_bytes_(cbP) const BYTE* pbP, _In_ DWORD cbP,
    _In_z_ PCWSTR szPassphrase)
{
    NK_FILE_HEADER header = { { 'N', 'K', 'R', 'T' }, NK_FILE_VERSION, NK_KDF_PBKDF2_SHA256, NK_PBKDF2_ITERATIONS };
    BYTE key[NK_KEY_BYTES];
    BYTE aad[NK_AAD_BYTES];
    BYTE tag[NK_TAG_BYTES] = { 0 };
    DWORD cbCert = pRoot->pCert->cbCertEncoded;
    DWORD cbFile = 0;
    PBYTE pbFile = NULL;
    PBYTE pbCipher = NULL;
    NK_WRITER writer;
    HRESULT hr = S_OK;

    SecureZeroMemory(key, sizeof(key));
    if (cbP == 0 || cbP > NK_MAX_PRIME_BYTES)
    {
        hr = NK_TRACE_HR(E_INVALIDARG, L"NkWriteKeyFile(prime of %lu bytes)", cbP);
        goto Cleanup;
    }
    if (cbCert == 0 || cbCert > NK_MAX_CERT_BYTES)
    {
        hr = NK_TRACE_HR(NK_E_BAD_FORMAT, L"NkWriteKeyFile(root certificate of %lu bytes)", cbCert);
        goto Cleanup;
    }
    // bounded above: no overflow
    cbFile = (DWORD)sizeof(header) + (DWORD)sizeof(DWORD) + cbCert + (DWORD)sizeof(DWORD) + cbP + NK_TAG_BYTES;
    hr = NewSaltAndNonce(header.Salt, header.Nonce);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    hr = NkDeriveBackupKey(szPassphrase, header.Salt, header.Iterations, key);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    pbFile = (PBYTE)NkAlloc(cbFile);
    if (pbFile == NULL)
    {
        hr = NK_TRACE_HR(E_OUTOFMEMORY, L"NkAlloc(key file, %lu bytes)", cbFile);
        goto Cleanup;
    }
    NkWriterInit(&writer, pbFile, cbFile, L"key file");
    NkWriterPut(&writer, &header, sizeof(header));
    NkWriterPut(&writer, &cbCert, sizeof(DWORD));
    NkWriterPut(&writer, pRoot->pCert->pbCertEncoded, cbCert);
    NkWriterPut(&writer, &cbP, sizeof(DWORD));
    // the ciphertext goes straight into the file buffer: no plaintext copy
    hr = NkWriterReserve(&writer, cbP, &pbCipher);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    BuildAad((const BYTE*)&header, sizeof(header), pRoot, aad);
    hr = NkAesGcm(TRUE, key, header.Nonce, aad, sizeof(aad), pbP, pbCipher, cbP, tag);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    NkWriterPut(&writer, tag, NK_TAG_BYTES);
    hr = NkWriterEnd(&writer);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    hr = NkWriteNewFile(szPath, pbFile, cbFile);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"key file %s", szPath);
        goto Cleanup;
    }

Cleanup:
    SecureZeroMemory(key, sizeof(key));
    NkFree(pbFile);
    return hr;
}

// The parts of a key file: header checked, certificate and ciphertext located
// in pbFile; the tag is the last NK_TAG_BYTES of the file.
_Must_inspect_result_
static HRESULT ParseKeyFile(_In_z_ PCWSTR szPath, _In_reads_bytes_(cbFile) const BYTE* pbFile, _In_ DWORD cbFile, _Out_ NK_FILE_HEADER* pHeader,
    _Out_ DWORD* pdwCertOffset, _Out_ DWORD* pcbCert, _Out_ DWORD* pdwCipherOffset, _Out_ DWORD* pcbCipher)
{
    DWORD dwOffset = 0;
    DWORD cbCert = 0;
    DWORD cbP = 0;
    HRESULT hr = S_OK;

    ZeroMemory(pHeader, sizeof(*pHeader));
    *pdwCertOffset = 0;
    *pcbCert = 0;
    *pdwCipherOffset = 0;
    *pcbCipher = 0;
    if (cbFile < sizeof(*pHeader) + 2 * sizeof(DWORD) + NK_TAG_BYTES)
    {
        hr = NK_TRACE_HR(NK_E_BAD_FORMAT, L"key file %s: %lu bytes, too short", szPath, cbFile);
        goto Cleanup;
    }
    CopyMemory(pHeader, pbFile, sizeof(*pHeader));
    dwOffset = sizeof(*pHeader);
    if (memcmp(pHeader->Magic, "NKRT", 4) != 0 || pHeader->Version != NK_FILE_VERSION || pHeader->Kdf != NK_KDF_PBKDF2_SHA256 ||
        pHeader->Iterations == 0 || pHeader->Iterations > NK_MAX_ITERATIONS)
    {
        hr = NK_TRACE_HR(NK_E_BAD_FORMAT, L"key file %s: header (version %u, kdf %u, %lu iterations)", szPath, pHeader->Version,
            pHeader->Kdf, pHeader->Iterations);
        goto Cleanup;
    }
    CopyMemory(&cbCert, pbFile + dwOffset, sizeof(DWORD));
    dwOffset += sizeof(DWORD);
    if (cbCert > cbFile - dwOffset - sizeof(DWORD) - NK_TAG_BYTES)
    {
        hr = NK_TRACE_HR(NK_E_BAD_FORMAT, L"key file %s: certificate of %lu bytes", szPath, cbCert);
        goto Cleanup;
    }
    *pdwCertOffset = dwOffset;
    *pcbCert = cbCert;
    dwOffset += cbCert;
    CopyMemory(&cbP, pbFile + dwOffset, sizeof(DWORD));
    dwOffset += sizeof(DWORD);
    if (cbP == 0 || cbP > NK_MAX_PRIME_BYTES || dwOffset + cbP + NK_TAG_BYTES != cbFile)
    {
        hr = NK_TRACE_HR(NK_E_BAD_FORMAT, L"key file %s: ciphertext of %lu bytes", szPath, cbP);
        goto Cleanup;
    }
    *pdwCipherOffset = dwOffset;
    *pcbCipher = cbP;

Cleanup:
    return hr;
}

_Must_inspect_result_
HRESULT NkReadKeyFile(_In_z_ PCWSTR szPath, _In_z_ PCWSTR szPassphrase, _Out_ NK_ROOT* pRoot)
{
    PBYTE pbFile = NULL;
    DWORD cbFile = 0;
    PBYTE pbP = NULL;
    DWORD cbP = 0;
    BYTE key[NK_KEY_BYTES];
    BYTE aad[NK_AAD_BYTES];
    BYTE tag[NK_TAG_BYTES];
    NK_FILE_HEADER header;
    DWORD dwCertOffset = 0;
    DWORD cbCert = 0;
    DWORD dwCipherOffset = 0;
    HRESULT hr = S_OK;

    ZeroMemory(pRoot, sizeof(*pRoot));
    SecureZeroMemory(key, sizeof(key));
    hr = NkReadFile(szPath, &pbFile, &cbFile);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"key file %s", szPath);
        goto Cleanup;
    }
    hr = ParseKeyFile(szPath, pbFile, cbFile, &header, &dwCertOffset, &cbCert, &dwCipherOffset, &cbP);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    hr = NkLoadRootCertificate(pbFile + dwCertOffset, cbCert, pRoot);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"certificate of the key file %s", szPath);
        goto Cleanup;
    }
    CopyMemory(tag, pbFile + dwCipherOffset + cbP, NK_TAG_BYTES);
    pbP = (PBYTE)NkSecureAlloc(cbP);
    if (pbP == NULL)
    {
        hr = E_OUTOFMEMORY;
        goto Cleanup;
    }
    hr = NkDeriveBackupKey(szPassphrase, header.Salt, header.Iterations, key);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    BuildAad((const BYTE*)&header, sizeof(header), pRoot, aad);
    hr = NkAesGcm(FALSE, key, header.Nonce, aad, sizeof(aad), pbFile + dwCipherOffset, pbP, cbP, tag);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    hr = NkImportFromPrime(pRoot, pbP, cbP);
    if (FAILED(hr))
    {
        goto Cleanup;
    }

Cleanup:
    SecureZeroMemory(key, sizeof(key));
    NkSecureFree(pbP, cbP);
    NkFree(pbFile);
    if (FAILED(hr))
    {
        NkFreeRoot(pRoot);
    }
    return hr;
}

// root parameters, as written in the printed backups:
//   serial (16), not before (FILETIME), not after (FILETIME), name length, name (UTF-8),
//   profile (1), and for a marked root the template version: major (2), minor (2)
// the formats before the profile have no such byte: plain root
_Must_inspect_result_ _Success_(return != 0) _Ret_range_(0, NK_ROOT_PARAMS_MAX)
DWORD NkEncodeRootParams(_In_ const NK_ROOT_PARAMS* pParams, _Out_writes_bytes_to_(NK_ROOT_PARAMS_MAX, return) BYTE* pb)
{
    DWORD cb = 0;
    int cbName = WideCharToMultiByte(CP_UTF8, 0, pParams->szName, -1, (LPSTR)pb + 33, NK_ROOT_PARAMS_MAX - 33, NULL, NULL);
    if (cbName <= 0)
    {
        NK_TRACE_HR(NkHrLast(), L"WideCharToMultiByte(root name %s)", pParams->szName);
        goto Cleanup;
    }
    if (cbName == 1 || cbName - 1 > 255)
    {
        NK_TRACE_HR(E_INVALIDARG, L"root name %s: %d bytes in UTF-8", pParams->szName, cbName - 1);
        goto Cleanup;
    }
    CopyMemory(pb, pParams->Serial, sizeof(pParams->Serial));
    CopyMemory(pb + 16, &pParams->NotBefore, sizeof(FILETIME));
    CopyMemory(pb + 24, &pParams->NotAfter, sizeof(FILETIME));
    pb[32] = (BYTE)(cbName - 1);
    cb = 33 + (DWORD)(cbName - 1);
    pb[cb++] = pParams->Profile;
    if (pParams->Profile >= NK_ROOT_PROFILE_MARKED)
    {
        CopyMemory(pb + cb, &pParams->TemplateMajor, sizeof(WORD));
        CopyMemory(pb + cb + 2, &pParams->TemplateMinor, sizeof(WORD));
        cb += 4;
    }

Cleanup:
    return cb;
}

// Malformed parameters are reported by the caller, which knows the backup.
_Must_inspect_result_ _Success_(return != FALSE)
BOOL NkDecodeRootParams(_In_reads_bytes_(cb) const BYTE* pb, _In_ DWORD cb, _In_ BOOL fProfile, _Out_ NK_ROOT_PARAMS* pParams,
    _Out_ DWORD* pcbUsed)
{
    DWORD cbUsed = 0;
    int cch = 0;
    BOOL fResult = FALSE;

    ZeroMemory(pParams, sizeof(*pParams));
    *pcbUsed = 0;
    if (cb < 34 || pb[32] == 0 || 33 + (DWORD)pb[32] > cb)
    {
        goto Cleanup;
    }
    cch = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, (LPCSTR)pb + 33, pb[32], pParams->szName, NK_MAX_NAME);
    if (cch <= 0)
    {
        goto Cleanup;
    }
    pParams->szName[cch] = L'\0';
    CopyMemory(pParams->Serial, pb, sizeof(pParams->Serial));
    CopyMemory(&pParams->NotBefore, pb + 16, sizeof(FILETIME));
    CopyMemory(&pParams->NotAfter, pb + 24, sizeof(FILETIME));
    cbUsed = 33 + (DWORD)pb[32];
    if (fProfile)
    {
        if (cbUsed + 1 > cb || pb[cbUsed] > NK_ROOT_PROFILE_MARKED)
        {
            goto Cleanup;
        }
        pParams->Profile = pb[cbUsed++];
        if (pParams->Profile >= NK_ROOT_PROFILE_MARKED)
        {
            if (cbUsed + 4 > cb)
            {
                goto Cleanup;
            }
            CopyMemory(&pParams->TemplateMajor, pb + cbUsed, sizeof(WORD));
            CopyMemory(&pParams->TemplateMinor, pb + cbUsed + 2, sizeof(WORD));
            cbUsed += 4;
        }
    }
    *pcbUsed = cbUsed;
    fResult = TRUE;

Cleanup:
    return fResult;
}

// a root rebuilt from a printed backup: its certificate must be the one of the
// backup (thumbprint of the header), and the expected root when one is given
_Must_inspect_result_
HRESULT NkCheckRebuiltRoot(_In_ const NK_ROOT* pRoot, _In_reads_bytes_(NK_QR_THUMB_BYTES) const BYTE* pbThumbprint,
    _In_opt_ const NK_ROOT* pExpected)
{
    HRESULT hr = S_OK;
    if (memcmp(pRoot->Thumbprint, pbThumbprint, NK_QR_THUMB_BYTES) != 0)
    {
        hr = NK_TRACE_HR(NK_E_KEY_MISMATCH, L"root rebuilt from the backup: its certificate is not the one of the backup");
    }
    else if (pExpected != NULL && memcmp(pRoot->Thumbprint, pExpected->Thumbprint, sizeof(pRoot->Thumbprint)) != 0)
    {
        hr = NK_TRACE_HR(NK_E_WRONG_ROOT, L"root rebuilt from the backup: not the root given");
    }
    return hr;
}

// "NK:" + Base45, spaces and line breaks around it ignored. Text that is not a
// backup is a normal outcome (NkBackupKind probes with it): only the callers
// that expect a backup trace it.
_Must_inspect_result_
HRESULT NkDecodeBackupText(_In_z_ PCSTR szText, _Out_writes_bytes_to_(cbMax, *pcbPayload) BYTE* pbPayload, _In_ DWORD cbMax,
    _Out_ DWORD* pcbPayload)
{
    size_t cchText = strlen(szText);
    PSTR pszClean = NULL;
    PCSTR pszStart = NULL;
    DWORD cch = 0;
    HRESULT hr = S_OK;

    *pcbPayload = 0;
    if (cchText > MAXDWORD - 1)
    {
        hr = NK_E_BAD_FORMAT;
        goto Cleanup;
    }
    pszClean = (PSTR)NkAlloc(cchText + 1);
    if (pszClean == NULL)
    {
        hr = NK_TRACE_HR(E_OUTOFMEMORY, L"NkAlloc(%Iu bytes)", cchText + 1);
        goto Cleanup;
    }
    for (size_t i = 0; i < cchText; i++)
    {
        if (szText[i] != '\r' && szText[i] != '\n' && szText[i] != '\t')
        {
            pszClean[cch++] = szText[i];
        }
    }
    while (cch > 0 && pszClean[cch - 1] == ' ')
    {
        cch--;
    }
    pszStart = pszClean;
    while (cch > 0 && *pszStart == ' ')
    {
        pszStart++;
        cch--;
    }
    if (cch < sizeof(NK_QR_PREFIX) - 1 || memcmp(pszStart, NK_QR_PREFIX, sizeof(NK_QR_PREFIX) - 1) != 0 ||
        !NkBase45Decode(pszStart + sizeof(NK_QR_PREFIX) - 1, cch - (DWORD)(sizeof(NK_QR_PREFIX) - 1), pbPayload, cbMax, pcbPayload))
    {
        hr = NK_E_BAD_FORMAT;
        goto Cleanup;
    }

Cleanup:
    if (pszClean != NULL)
    {
        // a root QR code without passphrase is the key itself
        SecureZeroMemory(pszClean, cchText + 1);
        NkFree(pszClean);
    }
    return hr;
}

_Must_inspect_result_
HRESULT NkEncodeBackupText(_In_reads_bytes_(cb) const BYTE* pb, _In_ DWORD cb, _Outptr_result_z_ PSTR* ppszText)
{
    const DWORD cchPrefix = (DWORD)sizeof(NK_QR_PREFIX) - 1;
    DWORD cchEncoded = 0;
    DWORD cch = 0;
    PSTR psz = NULL;
    HRESULT hr = S_OK;

    *ppszText = NULL;
    if (cb > NK_BASE45_MAX_BYTES)
    {
        hr = NK_TRACE_HR(E_INVALIDARG, L"NkEncodeBackupText(%lu bytes)", cb);
        goto Cleanup;
    }
    // the Base45 text and its NUL
    cchEncoded = NkBase45EncodedLength(cb) + 1;
    cch = cchPrefix + cchEncoded;
    psz = (PSTR)NkAlloc(cch);
    if (psz == NULL)
    {
        hr = NK_TRACE_HR(E_OUTOFMEMORY, L"NkAlloc(%lu bytes)", cch);
        goto Cleanup;
    }
    hr = StringCchCopyA(psz, cch, NK_QR_PREFIX);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"StringCchCopyA(backup prefix)");
        goto Cleanup;
    }
    hr = NkBase45Encode(pb, cb, psz + cchPrefix, cchEncoded);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    *ppszText = psz;
    psz = NULL;

Cleanup:
    NkFree(psz);
    return hr;
}

_Must_inspect_result_
HRESULT NkBuildQrText(_In_ const NK_ROOT* pRoot, _In_reads_bytes_(2 * cbPrime) const BYTE* pbPQ, _In_ DWORD cbPrime, _In_z_ PCWSTR szPassphrase,
    _Outptr_result_z_ PSTR* ppszText)
{
    NK_QR_HEADER header = { { 'N', 'K' }, NK_QR_VERSION, NK_QR_KIND_ROOT_KEY, NK_PBKDF2_ITERATIONS };
    NK_ROOT_PARAMS params;
    BYTE key[NK_KEY_BYTES];
    BYTE payload[NK_QR_MAX_PAYLOAD] = { 0 };
    DWORD cbCipher = 2 * cbPrime;
    DWORD cbParams = 0;
    DWORD cbAad = 0;
    HRESULT hr = S_OK;

    *ppszText = NULL;
    SecureZeroMemory(key, sizeof(key));
    if (cbPrime == 0 || cbPrime > NK_MAX_PRIME_BYTES)
    {
        hr = NK_TRACE_HR(E_INVALIDARG, L"NkBuildQrText(primes of %lu bytes)", cbPrime);
        goto Cleanup;
    }
    hr = NkGetRootParams(pRoot, &params);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    cbParams = NkEncodeRootParams(&params, payload + sizeof(header));
    if (cbParams == 0)
    {
        hr = E_INVALIDARG;
        goto Cleanup;
    }
    CopyMemory(header.Thumbprint, pRoot->Thumbprint, NK_QR_THUMB_BYTES);
    header.cbCipher = (WORD)cbCipher;
    hr = NewSaltAndNonce(header.Salt, header.Nonce);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    hr = NkDeriveBackupKey(szPassphrase, header.Salt, header.Iterations, key);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    CopyMemory(payload, &header, sizeof(header));
    cbAad = (DWORD)sizeof(header) + cbParams;
    hr = NkAesGcm(TRUE, key, header.Nonce, payload, cbAad, pbPQ, payload + cbAad, cbCipher, payload + cbAad + cbCipher);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    hr = NkEncodeBackupText(payload, cbAad + cbCipher + NK_TAG_BYTES, ppszText);
    if (FAILED(hr))
    {
        goto Cleanup;
    }

Cleanup:
    SecureZeroMemory(key, sizeof(key));
    SecureZeroMemory(payload, sizeof(payload));
    return hr;
}

// header and root parameters of a root QR code, checked against its length
_Must_inspect_result_
static HRESULT ParseQrPayload(_In_reads_bytes_(cbPayload) const BYTE* pbPayload, _In_ DWORD cbPayload, _Out_ NK_QR_HEADER* pHeader,
    _Out_ NK_ROOT_PARAMS* pParams, _Out_ DWORD* pcbAad)
{
    DWORD cbParams = 0;
    DWORD cbCipher = 0;
    HRESULT hr = S_OK;

    ZeroMemory(pHeader, sizeof(*pHeader));
    ZeroMemory(pParams, sizeof(*pParams));
    *pcbAad = 0;
    if (cbPayload < sizeof(*pHeader) + NK_TAG_BYTES)
    {
        hr = NK_TRACE_HR(NK_E_BAD_FORMAT, L"root QR code: %lu bytes, too short", cbPayload);
        goto Cleanup;
    }
    CopyMemory(pHeader, pbPayload, sizeof(*pHeader));
    cbCipher = pHeader->cbCipher;
    if (memcmp(pHeader->Magic, "NK", 2) != 0 || (pHeader->Version != NK_QR_VERSION && pHeader->Version != NK_QR_VERSION_PLAIN) ||
        pHeader->Kind != NK_QR_KIND_ROOT_KEY || pHeader->Iterations == 0 || pHeader->Iterations > NK_MAX_ITERATIONS || cbCipher == 0 ||
        cbCipher % 2 != 0 || cbCipher > 2 * NK_MAX_PRIME_BYTES)
    {
        hr = NK_TRACE_HR(NK_E_BAD_FORMAT, L"root QR code: header (version %u, kind %u, %lu iterations, %lu bytes of key)", pHeader->Version,
            pHeader->Kind, pHeader->Iterations, cbCipher);
        goto Cleanup;
    }
    if (!NkDecodeRootParams(pbPayload + sizeof(*pHeader), cbPayload - (DWORD)sizeof(*pHeader), pHeader->Version != NK_QR_VERSION_PLAIN,
        pParams, &cbParams) || sizeof(*pHeader) + cbParams + cbCipher + NK_TAG_BYTES != cbPayload)
    {
        hr = NK_TRACE_HR(NK_E_BAD_FORMAT, L"root QR code: root parameters");
        goto Cleanup;
    }
    *pcbAad = (DWORD)sizeof(*pHeader) + cbParams;

Cleanup:
    return hr;
}

_Must_inspect_result_
HRESULT NkReadQrText(_In_z_ PCSTR szText, _In_z_ PCWSTR szPassphrase, _In_opt_ const NK_ROOT* pExpected, _Out_ NK_ROOT* pRoot)
{
    BYTE payload[NK_QR_MAX_PAYLOAD];
    DWORD cbPayload = 0;
    BYTE key[NK_KEY_BYTES];
    NK_QR_HEADER header;
    NK_ROOT_PARAMS params;
    DWORD cbAad = 0;
    PBYTE pbPQ = NULL;
    DWORD cbCipher = 0;
    HRESULT hr = S_OK;

    ZeroMemory(pRoot, sizeof(*pRoot));
    SecureZeroMemory(key, sizeof(key));
    hr = NkDecodeBackupText(szText, payload, sizeof(payload), &cbPayload);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"root QR code: not a NeversKey backup");
        goto Cleanup;
    }
    hr = ParseQrPayload(payload, cbPayload, &header, &params, &cbAad);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    // cheap check before the key derivation: is it the backup of this root?
    if (pExpected != NULL && memcmp(header.Thumbprint, pExpected->Thumbprint, NK_QR_THUMB_BYTES) != 0)
    {
        hr = NK_TRACE_HR(NK_E_WRONG_ROOT, L"root QR code: backup of another root");
        goto Cleanup;
    }
    cbCipher = header.cbCipher;
    pbPQ = (PBYTE)NkSecureAlloc(cbCipher);
    if (pbPQ == NULL)
    {
        hr = E_OUTOFMEMORY;
        goto Cleanup;
    }
    hr = NkDeriveBackupKey(szPassphrase, header.Salt, header.Iterations, key);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    hr = NkAesGcm(FALSE, key, header.Nonce, payload, cbAad, payload + cbAad, pbPQ, cbCipher, payload + cbAad + cbCipher);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    hr = NkRootFromPrimes(&params, pbPQ, cbCipher / 2, pRoot);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    hr = NkCheckRebuiltRoot(pRoot, header.Thumbprint, pExpected);
    if (FAILED(hr))
    {
        goto Cleanup;
    }

Cleanup:
    SecureZeroMemory(key, sizeof(key));
    SecureZeroMemory(payload, sizeof(payload));
    NkSecureFree(pbPQ, cbCipher);
    if (FAILED(hr))
    {
        NkFreeRoot(pRoot);
    }
    return hr;
}
