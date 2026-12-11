// Shamir shares of the root private key (k of n custodians).
//
// The secret is p || q, the two RSA primes. Each of its bytes is the constant
// term of a random polynomial of degree k - 1 over GF(256) (AES polynomial);
// share x holds the values of the polynomials at x = 1..n. Arithmetic is done
// without tables, so that the timing does not depend on the secret.
//
// Share, "NK:" + Base45 of:
//   "NK", version, kind 2, iterations (0: no custodian passphrase), root
//   thumbprint (first 8 bytes), set identifier, index, threshold, count, salt,
//   nonce, cbCipher (16 bits), root parameters, ciphertext, tag
// As the QR backup, k shares are the whole backup: the certificate is rebuilt
// from the key and the root parameters. The share data is encrypted with
// AES-256-GCM, key = PBKDF2-HMAC-SHA256 of the custodian passphrase, or a zero
// key when the share has no passphrase (the tag then only detects a damaged or
// forged share). The authenticated data is everything before the ciphertext.

#include "nk.h"
#include <strsafe.h>

// 3: root parameters with the certificate profile; 2 (read only): without it, plain root
#define NK_SHARE_VERSION 3
#define NK_SHARE_VERSION_PLAIN 2
#define NK_QR_KIND_ROOT_KEY 1
#define NK_QR_KIND_SHARE 2

#pragma pack(push, 1)
typedef struct _NK_SHARE_HEADER {
    BYTE Magic[2];
    BYTE Version;
    BYTE Kind;
    DWORD Iterations;
    BYTE Thumbprint[NK_QR_THUMB_BYTES];
    BYTE SetId[NK_SHARE_SET_ID_BYTES];
    BYTE Index;
    BYTE Threshold;
    BYTE Count;
    BYTE Salt[NK_SALT_BYTES];
    BYTE Nonce[NK_NONCE_BYTES];
    WORD cbCipher;
} NK_SHARE_HEADER;
#pragma pack(pop)

#define NK_SHARE_MAX_PAYLOAD (sizeof(NK_SHARE_HEADER) + NK_ROOT_PARAMS_MAX + NK_SHARE_MAX_BYTES + NK_TAG_BYTES)

// --- GF(256) ------------------------------------------------------------------

static BYTE GfMul(_In_ BYTE a, _In_ BYTE b)
{
    BYTE bResult = 0;
    for (int i = 0; i < 8; i++)
    {
        bResult ^= (BYTE)(-(int)(b & 1) & a);
        BYTE bCarry = (BYTE)(-(int)(a >> 7) & 0x1B);
        a = (BYTE)((a << 1) ^ bCarry);
        b >>= 1;
    }
    return bResult;
}

// a^254 = a^-1 (a != 0)
static BYTE GfInv(_In_ BYTE a)
{
    BYTE bResult = 1;
    BYTE bBase = a;
    for (int e = 254; e > 0; e >>= 1)
    {
        if (e & 1)
        {
            bResult = GfMul(bResult, bBase);
        }
        bBase = GfMul(bBase, bBase);
    }
    return bResult;
}

// --- format -------------------------------------------------------------------

// zero key for a share without passphrase
_Must_inspect_result_
static HRESULT ShareKey(_In_z_ PCWSTR szPassphrase, _In_ const NK_SHARE_HEADER* pHeader, _Out_writes_bytes_all_(NK_KEY_BYTES) BYTE* pbKey)
{
    HRESULT hr = S_OK;

    SecureZeroMemory(pbKey, NK_KEY_BYTES);
    if (pHeader->Iterations != 0)
    {
        hr = NkDeriveBackupKey(szPassphrase, pHeader->Salt, pHeader->Iterations, pbKey);
    }
    return hr;
}

NK_BACKUP_KIND NkBackupKind(_In_z_ PCSTR szText)
{
    BYTE payload[NK_SHARE_MAX_PAYLOAD];
    DWORD cbPayload = 0;
    NK_BACKUP_KIND kind = NkBackupUnknown;

    if (SUCCEEDED(NkDecodeBackupText(szText, payload, sizeof(payload), &cbPayload)) && cbPayload >= 4 && memcmp(payload, "NK", 2) == 0)
    {
        if (payload[3] == NK_QR_KIND_ROOT_KEY)
        {
            kind = NkBackupRootQr;
        }
        else if (payload[3] == NK_QR_KIND_SHARE)
        {
            kind = NkBackupShare;
        }
    }
    SecureZeroMemory(payload, sizeof(payload));
    return kind;
}

static BOOL ShareHeaderValid(_In_ const NK_SHARE_HEADER* pHeader)
{
    return memcmp(pHeader->Magic, "NK", 2) == 0 && pHeader->Kind == NK_QR_KIND_SHARE &&
        (pHeader->Version == NK_SHARE_VERSION || pHeader->Version == NK_SHARE_VERSION_PLAIN) && pHeader->Iterations <= NK_MAX_ITERATIONS &&
        pHeader->cbCipher != 0 && pHeader->cbCipher % 2 == 0 && pHeader->cbCipher <= NK_SHARE_MAX_BYTES && pHeader->Threshold >= 2 &&
        pHeader->Count >= pHeader->Threshold && pHeader->Count <= NK_SHARE_MAX_COUNT && pHeader->Index >= 1 &&
        pHeader->Index <= pHeader->Count;
}

// header, root parameters and length checked; *pcbAad = bytes before the ciphertext
_Must_inspect_result_
static HRESULT ParseShare(_In_z_ PCSTR szText, _In_opt_ const NK_ROOT* pExpected, _Out_writes_bytes_(NK_SHARE_MAX_PAYLOAD) BYTE* pbPayload,
    _Out_ NK_SHARE_HEADER* pHeader, _Out_ NK_ROOT_PARAMS* pParams, _Out_ DWORD* pcbAad)
{
    DWORD cbPayload = 0;
    DWORD cbParams = 0;
    HRESULT hr = S_OK;

    ZeroMemory(pHeader, sizeof(*pHeader));
    ZeroMemory(pParams, sizeof(*pParams));
    *pcbAad = 0;
    hr = NkDecodeBackupText(szText, pbPayload, NK_SHARE_MAX_PAYLOAD, &cbPayload);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"share: not a NeversKey backup");
        goto Cleanup;
    }
    if (cbPayload < sizeof(*pHeader) + NK_TAG_BYTES)
    {
        hr = NK_TRACE_HR(NK_E_BAD_FORMAT, L"share: %lu bytes, too short", cbPayload);
        goto Cleanup;
    }
    CopyMemory(pHeader, pbPayload, sizeof(*pHeader));
    if (!ShareHeaderValid(pHeader))
    {
        hr = NK_TRACE_HR(NK_E_BAD_FORMAT, L"share: header (version %u, kind %u, share %u, %u of %u)", pHeader->Version, pHeader->Kind,
            pHeader->Index, pHeader->Threshold, pHeader->Count);
        goto Cleanup;
    }
    if (!NkDecodeRootParams(pbPayload + sizeof(*pHeader), cbPayload - (DWORD)sizeof(*pHeader), pHeader->Version != NK_SHARE_VERSION_PLAIN,
        pParams, &cbParams) || sizeof(*pHeader) + cbParams + pHeader->cbCipher + NK_TAG_BYTES != cbPayload)
    {
        hr = NK_TRACE_HR(NK_E_BAD_FORMAT, L"share %u: root parameters", pHeader->Index);
        goto Cleanup;
    }
    if (pExpected != NULL && memcmp(pHeader->Thumbprint, pExpected->Thumbprint, NK_QR_THUMB_BYTES) != 0)
    {
        hr = NK_TRACE_HR(NK_E_WRONG_ROOT, L"share %u: share of another root", pHeader->Index);
        goto Cleanup;
    }
    *pcbAad = (DWORD)sizeof(*pHeader) + cbParams;

Cleanup:
    return hr;
}

_Must_inspect_result_
HRESULT NkShareInspect(_In_z_ PCSTR szText, _In_opt_ const NK_ROOT* pExpected, _Out_ NK_SHARE_INFO* pInfo)
{
    BYTE payload[NK_SHARE_MAX_PAYLOAD];
    NK_SHARE_HEADER header;
    NK_ROOT_PARAMS params;
    DWORD cbAad = 0;
    HRESULT hr = S_OK;

    ZeroMemory(pInfo, sizeof(*pInfo));
    hr = ParseShare(szText, pExpected, payload, &header, &params, &cbAad);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    pInfo->Index = header.Index;
    pInfo->Threshold = header.Threshold;
    pInfo->Count = header.Count;
    pInfo->fPassphrase = header.Iterations != 0;
    CopyMemory(pInfo->SetId, header.SetId, sizeof(pInfo->SetId));

Cleanup:
    SecureZeroMemory(payload, sizeof(payload));
    return hr;
}

_Must_inspect_result_
static HRESULT BuildShare(_In_ const NK_ROOT* pRoot, _In_ const NK_ROOT_PARAMS* pParams, _In_reads_bytes_(NK_SHARE_SET_ID_BYTES) const BYTE* pbSetId,
    _In_ BYTE index, _In_ BYTE threshold, _In_ BYTE count, _In_reads_bytes_(cb) const BYTE* pbData, _In_range_(1, NK_SHARE_MAX_BYTES) DWORD cb,
    _In_opt_z_ PCWSTR szPassphrase, _Outptr_result_z_ PSTR* ppszText)
{
    NK_SHARE_HEADER header = { { 'N', 'K' }, NK_SHARE_VERSION, NK_QR_KIND_SHARE };
    BYTE key[NK_KEY_BYTES];
    BYTE payload[NK_SHARE_MAX_PAYLOAD] = { 0 };
    DWORD cbParams = 0;
    DWORD cbAad = 0;
    HRESULT hr = S_OK;

    *ppszText = NULL;
    SecureZeroMemory(key, sizeof(key));
    header.Iterations = (szPassphrase != NULL && szPassphrase[0] != L'\0') ? NK_PBKDF2_ITERATIONS : 0;
    CopyMemory(header.Thumbprint, pRoot->Thumbprint, NK_QR_THUMB_BYTES);
    CopyMemory(header.SetId, pbSetId, NK_SHARE_SET_ID_BYTES);
    header.Index = index;
    header.Threshold = threshold;
    header.Count = count;
    header.cbCipher = (WORD)cb;
    cbParams = NkEncodeRootParams(pParams, payload + sizeof(header));
    if (cbParams == 0)
    {
        hr = E_INVALIDARG;
        goto Cleanup;
    }
    hr = NkHrFromNt(BCryptGenRandom(NULL, header.Salt, NK_SALT_BYTES, BCRYPT_USE_SYSTEM_PREFERRED_RNG));
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"BCryptGenRandom(salt of share %u)", index);
        goto Cleanup;
    }
    hr = NkHrFromNt(BCryptGenRandom(NULL, header.Nonce, NK_NONCE_BYTES, BCRYPT_USE_SYSTEM_PREFERRED_RNG));
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"BCryptGenRandom(nonce of share %u)", index);
        goto Cleanup;
    }
    hr = ShareKey(szPassphrase != NULL ? szPassphrase : L"", &header, key);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    CopyMemory(payload, &header, sizeof(header));
    cbAad = (DWORD)sizeof(header) + cbParams;
    hr = NkAesGcm(TRUE, key, header.Nonce, payload, cbAad, pbData, payload + cbAad, cb, payload + cbAad + cb);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    hr = NkEncodeBackupText(payload, cbAad + cb + NK_TAG_BYTES, ppszText);
    if (FAILED(hr))
    {
        goto Cleanup;
    }

Cleanup:
    SecureZeroMemory(key, sizeof(key));
    SecureZeroMemory(payload, sizeof(payload));
    return hr;
}

// --- split ----------------------------------------------------------------------

// share x of the secret: Horner, ((a(k-1) x + a(k-2)) x + ...) x + secret[i] for every byte
static VOID EvaluateShare(_In_reads_bytes_(cbSecret) const BYTE* pbSecret, _In_ DWORD cbSecret,
    _In_reads_bytes_((threshold - 1) * cbSecret) const BYTE* pbCoef, _In_range_(2, NK_SHARE_MAX_COUNT) BYTE threshold, _In_ BYTE x,
    _Out_writes_bytes_all_(cbSecret) BYTE* pbShare)
{
    for (DWORD i = 0; i < cbSecret; i++)
    {
        BYTE y = 0;
        for (int j = threshold - 2; j >= 0; j--)
        {
            y = GfMul(y, x) ^ pbCoef[(DWORD)j * cbSecret + i];
        }
        pbShare[i] = GfMul(y, x) ^ pbSecret[i];
    }
}

_Must_inspect_result_
HRESULT NkShareSplit(_In_ const NK_ROOT* pRoot, _In_reads_bytes_(2 * cbPrime) const BYTE* pbPQ, _In_ DWORD cbPrime, _In_ BYTE threshold,
    _In_ BYTE count, _In_reads_(count) const PCWSTR* rgszPassphrase, _Out_writes_(count) PSTR* rgpszText)
{
    BYTE setId[NK_SHARE_SET_ID_BYTES];
    NK_ROOT_PARAMS params;
    PBYTE pbCoef = NULL;
    PBYTE pbShare = NULL;
    DWORD cbSecret = 2 * cbPrime;
    DWORD cbCoef = 0;
    BOOL fOutput = FALSE;
    HRESULT hr = S_OK;

    // checked first: the output array holds count entries at most, never more than NK_SHARE_MAX_COUNT
    if (threshold < 2 || count < threshold || count > NK_SHARE_MAX_COUNT || cbPrime == 0 || cbPrime > NK_SHARE_MAX_BYTES / 2)
    {
        hr = NK_TRACE_HR(E_INVALIDARG, L"NkShareSplit(%u of %u, primes of %lu bytes)", (UINT)threshold, (UINT)count, cbPrime);
        goto Cleanup;
    }
    ZeroMemory(rgpszText, count * sizeof(PSTR));
    fOutput = TRUE;
    cbCoef = (DWORD)(threshold - 1) * cbSecret;
    hr = NkGetRootParams(pRoot, &params);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    pbCoef = (PBYTE)NkSecureAlloc(cbCoef);
    pbShare = (PBYTE)NkSecureAlloc(cbSecret);
    if (pbCoef == NULL || pbShare == NULL)
    {
        hr = E_OUTOFMEMORY;
        goto Cleanup;
    }
    hr = NkHrFromNt(BCryptGenRandom(NULL, setId, sizeof(setId), BCRYPT_USE_SYSTEM_PREFERRED_RNG));
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"BCryptGenRandom(set identifier)");
        goto Cleanup;
    }
    // coefficients a1..a(k-1) of every byte: row j holds a(j+1)
    hr = NkHrFromNt(BCryptGenRandom(NULL, pbCoef, cbCoef, BCRYPT_USE_SYSTEM_PREFERRED_RNG));
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"BCryptGenRandom(%lu bytes of coefficients)", cbCoef);
        goto Cleanup;
    }
    for (BYTE x = 1; x <= count; x++)
    {
        EvaluateShare(pbPQ, cbSecret, pbCoef, threshold, x, pbShare);
        hr = BuildShare(pRoot, &params, setId, x, threshold, count, pbShare, cbSecret, rgszPassphrase[x - 1], &rgpszText[x - 1]);
        if (FAILED(hr))
        {
            goto Cleanup;
        }
    }

Cleanup:
    NkSecureFree(pbCoef, cbCoef);
    NkSecureFree(pbShare, cbSecret);
    if (FAILED(hr) && fOutput)
    {
        for (BYTE x = 0; x < count; x++)
        {
            NkFree(rgpszText[x]);
            rgpszText[x] = NULL;
        }
    }
    return hr;
}

// --- collect and combine --------------------------------------------------------

_Must_inspect_result_
HRESULT NkShareSetInit(_Out_ NK_SHARE_SET* pSet)
{
    HRESULT hr = S_OK;

    ZeroMemory(pSet, sizeof(*pSet));
    pSet->pbData = (PBYTE)NkSecureAlloc(NK_SHARE_MAX_COUNT * NK_SHARE_MAX_BYTES);
    if (pSet->pbData == NULL)
    {
        hr = E_OUTOFMEMORY;
    }
    return hr;
}

VOID NkShareSetFree(_Inout_ NK_SHARE_SET* pSet)
{
    NkSecureFree(pSet->pbData, NK_SHARE_MAX_COUNT * NK_SHARE_MAX_BYTES);
    ZeroMemory(pSet, sizeof(*pSet));
}

BOOL NkShareSetHas(_In_ const NK_SHARE_SET* pSet, _In_ BYTE index)
{
    BOOL fHas = FALSE;
    for (DWORD i = 0; i < pSet->cShares && i < NK_SHARE_MAX_COUNT && !fHas; i++)
    {
        fHas = pSet->Index[i] == index;
    }
    return fHas;
}

static BOOL SameShareSet(_In_ const NK_SHARE_SET* pSet, _In_ const NK_SHARE_HEADER* pHeader)
{
    return memcmp(pSet->SetId, pHeader->SetId, sizeof(pSet->SetId)) == 0 && pSet->Threshold == pHeader->Threshold &&
        pSet->Count == pHeader->Count && pSet->cbData == pHeader->cbCipher &&
        memcmp(pSet->Thumbprint, pHeader->Thumbprint, sizeof(pSet->Thumbprint)) == 0;
}

_Must_inspect_result_
HRESULT NkShareAdd(_Inout_ NK_SHARE_SET* pSet, _In_opt_ const NK_ROOT* pExpected, _In_z_ PCSTR szText, _In_opt_z_ PCWSTR szPassphrase)
{
    BYTE payload[NK_SHARE_MAX_PAYLOAD];
    BYTE key[NK_KEY_BYTES];
    NK_SHARE_HEADER header;
    NK_ROOT_PARAMS params;
    DWORD cbAad = 0;
    PBYTE pbOut = NULL;
    HRESULT hr = S_OK;

    SecureZeroMemory(key, sizeof(key));
    hr = ParseShare(szText, pExpected, payload, &header, &params, &cbAad);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    if (pSet->cShares > 0 && !SameShareSet(pSet, &header))
    {
        hr = NK_TRACE_HR(NK_E_OTHER_SHARE_SET, L"share %u: of another split", header.Index);
        goto Cleanup;
    }
    if (NkShareSetHas(pSet, header.Index))
    {
        hr = NK_TRACE_HR(NK_E_SAME_SHARE, L"share %u: already given", header.Index);
        goto Cleanup;
    }
    if (pSet->cShares >= NK_SHARE_MAX_COUNT || (pSet->cShares >= pSet->Threshold && pSet->cShares > 0))
    {
        // enough already: nothing more to keep
        hr = S_FALSE;
        goto Cleanup;
    }
    hr = ShareKey(szPassphrase != NULL ? szPassphrase : L"", &header, key);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    pbOut = pSet->pbData + (SIZE_T)pSet->cShares * NK_SHARE_MAX_BYTES;
    hr = NkAesGcm(FALSE, key, header.Nonce, payload, cbAad, payload + cbAad, pbOut, header.cbCipher, payload + cbAad + header.cbCipher);
    if (FAILED(hr))
    {
        SecureZeroMemory(pbOut, NK_SHARE_MAX_BYTES);
        goto Cleanup;
    }
    if (pSet->cShares == 0)
    {
        CopyMemory(pSet->SetId, header.SetId, sizeof(pSet->SetId));
        CopyMemory(pSet->Thumbprint, header.Thumbprint, sizeof(pSet->Thumbprint));
        pSet->Threshold = header.Threshold;
        pSet->Count = header.Count;
        pSet->cbData = header.cbCipher;
        pSet->Params = params;
    }
    pSet->Index[pSet->cShares++] = header.Index;

Cleanup:
    SecureZeroMemory(key, sizeof(key));
    SecureZeroMemory(payload, sizeof(payload));
    return hr;
}

_Must_inspect_result_
HRESULT NkShareCombine(_In_ const NK_SHARE_SET* pSet, _In_opt_ const NK_ROOT* pExpected, _Out_ NK_ROOT* pRoot)
{
    BYTE weight[NK_SHARE_MAX_COUNT];
    DWORD k = pSet->Threshold;
    PBYTE pbPQ = NULL;
    HRESULT hr = S_OK;

    ZeroMemory(pRoot, sizeof(*pRoot));
    if (pSet->cShares == 0 || pSet->cShares < k || k > NK_SHARE_MAX_COUNT)
    {
        hr = NK_TRACE_HR(NK_E_MISSING_SHARES, L"%lu shares of the %lu needed", pSet->cShares, k);
        goto Cleanup;
    }
    // Lagrange weights at 0: w_j = prod_{m != j} x_m / (x_m - x_j)
    for (DWORD j = 0; j < k; j++)
    {
        BYTE bNum = 1;
        BYTE bDen = 1;
        for (DWORD m = 0; m < k; m++)
        {
            if (m != j)
            {
                bNum = GfMul(bNum, pSet->Index[m]);
                bDen = GfMul(bDen, pSet->Index[m] ^ pSet->Index[j]);
            }
        }
        weight[j] = GfMul(bNum, GfInv(bDen));
    }
    pbPQ = (PBYTE)NkSecureAlloc(pSet->cbData);
    if (pbPQ == NULL)
    {
        hr = E_OUTOFMEMORY;
        goto Cleanup;
    }
    for (DWORD i = 0; i < pSet->cbData; i++)
    {
        BYTE b = 0;
        for (DWORD j = 0; j < k; j++)
        {
            b ^= GfMul(weight[j], pSet->pbData[(SIZE_T)j * NK_SHARE_MAX_BYTES + i]);
        }
        pbPQ[i] = b;
    }
    // a wrong share gives a key whose certificate has another thumbprint: refused here
    hr = NkRootFromPrimes(&pSet->Params, pbPQ, pSet->cbData / 2, pRoot);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    hr = NkCheckRebuiltRoot(pRoot, pSet->Thumbprint, pExpected);
    if (FAILED(hr))
    {
        goto Cleanup;
    }

Cleanup:
    NkSecureFree(pbPQ, pSet->cbData);
    if (FAILED(hr))
    {
        NkFreeRoot(pRoot);
    }
    return hr;
}
