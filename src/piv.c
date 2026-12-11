// The PIV card of a NeversKey token (token.c holds the request, the state and
// the dispatch by token kind): the card is found among the smart card readers,
// administered with its 9B management key (3DES, or AES-192 on YubiKey 5.7 and
// later), and its slot 9E (card authentication) holds the key pair and its
// certificate, used without PIN.
//
// The management key is never traced, and the APDUs are not either.

#include "token_internal.h"
#include <winscard.h>
#include <shlwapi.h>
#include <strsafe.h>

#pragma comment(lib, "shlwapi.lib")

#define NK_SW_OK                0x9000
#define NK_SW_SECURITY          0x6982      // security status not satisfied: management key not accepted
#define NK_SW_NOT_FOUND         0x6A82
#define NK_PIV_MAX_ROUNDS       64          // GET RESPONSE rounds of one command
#define NK_PIV_MAX_OBJECT       8192        // certificate object read back
#define NK_PIV_MAX_CERT         0xF000      // the object length stays on two bytes

// the default 9B key of PIV cards (YubiKey, EIDVirtual): published, not a secret
static const BYTE s_defaultManagementKey[NK_PIV_ADMIN_KEY_LEN] = { 1, 2, 3, 4, 5, 6, 7, 8, 1, 2, 3, 4, 5, 6, 7, 8, 1, 2, 3, 4, 5, 6, 7, 8 };

typedef struct _NK_PIV {
    SCARDCONTEXT hContext;
    SCARDHANDLE hCard;
    DWORD dwProtocol;
    BOOL fTransaction;
} NK_PIV;

static VOID PivClose(_Inout_ NK_PIV* pPiv)
{
    if (pPiv->fTransaction)
    {
        (VOID)SCardEndTransaction(pPiv->hCard, SCARD_LEAVE_CARD);
    }
    if (pPiv->hCard != 0)
    {
        (VOID)SCardDisconnect(pPiv->hCard, SCARD_LEAVE_CARD);
    }
    if (pPiv->hContext != 0)
    {
        (VOID)SCardReleaseContext(pPiv->hContext);
    }
    ZeroMemory(pPiv, sizeof(*pPiv));
}

// --- APDUs ----------------------------------------------------------------------------

// One command; 61xx answers are followed with GET RESPONSE. *pSw is the last
// status word, judged by the caller. pbOut NULL: the answer data is dropped.
_Must_inspect_result_
static HRESULT PivTransmit(_In_ const NK_PIV* pPiv, _In_reads_bytes_(cbCommand) const BYTE* pbCommand, _In_ DWORD cbCommand,
    _Out_writes_bytes_to_opt_(cbMax, *pcbOut) BYTE* pbOut, _In_ DWORD cbMax, _Out_ DWORD* pcbOut, _Out_ WORD* pSw)
{
    BYTE rgbResponse[258];
    BYTE rgbGetResponse[5] = { 0x00, 0xC0, 0x00, 0x00, 0x00 };
    const SCARD_IO_REQUEST* pPci = SCARD_PCI_T0;
    const BYTE* pbSend = pbCommand;
    DWORD cbSend = cbCommand;
    BYTE ins = 0;
    HRESULT hr = S_OK;

    *pcbOut = 0;
    *pSw = 0;
    if (cbCommand > 1)
    {
        ins = pbCommand[1];
    }
    if (pPiv->dwProtocol == SCARD_PROTOCOL_T1)
    {
        pPci = SCARD_PCI_T1;
    }
    for (DWORD dwRound = 0;; dwRound++)
    {
        DWORD cbResponse = sizeof(rgbResponse);
        DWORD cbData = 0;
        LONG status = 0;

        if (dwRound >= NK_PIV_MAX_ROUNDS)
        {
            hr = NK_TRACE_HR(NK_E_BAD_FORMAT, L"PIV command %02X: more than %u GET RESPONSE rounds", ins, NK_PIV_MAX_ROUNDS);
            goto Cleanup;
        }
        status = SCardTransmit(pPiv->hCard, pPci, pbSend, cbSend, NULL, rgbResponse, &cbResponse);
        if (status != SCARD_S_SUCCESS)
        {
            hr = NK_TRACE_HR((HRESULT)status, L"SCardTransmit(PIV command %02X)", ins);
            goto Cleanup;
        }
        if (cbResponse < 2 || cbResponse > sizeof(rgbResponse))
        {
            hr = NK_TRACE_HR(NK_E_BAD_FORMAT, L"PIV command %02X: answer of %lu bytes", ins, cbResponse);
            goto Cleanup;
        }
        cbData = cbResponse - 2;
        if (pbOut != NULL)
        {
            if (cbData > cbMax - *pcbOut)
            {
                hr = NK_TRACE_WIN32(ERROR_INSUFFICIENT_BUFFER, L"PIV command %02X: answer beyond %lu bytes", ins, cbMax);
                goto Cleanup;
            }
            CopyMemory(pbOut + *pcbOut, rgbResponse, cbData);
            *pcbOut += cbData;
        }
        *pSw = (WORD)((rgbResponse[cbData] << 8) | rgbResponse[cbData + 1]);
        if (rgbResponse[cbData] != 0x61)
        {
            break;
        }
        rgbGetResponse[4] = rgbResponse[cbData + 1];
        pbSend = rgbGetResponse;
        cbSend = sizeof(rgbGetResponse);
    }

Cleanup:
    return hr;
}

// Long data in blocks of 255 bytes, CLA 0x10 on every block but the last; the
// answer of the last block goes to pbOut. Stops at the first block refused,
// whose status word is left in *pSw.
_Must_inspect_result_
static HRESULT PivTransmitChained(_In_ const NK_PIV* pPiv, _In_ BYTE ins, _In_ BYTE p1, _In_ BYTE p2, _In_reads_bytes_(cb) const BYTE* pb, _In_ DWORD cb,
    _Out_writes_bytes_to_(cbMax, *pcbOut) BYTE* pbOut, _In_ DWORD cbMax, _Out_ DWORD* pcbOut, _Out_ WORD* pSw)
{
    BYTE rgbCommand[5 + 255];
    DWORD dwOffset = 0;
    HRESULT hr = S_OK;

    *pcbOut = 0;
    *pSw = 0;
    do
    {
        DWORD cbBlock = min(255, cb - dwOffset);
        BOOL fLast = (cbBlock == cb - dwOffset);
        DWORD cbIgnored = 0;

        rgbCommand[0] = fLast ? 0x00 : 0x10;
        rgbCommand[1] = ins;
        rgbCommand[2] = p1;
        rgbCommand[3] = p2;
        rgbCommand[4] = (BYTE)cbBlock;
        CopyMemory(rgbCommand + 5, pb + dwOffset, cbBlock);
        if (fLast)
        {
            hr = PivTransmit(pPiv, rgbCommand, 5 + cbBlock, pbOut, cbMax, pcbOut, pSw);
        }
        else
        {
            hr = PivTransmit(pPiv, rgbCommand, 5 + cbBlock, NULL, 0, &cbIgnored, pSw);
        }
        if (FAILED(hr))
        {
            goto Cleanup;
        }
        if (!fLast && *pSw != NK_SW_OK)
        {
            goto Cleanup;
        }
        dwOffset += cbBlock;
    } while (dwOffset < cb);

Cleanup:
    return hr;
}

static HRESULT SwError(_In_ WORD sw)
{
    HRESULT hr = (HRESULT)SCARD_E_UNEXPECTED;

    if (sw == NK_SW_OK)
    {
        hr = S_OK;
    }
    else if (sw == NK_SW_SECURITY)
    {
        hr = NK_E_PIV_ADMIN;
    }
    else if (sw == NK_SW_NOT_FOUND)
    {
        hr = HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND);
    }
    return hr;
}

// A BER-TLV length at p (short form, 81 xx or 82 xx xx) whose value fits
// before pEnd; *pcbHeader is the size of the length itself.
_Success_(return != FALSE)
static BOOL TlvLength(_In_reads_to_ptr_(pEnd) const BYTE* p, _In_ const BYTE* pEnd, _Out_ DWORD* pcbHeader, _Out_ DWORD* pcbValue)
{
    SIZE_T cbLeft = (SIZE_T)(pEnd - p);
    DWORD cbHeader = 1;
    DWORD cbValue = 0;
    BOOL fResult = FALSE;

    *pcbHeader = 0;
    *pcbValue = 0;
    if (cbLeft < 1)
    {
        goto Cleanup;
    }
    if (p[0] < 0x80)
    {
        cbValue = p[0];
    }
    else if (p[0] == 0x81 || p[0] == 0x82)
    {
        cbHeader = 1 + (DWORD)(p[0] - 0x80);
        if (cbLeft < cbHeader)
        {
            goto Cleanup;
        }
        for (DWORD i = 1; i < cbHeader; i++)
        {
            cbValue = (cbValue << 8) | p[i];
        }
    }
    else
    {
        goto Cleanup;
    }
    if (cbLeft - cbHeader < cbValue)
    {
        goto Cleanup;
    }
    *pcbHeader = cbHeader;
    *pcbValue = cbValue;
    fResult = TRUE;

Cleanup:
    return fResult;
}

// --- readers ----------------------------------------------------------------------------

// the reader of the EIDVirtual driver: "MySmartLogon Virtual Reader <n>" (the
// name EIDVirtualCmd looks for), "EIDVirtual..." in other builds
static BOOL IsEidvReader(_In_z_ PCWSTR szReader)
{
    return StrStrIW(szReader, L"EIDVirtual") != NULL || _wcsnicmp(szReader, L"MySmartLogon", 12) == 0;
}

static BOOL IsPivReader(_In_z_ PCWSTR szReader)
{
    BOOL fPiv = TRUE;

    // the EIDVirtual reader carries the cards of the USB keys, never a PIV card;
    // the test build lets it stand for a YubiKey (NEVERSKEY_TEST_PIV=1)
    if (IsEidvReader(szReader))
    {
#ifdef NK_TEST_HOOKS
        WCHAR sz[8];
        fPiv = GetEnvironmentVariableW(L"NEVERSKEY_TEST_PIV", sz, ARRAYSIZE(sz)) > 0;
#else
        fPiv = FALSE;
#endif
    }
    return fPiv;
}

// SELECT of the PIV application (AID A0 00 00 03 08 00 00 10 00)
_Must_inspect_result_
static HRESULT PivSelect(_In_ const NK_PIV* pPiv, _In_z_ PCWSTR szReader)
{
    static const BYTE rgbSelect[] = { 0x00, 0xA4, 0x04, 0x00, 0x09, 0xA0, 0x00, 0x00, 0x03, 0x08, 0x00, 0x00, 0x10, 0x00, 0x00 };
    BYTE rgbOut[256];
    DWORD cb = 0;
    WORD sw = 0;
    HRESULT hr = PivTransmit(pPiv, rgbSelect, sizeof(rgbSelect), rgbOut, sizeof(rgbOut), &cb, &sw);

    if (SUCCEEDED(hr) && sw != NK_SW_OK)
    {
        hr = (HRESULT)SCARD_E_CARD_UNSUPPORTED;
        NK_TRACE(NkTraceVerbose, L"%s: no PIV application (status %04X)", szReader, sw);
    }
    return hr;
}

// The card of a reader, the PIV application selected, in a transaction when
// the card grants one. SCARD_E_NO_SMARTCARD when the reader holds no card.
_Must_inspect_result_
static HRESULT PivConnect(_Inout_ NK_PIV* pPiv, _In_z_ PCWSTR szReader)
{
    LONG status = SCardConnectW(pPiv->hContext, szReader, SCARD_SHARE_SHARED, SCARD_PROTOCOL_T0 | SCARD_PROTOCOL_T1, &pPiv->hCard,
        &pPiv->dwProtocol);
    HRESULT hr = S_OK;

    if (status != SCARD_S_SUCCESS)
    {
        pPiv->hCard = 0;
        NK_TRACE(NkTraceVerbose, L"SCardConnectW(%s) failed: 0x%08X", szReader, (HRESULT)status);
        hr = (HRESULT)SCARD_E_NO_SMARTCARD;
        goto Cleanup;
    }
    // without a transaction the commands still work, another process may interleave its own
    status = SCardBeginTransaction(pPiv->hCard);
    pPiv->fTransaction = (status == SCARD_S_SUCCESS);
    if (!pPiv->fTransaction)
    {
        NK_TRACE(NkTraceWarning, L"SCardBeginTransaction(%s) failed: 0x%08X", szReader, (HRESULT)status);
    }
    hr = PivSelect(pPiv, szReader);

Cleanup:
    if (FAILED(hr))
    {
        if (pPiv->fTransaction)
        {
            (VOID)SCardEndTransaction(pPiv->hCard, SCARD_LEAVE_CARD);
            pPiv->fTransaction = FALSE;
        }
        if (pPiv->hCard != 0)
        {
            (VOID)SCardDisconnect(pPiv->hCard, SCARD_LEAVE_CARD);
            pPiv->hCard = 0;
        }
    }
    return hr;
}

static BOOL IsWantedReader(_In_z_ PCWSTR szReader, _In_opt_z_ PCWSTR szWanted)
{
    BOOL fWanted = FALSE;

    if (szWanted != NULL)
    {
        fWanted = (wcscmp(szReader, szWanted) == 0);
    }
    else
    {
        fWanted = IsPivReader(szReader);
    }
    return fWanted;
}

// szReader NULL: the first reader whose card answers the PIV application, its
// name in szFound. A missing card is traced in detail only, the probe looks for
// one at every refresh; the callers that need a card trace its absence.
_Must_inspect_result_
static HRESULT PivOpen(_In_opt_z_ PCWSTR szReader, _Out_ NK_PIV* pPiv, _Out_writes_opt_z_(cchFound) PWSTR szFound, _In_ DWORD cchFound)
{
    PWSTR pszReaders = NULL;
    DWORD cch = SCARD_AUTOALLOCATE;
    LONG status = 0;
    HRESULT hr = (HRESULT)SCARD_E_NO_SMARTCARD;

    ZeroMemory(pPiv, sizeof(*pPiv));
    if (szFound != NULL && cchFound > 0)
    {
        szFound[0] = L'\0';
    }
    status = SCardEstablishContext(SCARD_SCOPE_USER, NULL, NULL, &pPiv->hContext);
    if (status != SCARD_S_SUCCESS)
    {
        pPiv->hContext = 0;
        hr = (HRESULT)status;
        NK_TRACE(NkTraceVerbose, L"SCardEstablishContext failed: 0x%08X", hr);
        goto Cleanup;
    }
    status = SCardListReadersW(pPiv->hContext, NULL, (PWSTR)&pszReaders, &cch);
    if (status != SCARD_S_SUCCESS || pszReaders == NULL)
    {
        pszReaders = NULL;
        hr = (HRESULT)SCARD_E_NO_READERS_AVAILABLE;
        NK_TRACE(NkTraceVerbose, L"SCardListReadersW failed: 0x%08X", (HRESULT)status);
        goto Cleanup;
    }
    for (PCWSTR p = pszReaders; *p != L'\0'; p += wcslen(p) + 1)
    {
        HRESULT hrReader = S_OK;

        if (!IsWantedReader(p, szReader))
        {
            continue;
        }
        hrReader = PivConnect(pPiv, p);
        if (SUCCEEDED(hrReader))
        {
            hr = S_OK;
            if (szFound != NULL)
            {
                hr = StringCchCopyW(szFound, cchFound, p);
                if (FAILED(hr))
                {
                    hr = NK_TRACE_HR(hr, L"StringCchCopyW(reader %s)", p);
                }
            }
            goto Cleanup;
        }
        // an empty reader does not hide why a card was refused
        if (hrReader != (HRESULT)SCARD_E_NO_SMARTCARD)
        {
            hr = hrReader;
        }
    }
    NK_TRACE(NkTraceVerbose, L"no PIV card in %s: 0x%08X", szReader != NULL ? szReader : L"the readers", hr);

Cleanup:
    if (pszReaders != NULL)
    {
        (VOID)SCardFreeMemory(pPiv->hContext, pszReaders);
    }
    if (FAILED(hr))
    {
        PivClose(pPiv);
    }
    return hr;
}

// --- management key -------------------------------------------------------------------------

// one block encrypted in place with the management key (ECB: a single block)
_Must_inspect_result_
static HRESULT EncryptBlock(_In_z_ PCWSTR szAlgorithm, _In_reads_bytes_(cbKey) const BYTE* pbKey, _In_ DWORD cbKey, _Inout_updates_bytes_(cb) BYTE* pb,
    _In_ DWORD cb)
{
    BCRYPT_ALG_HANDLE hAlg = NULL;
    BCRYPT_KEY_HANDLE hKey = NULL;
    ULONG cbResult = 0;
    HRESULT hr = NkHrFromNt(BCryptOpenAlgorithmProvider(&hAlg, szAlgorithm, NULL, 0));

    if (FAILED(hr))
    {
        hAlg = NULL;
        hr = NK_TRACE_HR(hr, L"BCryptOpenAlgorithmProvider(%s)", szAlgorithm);
        goto Cleanup;
    }
    hr = NkHrFromNt(BCryptSetProperty(hAlg, BCRYPT_CHAINING_MODE, (PUCHAR)BCRYPT_CHAIN_MODE_ECB, sizeof(BCRYPT_CHAIN_MODE_ECB), 0));
    if (FAILED(hr))
    {
        hr = NK_TRACE_HR(hr, L"BCryptSetProperty(%s, ECB)", szAlgorithm);
        goto Cleanup;
    }
    // the key object is allocated and wiped by CNG
    hr = NkHrFromNt(BCryptGenerateSymmetricKey(hAlg, &hKey, NULL, 0, (PUCHAR)pbKey, cbKey, 0));
    if (FAILED(hr))
    {
        hKey = NULL;
        hr = NK_TRACE_HR(hr, L"BCryptGenerateSymmetricKey(%s)", szAlgorithm);
        goto Cleanup;
    }
    hr = NkHrFromNt(BCryptEncrypt(hKey, pb, cb, NULL, NULL, 0, pb, cb, &cbResult, 0));
    if (FAILED(hr))
    {
        hr = NK_TRACE_HR(hr, L"BCryptEncrypt(%s, %lu bytes)", szAlgorithm, cb);
        goto Cleanup;
    }

Cleanup:
    if (hKey != NULL)
    {
        (VOID)BCryptDestroyKey(hKey);
    }
    if (hAlg != NULL)
    {
        (VOID)BCryptCloseAlgorithmProvider(hAlg, 0);
    }
    return hr;
}

typedef struct _NK_PIV_ADMIN_ALG {
    BYTE Alg;
    PCWSTR szAlgorithm;
    BYTE cbBlock;
} NK_PIV_ADMIN_ALG;

// External authentication with one algorithm: the card sends a challenge, the
// management key encrypts it. *pfAccepted: the card took the answer; FALSE
// when it does not know the algorithm or the key is not its own.
_Must_inspect_result_
static HRESULT PivAuthenticateWith(_In_ const NK_PIV* pPiv, _In_ const NK_PIV_ADMIN_ALG* pAlg, _In_reads_bytes_(NK_PIV_ADMIN_KEY_LEN) const BYTE* pbKey,
    _Out_ BOOL* pfAccepted)
{
    const BYTE rgbChallenge[] = { 0x00, 0x87, pAlg->Alg, 0x9B, 0x04, 0x7C, 0x02, 0x81, 0x00 };
    BYTE rgbCommand[5 + 4 + 16];
    BYTE rgbOut[64];
    BYTE rgbBlock[16];
    DWORD cb = 0;
    WORD sw = 0;
    HRESULT hr = S_OK;

    *pfAccepted = FALSE;
    hr = PivTransmit(pPiv, rgbChallenge, sizeof(rgbChallenge), rgbOut, sizeof(rgbOut), &cb, &sw);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    // 7C len 81 len challenge
    if (sw != NK_SW_OK || cb != 4u + pAlg->cbBlock || rgbOut[0] != 0x7C || rgbOut[2] != 0x81 || rgbOut[3] != pAlg->cbBlock)
    {
        NK_TRACE(NkTraceVerbose, L"PIV challenge %s refused: status %04X, %lu bytes", pAlg->szAlgorithm, sw, cb);
        goto Cleanup;
    }
    CopyMemory(rgbBlock, rgbOut + 4, pAlg->cbBlock);
    hr = EncryptBlock(pAlg->szAlgorithm, pbKey, NK_PIV_ADMIN_KEY_LEN, rgbBlock, pAlg->cbBlock);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    rgbCommand[0] = 0x00;
    rgbCommand[1] = 0x87;
    rgbCommand[2] = pAlg->Alg;
    rgbCommand[3] = 0x9B;
    rgbCommand[4] = (BYTE)(4 + pAlg->cbBlock);
    rgbCommand[5] = 0x7C;
    rgbCommand[6] = (BYTE)(2 + pAlg->cbBlock);
    rgbCommand[7] = 0x82;
    rgbCommand[8] = pAlg->cbBlock;
    CopyMemory(rgbCommand + 9, rgbBlock, pAlg->cbBlock);
    hr = PivTransmit(pPiv, rgbCommand, 9u + pAlg->cbBlock, rgbOut, sizeof(rgbOut), &cb, &sw);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    *pfAccepted = (sw == NK_SW_OK);
    if (!*pfAccepted)
    {
        NK_TRACE(NkTraceVerbose, L"PIV management key %s refused: status %04X", pAlg->szAlgorithm, sw);
    }

Cleanup:
    // the answer to the challenge is made with the key
    SecureZeroMemory(rgbBlock, sizeof(rgbBlock));
    SecureZeroMemory(rgbCommand, sizeof(rgbCommand));
    return hr;
}

// External authentication with the 9B management key: 3DES (most cards), else
// AES-192 (YubiKey 5.7 and later), the same key bytes.
_Must_inspect_result_
static HRESULT PivAuthenticate(_In_ const NK_PIV* pPiv, _In_reads_bytes_(NK_PIV_ADMIN_KEY_LEN) const BYTE* pbKey)
{
    static const NK_PIV_ADMIN_ALG s_rgAlg[] = { { 0x03, BCRYPT_3DES_ALGORITHM, 8 }, { 0x0A, BCRYPT_AES_ALGORITHM, 16 } };
    BOOL fAccepted = FALSE;
    HRESULT hr = S_OK;

    for (DWORD i = 0; i < ARRAYSIZE(s_rgAlg) && !fAccepted; i++)
    {
        hr = PivAuthenticateWith(pPiv, &s_rgAlg[i], pbKey, &fAccepted);
        if (FAILED(hr))
        {
            goto Cleanup;
        }
    }
    if (!fAccepted)
    {
        hr = NK_TRACE_HR(NK_E_PIV_ADMIN, L"PIV management key refused (3DES and AES-192)");
    }

Cleanup:
    return hr;
}

_Must_inspect_result_
static HRESULT PivOpenAdmin(_In_opt_z_ PCWSTR szReader, _In_reads_bytes_opt_(NK_PIV_ADMIN_KEY_LEN) const BYTE* pbManagementKey, _Out_ NK_PIV* pPiv,
    _Out_writes_opt_z_(cchFound) PWSTR szFound, _In_ DWORD cchFound)
{
    HRESULT hr = PivOpen(szReader, pPiv, szFound, cchFound);

    if (FAILED(hr))
    {
        hr = NK_TRACE_HR(hr, L"PIV card in %s", szReader != NULL ? szReader : L"the readers");
        goto Cleanup;
    }
    if (pbManagementKey == NULL)
    {
        pbManagementKey = s_defaultManagementKey;
    }
    hr = PivAuthenticate(pPiv, pbManagementKey);
    if (FAILED(hr))
    {
        PivClose(pPiv);
        goto Cleanup;
    }

Cleanup:
    return hr;
}

// --- slot 9E ---------------------------------------------------------------------------------

// 7F49 L { 81 L modulus, 82 L exponent }
_Must_inspect_result_
static HRESULT ParsePublicKey(_In_reads_bytes_(cb) const BYTE* pb, _In_ DWORD cb, _Out_ NK_RSA_PUBLIC* pPublic)
{
    const BYTE* p = pb;
    const BYTE* pEnd = pb + cb;
    DWORD cbHeader = 0;
    DWORD cbTemplate = 0;
    HRESULT hr = S_OK;

    ZeroMemory(pPublic, sizeof(*pPublic));
    if (cb < 2 || p[0] != 0x7F || p[1] != 0x49 || !TlvLength(p + 2, pEnd, &cbHeader, &cbTemplate))
    {
        hr = NK_TRACE_HR(NK_E_BAD_FORMAT, L"PIV public key template (%lu bytes)", cb);
        goto Cleanup;
    }
    p += (SIZE_T)2 + cbHeader;
    pEnd = p + cbTemplate;
    while (p < pEnd)
    {
        BYTE tag = *p++;
        DWORD cbValue = 0;

        if (!TlvLength(p, pEnd, &cbHeader, &cbValue))
        {
            hr = NK_TRACE_HR(NK_E_BAD_FORMAT, L"PIV public key, tag %02X", tag);
            goto Cleanup;
        }
        p += cbHeader;
        if (tag == 0x81 && cbValue <= sizeof(pPublic->Modulus))
        {
            CopyMemory(pPublic->Modulus, p, cbValue);
            pPublic->cbModulus = cbValue;
        }
        else if (tag == 0x82 && cbValue <= sizeof(pPublic->Exponent))
        {
            CopyMemory(pPublic->Exponent, p, cbValue);
            pPublic->cbExponent = cbValue;
        }
        p += cbValue;
    }
    if (pPublic->cbModulus == 0 || pPublic->cbExponent == 0)
    {
        hr = NK_TRACE_HR(NK_E_BAD_FORMAT, L"PIV public key without modulus or exponent");
        goto Cleanup;
    }

Cleanup:
    if (FAILED(hr))
    {
        ZeroMemory(pPublic, sizeof(*pPublic));
    }
    return hr;
}

// RSA 2048 in 9E, PIN and touch policies "never" (YubiKey tags AA, AB); a card
// that does not know them gets the standard command
_Must_inspect_result_
static HRESULT PivGenerateKey(_In_ const NK_PIV* pPiv, _Out_ NK_RSA_PUBLIC* pPublic)
{
    static const BYTE rgbGenerateYubico[] = { 0x00, 0x47, 0x00, 0x9E, 0x0B, 0xAC, 0x09, 0x80, 0x01, 0x07, 0xAA, 0x01, 0x01, 0xAB, 0x01, 0x01 };
    static const BYTE rgbGenerate[] = { 0x00, 0x47, 0x00, 0x9E, 0x05, 0xAC, 0x03, 0x80, 0x01, 0x07 };
    BYTE rgbOut[600];
    DWORD cb = 0;
    WORD sw = 0;
    HRESULT hr = S_OK;

    ZeroMemory(pPublic, sizeof(*pPublic));
    hr = PivTransmit(pPiv, rgbGenerateYubico, sizeof(rgbGenerateYubico), rgbOut, sizeof(rgbOut), &cb, &sw);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    if (sw != NK_SW_OK && sw != NK_SW_SECURITY)
    {
        hr = PivTransmit(pPiv, rgbGenerate, sizeof(rgbGenerate), rgbOut, sizeof(rgbOut), &cb, &sw);
        if (FAILED(hr))
        {
            goto Cleanup;
        }
    }
    if (sw != NK_SW_OK)
    {
        hr = NK_TRACE_HR(SwError(sw), L"PIV GENERATE ASYMMETRIC KEY PAIR in 9E: status %04X", sw);
        goto Cleanup;
    }
    hr = ParsePublicKey(rgbOut, cb, pPublic);

Cleanup:
    return hr;
}

// Certificate object of 9E (5FC101): 53 { 70 certificate, 71 00, FE 00 }.
// pb NULL: the object emptied.
_Must_inspect_result_
static HRESULT PivPutCertificate(_In_ const NK_PIV* pPiv, _In_reads_bytes_opt_(cb) const BYTE* pb, _In_ DWORD cb)
{
    static const BYTE rgbTag[] = { 0x5C, 0x03, 0x5F, 0xC1, 0x01 };
    const BOOL fCertificate = (pb != NULL && cb > 0);
    // 71 01 00: not compressed; FE 00: no error detection code
    static const BYTE rgbTrailer[] = { 0x71, 0x01, 0x00, 0xFE, 0x00 };
    PBYTE pbData = NULL;
    DWORD cbData = 0;
    DWORD cbContent = 0;
    DWORD cbObject = 0;
    NK_WRITER writer;
    BYTE rgbOut[16];
    DWORD cbOut = 0;
    WORD sw = 0;
    HRESULT hr = S_OK;

    if (fCertificate && cb > NK_PIV_MAX_CERT)
    {
        hr = NK_TRACE_HR(NK_E_BAD_FORMAT, L"certificate of %lu bytes for the PIV card", cb);
        goto Cleanup;
    }
    if (fCertificate)
    {
        // bounded by NK_PIV_MAX_CERT: the additions cannot overflow
        hr = NkTlvSize(cb, &cbContent);
        if (FAILED(hr))
        {
            goto Cleanup;
        }
        cbContent += sizeof(rgbTrailer);
    }
    hr = NkTlvSize(cbContent, &cbObject);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    cbData = sizeof(rgbTag) + cbObject;
    pbData = (PBYTE)NkAlloc(cbData);
    if (pbData == NULL)
    {
        hr = NK_TRACE_HR(E_OUTOFMEMORY, L"NkAlloc(%lu bytes)", cbData);
        goto Cleanup;
    }
    NkWriterInit(&writer, pbData, cbData, L"PIV certificate object");
    NkWriterPut(&writer, rgbTag, sizeof(rgbTag));
    NkWriterPutHeader(&writer, 0x53, cbContent);
    if (fCertificate)
    {
        NkWriterPutHeader(&writer, 0x70, cb);
        NkWriterPut(&writer, pb, cb);
        NkWriterPut(&writer, rgbTrailer, sizeof(rgbTrailer));
    }
    hr = NkWriterEnd(&writer);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    hr = PivTransmitChained(pPiv, 0xDB, 0x3F, 0xFF, pbData, cbData, rgbOut, sizeof(rgbOut), &cbOut, &sw);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    if (sw != NK_SW_OK)
    {
        hr = NK_TRACE_HR(SwError(sw), L"PIV PUT DATA 5FC101 (%s): status %04X", fCertificate ? L"certificate" : L"emptied", sw);
        goto Cleanup;
    }

Cleanup:
    NkFree(pbData);
    return hr;
}

// The certificate of 9E; *ppCert NULL when the object is absent or empty.
_Must_inspect_result_
static HRESULT PivGetCertificate(_In_ const NK_PIV* pPiv, _Outptr_result_maybenull_ PCCERT_CONTEXT* ppCert)
{
    static const BYTE rgbGet[] = { 0x00, 0xCB, 0x3F, 0xFF, 0x05, 0x5C, 0x03, 0x5F, 0xC1, 0x01, 0x00 };
    PBYTE pb = NULL;
    const BYTE* p = NULL;
    const BYTE* pEnd = NULL;
    const BYTE* pObjectEnd = NULL;
    DWORD cb = 0;
    DWORD cbHeader = 0;
    DWORD cbObject = 0;
    DWORD cbCert = 0;
    WORD sw = 0;
    HRESULT hr = S_OK;

    *ppCert = NULL;
    pb = (PBYTE)NkAlloc(NK_PIV_MAX_OBJECT);
    if (pb == NULL)
    {
        hr = NK_TRACE_HR(E_OUTOFMEMORY, L"NkAlloc(%u bytes)", NK_PIV_MAX_OBJECT);
        goto Cleanup;
    }
    hr = PivTransmit(pPiv, rgbGet, sizeof(rgbGet), pb, NK_PIV_MAX_OBJECT, &cb, &sw);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    if (sw == NK_SW_NOT_FOUND)
    {
        goto Cleanup;
    }
    if (sw != NK_SW_OK)
    {
        hr = NK_TRACE_HR(SwError(sw), L"PIV GET DATA 5FC101: status %04X", sw);
        goto Cleanup;
    }
    // 53 L { 70 L certificate, ... }; an emptied object is 53 00
    p = pb;
    pEnd = pb + cb;
    if (cb < 2 || p[0] != 0x53 || !TlvLength(p + 1, pEnd, &cbHeader, &cbObject))
    {
        hr = NK_TRACE_HR(NK_E_BAD_FORMAT, L"PIV object 5FC101 (%lu bytes)", cb);
        goto Cleanup;
    }
    p += (SIZE_T)1 + cbHeader;
    pObjectEnd = p + cbObject;
    if (cbObject <= 2 || p[0] != 0x70)
    {
        goto Cleanup;
    }
    if (!TlvLength(p + 1, pObjectEnd, &cbHeader, &cbCert))
    {
        hr = NK_TRACE_HR(NK_E_BAD_FORMAT, L"PIV object 5FC101, certificate length");
        goto Cleanup;
    }
    p += (SIZE_T)1 + cbHeader;
    if (cbCert == 0)
    {
        goto Cleanup;
    }
    *ppCert = CertCreateCertificateContext(X509_ASN_ENCODING, p, cbCert);
    if (*ppCert == NULL)
    {
        hr = NK_TRACE_HR(NkHrLast(), L"CertCreateCertificateContext(9E certificate, %lu bytes)", cbCert);
        goto Cleanup;
    }

Cleanup:
    NkFree(pb);
    return hr;
}

// --- token.c --------------------------------------------------------------------------------

_Must_inspect_result_
HRESULT NkPivReadCertificate(_Out_writes_z_(cchReader) PWSTR szReader, _In_ DWORD cchReader, _Outptr_result_maybenull_ PCCERT_CONTEXT* ppCert)
{
    NK_PIV piv = { 0 };
    HRESULT hr = S_OK;

    *ppCert = NULL;
    szReader[0] = L'\0';
    hr = PivOpen(NULL, &piv, szReader, cchReader);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    // an unreadable certificate (traced where it fails) shows the card without one
    if (FAILED(PivGetCertificate(&piv, ppCert)))
    {
        *ppCert = NULL;
    }

Cleanup:
    PivClose(&piv);
    return hr;
}

VOID NkPivName(_In_z_ PCWSTR szReader, _Out_writes_z_(cch) PWSTR sz, _In_ DWORD cch)
{
    PCWSTR szName = L"PIV card";

    if (StrStrIW(szReader, L"Yubi") != NULL)
    {
        szName = L"YubiKey";
    }
    else if (StrStrIW(szReader, L"EIDVirtual") != NULL)
    {
        szName = L"EIDVirtual card (PIV)";
    }
    (VOID)StringCchCopyW(sz, cch, szName);
}

_Must_inspect_result_
HRESULT NkPivGenerate(_In_reads_bytes_opt_(NK_PIV_ADMIN_KEY_LEN) const BYTE* pbManagementKey, _Out_writes_z_(cchReader) PWSTR szReader,
    _In_ DWORD cchReader, _Out_ NK_RSA_PUBLIC* pPublic)
{
    NK_PIV piv = { 0 };
    HRESULT hr = S_OK;

    ZeroMemory(pPublic, sizeof(*pPublic));
    szReader[0] = L'\0';
    hr = PivOpenAdmin(NULL, pbManagementKey, &piv, szReader, cchReader);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    hr = PivGenerateKey(&piv, pPublic);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    // a certificate left in 9E belongs to the key just replaced
    hr = PivPutCertificate(&piv, NULL, 0);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    NK_TRACE(NkTraceInfo, L"new key in slot 9E of the PIV card in %s", szReader);

Cleanup:
    PivClose(&piv);
    if (FAILED(hr))
    {
        ZeroMemory(pPublic, sizeof(*pPublic));
    }
    return hr;
}

_Must_inspect_result_
HRESULT NkPivWriteCertificate(_In_z_ PCWSTR szReader, _In_reads_bytes_opt_(NK_PIV_ADMIN_KEY_LEN) const BYTE* pbManagementKey,
    _In_ PCCERT_CONTEXT pCert)
{
    NK_PIV piv = { 0 };
    HRESULT hr = PivOpenAdmin(szReader, pbManagementKey, &piv, NULL, 0);

    if (FAILED(hr))
    {
        goto Cleanup;
    }
    hr = PivPutCertificate(&piv, pCert->pbCertEncoded, pCert->cbCertEncoded);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    NK_TRACE(NkTraceInfo, L"certificate written to slot 9E of the PIV card in %s", szReader);

Cleanup:
    PivClose(&piv);
    return hr;
}

_Must_inspect_result_
HRESULT NkPivEnd(_In_reads_bytes_opt_(NK_PIV_ADMIN_KEY_LEN) const BYTE* pbManagementKey)
{
    NK_PIV piv = { 0 };
    NK_RSA_PUBLIC dropped;
    WCHAR szReader[MAX_PATH];
    HRESULT hr = PivOpenAdmin(NULL, pbManagementKey, &piv, szReader, ARRAYSIZE(szReader));

    if (FAILED(hr))
    {
        goto Cleanup;
    }
    // the certificate emptied, the key replaced by one nobody has a certificate for
    hr = PivPutCertificate(&piv, NULL, 0);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    hr = PivGenerateKey(&piv, &dropped);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    NK_TRACE(NkTraceInfo, L"slot 9E of the PIV card in %s emptied, its key replaced", szReader);

Cleanup:
    PivClose(&piv);
    return hr;
}

// --- nk.h -------------------------------------------------------------------------------------

BOOL NkEidvReaderInstalled(VOID)
{
    SCARDCONTEXT hContext = 0;
    PWSTR pszReaders = NULL;
    DWORD cch = SCARD_AUTOALLOCATE;
    LONG status = 0;
    BOOL fFound = FALSE;

    status = SCardEstablishContext(SCARD_SCOPE_USER, NULL, NULL, &hContext);
    if (status != SCARD_S_SUCCESS)
    {
        // no smart card service: no reader at all
        hContext = 0;
        NK_TRACE(NkTraceVerbose, L"SCardEstablishContext failed: 0x%08X", (HRESULT)status);
        goto Cleanup;
    }
    status = SCardListReadersW(hContext, NULL, (PWSTR)&pszReaders, &cch);
    if (status != SCARD_S_SUCCESS || pszReaders == NULL)
    {
        pszReaders = NULL;
        NK_TRACE(NkTraceVerbose, L"SCardListReadersW failed: 0x%08X", (HRESULT)status);
        goto Cleanup;
    }
    for (PCWSTR p = pszReaders; *p != L'\0' && !fFound; p += wcslen(p) + 1)
    {
        fFound = IsEidvReader(p);
    }

Cleanup:
    if (pszReaders != NULL)
    {
        (VOID)SCardFreeMemory(hContext, pszReaders);
    }
    if (hContext != 0)
    {
        (VOID)SCardReleaseContext(hContext);
    }
    return fFound;
}

// the value of a hexadecimal digit, -1 for any other character
static int HexDigit(_In_ WCHAR c)
{
    int iValue = -1;

    if (c >= L'0' && c <= L'9')
    {
        iValue = c - L'0';
    }
    else if (c >= L'a' && c <= L'f')
    {
        iValue = c - L'a' + 10;
    }
    else if (c >= L'A' && c <= L'F')
    {
        iValue = c - L'A' + 10;
    }
    return iValue;
}

_Success_(return != FALSE) _Must_inspect_result_
BOOL NkParseManagementKey(_In_z_ PCWSTR szHex, _Out_writes_bytes_all_(NK_PIV_ADMIN_KEY_LEN) BYTE* pbKey)
{
    DWORD cDigits = 0;
    BOOL fResult = FALSE;

    SecureZeroMemory(pbKey, NK_PIV_ADMIN_KEY_LEN);
    for (PCWSTR p = szHex; *p != L'\0'; p++)
    {
        int iDigit = 0;

        if (*p == L' ' || *p == L':' || *p == L'-')
        {
            continue;
        }
        iDigit = HexDigit(*p);
        if (iDigit < 0 || cDigits >= 2 * NK_PIV_ADMIN_KEY_LEN)
        {
            goto Cleanup;
        }
        if ((cDigits & 1) == 0)
        {
            pbKey[cDigits / 2] = (BYTE)(iDigit << 4);
        }
        else
        {
            pbKey[cDigits / 2] |= (BYTE)iDigit;
        }
        cDigits++;
    }
    fResult = (cDigits == 2 * NK_PIV_ADMIN_KEY_LEN);

Cleanup:
    if (!fResult)
    {
        // part of a key is still key material
        SecureZeroMemory(pbKey, NK_PIV_ADMIN_KEY_LEN);
    }
    return fResult;
}
