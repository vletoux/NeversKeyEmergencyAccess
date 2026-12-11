// The crisis card of connect, looked for in the smart card readers (the
// EIDVirtual card of the USB key, a PIV card) through the smart card key
// storage provider, as LSASS will open it, then in the TPM. A card qualifies
// when its certificate is a crisis certificate of the root and its key signs
// silently, without PIN.

#include "nk.h"
#include "connect_internal.h"
#include <winscard.h>
#include <strsafe.h>

// A certificate issued by the root for a crisis: signature, issuer name,
// validity, end entity.
_Must_inspect_result_
static HRESULT CheckCrisisCertificate(_In_ PCCERT_CONTEXT pCert, _In_ const NK_ROOT* pRoot)
{
    HRESULT hr = S_OK;

    if (!CertCompareCertificateName(X509_ASN_ENCODING, &pCert->pCertInfo->Issuer, &pRoot->pCert->pCertInfo->Subject) ||
        !CryptVerifyCertificateSignatureEx(0, X509_ASN_ENCODING, CRYPT_VERIFY_CERT_SIGN_SUBJECT_CERT, (void*)pCert,
            CRYPT_VERIFY_CERT_SIGN_ISSUER_CERT, (void*)pRoot->pCert, 0, NULL))
    {
        hr = NK_E_NOT_FROM_ROOT;
        goto Cleanup;
    }
    // expired, or not valid yet (clock)
    if (CertVerifyTimeValidity(NULL, pCert->pCertInfo) != 0)
    {
        hr = CERT_E_EXPIRED;
        goto Cleanup;
    }
    if (NkHasCaRights(pCert))
    {
        hr = NK_E_NOT_FROM_ROOT;
        goto Cleanup;
    }

Cleanup:
    return hr;
}

// The key signs silently, as LSASS will make it sign, with the key of the certificate.
_Must_inspect_result_
static HRESULT SignsSilently(_In_ NCRYPT_KEY_HANDLE hKey, _In_ PCCERT_CONTEXT pCert)
{
    BYTE rgbHash[32];
    BYTE rgbSignature[512];
    DWORD cbSignature = 0;
    BCRYPT_PKCS1_PADDING_INFO padding = { BCRYPT_SHA256_ALGORITHM };
    BCRYPT_KEY_HANDLE hPublic = NULL;
    NTSTATUS status = BCryptGenRandom(NULL, rgbHash, sizeof(rgbHash), BCRYPT_USE_SYSTEM_PREFERRED_RNG);
    HRESULT hr = S_OK;

    if (!BCRYPT_SUCCESS(status))
    {
        hr = NK_TRACE_HR(NkHrFromNt(status), L"BCryptGenRandom");
        goto Cleanup;
    }
    hr = (HRESULT)NCryptSignHash(hKey, &padding, rgbHash, sizeof(rgbHash), rgbSignature, sizeof(rgbSignature), &cbSignature,
        BCRYPT_PAD_PKCS1 | NCRYPT_SILENT_FLAG);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"NCryptSignHash(silent)");
        goto Cleanup;
    }
    if (!CryptImportPublicKeyInfoEx2(X509_ASN_ENCODING, &pCert->pCertInfo->SubjectPublicKeyInfo, 0, NULL, &hPublic))
    {
        hr = NK_TRACE_HR(NkHrLast(), L"CryptImportPublicKeyInfoEx2");
        goto Cleanup;
    }
    status = BCryptVerifySignature(hPublic, &padding, rgbHash, sizeof(rgbHash), rgbSignature, cbSignature, BCRYPT_PAD_PKCS1);
    if (!BCRYPT_SUCCESS(status))
    {
        hr = NK_TRACE_HR(NK_E_KEY_MISMATCH, L"BCryptVerifySignature: 0x%08X", (DWORD)status);
        goto Cleanup;
    }

Cleanup:
    if (hPublic != NULL)
    {
        (VOID)BCryptDestroyKey(hPublic);
    }
    return hr;
}

// One container of a reader: S_OK and pFound filled when it holds a crisis
// certificate of the root whose key signs silently, else why not.
_Must_inspect_result_
static HRESULT TryCardKey(_In_ NCRYPT_PROV_HANDLE hProvider, _In_z_ PCWSTR szReader, _In_ const NCryptKeyName* pKeyName, _In_ const NK_ROOT* pRoot,
    _Inout_ NK_FOUND_CARD* pFound)
{
    WCHAR szKey[2 * MAX_PATH + 8];
    NCRYPT_KEY_HANDLE hKey = 0;
    BYTE rgbCert[4096];
    DWORD cbCert = 0;
    PCCERT_CONTEXT pCert = NULL;
    HRESULT hr = StringCchPrintfW(szKey, ARRAYSIZE(szKey), L"\\\\.\\%s\\%s", szReader, pKeyName->pszName);

    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"StringCchPrintfW(key %s of %s)", pKeyName->pszName, szReader);
        goto Cleanup;
    }
    hr = (HRESULT)NCryptOpenKey(hProvider, &hKey, szKey, pKeyName->dwLegacyKeySpec, NCRYPT_SILENT_FLAG);
    if (FAILED(hr))
    {
        // a container that cannot be opened is skipped, as LSASS would
        NK_TRACE(NkTraceWarning, L"NCryptOpenKey(%s) failed: 0x%08X", szKey, (DWORD)hr);
        hKey = 0;
        hr = S_FALSE;
        goto Cleanup;
    }
    hr = (HRESULT)NCryptGetProperty(hKey, NCRYPT_CERTIFICATE_PROPERTY, rgbCert, sizeof(rgbCert), &cbCert, NCRYPT_SILENT_FLAG);
    if (FAILED(hr))
    {
        // a container without certificate is not a crisis card
        NK_TRACE(NkTraceVerbose, L"NCryptGetProperty(%s, certificate) failed: 0x%08X", szKey, (DWORD)hr);
        hr = S_FALSE;
        goto Cleanup;
    }
    pCert = CertCreateCertificateContext(X509_ASN_ENCODING, rgbCert, cbCert);
    if (pCert == NULL)
    {
        hr = NK_TRACE_HR(NK_E_BAD_FORMAT, L"CertCreateCertificateContext(%s): 0x%08X", szKey, (DWORD)NkHrLast());
        goto Cleanup;
    }
    hr = CheckCrisisCertificate(pCert, pRoot);
    if (FAILED(hr))
    {
        NK_TRACE(NkTraceInfo, L"%s: not a crisis certificate of this root: 0x%08X", szKey, (DWORD)hr);
        goto Cleanup;
    }
    hr = SignsSilently(hKey, pCert);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    hr = StringCchCopyW(pFound->szReader, ARRAYSIZE(pFound->szReader), szReader);
    if (SUCCEEDED(hr))
    {
        hr = StringCchCopyW(pFound->szContainer, ARRAYSIZE(pFound->szContainer), pKeyName->pszName);
    }
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"StringCchCopyW(reader %s, container %s)", szReader, pKeyName->pszName);
        goto Cleanup;
    }
    pFound->dwKeySpec = (pKeyName->dwLegacyKeySpec != 0) ? pKeyName->dwLegacyKeySpec : AT_KEYEXCHANGE;
    pFound->pCert = pCert;
    pCert = NULL;

Cleanup:
    if (pCert != NULL)
    {
        (VOID)CertFreeCertificateContext(pCert);
    }
    if (hKey != 0)
    {
        (VOID)NCryptFreeObject(hKey);
    }
    return hr;
}

// Containers of a reader through the smart card KSP: the minidriver must be
// registered for the card for any to be listed. *phrCertificate: S_OK when one
// qualifies, else why the last one seen did not (S_FALSE: none seen).
_Must_inspect_result_
static HRESULT FindCardKey(_In_ NCRYPT_PROV_HANDLE hProvider, _In_z_ PCWSTR szReader, _In_ const NK_ROOT* pRoot, _Inout_ NK_FOUND_CARD* pFound,
    _Out_ HRESULT* phrCertificate)
{
    WCHAR szScope[MAX_PATH + 8];
    NCryptKeyName* pKeyName = NULL;
    PVOID pvState = NULL;
    HRESULT hr = S_OK;

    *phrCertificate = S_FALSE;
    hr = StringCchPrintfW(szScope, ARRAYSIZE(szScope), L"\\\\.\\%s\\", szReader);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"StringCchPrintfW(scope of %s)", szReader);
        goto Cleanup;
    }
    while (pFound->pCert == NULL)
    {
        hr = (HRESULT)NCryptEnumKeys(hProvider, szScope, &pKeyName, &pvState, NCRYPT_SILENT_FLAG);
        if (hr == NTE_NO_MORE_ITEMS)
        {
            hr = S_OK;
            break;
        }
        if (FAILED(hr))
        {
            NK_TRACE_HR(hr, L"NCryptEnumKeys(%s)", szScope);
            pKeyName = NULL;
            goto Cleanup;
        }
        HRESULT hrKey = TryCardKey(hProvider, szReader, pKeyName, pRoot, pFound);
        if (hrKey == S_OK)
        {
            *phrCertificate = S_OK;
        }
        else if (FAILED(hrKey))
        {
            *phrCertificate = hrKey;
        }
        (VOID)NCryptFreeBuffer(pKeyName);
        pKeyName = NULL;
    }

Cleanup:
    if (pKeyName != NULL)
    {
        (VOID)NCryptFreeBuffer(pKeyName);
    }
    if (pvState != NULL)
    {
        (VOID)NCryptFreeBuffer(pvState);
    }
    return hr;
}

// The NeversKey of the TPM (token.c): its user store entry, its key signs silently.
_Must_inspect_result_
static HRESULT FindTpmKey(_In_ const NK_ROOT* pRoot, _Inout_ NK_FOUND_CARD* pFound)
{
    PCCERT_CONTEXT pCert = NULL;
    NCRYPT_PROV_HANDLE hProvider = 0;
    NCRYPT_KEY_HANDLE hKey = 0;
    HRESULT hr = NkTokenFindTpmCertificate(pRoot, &pCert);

    if (FAILED(hr))
    {
        NK_TRACE(NkTraceInfo, L"no NeversKey of this root in the TPM: 0x%08X", (DWORD)hr);
        pCert = NULL;
        goto Cleanup;
    }
    hr = CheckCrisisCertificate(pCert, pRoot);
    if (FAILED(hr))
    {
        NK_TRACE(NkTraceInfo, L"the certificate of the TPM is not a crisis certificate of this root: 0x%08X", (DWORD)hr);
        goto Cleanup;
    }
    hr = NkTokenOpenTpmKey(&hProvider, &hKey);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"NkTokenOpenTpmKey");
        hProvider = 0;
        hKey = 0;
        goto Cleanup;
    }
    hr = SignsSilently(hKey, pCert);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    hr = StringCchCopyW(pFound->szReader, ARRAYSIZE(pFound->szReader), L"the TPM");
    if (SUCCEEDED(hr))
    {
        hr = StringCchCopyW(pFound->szContainer, ARRAYSIZE(pFound->szContainer), NkTpmKeyName());
    }
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"StringCchCopyW(TPM key name)");
        goto Cleanup;
    }
    pFound->dwKeySpec = 0;
    pFound->pCert = pCert;
    pFound->fTpm = TRUE;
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
    if (pCert != NULL)
    {
        (VOID)CertFreeCertificateContext(pCert);
    }
    return hr;
}

// a card is present in the reader, and a minidriver is registered for it
_Must_inspect_result_
static HRESULT CardInReader(_In_ NK_CONNECT_RUN* pRun, _In_ SCARDCONTEXT hContext, _In_z_ PCWSTR szReader, _Out_ BOOL* pfPresent)
{
    SCARD_READERSTATEW state = { 0 };
    LPWSTR pszCards = NULL;
    DWORD cchCards = SCARD_AUTOALLOCATE;
    WCHAR szAtr[2 * 36 + 1];
    HRESULT hr = S_OK;

    *pfPresent = FALSE;
    state.szReader = szReader;
    LONG status = SCardGetStatusChangeW(hContext, 0, &state, 1);
    if (status != SCARD_S_SUCCESS)
    {
        NK_TRACE(NkTraceWarning, L"SCardGetStatusChangeW(%s) failed: 0x%08X", szReader, (DWORD)status);
        hr = S_FALSE;
        goto Cleanup;
    }
    if ((state.dwEventState & SCARD_STATE_PRESENT) == 0)
    {
        hr = S_FALSE;
        goto Cleanup;
    }
    *pfPresent = TRUE;
    status = SCardListCardsW(hContext, state.rgbAtr, NULL, 0, (LPWSTR)&pszCards, &cchCards);
    if (status != SCARD_S_SUCCESS || pszCards == NULL || pszCards[0] == L'\0')
    {
        NkHex(state.rgbAtr, min(state.cbAtr, 36), szAtr, ARRAYSIZE(szAtr));
        szAtr[ARRAYSIZE(szAtr) - 1] = L'\0';
        hr = (HRESULT)SCARD_E_UNKNOWN_CARD;
        NK_TRACE(NkTraceWarning, L"SCardListCardsW(%s, ATR %s): 0x%08X, no minidriver", szReader, szAtr, (DWORD)status);
        NK_STEP(pRun, NkStepWarning, L"%s: no minidriver registered for the card (ATR %s).", szReader, szAtr);
        goto Cleanup;
    }

Cleanup:
    if (pszCards != NULL)
    {
        (VOID)SCardFreeMemory(hContext, pszCards);
    }
    return hr;
}

// The first qualifying card of the readers; else why not, *pfCard: a card was
// present in some reader.
_Must_inspect_result_
static HRESULT FindCardInReaders(_In_ NK_CONNECT_RUN* pRun, _In_ const NK_ROOT* pRoot, _Inout_ NK_FOUND_CARD* pFound, _Out_ BOOL* pfCard)
{
    SCARDCONTEXT hContext = 0;
    LPWSTR pszReaders = NULL;
    DWORD cchReaders = SCARD_AUTOALLOCATE;
    NCRYPT_PROV_HANDLE hProvider = 0;
    HRESULT hrReason = (HRESULT)SCARD_E_NO_SMARTCARD;
    HRESULT hr = S_OK;

    *pfCard = FALSE;
    LONG status = SCardEstablishContext(SCARD_SCOPE_USER, NULL, NULL, &hContext);
    if (status != SCARD_S_SUCCESS)
    {
        hContext = 0;
    }
    else
    {
        status = SCardListReadersW(hContext, NULL, (LPWSTR)&pszReaders, &cchReaders);
    }
    if (status == SCARD_S_SUCCESS && pszReaders == NULL)
    {
        status = SCARD_E_NO_READERS_AVAILABLE;
    }
    if (status != SCARD_S_SUCCESS)
    {
        NK_TRACE(NkTraceInfo, L"no smart card reader: 0x%08X", (DWORD)status);
        hr = (status == SCARD_E_NO_SERVICE) ? (HRESULT)SCARD_E_NO_SERVICE : (HRESULT)SCARD_E_NO_READERS_AVAILABLE;
        goto Cleanup;
    }
    hr = (HRESULT)NCryptOpenStorageProvider(&hProvider, MS_SMART_CARD_KEY_STORAGE_PROVIDER, 0);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"NCryptOpenStorageProvider(%s)", MS_SMART_CARD_KEY_STORAGE_PROVIDER);
        hProvider = 0;
        goto Cleanup;
    }
    for (LPWSTR p = pszReaders; *p != L'\0' && pFound->pCert == NULL; p += wcslen(p) + 1)
    {
        BOOL fPresent = FALSE;
        HRESULT hrCertificate = S_FALSE;
        HRESULT hrReader = CardInReader(pRun, hContext, p, &fPresent);
        *pfCard = *pfCard || fPresent;
        if (hrReader != S_OK)
        {
            if (FAILED(hrReader))
            {
                hrReason = hrReader;
            }
            continue;
        }
        hrReader = FindCardKey(hProvider, p, pRoot, pFound, &hrCertificate);
        if (FAILED(hrReader))
        {
            hrReason = hrReader;
        }
        else if (FAILED(hrCertificate))
        {
            hrReason = hrCertificate;
        }
    }
    hr = (pFound->pCert == NULL) ? hrReason : S_OK;

Cleanup:
    if (hProvider != 0)
    {
        (VOID)NCryptFreeObject(hProvider);
    }
    if (pszReaders != NULL)
    {
        (VOID)SCardFreeMemory(hContext, pszReaders);
    }
    if (hContext != 0)
    {
        (VOID)SCardReleaseContext(hContext);
    }
    return hr;
}

_Must_inspect_result_
HRESULT NkConnectFindCard(_In_ NK_CONNECT_RUN* pRun, _In_ const NK_ROOT* pRoot, _Out_ NK_FOUND_CARD* pFound)
{
    WCHAR szError[256];
    BOOL fCard = FALSE;
    HRESULT hr = S_OK;

    ZeroMemory(pFound, sizeof(*pFound));
    HRESULT hrReason = FindCardInReaders(pRun, pRoot, pFound, &fCard);
    if (SUCCEEDED(hrReason) && pFound->pCert != NULL)
    {
        goto Cleanup;
    }
    if (SUCCEEDED(FindTpmKey(pRoot, pFound)))
    {
        goto Cleanup;
    }
    hr = FAILED(hrReason) ? hrReason : (HRESULT)SCARD_E_NO_SMARTCARD;
    if (hr == SCARD_E_NO_READERS_AVAILABLE || hr == SCARD_E_NO_SERVICE)
    {
        NK_STEP_FAILED(pRun, hr, L"No NeversKey: no smart card reader and no NeversKey in the TPM (install EIDVirtual and plug in the USB key, "
            L"or insert the PIV card).");
        goto Cleanup;
    }
    NkFormatError(hr, szError, ARRAYSIZE(szError));
    if (fCard)
    {
        NK_STEP_FAILED(pRun, hr, L"No usable crisis card of this root: %s", szError);
    }
    else
    {
        NK_STEP_FAILED(pRun, hr, L"No card in any reader, no NeversKey in the TPM: %s", szError);
    }

Cleanup:
    return hr;
}

VOID NkConnectFreeCard(_Inout_ NK_FOUND_CARD* pCard)
{
    if (pCard->pCert != NULL)
    {
        (VOID)CertFreeCertificateContext(pCard->pCert);
        pCard->pCert = NULL;
    }
}
