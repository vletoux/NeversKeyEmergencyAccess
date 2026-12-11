// Text forms of certificates and times (cert_format.h).

#include "nk.h"
#include "cert_format.h"
#include <strsafe.h>

_Must_inspect_result_
HRESULT NkCertSha1Text(_In_ PCCERT_CONTEXT pCert, _Out_writes_z_(NK_SHA1_HEX_CCH) PWSTR szSha1)
{
    BYTE rgbSha1[20];
    DWORD cbSha1 = sizeof(rgbSha1);
    HRESULT hr = S_OK;

    szSha1[0] = L'\0';
    if (!CertGetCertificateContextProperty(pCert, CERT_SHA1_HASH_PROP_ID, rgbSha1, &cbSha1))
    {
        hr = NK_TRACE_HR(NkHrLast(), L"CertGetCertificateContextProperty(CERT_SHA1_HASH_PROP_ID)");
        goto Cleanup;
    }
    NkHex(rgbSha1, cbSha1, szSha1, NK_SHA1_HEX_CCH);

Cleanup:
    szSha1[NK_SHA1_HEX_CCH - 1] = L'\0';
    return hr;
}

_Must_inspect_result_
HRESULT NkCertSha256Text(_In_ PCCERT_CONTEXT pCert, _Out_writes_z_(NK_SHA256_HEX_CCH) PWSTR szSha256)
{
    BYTE rgbSha256[32];
    DWORD cbSha256 = sizeof(rgbSha256);
    HRESULT hr = S_OK;

    szSha256[0] = L'\0';
    if (!CryptHashCertificate2(BCRYPT_SHA256_ALGORITHM, 0, NULL, pCert->pbCertEncoded, pCert->cbCertEncoded, rgbSha256, &cbSha256))
    {
        hr = NK_TRACE_HR(NkHrLast(), L"CryptHashCertificate2(SHA-256)");
        goto Cleanup;
    }
    NkHex(rgbSha256, cbSha256, szSha256, NK_SHA256_HEX_CCH);

Cleanup:
    szSha256[NK_SHA256_HEX_CCH - 1] = L'\0';
    return hr;
}

_Must_inspect_result_
HRESULT NkFileTimeText(_In_ const FILETIME* pft, _In_ DWORD dwFlags, _Out_writes_z_(cch) PWSTR sz, _In_ DWORD cch)
{
    SYSTEMTIME stUtc;
    SYSTEMTIME st;
    HRESULT hr = S_OK;

    sz[0] = L'\0';
    if (!FileTimeToSystemTime(pft, &stUtc))
    {
        hr = NK_TRACE_HR(NkHrLast(), L"FileTimeToSystemTime(0x%08X%08X)", pft->dwHighDateTime, pft->dwLowDateTime);
        goto Cleanup;
    }
    st = stUtc;
    // the daylight saving time of that date, not the one of today that FileTimeToLocalFileTime applies
    if ((dwFlags & NK_TIME_LOCAL) != 0 && !SystemTimeToTzSpecificLocalTime(NULL, &stUtc, &st))
    {
        hr = NK_TRACE_HR(NkHrLast(), L"SystemTimeToTzSpecificLocalTime");
        goto Cleanup;
    }
    if ((dwFlags & NK_TIME_MINUTES) != 0)
    {
        hr = StringCchPrintfW(sz, cch, L"%04u-%02u-%02u %02u:%02u", st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute);
    }
    else
    {
        hr = StringCchPrintfW(sz, cch, L"%04u-%02u-%02u", st.wYear, st.wMonth, st.wDay);
    }
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"StringCchPrintfW(date, %lu characters)", cch);
        goto Cleanup;
    }

Cleanup:
    if (FAILED(hr))
    {
        sz[0] = L'\0';
    }
    return hr;
}

VOID NkFileTimeDisplay(_In_ const FILETIME* pft, _In_ DWORD dwFlags, _Out_writes_z_(cch) PWSTR sz, _In_range_(>, 0) DWORD cch)
{
    if (FAILED(NkFileTimeText(pft, dwFlags, sz, cch)))
    {
        // text shown to the user, the failure traced at its origin
        (VOID)StringCchCopyW(sz, cch, L"?");
    }
}

_Must_inspect_result_
HRESULT NkCertStoreBlob(_In_ PCCERT_CONTEXT pCert, _Outptr_result_bytebuffer_(*pcbBlob) PBYTE* ppbBlob, _Out_ DWORD* pcbBlob)
{
    PBYTE pbBlob = NULL;
    DWORD cbBlob = 0;
    HRESULT hr = S_OK;

    *ppbBlob = NULL;
    *pcbBlob = 0;
    if (!CertSerializeCertificateStoreElement(pCert, 0, NULL, &cbBlob))
    {
        hr = NK_TRACE_HR(NkHrLast(), L"CertSerializeCertificateStoreElement(size)");
        goto Cleanup;
    }
    pbBlob = (PBYTE)NkAlloc(cbBlob);
    if (pbBlob == NULL)
    {
        hr = NK_TRACE_HR(E_OUTOFMEMORY, L"NkAlloc(%lu bytes)", cbBlob);
        goto Cleanup;
    }
    if (!CertSerializeCertificateStoreElement(pCert, 0, pbBlob, &cbBlob))
    {
        hr = NK_TRACE_HR(NkHrLast(), L"CertSerializeCertificateStoreElement");
        goto Cleanup;
    }
    *ppbBlob = pbBlob;
    *pcbBlob = cbBlob;
    pbBlob = NULL;

Cleanup:
    NkFree(pbBlob);
    return hr;
}
