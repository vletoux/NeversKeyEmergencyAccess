// Rights of an acceptor certificate: whether it may be pinned in Local Cert
// Issuer. And the walk over the files of an input folder (shares, images).

#include "nk.h"
#include <strsafe.h>

// A certificate that can issue certificates: once pinned in Local Cert Issuer,
// whoever holds its key could issue logon certificates for every local account.
BOOL NkHasCaRights(_In_ PCCERT_CONTEXT pCert)
{
    PCERT_INFO pCertInfo = pCert->pCertInfo;
    CERT_BASIC_CONSTRAINTS2_INFO* pInfo = NULL;
    DWORD cb = 0;
    BYTE usage[2] = { 0 };
    BOOL fCa = FALSE;

    PCERT_EXTENSION pExtension = CertFindExtension(szOID_BASIC_CONSTRAINTS2, pCertInfo->cExtension, pCertInfo->rgExtension);
    if (pExtension != NULL)
    {
        if (!CryptDecodeObjectEx(X509_ASN_ENCODING, X509_BASIC_CONSTRAINTS2, pExtension->Value.pbData, pExtension->Value.cbData,
            CRYPT_DECODE_ALLOC_FLAG, NULL, &pInfo, &cb))
        {
            // undecodable: not trusted
            NK_TRACE(NkTraceWarning, L"CryptDecodeObjectEx(basic constraints) failed: 0x%08X, taken as a CA", (DWORD)NkHrLast());
            fCa = TRUE;
            goto Cleanup;
        }
        if (pInfo->fCA)
        {
            fCa = TRUE;
            goto Cleanup;
        }
    }
    if (CertFindExtension(szOID_BASIC_CONSTRAINTS, pCertInfo->cExtension, pCertInfo->rgExtension) != NULL)
    {
        // the old form is not decoded here: refused
        fCa = TRUE;
        goto Cleanup;
    }
    // no key usage extension: FALSE, and the certificate is not a CA by its constraints
    if (CertGetIntendedKeyUsage(X509_ASN_ENCODING, pCertInfo, usage, sizeof(usage)) && (usage[0] & CERT_KEY_CERT_SIGN_KEY_USAGE) != 0)
    {
        fCa = TRUE;
        goto Cleanup;
    }

Cleanup:
    (VOID)LocalFree(pInfo);
    return fCa;
}

// the files of the folder szInput, not its subfolders
_Must_inspect_result_
static HRESULT ForEachFolderFile(_In_z_ PCWSTR szInput, _In_ PFN_NK_INPUT_FILE pfnFile, _In_ PVOID pvContext)
{
    WCHAR szPattern[MAX_PATH];
    WCHAR szPath[MAX_PATH];
    WIN32_FIND_DATAW data;
    HANDLE hFind = INVALID_HANDLE_VALUE;
    HRESULT hr = S_OK;

    hr = NkPathCombine(szPattern, ARRAYSIZE(szPattern), szInput, L"*");
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"NkPathCombine(%s, *)", szInput);
        goto Cleanup;
    }
    hFind = FindFirstFileW(szPattern, &data);
    if (hFind == INVALID_HANDLE_VALUE)
    {
        hr = NK_TRACE_HR(NkHrLast(), L"FindFirstFileW(%s)", szPattern);
        goto Cleanup;
    }
    for (;;)
    {
        if ((data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0)
        {
            hr = NkPathCombine(szPath, ARRAYSIZE(szPath), szInput, data.cFileName);
            if (FAILED(hr))
            {
                NK_TRACE_HR(hr, L"NkPathCombine(%s, %s)", szInput, data.cFileName);
                goto Cleanup;
            }
            hr = pfnFile(szPath, pvContext);
            if (FAILED(hr))
            {
                goto Cleanup;
            }
        }
        if (!FindNextFileW(hFind, &data))
        {
            DWORD dwError = GetLastError();
            if (dwError != ERROR_NO_MORE_FILES)
            {
                hr = NK_TRACE_WIN32(dwError, L"FindNextFileW(%s)", szPattern);
            }
            break;
        }
    }

Cleanup:
    if (hFind != INVALID_HANDLE_VALUE)
    {
        (VOID)FindClose(hFind);
    }
    return hr;
}

// Calls pfnFile for szInput, or for every file of szInput when it is a folder.
_Must_inspect_result_
HRESULT NkForEachInputFile(_In_z_ PCWSTR szInput, _In_ PFN_NK_INPUT_FILE pfnFile, _In_ PVOID pvContext)
{
    HRESULT hr = S_OK;

    DWORD dwAttributes = GetFileAttributesW(szInput);
    if (dwAttributes == INVALID_FILE_ATTRIBUTES)
    {
        hr = NK_TRACE_HR(NkHrLast(), L"GetFileAttributesW(%s)", szInput);
        goto Cleanup;
    }
    if ((dwAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0)
    {
        hr = pfnFile(szInput, pvContext);
    }
    else
    {
        hr = ForEachFolderFile(szInput, pfnFile, pvContext);
    }

Cleanup:
    return hr;
}
