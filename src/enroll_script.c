// The enrolment script of a root (scripts\Enroll.ps1, embedded as a
// resource): the values of the root are put in its placeholders. Public data
// only. The script is exported for machines that do not run NeversKey; the
// "acceptor" fix does the same natively (acceptor_cert.c).

#include "nk.h"
#include "cert_format.h"
#include "resource_ids.h"
#include "version.h"
#include <strsafe.h>

typedef struct _NK_PLACEHOLDER {
    PCWSTR szKey;
    PCWSTR szValue;
} NK_PLACEHOLDER;

// the resource, ASCII, as text (NkFree)
_Must_inspect_result_
static HRESULT LoadScript(_In_ int idResource, _Outptr_result_z_ PWSTR* ppszScript)
{
    HRSRC hResource = NULL;
    HGLOBAL hGlobal = NULL;
    PCSTR pbResource = NULL;
    PWSTR pszScript = NULL;
    DWORD cb = 0;
    HRESULT hr = S_OK;

    *ppszScript = NULL;
    hResource = FindResourceW(NULL, MAKEINTRESOURCEW(idResource), MAKEINTRESOURCEW(10)); // RT_RCDATA
    if (hResource == NULL)
    {
        hr = NK_TRACE_HR(NkHrLast(), L"FindResourceW(%d)", idResource);
        goto Cleanup;
    }
    cb = SizeofResource(NULL, hResource);
    hGlobal = LoadResource(NULL, hResource);
    if (hGlobal != NULL)
    {
        pbResource = (PCSTR)LockResource(hGlobal);
    }
    if (pbResource == NULL || cb == 0)
    {
        hr = NK_TRACE_WIN32(ERROR_RESOURCE_DATA_NOT_FOUND, L"LoadResource(%d, %lu bytes)", idResource, cb);
        goto Cleanup;
    }
    pszScript = (PWSTR)NkAlloc(((SIZE_T)cb + 1) * sizeof(WCHAR));
    if (pszScript == NULL)
    {
        hr = NK_TRACE_HR(E_OUTOFMEMORY, L"NkAlloc(%lu characters)", cb + 1);
        goto Cleanup;
    }
    for (DWORD i = 0; i < cb; i++)
    {
        pszScript[i] = (WCHAR)(BYTE)pbResource[i];
    }
    pszScript[cb] = L'\0';
    *ppszScript = pszScript;
    pszScript = NULL;

Cleanup:
    NkFree(pszScript);
    return hr;
}

// the text up to pEnd, in pieces that fit a stack buffer
static VOID AppendSpan(_Inout_ NK_TEXT* pText, _In_ PCWSTR pBegin, _In_ PCWSTR pEnd)
{
    WCHAR szChunk[512];

    while (pBegin < pEnd)
    {
        size_t cch = min((size_t)(pEnd - pBegin), ARRAYSIZE(szChunk) - 1);
        CopyMemory(szChunk, pBegin, cch * sizeof(WCHAR));
        szChunk[cch] = L'\0';
        NkTextAppend(pText, szChunk);
        pBegin += cch;
    }
}

// pszScript with every __NK_...__ placeholder replaced, in pText
static VOID Expand(_In_z_ PCWSTR pszScript, _In_reads_(cValues) const NK_PLACEHOLDER* rgValue, _In_ DWORD cValues, _Inout_ NK_TEXT* pText)
{
    PCWSTR p = pszScript;

    while (*p != L'\0')
    {
        PCWSTR pNext = wcsstr(p, L"__NK_");
        if (pNext == NULL)
        {
            NkTextAppend(pText, p);
            break;
        }
        AppendSpan(pText, p, pNext);
        p = pNext;
        BOOL fFound = FALSE;
        for (DWORD i = 0; i < cValues && !fFound; i++)
        {
            size_t cchKey = wcslen(rgValue[i].szKey);
            if (wcsncmp(p, rgValue[i].szKey, cchKey) == 0)
            {
                NkTextAppend(pText, rgValue[i].szValue);
                p += cchKey;
                fFound = TRUE;
            }
        }
        if (!fFound)
        {
            NkTextAppend(pText, L"__NK_");
            p += 5;
        }
    }
}

// Resource text with its placeholders replaced, in pText.
_Must_inspect_result_
static HRESULT ExpandScript(_In_ int idResource, _In_ const NK_ROOT* pRoot, _Inout_ NK_TEXT* pText)
{
    WCHAR szSha1[NK_SHA1_HEX_CCH];
    WCHAR szSha256[NK_SHA256_HEX_CCH];
    WCHAR szName[NK_MAX_NAME + 1];
    PBYTE pbBlob = NULL;
    DWORD cbBlob = 0;
    PWSTR pszBlob = NULL;
    PWSTR pszScript = NULL;
    HRESULT hr = NkCertSha1Text(pRoot->pCert, szSha1);

    if (FAILED(hr))
    {
        goto Cleanup;
    }
    NkHex(pRoot->Thumbprint, sizeof(pRoot->Thumbprint), szSha256, ARRAYSIZE(szSha256));
    NkRootName(pRoot, szName, ARRAYSIZE(szName));
    // the name goes between double quotes in a comment
    for (PWSTR p = szName; *p != L'\0'; p++)
    {
        if (*p == L'"' || *p < 0x20)
        {
            *p = L'\'';
        }
    }
    // the root as the "Blob" value of a certificate store holds it, as in the .reg
    hr = NkCertStoreBlob(pRoot->pCert, &pbBlob, &cbBlob);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    pszBlob = (PWSTR)NkAlloc(((SIZE_T)cbBlob * 2 + 1) * sizeof(WCHAR));
    if (pszBlob == NULL)
    {
        hr = NK_TRACE_HR(E_OUTOFMEMORY, L"NkAlloc(%lu bytes of hexadecimal)", cbBlob);
        goto Cleanup;
    }
    NkHex(pbBlob, cbBlob, pszBlob, cbBlob * 2 + 1);
    pszBlob[(SIZE_T)cbBlob * 2] = L'\0';
    hr = LoadScript(idResource, &pszScript);
    if (FAILED(hr))
    {
        goto Cleanup;
    }

    const NK_PLACEHOLDER rgValue[] = {
        { L"__NK_ROOT_NAME__", szName },
        { L"__NK_ROOT_SHA1__", szSha1 },
        { L"__NK_ROOT_SHA256__", szSha256 },
        { L"__NK_ROOT_BLOB__", pszBlob },
        { L"__NK_VERSION__", NK_VERSION_STRING },
    };
    Expand(pszScript, rgValue, ARRAYSIZE(rgValue), pText);
    hr = pText->hr;
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"NkTextAppend(enrolment script)");
        goto Cleanup;
    }

Cleanup:
    NkFree(pszScript);
    NkFree(pszBlob);
    NkFree(pbBlob);
    return hr;
}

_Must_inspect_result_
HRESULT NkRunExportScripts(_In_z_ PCWSTR szCertFile, _In_z_ PCWSTR szDir, _In_ BOOL fReplace, _Out_ NK_SCRIPTS_RESULT* pResult)
{
    NK_ROOT root = { 0 };
    NK_TEXT text = { NULL, 0, 0, S_OK };
    HRESULT hr = S_OK;

    ZeroMemory(pResult, sizeof(*pResult));
    hr = NkPathCombine(pResult->szEnrollFile, ARRAYSIZE(pResult->szEnrollFile), szDir, L"NeversKey-Enroll.ps1");
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"NkPathCombine(%s, NeversKey-Enroll.ps1)", szDir);
        goto Cleanup;
    }
    if (!fReplace && NkFileExists(pResult->szEnrollFile))
    {
        hr = NK_TRACE_WIN32(ERROR_FILE_EXISTS, L"%s", pResult->szEnrollFile);
        goto Cleanup;
    }
    hr = NkLoadRootCertificateFile(szCertFile, &root);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"NkLoadRootCertificateFile(%s)", szCertFile);
        goto Cleanup;
    }
    hr = NkGetEnrollScript(&root, &text);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    hr = NkTextWrite(&text, pResult->szEnrollFile, TRUE, fReplace);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"NkTextWrite(%s)", pResult->szEnrollFile);
        goto Cleanup;
    }

Cleanup:
    NkFree(text.psz);
    NkFreeRoot(&root);
    return hr;
}

_Must_inspect_result_
HRESULT NkGetEnrollScript(_In_ const NK_ROOT* pRoot, _Out_ NK_TEXT* pText)
{
    ZeroMemory(pText, sizeof(*pText));
    return ExpandScript(IDR_ENROLL_PS1, pRoot, pText);
}
