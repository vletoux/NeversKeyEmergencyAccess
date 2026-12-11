// Collecting a backup read as QR codes or text: a root QR code, or the shares of
// a split until there are enough of them. Fed by text files, images and camera
// frames alike.

#include "nk.h"
#include <wincodec.h>
#include <strsafe.h>

_Must_inspect_result_
HRESULT NkCollectorInit(_Out_ NK_COLLECTOR* pCollector, _In_opt_z_ PCWSTR szCertFile, _In_opt_ PFN_NK_SHARE_PASSPHRASE pfnPassphrase,
    _In_opt_ PFN_NK_COLLECT_EVENT pfnEvent, _In_opt_ PVOID pvContext)
{
    HRESULT hr = S_OK;

    ZeroMemory(pCollector, sizeof(*pCollector));
    pCollector->pfnPassphrase = pfnPassphrase;
    pCollector->pfnEvent = pfnEvent;
    pCollector->pvContext = pvContext;
    if (szCertFile != NULL && szCertFile[0] != L'\0')
    {
        hr = NkLoadRootCertificateFile(szCertFile, &pCollector->Expected);
        if (FAILED(hr))
        {
            goto Cleanup;
        }
        pCollector->fExpected = TRUE;
    }
    hr = NkShareSetInit(&pCollector->Shares);
    if (FAILED(hr))
    {
        goto Cleanup;
    }

Cleanup:
    if (FAILED(hr))
    {
        NkCollectorFree(pCollector);
    }
    return hr;
}

VOID NkCollectorFree(_Inout_ NK_COLLECTOR* pCollector)
{
    NkFreeRoot(&pCollector->Expected);
    NkShareSetFree(&pCollector->Shares);
    if (pCollector->pszRootQr != NULL)
    {
        // a root QR code is the key itself when the passphrase is empty
        SecureZeroMemory(pCollector->pszRootQr, strlen(pCollector->pszRootQr));
        NkFree(pCollector->pszRootQr);
    }
    ZeroMemory(pCollector, sizeof(*pCollector));
}

BOOL NkCollectorDone(_In_ const NK_COLLECTOR* pCollector)
{
    return pCollector->pszRootQr != NULL ||
        (pCollector->Shares.cShares > 0 && pCollector->Shares.cShares >= pCollector->Shares.Threshold);
}

// the source to reload the root from once done
VOID NkCollectorSource(_In_ const NK_COLLECTOR* pCollector, _Out_ NK_ROOT_SOURCE* pSource)
{
    ZeroMemory(pSource, sizeof(*pSource));
    if (pCollector->pszRootQr != NULL)
    {
        pSource->pszQrText = pCollector->pszRootQr;
    }
    else
    {
        pSource->pShares = &pCollector->Shares;
    }
}

static VOID Event(_Inout_ NK_COLLECTOR* pCollector, _In_opt_ const NK_SHARE_INFO* pInfo, _In_ HRESULT hr)
{
    pCollector->hrLast = hr;
    if (pCollector->pfnEvent != NULL)
    {
        pCollector->pfnEvent(pCollector->pvContext, pInfo, hr, pCollector->Shares.cShares);
    }
}

// a root QR code: kept as is, its passphrase is checked when the root is reloaded
_Must_inspect_result_
static HRESULT CollectRootQr(_Inout_ NK_COLLECTOR* pCollector, _In_z_ PCSTR szText)
{
    size_t cchText = strlen(szText) + 1;
    HRESULT hr = S_OK;

    if (pCollector->Shares.cShares > 0)
    {
        hr = NK_TRACE_HR(NK_E_OTHER_SHARE_SET, L"a root QR code among the shares of a split");
        goto Cleanup;
    }
    pCollector->pszRootQr = (PSTR)NkAlloc(cchText);
    if (pCollector->pszRootQr == NULL)
    {
        hr = NK_TRACE_HR(E_OUTOFMEMORY, L"NkAlloc(%Iu bytes)", cchText);
        goto Cleanup;
    }
    hr = StringCchCopyA(pCollector->pszRootQr, cchText, szText);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"StringCchCopyA(root QR code)");
        NkFree(pCollector->pszRootQr);
        pCollector->pszRootQr = NULL;
        goto Cleanup;
    }

Cleanup:
    return hr;
}

// A share: its passphrase asked if it has one, then added to the set.
// *pfInspected: pInfo describes the share. *pfEvent: FALSE when the share is
// already there, a page the camera sees again.
_Must_inspect_result_
static HRESULT CollectShare(_Inout_ NK_COLLECTOR* pCollector, _In_z_ PCSTR szText, _Out_ NK_SHARE_INFO* pInfo, _Out_ BOOL* pfInspected,
    _Out_ BOOL* pfEvent)
{
    const NK_ROOT* pExpected = pCollector->fExpected ? &pCollector->Expected : NULL;
    WCHAR szPass[NK_MAX_PASSPHRASE + 1];
    HRESULT hr = S_OK;

    *pfInspected = FALSE;
    *pfEvent = TRUE;
    szPass[0] = L'\0';
    hr = NkShareInspect(szText, pExpected, pInfo);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    *pfInspected = TRUE;
    if (NkShareSetHas(&pCollector->Shares, pInfo->Index))
    {
        *pfEvent = FALSE;
        goto Cleanup;
    }
    if (pInfo->fPassphrase &&
        (pCollector->pfnPassphrase == NULL || !pCollector->pfnPassphrase(pCollector->pvContext, pInfo, szPass, ARRAYSIZE(szPass))))
    {
        hr = HRESULT_FROM_WIN32(ERROR_CANCELLED);
        NK_TRACE(NkTraceInfo, L"share %u: no passphrase given", (UINT)pInfo->Index);
        goto Cleanup;
    }
    hr = NkShareAdd(&pCollector->Shares, pExpected, szText, szPass);
    if (FAILED(hr))
    {
        goto Cleanup;
    }

Cleanup:
    SecureZeroMemory(szPass, sizeof(szPass));
    return hr;
}

BOOL WINAPI NkCollectText(_In_opt_ PVOID pv, _In_z_ PCSTR szText, _In_reads_opt_(4) const POINT* rgCorners)
{
    NK_COLLECTOR* pCollector = (NK_COLLECTOR*)pv;
    NK_SHARE_INFO info;
    BOOL fInspected = FALSE;
    BOOL fEvent = TRUE;
    BOOL fMore = FALSE;
    HRESULT hr = S_OK;

    UNREFERENCED_PARAMETER(rgCorners);
    if (pCollector == NULL || NkCollectorDone(pCollector))
    {
        goto Cleanup;
    }
    switch (NkBackupKind(szText))
    {
    case NkBackupRootQr:
        hr = CollectRootQr(pCollector, szText);
        Event(pCollector, NULL, hr);
        // a root QR code read: done; one that does not belong with the shares: keep reading
        fMore = (hr == NK_E_OTHER_SHARE_SET);
        break;
    case NkBackupShare:
        hr = CollectShare(pCollector, szText, &info, &fInspected, &fEvent);
        // a share already there is no event: S_OK, nothing new
        if (FAILED(hr) || fEvent)
        {
            Event(pCollector, fInspected ? &info : NULL, hr);
        }
        fMore = !NkCollectorDone(pCollector);
        break;
    default:
        // a QR code that is not a NeversKey backup: the operator is told
        Event(pCollector, NULL, NK_E_BAD_FORMAT);
        fMore = TRUE;
        break;
    }

Cleanup:
    return fMore;
}

static BOOL HasExtension(_In_z_ PCWSTR szPath, _In_reads_(cExt) const PCWSTR* rgszExt, _In_ DWORD cExt)
{
    PCWSTR szDot = wcsrchr(szPath, L'.');
    BOOL fMatch = FALSE;

    for (DWORD i = 0; szDot != NULL && i < cExt && !fMatch; i++)
    {
        fMatch = _wcsicmp(szDot, rgszExt[i]) == 0;
    }
    return fMatch;
}

_Must_inspect_result_
static HRESULT CollectFile(_In_z_ PCWSTR szPath, _In_ PVOID pv)
{
    static const PCWSTR rgszImage[] = { L".png", L".jpg", L".jpeg", L".bmp", L".gif", L".tif", L".tiff" };
    static const PCWSTR rgszText[] = { L".txt" };
    NK_COLLECTOR* pCollector = (NK_COLLECTOR*)pv;
    PBYTE pbText = NULL;
    DWORD cbText = 0;
    HRESULT hr = S_OK;

    if (NkCollectorDone(pCollector))
    {
        goto Cleanup;
    }
    if (HasExtension(szPath, rgszImage, ARRAYSIZE(rgszImage)))
    {
        hr = NkQrReadImageFile(szPath, NkCollectText, pCollector);
        if (hr == NK_E_NO_QR || hr == WINCODEC_ERR_COMPONENTNOTFOUND)
        {
            // an image without a NeversKey QR code is not an error in a folder
            NK_TRACE(NkTraceVerbose, L"%s: no QR code (0x%08X)", szPath, (DWORD)hr);
            hr = S_OK;
        }
        goto Cleanup;
    }
    if (!HasExtension(szPath, rgszText, ARRAYSIZE(rgszText)))
    {
        goto Cleanup;
    }
    hr = NkReadFile(szPath, &pbText, &cbText);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"backup text file %s", szPath);
        goto Cleanup;
    }
    // the text files of the backups start with "NK:"; others are skipped
    if (cbText >= 3 && memcmp(pbText, "NK:", 3) == 0)
    {
        // NkReadFile allocates one more zeroed byte: the text is terminated.
        // The result only says whether more codes are wanted, which the next
        // file finds out again: each text file holds one code.
        (VOID)NkCollectText(pCollector, (PCSTR)pbText, NULL);
    }

Cleanup:
    if (pbText != NULL)
    {
        SecureZeroMemory(pbText, cbText);
        NkFree(pbText);
    }
    return hr;
}

_Must_inspect_result_
HRESULT NkCollectPath(_Inout_ NK_COLLECTOR* pCollector, _In_z_ PCWSTR szFileOrFolder)
{
    HRESULT hr = NkForEachInputFile(szFileOrFolder, CollectFile, pCollector);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    if (!NkCollectorDone(pCollector))
    {
        hr = (pCollector->Shares.cShares > 0) ? NK_E_MISSING_SHARES : NK_E_NO_QR;
        NK_TRACE_HR(hr, L"%s: %lu share(s), no complete backup", szFileOrFolder, pCollector->Shares.cShares);
        goto Cleanup;
    }

Cleanup:
    return hr;
}
