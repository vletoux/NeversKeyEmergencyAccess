// Reading the QR codes of the backups: quirc on a grayscale image, from an
// image file (WIC) or a camera frame (camera.c).

#define COBJMACROS
#include "nk.h"
#include <wincodec.h>
#include <strsafe.h>
#include "quirc.h"

#define NK_QR_TEXT_PREFIX "NK:"
// larger images are refused: 64 MB of gray pixels at most
#define NK_IMAGE_MAX_SIDE 8192

static quirc_decode_error_t DecodeCode(_Inout_ struct quirc_code* pCode, _Out_ struct quirc_data* pData)
{
    quirc_decode_error_t err = quirc_decode(pCode, pData);
    if (err == QUIRC_ERROR_DATA_ECC)
    {
        // seen in a mirror (selfie camera)
        quirc_flip(pCode);
        err = quirc_decode(pCode, pData);
    }
    return err;
}

// the image into the decoder buffer, at full size (scale 1) or reduced by 2 (scale 2)
static VOID FillImage(_In_reads_bytes_(stride * height) const BYTE* pbGray, _In_ int height, _In_ int stride, _In_range_(1, 2) int scale,
    _Out_writes_bytes_all_(w * h) uint8_t* pbImage, _In_ int w, _In_ int h)
{
    UNREFERENCED_PARAMETER(height);
    for (int y = 0; y < h; y++)
    {
        const BYTE* pbRow = pbGray + (SIZE_T)y * scale * stride;
        if (scale == 1)
        {
            CopyMemory(pbImage + (SIZE_T)y * w, pbRow, w);
        }
        else
        {
            for (int x = 0; x < w; x++)
            {
                pbImage[(SIZE_T)y * w + x] =
                    (uint8_t)((pbRow[2 * x] + pbRow[2 * x + 1] + pbRow[stride + 2 * x] + pbRow[stride + 2 * x + 1] + 2) / 4);
            }
        }
    }
}

// code i of the decoder read; a large code turned or in perspective has its
// grid sampled again, until the deadline of a camera frame (0: no deadline)
static quirc_decode_error_t ReadCode(_Inout_ struct quirc* q, _In_ int i, _Out_ struct quirc_code* pCode, _Out_ struct quirc_data* pData,
    _In_ ULONGLONG ullDeadline)
{
    quirc_extract(q, i, pCode);
    quirc_decode_error_t err = DecodeCode(pCode, pData);
    for (int attempt = 1; err != QUIRC_SUCCESS && (ullDeadline == 0 || GetTickCount64() < ullDeadline) &&
        quirc_extract_retry(q, i, attempt, pCode); attempt++)
    {
        err = DecodeCode(pCode, pData);
    }
    return err;
}

// one decoding of the image, at full size (scale 1) or reduced by 2 (scale 2)
_Must_inspect_result_
static HRESULT DecodePass(_In_reads_bytes_(stride * height) const BYTE* pbGray, _In_ int width, _In_ int height, _In_ int stride,
    _In_range_(1, 2) int scale, _In_ PFN_NK_QR_FOUND pfnFound, _In_opt_ PVOID pvContext, _Inout_ DWORD* pcFound, _Inout_ BOOL* pfContinue,
    _In_ ULONGLONG ullDeadline)
{
    struct quirc_code code;
    struct quirc_data data;
    struct quirc* q = NULL;
    uint8_t* pbImage = NULL;
    int w = 0;
    int h = 0;
    HRESULT hr = S_OK;

    q = quirc_new();
    if (q == NULL)
    {
        hr = NK_TRACE_HR(E_OUTOFMEMORY, L"quirc_new");
        goto Cleanup;
    }
    if (quirc_resize(q, width / scale, height / scale) < 0)
    {
        hr = NK_TRACE_HR(E_OUTOFMEMORY, L"quirc_resize(%d x %d)", width / scale, height / scale);
        goto Cleanup;
    }
    pbImage = quirc_begin(q, &w, &h);
    FillImage(pbGray, height, stride, scale, pbImage, w, h);
    quirc_end(q);
    int count = quirc_count(q);
    for (int i = 0; i < count && *pfContinue; i++)
    {
        quirc_decode_error_t err = ReadCode(q, i, &code, &data, ullDeadline);
        if (err == QUIRC_SUCCESS && data.payload_len > (int)sizeof(NK_QR_TEXT_PREFIX) - 1 && data.payload_len < (int)sizeof(data.payload) &&
            memcmp(data.payload, NK_QR_TEXT_PREFIX, sizeof(NK_QR_TEXT_PREFIX) - 1) == 0)
        {
            POINT corners[4];
            for (int c = 0; c < 4; c++)
            {
                corners[c].x = code.corners[c].x * scale;
                corners[c].y = code.corners[c].y * scale;
            }
            data.payload[data.payload_len] = 0;
            (*pcFound)++;
            *pfContinue = pfnFound(pvContext, (PCSTR)data.payload, corners);
        }
        SecureZeroMemory(&data, sizeof(data));
    }

Cleanup:
    SecureZeroMemory(&code, sizeof(code));
    SecureZeroMemory(&data, sizeof(data));
    if (q != NULL)
    {
        // the image of a backup stays in the decoder buffers: wipe them
        pbImage = quirc_begin(q, &w, &h);
        if (pbImage != NULL)
        {
            SecureZeroMemory(pbImage, (SIZE_T)w * h);
        }
        quirc_destroy(q);
    }
    return hr;
}

_Must_inspect_result_
static HRESULT DecodeGray(_In_reads_bytes_(stride * height) const BYTE* pbGray, _In_ int width, _In_ int height, _In_ int stride,
    _In_ PFN_NK_QR_FOUND pfnFound, _In_opt_ PVOID pvContext, _Out_opt_ DWORD* pcFound, _In_ ULONGLONG ullDeadline)
{
    DWORD cFound = 0;
    BOOL fContinue = TRUE;
    HRESULT hr = S_OK;

    if (width <= 0 || height <= 0 || stride < width)
    {
        hr = NK_TRACE_HR(E_INVALIDARG, L"gray image %d x %d, stride %d", width, height, stride);
        goto Cleanup;
    }
    hr = DecodePass(pbGray, width, height, stride, 1, pfnFound, pvContext, &cFound, &fContinue, ullDeadline);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    // modules blurred or aliased at full size often read once reduced
    if (cFound == 0 && width >= 400 && height >= 400)
    {
        hr = DecodePass(pbGray, width, height, stride, 2, pfnFound, pvContext, &cFound, &fContinue, ullDeadline);
        if (FAILED(hr))
        {
            goto Cleanup;
        }
    }

Cleanup:
    if (pcFound != NULL)
    {
        *pcFound = cFound;
    }
    return hr;
}

// every NeversKey QR code of the image, until pfnFound returns FALSE; every way
// of sampling a code seen but not read is tried (an image file, a photo)
_Must_inspect_result_
HRESULT NkQrDecodeGray(_In_reads_bytes_(stride * height) const BYTE* pbGray, _In_ int width, _In_ int height, _In_ int stride,
    _In_ PFN_NK_QR_FOUND pfnFound, _In_opt_ PVOID pvContext, _Out_opt_ DWORD* pcFound)
{
    return DecodeGray(pbGray, width, height, stride, pfnFound, pvContext, pcFound, 0);
}

// a camera frame: the code seen but not read is sampled again for NK_QR_FRAME_MS at
// most (all the ways take about 200 ms on a 1280 x 720 frame), the next frame comes
// soon and the preview waits for this one
#define NK_QR_FRAME_MS 60

_Must_inspect_result_
HRESULT NkQrDecodeFrame(_In_reads_bytes_(stride * height) const BYTE* pbGray, _In_ int width, _In_ int height, _In_ int stride,
    _In_ PFN_NK_QR_FOUND pfnFound, _In_opt_ PVOID pvContext, _Out_opt_ DWORD* pcFound)
{
    return DecodeGray(pbGray, width, height, stride, pfnFound, pvContext, pcFound, GetTickCount64() + NK_QR_FRAME_MS);
}

// the first frame of the image file as 8-bit gray pixels
_Must_inspect_result_
static HRESULT ConvertToGray(_In_ IWICImagingFactory* pFactory, _In_z_ PCWSTR szPath, _Outptr_ IWICFormatConverter** ppConverter)
{
    IWICBitmapDecoder* pDecoder = NULL;
    IWICBitmapFrameDecode* pFrame = NULL;
    IWICFormatConverter* pConverter = NULL;
    HRESULT hr = S_OK;

    *ppConverter = NULL;
    hr = IWICImagingFactory_CreateDecoderFromFilename(pFactory, szPath, NULL, GENERIC_READ, WICDecodeMetadataCacheOnDemand, &pDecoder);
    if (FAILED(hr))
    {
        // also an unknown image format (WINCODEC_ERR_COMPONENTNOTFOUND), skipped in a folder
        NK_TRACE_HR(hr, L"CreateDecoderFromFilename(%s)", szPath);
        goto Cleanup;
    }
    hr = IWICBitmapDecoder_GetFrame(pDecoder, 0, &pFrame);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"IWICBitmapDecoder::GetFrame(%s)", szPath);
        goto Cleanup;
    }
    hr = IWICImagingFactory_CreateFormatConverter(pFactory, &pConverter);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"CreateFormatConverter");
        goto Cleanup;
    }
    hr = IWICFormatConverter_Initialize(pConverter, (IWICBitmapSource*)pFrame, &GUID_WICPixelFormat8bppGray, WICBitmapDitherTypeNone, NULL,
        0.0, WICBitmapPaletteTypeCustom);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"IWICFormatConverter::Initialize(%s, 8 bpp gray)", szPath);
        goto Cleanup;
    }
    *ppConverter = pConverter;
    pConverter = NULL;

Cleanup:
    if (pConverter != NULL)
    {
        (VOID)IWICFormatConverter_Release(pConverter);
    }
    if (pFrame != NULL)
    {
        (VOID)IWICBitmapFrameDecode_Release(pFrame);
    }
    if (pDecoder != NULL)
    {
        (VOID)IWICBitmapDecoder_Release(pDecoder);
    }
    return hr;
}

_Must_inspect_result_
HRESULT NkLoadGrayImage(_In_z_ PCWSTR szPath, _Outptr_result_bytebuffer_(*pWidth * *pHeight) PBYTE* ppbGray, _Out_ int* pWidth,
    _Out_ int* pHeight)
{
    IWICImagingFactory* pFactory = NULL;
    IWICFormatConverter* pConverter = NULL;
    PBYTE pbGray = NULL;
    UINT width = 0;
    UINT height = 0;
    BOOL fUninitialize = FALSE;
    HRESULT hr = S_OK;

    *ppbGray = NULL;
    *pWidth = 0;
    *pHeight = 0;
    hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE);
    if (SUCCEEDED(hr))
    {
        fUninitialize = TRUE;
    }
    else if (hr == RPC_E_CHANGED_MODE)
    {
        // a multithreaded thread: WIC works there as well
        hr = S_OK;
    }
    else
    {
        NK_TRACE_HR(hr, L"CoInitializeEx");
        goto Cleanup;
    }
    hr = CoCreateInstance(&CLSID_WICImagingFactory, NULL, CLSCTX_INPROC_SERVER, &IID_IWICImagingFactory, (PVOID*)&pFactory);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"CoCreateInstance(WICImagingFactory)");
        goto Cleanup;
    }
    hr = ConvertToGray(pFactory, szPath, &pConverter);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    hr = IWICFormatConverter_GetSize(pConverter, &width, &height);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"IWICFormatConverter::GetSize(%s)", szPath);
        goto Cleanup;
    }
    if (width == 0 || height == 0 || width > NK_IMAGE_MAX_SIDE || height > NK_IMAGE_MAX_SIDE)
    {
        hr = NK_TRACE_HR(NK_E_BAD_FORMAT, L"image %s of %u x %u pixels", szPath, width, height);
        goto Cleanup;
    }
    pbGray = (PBYTE)NkAlloc((SIZE_T)width * height);
    if (pbGray == NULL)
    {
        hr = NK_TRACE_HR(E_OUTOFMEMORY, L"NkAlloc(%u x %u pixels)", width, height);
        goto Cleanup;
    }
    hr = IWICFormatConverter_CopyPixels(pConverter, NULL, width, width * height, pbGray);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"IWICFormatConverter::CopyPixels(%s)", szPath);
        goto Cleanup;
    }
    *ppbGray = pbGray;
    *pWidth = (int)width;
    *pHeight = (int)height;
    pbGray = NULL;

Cleanup:
    if (pbGray != NULL)
    {
        // the picture of a backup
        SecureZeroMemory(pbGray, (SIZE_T)width * height);
        NkFree(pbGray);
    }
    if (pConverter != NULL)
    {
        (VOID)IWICFormatConverter_Release(pConverter);
    }
    if (pFactory != NULL)
    {
        (VOID)IWICImagingFactory_Release(pFactory);
    }
    if (fUninitialize)
    {
        CoUninitialize();
    }
    return hr;
}

_Must_inspect_result_
HRESULT NkQrReadImageFile(_In_z_ PCWSTR szPath, _In_ PFN_NK_QR_FOUND pfnFound, _In_opt_ PVOID pvContext)
{
    PBYTE pbGray = NULL;
    int width = 0;
    int height = 0;
    DWORD cFound = 0;
    HRESULT hr = S_OK;

    hr = NkLoadGrayImage(szPath, &pbGray, &width, &height);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    hr = NkQrDecodeGray(pbGray, width, height, width, pfnFound, pvContext, &cFound);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    if (cFound == 0)
    {
        // a normal outcome for the images of a folder: the caller decides
        hr = NK_E_NO_QR;
        NK_TRACE(NkTraceVerbose, L"%s: no NeversKey QR code", szPath);
        goto Cleanup;
    }

Cleanup:
    if (pbGray != NULL)
    {
        SecureZeroMemory(pbGray, (SIZE_T)width * height);
        NkFree(pbGray);
    }
    return hr;
}
