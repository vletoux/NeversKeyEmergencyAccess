// Default camera through Media Foundation: frames as grayscale images (the Y
// plane of NV12 or YUY2) for the QR decoder.
//
// Test build only (NkTestHooks): NEVERSKEY_TEST_CAMERA = image files separated by
// ';' stands for a camera showing each image in turn, about one second each.

#define COBJMACROS
#include "nk.h"
#include <mfapi.h>
#include <mfidl.h>
#include <mfreadwrite.h>
#include <mferror.h>
#include <strmif.h>

#pragma comment(lib, "strmiids.lib")

#define NK_TEST_CAMERA_IMAGES 8
#define NK_TEST_CAMERA_FRAMES 15
#define NK_TEST_CAMERA_FRAME_MS 66
// the densest backup QR codes need about 4 pixels a module: take the largest
// frame of the camera up to full HD (beyond, the decoding gets slow)
#define NK_CAMERA_MAX_PIXELS (1920 * 1080)
#define NK_CAMERA_MAX_SIDE 8192
// a read can return no sample (stream tick): tried again this many times
#define NK_CAMERA_READ_TRIES 20

struct _NK_CAMERA {
    IMFMediaSource* pSource;
    IMFSourceReader* pReader;
    BOOL fYuy2;                 // else NV12
    int width;
    int height;
    PBYTE pbGray;
    BOOL fCom;
    BOOL fMf;
    // test camera
    DWORD cImages;
    PBYTE rgpbImage[NK_TEST_CAMERA_IMAGES];
    int rgWidth[NK_TEST_CAMERA_IMAGES];
    int rgHeight[NK_TEST_CAMERA_IMAGES];
    DWORD dwFrame;
};

_Must_inspect_result_
static HRESULT AllocFrame(_Inout_ NK_CAMERA* pCamera)
{
    HRESULT hr = S_OK;

    pCamera->pbGray = (PBYTE)NkAlloc((SIZE_T)pCamera->width * pCamera->height);
    if (pCamera->pbGray == NULL)
    {
        hr = NK_TRACE_HR(E_OUTOFMEMORY, L"NkAlloc(frame of %d x %d)", pCamera->width, pCamera->height);
    }
    return hr;
}

#ifdef NK_TEST_HOOKS
_Must_inspect_result_
static HRESULT OpenTestCamera(_Inout_z_ PWSTR szList, _Inout_ NK_CAMERA* pCamera)
{
    PWSTR szContext = NULL;
    HRESULT hr = S_OK;

    for (PWSTR szPath = wcstok_s(szList, L";", &szContext); szPath != NULL && pCamera->cImages < NK_TEST_CAMERA_IMAGES;
        szPath = wcstok_s(NULL, L";", &szContext))
    {
        DWORD i = pCamera->cImages;
        hr = NkLoadGrayImage(szPath, &pCamera->rgpbImage[i], &pCamera->rgWidth[i], &pCamera->rgHeight[i]);
        if (FAILED(hr))
        {
            NK_TRACE_HR(hr, L"test camera image %s", szPath);
            goto Cleanup;
        }
        pCamera->cImages++;
    }
    if (pCamera->cImages == 0)
    {
        hr = NK_TRACE_HR(NK_E_NO_CAMERA, L"NEVERSKEY_TEST_CAMERA: no image");
        goto Cleanup;
    }
    // the frame size is the one of the first image, the others are cropped or padded
    pCamera->width = pCamera->rgWidth[0];
    pCamera->height = pCamera->rgHeight[0];
    hr = AllocFrame(pCamera);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    NK_TRACE(NkTraceWarning, L"test camera: %lu image(s)", pCamera->cImages);

Cleanup:
    return hr;
}

// *pfTest: NEVERSKEY_TEST_CAMERA is set, the test camera is opened in place of the real one
_Must_inspect_result_
static HRESULT TryOpenTestCamera(_Inout_ NK_CAMERA* pCamera, _Out_ BOOL* pfTest)
{
    WCHAR szTest[8 * MAX_PATH];
    HRESULT hr = S_OK;

    *pfTest = FALSE;
    DWORD cch = GetEnvironmentVariableW(L"NEVERSKEY_TEST_CAMERA", szTest, ARRAYSIZE(szTest));
    if (cch == 0 || cch >= ARRAYSIZE(szTest))
    {
        goto Cleanup;
    }
    *pfTest = TRUE;
    hr = OpenTestCamera(szTest, pCamera);

Cleanup:
    return hr;
}
#else
// the shipped executables always open the real camera
_Must_inspect_result_
static HRESULT TryOpenTestCamera(_Inout_ NK_CAMERA* pCamera, _Out_ BOOL* pfTest)
{
    UNREFERENCED_PARAMETER(pCamera);
    *pfTest = FALSE;
    return S_OK;
}
#endif // NK_TEST_HOOKS

static VOID ReadTestCamera(_Inout_ NK_CAMERA* pCamera)
{
    DWORD i = (pCamera->dwFrame++ / NK_TEST_CAMERA_FRAMES) % pCamera->cImages;
    Sleep(NK_TEST_CAMERA_FRAME_MS);
    FillMemory(pCamera->pbGray, (SIZE_T)pCamera->width * pCamera->height, 0xFF);
    for (int y = 0; y < min(pCamera->height, pCamera->rgHeight[i]); y++)
    {
        CopyMemory(pCamera->pbGray + (SIZE_T)y * pCamera->width, pCamera->rgpbImage[i] + (SIZE_T)y * pCamera->rgWidth[i],
            min(pCamera->width, pCamera->rgWidth[i]));
    }
}

VOID NkCameraClose(_In_opt_ _Post_invalid_ NK_CAMERA* pCamera)
{
    HRESULT hr = S_OK;

    if (pCamera == NULL)
    {
        return;
    }
    // the frames show the backups: wiped
    for (DWORD i = 0; i < pCamera->cImages; i++)
    {
        SecureZeroMemory(pCamera->rgpbImage[i], (SIZE_T)pCamera->rgWidth[i] * pCamera->rgHeight[i]);
        NkFree(pCamera->rgpbImage[i]);
    }
    if (pCamera->pReader != NULL)
    {
        (VOID)IMFSourceReader_Release(pCamera->pReader);
    }
    if (pCamera->pSource != NULL)
    {
        hr = IMFMediaSource_Shutdown(pCamera->pSource);
        if (FAILED(hr))
        {
            NK_TRACE(NkTraceWarning, L"IMFMediaSource::Shutdown failed: 0x%08X", (DWORD)hr);
        }
        (VOID)IMFMediaSource_Release(pCamera->pSource);
    }
    if (pCamera->pbGray != NULL)
    {
        SecureZeroMemory(pCamera->pbGray, (SIZE_T)pCamera->width * pCamera->height);
        NkFree(pCamera->pbGray);
    }
    if (pCamera->fMf)
    {
        hr = MFShutdown();
        if (FAILED(hr))
        {
            NK_TRACE(NkTraceWarning, L"MFShutdown failed: 0x%08X", (DWORD)hr);
        }
    }
    if (pCamera->fCom)
    {
        CoUninitialize();
    }
    NkFree(pCamera);
}

// the native format with the most pixels (then the most frames a second), up to
// NK_CAMERA_MAX_PIXELS; the default one is often 640x480, too coarse for the
// backup QR codes. *pSize 0: the reader keeps its default.
static VOID SelectLargestFormat(_In_ IMFSourceReader* pReader, _Out_ UINT64* pSize)
{
    IMFMediaType* pType = NULL;
    IMFMediaType* pBest = NULL;
    UINT64 bestPixels = 0;
    UINT64 bestRate = 0;
    HRESULT hr = S_OK;

    *pSize = 0;
    for (DWORD i = 0;; i++)
    {
        hr = IMFSourceReader_GetNativeMediaType(pReader, (DWORD)MF_SOURCE_READER_FIRST_VIDEO_STREAM, i, &pType);
        if (FAILED(hr))
        {
            // MF_E_NO_MORE_TYPES: every format seen
            if (hr != MF_E_NO_MORE_TYPES)
            {
                NK_TRACE(NkTraceWarning, L"IMFSourceReader::GetNativeMediaType(%lu) failed: 0x%08X", i, (DWORD)hr);
            }
            break;
        }
        UINT64 size = 0;
        UINT64 ratio = 0;
        if (SUCCEEDED(IMFMediaType_GetUINT64(pType, &MF_MT_FRAME_SIZE, &size)))
        {
            UINT64 pixels = (size >> 32) * (size & 0xFFFFFFFF);
            UINT64 rate = 0;
            // frame rate: numerator in the high part, denominator in the low part; a format without one ranks last
            if (SUCCEEDED(IMFMediaType_GetUINT64(pType, &MF_MT_FRAME_RATE, &ratio)) && (UINT32)ratio != 0)
            {
                rate = (ratio >> 32) / (UINT32)ratio;
            }
            if (pixels <= NK_CAMERA_MAX_PIXELS && (pixels > bestPixels || (pixels == bestPixels && rate > bestRate)))
            {
                if (pBest != NULL)
                {
                    (VOID)IMFMediaType_Release(pBest);
                }
                pBest = pType;
                (VOID)IMFMediaType_AddRef(pBest);
                bestPixels = pixels;
                bestRate = rate;
                *pSize = size;
            }
        }
        (VOID)IMFMediaType_Release(pType);
        pType = NULL;
    }
    if (pBest != NULL)
    {
        hr = IMFSourceReader_SetCurrentMediaType(pReader, (DWORD)MF_SOURCE_READER_FIRST_VIDEO_STREAM, NULL, pBest);
        if (FAILED(hr))
        {
            NK_TRACE(NkTraceWarning, L"IMFSourceReader::SetCurrentMediaType(%llu x %llu) failed: 0x%08X, default format kept", *pSize >> 32,
                *pSize & 0xFFFFFFFF, (DWORD)hr);
            *pSize = 0;
        }
        (VOID)IMFMediaType_Release(pBest);
    }
}

// a page held close is out of the default focus of many cameras: ask for the
// automatic focus when the camera has one (best effort)
static VOID SetAutoFocus(_In_ IMFMediaSource* pSource)
{
    IAMCameraControl* pControl = NULL;
    LONG lMin = 0;
    LONG lMax = 0;
    LONG lStep = 0;
    LONG lDefault = 0;
    LONG lFlags = 0;
    HRESULT hr = S_OK;

    hr = IMFMediaSource_QueryInterface(pSource, &IID_IAMCameraControl, (PVOID*)&pControl);
    if (FAILED(hr))
    {
        NK_TRACE(NkTraceVerbose, L"camera without IAMCameraControl (0x%08X): focus left as is", (DWORD)hr);
        goto Cleanup;
    }
    hr = IAMCameraControl_GetRange(pControl, CameraControl_Focus, &lMin, &lMax, &lStep, &lDefault, &lFlags);
    if (FAILED(hr) || (lFlags & CameraControl_Flags_Auto) == 0)
    {
        NK_TRACE(NkTraceVerbose, L"camera without automatic focus (0x%08X, flags 0x%X)", (DWORD)hr, (UINT)lFlags);
        goto Cleanup;
    }
    hr = IAMCameraControl_Set(pControl, CameraControl_Focus, lDefault, CameraControl_Flags_Auto);
    if (FAILED(hr))
    {
        NK_TRACE(NkTraceWarning, L"IAMCameraControl::Set(automatic focus) failed: 0x%08X", (DWORD)hr);
        goto Cleanup;
    }

Cleanup:
    if (pControl != NULL)
    {
        (VOID)IAMCameraControl_Release(pControl);
    }
}

// output of the reader: pSubtype, at size (0: the size the reader chooses).
// Failures are expected while the formats are tried: the caller traces the last.
_Must_inspect_result_
static HRESULT SetOutput(_In_ IMFSourceReader* pReader, _In_ const GUID* pSubtype, _In_ UINT64 size)
{
    IMFMediaType* pType = NULL;
    HRESULT hr = S_OK;

    hr = MFCreateMediaType(&pType);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"MFCreateMediaType");
        goto Cleanup;
    }
    hr = IMFMediaType_SetGUID(pType, &MF_MT_MAJOR_TYPE, &MFMediaType_Video);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"IMFMediaType::SetGUID(major type)");
        goto Cleanup;
    }
    hr = IMFMediaType_SetGUID(pType, &MF_MT_SUBTYPE, pSubtype);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"IMFMediaType::SetGUID(subtype)");
        goto Cleanup;
    }
    if (size != 0)
    {
        hr = IMFMediaType_SetUINT64(pType, &MF_MT_FRAME_SIZE, size);
        if (FAILED(hr))
        {
            NK_TRACE_HR(hr, L"IMFMediaType::SetUINT64(frame size)");
            goto Cleanup;
        }
    }
    hr = IMFSourceReader_SetCurrentMediaType(pReader, (DWORD)MF_SOURCE_READER_FIRST_VIDEO_STREAM, NULL, pType);
    if (FAILED(hr))
    {
        NK_TRACE(NkTraceVerbose, L"IMFSourceReader::SetCurrentMediaType(%s, %llu x %llu) failed: 0x%08X",
            IsEqualGUID(pSubtype, &MFVideoFormat_NV12) ? L"NV12" : L"YUY2", size >> 32, size & 0xFFFFFFFF, (DWORD)hr);
        goto Cleanup;
    }

Cleanup:
    if (pType != NULL)
    {
        (VOID)IMFMediaType_Release(pType);
    }
    return hr;
}

// COM for the thread (an apartment already chosen is fine), and Media Foundation
_Must_inspect_result_
static HRESULT StartMediaFoundation(_Inout_ NK_CAMERA* pCamera)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE);
    if (SUCCEEDED(hr))
    {
        pCamera->fCom = TRUE;
    }
    else if (hr != RPC_E_CHANGED_MODE)
    {
        NK_TRACE_HR(hr, L"CoInitializeEx");
        goto Cleanup;
    }
    hr = MFStartup(MF_VERSION, MFSTARTUP_LITE);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"MFStartup");
        goto Cleanup;
    }
    pCamera->fMf = TRUE;

Cleanup:
    return hr;
}

// the first video capture device of the machine
_Must_inspect_result_
static HRESULT OpenDeviceSource(_Inout_ NK_CAMERA* pCamera)
{
    IMFAttributes* pAttributes = NULL;
    IMFActivate** rgpDevices = NULL;
    UINT32 cDevices = 0;
    HRESULT hr = S_OK;

    hr = MFCreateAttributes(&pAttributes, 1);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"MFCreateAttributes");
        goto Cleanup;
    }
    hr = IMFAttributes_SetGUID(pAttributes, &MF_DEVSOURCE_ATTRIBUTE_SOURCE_TYPE, &MF_DEVSOURCE_ATTRIBUTE_SOURCE_TYPE_VIDCAP_GUID);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"IMFAttributes::SetGUID(video capture)");
        goto Cleanup;
    }
    hr = MFEnumDeviceSources(pAttributes, &rgpDevices, &cDevices);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"MFEnumDeviceSources(video capture)");
        goto Cleanup;
    }
    if (cDevices == 0)
    {
        hr = NK_TRACE_HR(NK_E_NO_CAMERA, L"no camera on this machine");
        goto Cleanup;
    }
    hr = IMFActivate_ActivateObject(rgpDevices[0], &IID_IMFMediaSource, (PVOID*)&pCamera->pSource);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"IMFActivate::ActivateObject(camera 1 of %u)", cDevices);
        goto Cleanup;
    }

Cleanup:
    for (UINT32 i = 0; i < cDevices; i++)
    {
        (VOID)IMFActivate_Release(rgpDevices[i]);
    }
    CoTaskMemFree(rgpDevices);
    if (pAttributes != NULL)
    {
        (VOID)IMFAttributes_Release(pAttributes);
    }
    return hr;
}

// the reader converts what the camera gives (MJPG...) to NV12 or YUY2
_Must_inspect_result_
static HRESULT CreateReader(_Inout_ NK_CAMERA* pCamera)
{
    IMFAttributes* pAttributes = NULL;
    HRESULT hr = S_OK;

    hr = MFCreateAttributes(&pAttributes, 1);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"MFCreateAttributes");
        goto Cleanup;
    }
    hr = IMFAttributes_SetUINT32(pAttributes, &MF_SOURCE_READER_ENABLE_VIDEO_PROCESSING, TRUE);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"IMFAttributes::SetUINT32(video processing)");
        goto Cleanup;
    }
    hr = MFCreateSourceReaderFromMediaSource(pCamera->pSource, pAttributes, &pCamera->pReader);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"MFCreateSourceReaderFromMediaSource");
        goto Cleanup;
    }

Cleanup:
    if (pAttributes != NULL)
    {
        (VOID)IMFAttributes_Release(pAttributes);
    }
    return hr;
}

// NV12 else YUY2 at the largest size, else at the size the reader chooses
_Must_inspect_result_
static HRESULT ChooseOutputFormat(_Inout_ NK_CAMERA* pCamera)
{
    UINT64 size = 0;
    HRESULT hr = S_OK;

    SelectLargestFormat(pCamera->pReader, &size);
    pCamera->fYuy2 = FALSE;
    hr = SetOutput(pCamera->pReader, &MFVideoFormat_NV12, size);
    if (SUCCEEDED(hr))
    {
        goto Cleanup;
    }
    pCamera->fYuy2 = TRUE;
    hr = SetOutput(pCamera->pReader, &MFVideoFormat_YUY2, size);
    if (SUCCEEDED(hr) || size == 0)
    {
        goto Cleanup;
    }
    // no conversion at that size: the size the reader chooses
    hr = SetOutput(pCamera->pReader, &MFVideoFormat_YUY2, 0);
    if (SUCCEEDED(hr))
    {
        goto Cleanup;
    }
    pCamera->fYuy2 = FALSE;
    hr = SetOutput(pCamera->pReader, &MFVideoFormat_NV12, 0);

Cleanup:
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"camera: neither NV12 nor YUY2 output");
    }
    return hr;
}

// the size of the frames the reader gives, and the gray frame of that size
_Must_inspect_result_
static HRESULT ReadFrameSize(_Inout_ NK_CAMERA* pCamera)
{
    IMFMediaType* pType = NULL;
    UINT64 size = 0;
    HRESULT hr = S_OK;

    hr = IMFSourceReader_GetCurrentMediaType(pCamera->pReader, (DWORD)MF_SOURCE_READER_FIRST_VIDEO_STREAM, &pType);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"IMFSourceReader::GetCurrentMediaType");
        goto Cleanup;
    }
    hr = IMFMediaType_GetUINT64(pType, &MF_MT_FRAME_SIZE, &size);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"IMFMediaType::GetUINT64(frame size)");
        goto Cleanup;
    }
    pCamera->width = (int)(size >> 32);
    pCamera->height = (int)(size & 0xFFFFFFFF);
    if (pCamera->width <= 0 || pCamera->height <= 0 || pCamera->width > NK_CAMERA_MAX_SIDE || pCamera->height > NK_CAMERA_MAX_SIDE)
    {
        hr = NK_TRACE_HR(MF_E_INVALIDMEDIATYPE, L"camera frames of %d x %d", pCamera->width, pCamera->height);
        goto Cleanup;
    }
    hr = AllocFrame(pCamera);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    NK_TRACE(NkTraceInfo, L"camera opened: %d x %d, %s", pCamera->width, pCamera->height, pCamera->fYuy2 ? L"YUY2" : L"NV12");

Cleanup:
    if (pType != NULL)
    {
        (VOID)IMFMediaType_Release(pType);
    }
    return hr;
}

_Must_inspect_result_
HRESULT NkCameraOpen(_Outptr_ NK_CAMERA** ppCamera)
{
    NK_CAMERA* pCamera = NULL;
    BOOL fTest = FALSE;
    HRESULT hr = S_OK;

    *ppCamera = NULL;
    pCamera = (NK_CAMERA*)NkAlloc(sizeof(NK_CAMERA));
    if (pCamera == NULL)
    {
        hr = NK_TRACE_HR(E_OUTOFMEMORY, L"NkAlloc(camera)");
        goto Cleanup;
    }
    hr = TryOpenTestCamera(pCamera, &fTest);
    if (FAILED(hr) || fTest)
    {
        goto Cleanup;
    }
    hr = StartMediaFoundation(pCamera);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    hr = OpenDeviceSource(pCamera);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    hr = CreateReader(pCamera);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    SetAutoFocus(pCamera->pSource);
    hr = ChooseOutputFormat(pCamera);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    hr = ReadFrameSize(pCamera);
    if (FAILED(hr))
    {
        goto Cleanup;
    }

Cleanup:
    if (SUCCEEDED(hr))
    {
        *ppCamera = pCamera;
    }
    else
    {
        NkCameraClose(pCamera);
    }
    return hr;
}

static VOID CopyLuma(_Inout_ NK_CAMERA* pCamera, _In_ const BYTE* pbFrame, _In_ LONG pitch)
{
    for (int y = 0; y < pCamera->height; y++)
    {
        const BYTE* pbRow = pbFrame + (SSIZE_T)y * pitch;
        PBYTE pbOut = pCamera->pbGray + (SIZE_T)y * pCamera->width;
        if (pCamera->fYuy2)
        {
            for (int x = 0; x < pCamera->width; x++)
            {
                pbOut[x] = pbRow[2 * x];
            }
        }
        else
        {
            CopyMemory(pbOut, pbRow, pCamera->width);
        }
    }
}

// the luma of the buffer: through its 2D interface, which gives the real pitch,
// else as a packed frame
_Must_inspect_result_
static HRESULT CopyBuffer(_Inout_ NK_CAMERA* pCamera, _In_ IMFMediaBuffer* pBuffer)
{
    IMF2DBuffer* p2D = NULL;
    BYTE* pbFrame = NULL;
    LONG pitch = 0;
    DWORD cbMax = 0;
    DWORD cbCurrent = 0;
    HRESULT hr = S_OK;

    hr = IMFMediaBuffer_QueryInterface(pBuffer, &IID_IMF2DBuffer, (PVOID*)&p2D);
    if (SUCCEEDED(hr))
    {
        hr = IMF2DBuffer_Lock2D(p2D, &pbFrame, &pitch);
        if (SUCCEEDED(hr))
        {
            CopyLuma(pCamera, pbFrame, pitch);
            hr = IMF2DBuffer_Unlock2D(p2D);
            if (FAILED(hr))
            {
                NK_TRACE(NkTraceWarning, L"IMF2DBuffer::Unlock2D failed: 0x%08X", (DWORD)hr);
                hr = S_OK;
            }
            goto Cleanup;
        }
        NK_TRACE(NkTraceVerbose, L"IMF2DBuffer::Lock2D failed: 0x%08X, buffer read as packed", (DWORD)hr);
    }
    hr = IMFMediaBuffer_Lock(pBuffer, &pbFrame, &cbMax, &cbCurrent);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"IMFMediaBuffer::Lock");
        goto Cleanup;
    }
    pitch = pCamera->fYuy2 ? 2 * pCamera->width : pCamera->width;
    if (cbCurrent >= (DWORD)pitch * (DWORD)pCamera->height)
    {
        CopyLuma(pCamera, pbFrame, pitch);
    }
    else
    {
        hr = NK_TRACE_HR(MF_E_INVALIDMEDIATYPE, L"camera frame of %lu bytes for %d x %d", cbCurrent, pCamera->width, pCamera->height);
    }
    HRESULT hrUnlock = IMFMediaBuffer_Unlock(pBuffer);
    if (FAILED(hrUnlock))
    {
        NK_TRACE(NkTraceWarning, L"IMFMediaBuffer::Unlock failed: 0x%08X", (DWORD)hrUnlock);
    }

Cleanup:
    if (p2D != NULL)
    {
        (VOID)IMF2DBuffer_Release(p2D);
    }
    return hr;
}

// the next sample of the camera
_Must_inspect_result_
static HRESULT ReadSample(_In_ NK_CAMERA* pCamera, _Outptr_ IMFSample** ppSample)
{
    IMFSample* pSample = NULL;
    DWORD dwStream = 0;
    DWORD dwFlags = 0;
    LONGLONG timestamp = 0;
    HRESULT hr = S_OK;

    *ppSample = NULL;
    for (int i = 0; i < NK_CAMERA_READ_TRIES && pSample == NULL; i++)
    {
        hr = IMFSourceReader_ReadSample(pCamera->pReader, (DWORD)MF_SOURCE_READER_FIRST_VIDEO_STREAM, 0, &dwStream, &dwFlags, &timestamp,
            &pSample);
        if (FAILED(hr))
        {
            NK_TRACE_HR(hr, L"IMFSourceReader::ReadSample");
            goto Cleanup;
        }
        if ((dwFlags & (MF_SOURCE_READERF_ERROR | MF_SOURCE_READERF_ENDOFSTREAM)) != 0)
        {
            hr = NK_TRACE_HR(NK_E_NO_CAMERA, L"camera stream stopped (flags 0x%X)", dwFlags);
            goto Cleanup;
        }
    }
    if (pSample == NULL)
    {
        hr = NK_TRACE_WIN32(ERROR_TIMEOUT, L"camera: no frame after %d reads", NK_CAMERA_READ_TRIES);
        goto Cleanup;
    }
    *ppSample = pSample;
    pSample = NULL;

Cleanup:
    if (pSample != NULL)
    {
        (VOID)IMFSample_Release(pSample);
    }
    return hr;
}

_Must_inspect_result_
HRESULT NkCameraRead(_Inout_ NK_CAMERA* pCamera, _Outptr_result_bytebuffer_(*pWidth * *pHeight) const BYTE** ppbGray, _Out_ int* pWidth,
    _Out_ int* pHeight)
{
    IMFSample* pSample = NULL;
    IMFMediaBuffer* pBuffer = NULL;
    HRESULT hr = S_OK;

    *ppbGray = NULL;
    *pWidth = 0;
    *pHeight = 0;
    if (pCamera->cImages > 0)
    {
        ReadTestCamera(pCamera);
    }
    else
    {
        hr = ReadSample(pCamera, &pSample);
        if (FAILED(hr))
        {
            goto Cleanup;
        }
        hr = IMFSample_ConvertToContiguousBuffer(pSample, &pBuffer);
        if (FAILED(hr))
        {
            NK_TRACE_HR(hr, L"IMFSample::ConvertToContiguousBuffer");
            goto Cleanup;
        }
        hr = CopyBuffer(pCamera, pBuffer);
        if (FAILED(hr))
        {
            goto Cleanup;
        }
    }
    *ppbGray = pCamera->pbGray;
    *pWidth = pCamera->width;
    *pHeight = pCamera->height;

Cleanup:
    if (pBuffer != NULL)
    {
        (VOID)IMFMediaBuffer_Release(pBuffer);
    }
    if (pSample != NULL)
    {
        (VOID)IMFSample_Release(pSample);
    }
    return hr;
}
