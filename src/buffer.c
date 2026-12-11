// The checked writer of byte layouts (file formats, DER and BER-TLV encodings):
// every put checks the bytes left in the buffer. The first put that does not fit
// is traced and recorded, the following ones do nothing, and NkWriterEnd gives
// the result once, so that a layout is written as a plain sequence of puts.

#include "nk.h"
#include <intsafe.h>

VOID NkWriterInit(_Out_ NK_WRITER* pWriter, _Out_writes_bytes_(cbMax) PBYTE pb, _In_ DWORD cbMax, _In_z_ PCWSTR szLayout)
{
    pWriter->pb = pb;
    pWriter->cbMax = cbMax;
    pWriter->cb = 0;
    pWriter->hr = S_OK;
    pWriter->szLayout = szLayout;
}

// cb more bytes do not fit: the first failure of the layout, traced once; the failure recorded
_Post_satisfies_(return < 0)
static HRESULT WriterOverflow(_Inout_ NK_WRITER* pWriter, _In_ DWORD cb)
{
    HRESULT hr = pWriter->hr;

    if (SUCCEEDED(hr))
    {
        hr = NK_TRACE_WIN32(ERROR_INSUFFICIENT_BUFFER, L"%s: %lu more bytes after %lu of %lu", pWriter->szLayout, cb,
            pWriter->cb, pWriter->cbMax);
        pWriter->hr = hr;
    }
    return hr;
}

VOID NkWriterPut(_Inout_ NK_WRITER* pWriter, _In_reads_bytes_(cb) const VOID* pv, _In_ DWORD cb)
{
    if (FAILED(pWriter->hr))
    {
        goto Cleanup;
    }
    if (cb > pWriter->cbMax - pWriter->cb)
    {
        (VOID)WriterOverflow(pWriter, cb);
        goto Cleanup;
    }
    CopyMemory(pWriter->pb + pWriter->cb, pv, cb);
    pWriter->cb += cb;

Cleanup:
    return;
}

VOID NkWriterPutByte(_Inout_ NK_WRITER* pWriter, _In_ BYTE b)
{
    NkWriterPut(pWriter, &b, 1);
}

_Ret_range_(1, 5)
DWORD NkTlvLengthSize(_In_ DWORD cb)
{
    DWORD cbLength = 5;

    if (cb < 0x80)
    {
        cbLength = 1;
    }
    else if (cb < 0x100)
    {
        cbLength = 2;
    }
    else if (cb < 0x10000)
    {
        cbLength = 3;
    }
    else if (cb < 0x1000000)
    {
        cbLength = 4;
    }
    return cbLength;
}

// definite length: short form below 0x80, else 0x80 | the count of the bytes that follow
VOID NkWriterPutLength(_Inout_ NK_WRITER* pWriter, _In_ DWORD cb)
{
    BYTE rgb[5];
    const DWORD cbLength = NkTlvLengthSize(cb);

    if (cbLength == 1)
    {
        rgb[0] = (BYTE)cb;
    }
    else
    {
        rgb[0] = (BYTE)(0x80 | (cbLength - 1));
        for (DWORD i = 1; i < cbLength; i++)
        {
            rgb[i] = (BYTE)(cb >> (8 * (cbLength - 1 - i)));
        }
    }
    NkWriterPut(pWriter, rgb, cbLength);
}

VOID NkWriterPutHeader(_Inout_ NK_WRITER* pWriter, _In_ BYTE tag, _In_ DWORD cbValue)
{
    NkWriterPutByte(pWriter, tag);
    NkWriterPutLength(pWriter, cbValue);
}

_Must_inspect_result_
HRESULT NkWriterReserve(_Inout_ NK_WRITER* pWriter, _In_ DWORD cb, _Outptr_result_bytebuffer_(cb) PBYTE* ppb)
{
    HRESULT hr = S_OK;

    *ppb = NULL;
    if (FAILED(pWriter->hr))
    {
        hr = pWriter->hr;
        goto Cleanup;
    }
    if (cb > pWriter->cbMax - pWriter->cb)
    {
        hr = WriterOverflow(pWriter, cb);
        goto Cleanup;
    }
    *ppb = pWriter->pb + pWriter->cb;
    pWriter->cb += cb;

Cleanup:
    return hr;
}

_Must_inspect_result_
HRESULT NkWriterEnd(_Inout_ NK_WRITER* pWriter)
{
    // the size of a layout is computed before it is written: a gap is a mistake of that computation
    if (SUCCEEDED(pWriter->hr) && pWriter->cb != pWriter->cbMax)
    {
        pWriter->hr = NK_TRACE_HR(E_UNEXPECTED, L"%s: %lu bytes written of %lu", pWriter->szLayout, pWriter->cb, pWriter->cbMax);
    }
    return pWriter->hr;
}

_Must_inspect_result_
HRESULT NkTlvSize(_In_ DWORD cbValue, _Out_ DWORD* pcbTlv)
{
    HRESULT hr = DWordAdd(1 + NkTlvLengthSize(cbValue), cbValue, pcbTlv);

    if (FAILED(hr))
    {
        *pcbTlv = 0;
        hr = NK_TRACE_HR(hr, L"DWordAdd(TLV of a value of %lu bytes)", cbValue);
    }
    return hr;
}

_Must_inspect_result_
HRESULT NkSizeAdd(_In_ DWORD cbA, _In_ DWORD cbB, _Out_ DWORD* pcb)
{
    HRESULT hr = DWordAdd(cbA, cbB, pcb);

    if (FAILED(hr))
    {
        *pcb = 0;
        hr = NK_TRACE_HR(hr, L"DWordAdd(%lu, %lu)", cbA, cbB);
    }
    return hr;
}
