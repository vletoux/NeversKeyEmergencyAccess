// Base45 (RFC 9285): its alphabet is exactly the QR code alphanumeric mode, which
// packs 5.5 bits per character instead of 8 in byte mode.

#include "nk.h"

static const char g_alphabet[] = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:";

_Ret_range_(0, NK_BASE45_MAX_CHARS)
DWORD NkBase45EncodedLength(_In_range_(0, NK_BASE45_MAX_BYTES) DWORD cb)
{
    DWORD cch = 0;

    if (cb <= NK_BASE45_MAX_BYTES)
    {
        cch = (cb / 2) * 3 + (cb % 2) * 2;
    }
    return cch;
}

_Must_inspect_result_
HRESULT NkBase45Encode(_In_reads_bytes_(cb) const BYTE* pb, _In_range_(0, NK_BASE45_MAX_BYTES) DWORD cb, _Out_writes_z_(cch) PSTR sz,
    _In_range_(>, 0) DWORD cch)
{
    DWORD iOut = 0;
    DWORD i = 0;
    HRESULT hr = S_OK;

    sz[0] = '\0';
    if (cb > NK_BASE45_MAX_BYTES || cch < NkBase45EncodedLength(cb) + 1)
    {
        hr = NK_TRACE_WIN32(ERROR_INSUFFICIENT_BUFFER, L"NkBase45Encode(%lu bytes into %lu characters)", cb, cch);
        goto Cleanup;
    }
    // the bounds on iOut always hold once the length is checked; they keep
    // every write visibly inside sz
    for (i = 0; i + 1 < cb && iOut + 3 < cch; i += 2)
    {
        DWORD dwValue = ((DWORD)pb[i] << 8) | pb[i + 1];
        sz[iOut++] = g_alphabet[dwValue % 45];
        sz[iOut++] = g_alphabet[(dwValue / 45) % 45];
        sz[iOut++] = g_alphabet[dwValue / 2025];
    }
    if (i < cb && iOut + 2 < cch)
    {
        DWORD dwValue = pb[i];
        sz[iOut++] = g_alphabet[dwValue % 45];
        sz[iOut++] = g_alphabet[dwValue / 45];
    }
    sz[iOut] = '\0';

Cleanup:
    return hr;
}

// -1 for a character outside the alphabet
static int Base45Value(_In_ char c)
{
    int iValue = -1;
    for (int i = 0; i < 45 && iValue < 0; i++)
    {
        if (g_alphabet[i] == c)
        {
            iValue = i;
        }
    }
    return iValue;
}

// Malformed text is a normal outcome here (a QR code of something else): the
// callers report it, nothing is traced.
_Must_inspect_result_ _Success_(return != FALSE)
BOOL NkBase45Decode(_In_reads_(cch) PCSTR sz, _In_ DWORD cch, _Out_writes_bytes_to_(cbMax, *pcb) PBYTE pb, _In_ DWORD cbMax, _Out_ DWORD* pcb)
{
    DWORD cbOut = 0;
    BOOL fResult = FALSE;

    *pcb = 0;
    if (cch % 3 == 1)
    {
        goto Cleanup;
    }
    for (DWORD i = 0; i < cch; i += 3)
    {
        DWORD cGroup = min(cch - i, 3);
        DWORD dwValue = 0;
        DWORD dwFactor = 1;
        for (DWORD j = 0; j < cGroup && i + j < cch; j++)
        {
            int iDigit = Base45Value(sz[i + j]);
            if (iDigit < 0)
            {
                goto Cleanup;
            }
            dwValue += (DWORD)iDigit * dwFactor;
            dwFactor *= 45;
        }
        if (cGroup == 3)
        {
            if (dwValue > 0xFFFF || cbOut + 2 > cbMax)
            {
                goto Cleanup;
            }
            pb[cbOut++] = (BYTE)(dwValue >> 8);
            pb[cbOut++] = (BYTE)dwValue;
        }
        else
        {
            if (dwValue > 0xFF || cbOut + 1 > cbMax)
            {
                goto Cleanup;
            }
            pb[cbOut++] = (BYTE)dwValue;
        }
    }
    *pcb = cbOut;
    fResult = TRUE;

Cleanup:
    return fResult;
}
