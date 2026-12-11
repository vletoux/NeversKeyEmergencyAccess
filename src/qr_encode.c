// QR codes of the backups (qrcodegen) and their printable SVG page.

#include "nk.h"
#include <strsafe.h>
#include "qrcodegen.h"

C_ASSERT(NK_QR_BUFFER_LEN == qrcodegen_BUFFER_LEN_MAX);

#define NK_QR_BORDER 4      // quiet zone, in modules

_Must_inspect_result_ _Success_(return != FALSE)
BOOL NkQrEncode(_In_z_ PCSTR szText, _Out_writes_bytes_(NK_QR_BUFFER_LEN) BYTE* pbQr)
{
    uint8_t temp[qrcodegen_BUFFER_LEN_MAX];
    // medium correction, raised automatically when the version leaves room for it
    BOOL fOk = qrcodegen_encodeText(szText, temp, pbQr, qrcodegen_Ecc_MEDIUM, qrcodegen_VERSION_MIN, qrcodegen_VERSION_MAX,
        qrcodegen_Mask_AUTO, true);
    // the text of a backup passed through this buffer
    SecureZeroMemory(temp, sizeof(temp));
    return fOk;
}

int NkQrSize(_In_reads_bytes_(NK_QR_BUFFER_LEN) const BYTE* pbQr)
{
    return qrcodegen_getSize(pbQr);
}

BOOL NkQrModule(_In_reads_bytes_(NK_QR_BUFFER_LEN) const BYTE* pbQr, _In_ int x, _In_ int y)
{
    return qrcodegen_getModule(pbQr, x, y);
}

// Growable UTF-8 text buffer. The page drawn is a backup that can be the key
// in clear: every copy is wiped before it is freed.
typedef struct _NK_ATEXT {
    PSTR psz;
    size_t cch;
    size_t cchMax;
} NK_ATEXT;

static VOID TextFree(_Inout_ NK_ATEXT* pText)
{
    if (pText->psz != NULL)
    {
        SecureZeroMemory(pText->psz, pText->cchMax);
        NkFree(pText->psz);
    }
    ZeroMemory(pText, sizeof(*pText));
}

_Must_inspect_result_
static HRESULT TextAppend(_Inout_ NK_ATEXT* pText, _In_z_ PCSTR sz)
{
    size_t cchAdd = strlen(sz);
    PSTR pszNew = NULL;
    HRESULT hr = S_OK;

    if (cchAdd + 1 > pText->cchMax - pText->cch)
    {
        // the page is written with one WriteFile: it stays far below 4 GB
        if (pText->cchMax > ((size_t)MAXDWORD - cchAdd - 1) / 2)
        {
            hr = NK_TRACE_WIN32(ERROR_ARITHMETIC_OVERFLOW, L"QR page of more than %Iu bytes", pText->cchMax);
            goto Cleanup;
        }
        size_t cchNew = (pText->cchMax + cchAdd + 1) * 2;
        pszNew = (PSTR)NkAlloc(cchNew);
        if (pszNew == NULL)
        {
            hr = NK_TRACE_HR(E_OUTOFMEMORY, L"NkAlloc(%Iu bytes)", cchNew);
            goto Cleanup;
        }
        if (pText->psz != NULL)
        {
            CopyMemory(pszNew, pText->psz, pText->cch);
            SecureZeroMemory(pText->psz, pText->cchMax);
            NkFree(pText->psz);
        }
        pText->psz = pszNew;
        pText->cchMax = cchNew;
    }
    CopyMemory(pText->psz + pText->cch, sz, cchAdd + 1);
    pText->cch += cchAdd;

Cleanup:
    return hr;
}

// sz in UTF-8, the characters that are markup in XML escaped
_Must_inspect_result_
static HRESULT TextAppendEscaped(_Inout_ NK_ATEXT* pText, _In_z_ PCWSTR sz)
{
    PSTR pszUtf8 = NULL;
    DWORD cb = 0;
    char one[2] = { 0, 0 };
    HRESULT hr = S_OK;

    hr = NkUtf8FromWide(sz, &pszUtf8, &cb, FALSE);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"NkUtf8FromWide(%s)", sz);
        goto Cleanup;
    }
    for (DWORD i = 0; i < cb && SUCCEEDED(hr); i++)
    {
        switch (pszUtf8[i])
        {
        case '&':
            hr = TextAppend(pText, "&amp;");
            break;
        case '<':
            hr = TextAppend(pText, "&lt;");
            break;
        case '>':
            hr = TextAppend(pText, "&gt;");
            break;
        case '"':
            hr = TextAppend(pText, "&quot;");
            break;
        default:
            one[0] = pszUtf8[i];
            hr = TextAppend(pText, one);
            break;
        }
    }

Cleanup:
    NkFree(pszUtf8);
    return hr;
}

// the modules of the code as one SVG path, inside its quiet zone
_Must_inspect_result_
static HRESULT AppendQrCode(_Inout_ NK_ATEXT* pText, _In_reads_bytes_(NK_QR_BUFFER_LEN) const BYTE* pbQr)
{
    char line[256];
    int size = NkQrSize(pbQr);
    int total = size + 2 * NK_QR_BORDER;
    HRESULT hr = S_OK;

    hr = StringCchPrintfA(line, ARRAYSIZE(line), "<svg x=\"45\" y=\"45\" width=\"120\" height=\"120\" viewBox=\"0 0 %d %d\" "
        "shape-rendering=\"crispEdges\">\n<path fill=\"#000\" d=\"", total, total);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"StringCchPrintfA(QR code header)");
        goto Cleanup;
    }
    hr = TextAppend(pText, line);
    for (int y = 0; y < size && SUCCEEDED(hr); y++)
    {
        for (int x = 0; x < size && SUCCEEDED(hr); x++)
        {
            if (NkQrModule(pbQr, x, y))
            {
                hr = StringCchPrintfA(line, ARRAYSIZE(line), "M%d %dh1v1h-1z", x + NK_QR_BORDER, y + NK_QR_BORDER);
                if (FAILED(hr))
                {
                    NK_TRACE_HR(hr, L"StringCchPrintfA(QR module)");
                    goto Cleanup;
                }
                hr = TextAppend(pText, line);
            }
        }
    }
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    hr = TextAppend(pText, "\"/>\n</svg>\n");

Cleanup:
    SecureZeroMemory(line, sizeof(line));
    return hr;
}

// a text element of the page: its start tag, then sz escaped
_Must_inspect_result_
static HRESULT AppendTextElement(_Inout_ NK_ATEXT* pText, _In_z_ PCSTR szStartTag, _In_z_ PCWSTR sz)
{
    HRESULT hr = TextAppend(pText, szStartTag);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    hr = TextAppendEscaped(pText, sz);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    hr = TextAppend(pText, "</text>\n");

Cleanup:
    return hr;
}

_Must_inspect_result_
HRESULT NkWriteQrSvg(_In_z_ PCWSTR szPath, _In_z_ PCSTR szText, _In_z_ PCWSTR szTitle, _In_z_ PCWSTR szLine1, _In_z_ PCWSTR szLine2,
    _In_z_ PCWSTR szLine3)
{
    BYTE qr[NK_QR_BUFFER_LEN];
    NK_ATEXT text = { NULL, 0, 0 };
    HRESULT hr = S_OK;

    if (!NkQrEncode(szText, qr))
    {
        hr = NK_TRACE_HR(E_INVALIDARG, L"text of %Iu characters: too long for a QR code", strlen(szText));
        goto Cleanup;
    }
    // A4 portrait page in millimetres, QR code 120 mm wide
    hr = TextAppend(&text, "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
        "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"210mm\" height=\"297mm\" viewBox=\"0 0 210 297\">\n"
        "<rect width=\"210\" height=\"297\" fill=\"#fff\"/>\n");
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    hr = AppendTextElement(&text,
        "<text x=\"105\" y=\"30\" font-family=\"Segoe UI, Arial, sans-serif\" font-size=\"8\" text-anchor=\"middle\">", szTitle);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    hr = AppendQrCode(&text, qr);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    hr = AppendTextElement(&text, "<text x=\"105\" y=\"185\" font-family=\"Consolas, monospace\" font-size=\"4\" text-anchor=\"middle\">",
        szLine1);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    hr = AppendTextElement(&text,
        "<text x=\"105\" y=\"195\" font-family=\"Segoe UI, Arial, sans-serif\" font-size=\"4\" text-anchor=\"middle\">", szLine2);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    hr = AppendTextElement(&text,
        "<text x=\"105\" y=\"210\" font-family=\"Segoe UI, Arial, sans-serif\" font-size=\"4\" text-anchor=\"middle\">", szLine3);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    hr = TextAppend(&text, "</svg>\n");
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    hr = NkWriteNewFile(szPath, (const BYTE*)text.psz, (DWORD)text.cch);
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"QR page %s", szPath);
        goto Cleanup;
    }

Cleanup:
    SecureZeroMemory(qr, sizeof(qr));
    TextFree(&text);
    return hr;
}
