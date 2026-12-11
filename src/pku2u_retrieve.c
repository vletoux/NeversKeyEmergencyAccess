// Retrieve server PKU2U certificate: the acceptor presents its certificate in
// its second PKU2U token, inside the AS-REP (PA-PK-AS-REP, signed data), but no
// SSPI attribute of the context gives it. An exchange is started against a
// service of the target that accepts Negotiate, its tokens are read, and the
// certificate is kept only if the signature of the reply verifies with it.
//
// The exchange does not depend on the service: a transport only moves tokens.
//   Remote Desktop  TCP 3389, X.224 negotiation (CredSSP), TLS, CredSSP TSRequest
//   WinRM           TCP 5985, HTTP POST /wsman, Authorization: Negotiate
// The target presents a certificate only when the workstation announces, in its
// PKU2U request, an issuer name the target trusts: connect pins a stand-in of
// that name first.

#include "nk.h"
#include <winsock2.h>
#include <ws2tcpip.h>
#define SECURITY_WIN32
#include <sspi.h>
#include <schannel.h>
#include <stdlib.h>
#include <strsafe.h>

#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "secur32.lib")

#define NK_RDP_PORT         L"3389"
#define NK_WINRM_PORT       L"5985"
#define NK_IO_BUFFER        (64 * 1024)
#define NK_MAX_ROUNDS       8
#define NK_SOCKET_TIMEOUT   15000
#define NK_PRIME_DELAY      2000

struct _NK_TRANSPORT {
    NK_TRANSPORT_KIND Kind;
    SOCKET s;
    WCHAR szHost[NK_MAX_HOST + 1];
    // received, not processed yet (TLS records, or HTTP)
    _Field_size_bytes_(NK_IO_BUFFER) PBYTE pbIn;
    DWORD cbIn;
    // TLS of Remote Desktop
    BOOL fTlsCred;
    BOOL fTls;                  // hTls holds a context, to delete
    CredHandle hTlsCred;
    CtxtHandle hTls;
    SecPkgContext_StreamSizes Sizes;
    _Field_size_bytes_(NK_IO_BUFFER) PBYTE pbPlain;     // decrypted, not consumed
    DWORD cbPlain;
    PCCERT_CONTEXT pServerCert;
    BOOL fWsa;                  // WSAStartup to undo
};

// --- sockets -----------------------------------------------------------------------

static HRESULT HrWsa(VOID)
{
    return HRESULT_FROM_WIN32(WSAGetLastError());
}

// an SSPI status that is not the one awaited: an informational status such as
// SEC_I_RENEGOTIATE is a failure here too
_Post_satisfies_(return < 0)
static HRESULT HrSecurity(_In_ SECURITY_STATUS ss)
{
    HRESULT hr = (HRESULT)ss;

    if (SUCCEEDED(hr))
    {
        hr = SEC_E_INTERNAL_ERROR;
    }
    return hr;
}

_Must_inspect_result_
static HRESULT Connect(_In_z_ PCWSTR szHost, _In_z_ PCWSTR szPort, _Out_ SOCKET* ps)
{
    ADDRINFOW hints = { 0 };
    PADDRINFOW pList = NULL;
    DWORD dwTimeout = NK_SOCKET_TIMEOUT;
    int iResult = 0;
    HRESULT hr = HRESULT_FROM_WIN32(WSAEHOSTUNREACH);

    *ps = INVALID_SOCKET;
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_protocol = IPPROTO_TCP;
    iResult = GetAddrInfoW(szHost, szPort, &hints, &pList);
    if (iResult != 0)
    {
        pList = NULL;
        hr = NK_TRACE_WIN32(iResult, L"GetAddrInfoW(%s, %s)", szHost, szPort);
        goto Cleanup;
    }
    for (PADDRINFOW p = pList; p != NULL; p = p->ai_next)
    {
        SOCKET s = socket(p->ai_family, p->ai_socktype, p->ai_protocol);

        if (s == INVALID_SOCKET)
        {
            hr = HrWsa();
            NK_TRACE(NkTraceVerbose, L"socket(family %d) failed: 0x%08X", p->ai_family, hr);
            continue;
        }
        // without them the exchange only waits longer for a silent target
        if (setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (const char*)&dwTimeout, sizeof(dwTimeout)) != 0 ||
            setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, (const char*)&dwTimeout, sizeof(dwTimeout)) != 0)
        {
            NK_TRACE(NkTraceWarning, L"setsockopt(timeouts) failed: 0x%08X", HrWsa());
        }
        if (connect(s, p->ai_addr, (int)p->ai_addrlen) == 0)
        {
            *ps = s;
            hr = S_OK;
            break;
        }
        hr = HrWsa();
        NK_TRACE(NkTraceVerbose, L"connect(%s, %s, family %d) failed: 0x%08X", szHost, szPort, p->ai_family, hr);
        (VOID)closesocket(s);
    }
    if (FAILED(hr))
    {
        hr = NK_TRACE_HR(hr, L"connect(%s, port %s)", szHost, szPort);
        goto Cleanup;
    }

Cleanup:
    if (pList != NULL)
    {
        FreeAddrInfoW(pList);
    }
    return hr;
}

_Must_inspect_result_
static HRESULT SendAll(_In_ SOCKET s, _In_reads_bytes_(cb) const BYTE* pb, _In_ DWORD cb)
{
    HRESULT hr = S_OK;

    while (cb > 0)
    {
        int n = send(s, (const char*)pb, (int)min(cb, 0x10000), 0);
        if (n <= 0)
        {
            hr = (n == 0) ? HRESULT_FROM_WIN32(WSAECONNRESET) : HrWsa();
            hr = NK_TRACE_HR(hr, L"send(%lu bytes)", cb);
            goto Cleanup;
        }
        pb += n;
        cb -= (DWORD)n;
    }

Cleanup:
    return hr;
}

// appends what the socket has to pbIn
_Must_inspect_result_
static HRESULT ReceiveMore(_Inout_ NK_TRANSPORT* p)
{
    int n = 0;
    HRESULT hr = S_OK;

    if (p->cbIn >= NK_IO_BUFFER)
    {
        hr = NK_TRACE_WIN32(ERROR_INSUFFICIENT_BUFFER, L"%s: more than %u bytes pending", p->szHost, NK_IO_BUFFER);
        goto Cleanup;
    }
    n = recv(p->s, (char*)p->pbIn + p->cbIn, (int)(NK_IO_BUFFER - p->cbIn), 0);
    if (n <= 0)
    {
        // 0: the target closed the connection
        hr = (n == 0) ? HRESULT_FROM_WIN32(WSAECONNRESET) : HrWsa();
        hr = NK_TRACE_HR(hr, L"recv(%s)", p->szHost);
        goto Cleanup;
    }
    p->cbIn += (DWORD)n;

Cleanup:
    return hr;
}

static VOID Consume(_Inout_ NK_TRANSPORT* p, _In_ DWORD cb)
{
    cb = min(cb, p->cbIn);
    MoveMemory(p->pbIn, p->pbIn + cb, p->cbIn - cb);
    p->cbIn -= cb;
}

// --- DER ------------------------------------------------------------------------------

typedef struct _NK_DER {
    _Field_size_bytes_(cb) const BYTE* pb;
    DWORD cb;
} NK_DER;

// one TLV of pIn: its tag and its value; pIn moves past it
_Success_(return != FALSE)
static BOOL DerRead(_Inout_ NK_DER* pIn, _Out_ BYTE* pTag, _Out_ NK_DER* pValue)
{
    DWORD i = 2;
    DWORD cb = 0;
    BOOL fResult = FALSE;

    *pTag = 0;
    pValue->pb = NULL;
    pValue->cb = 0;
    if (pIn->cb < 2)
    {
        goto Cleanup;
    }
    cb = pIn->pb[1];
    if (cb & 0x80)
    {
        DWORD n = cb & 0x7F;
        if (n == 0 || n > 3 || n > pIn->cb - 2)
        {
            goto Cleanup;
        }
        cb = 0;
        for (DWORD j = 0; j < n; j++)
        {
            cb = (cb << 8) | pIn->pb[i++];
        }
    }
    if (cb > pIn->cb - i)
    {
        goto Cleanup;
    }
    *pTag = pIn->pb[0];
    pValue->pb = pIn->pb + i;
    pValue->cb = cb;
    pIn->pb += (SIZE_T)i + cb;
    pIn->cb -= i + cb;
    fResult = TRUE;

Cleanup:
    return fResult;
}

// the value of in, which must be one TLV with this tag
_Success_(return != FALSE)
static BOOL DerEnter(_In_ NK_DER in, _In_ BYTE tag, _Out_ NK_DER* pValue)
{
    BYTE t = 0;

    return DerRead(&in, &t, pValue) && t == tag;
}

// the value of the first TLV of in with this tag
_Success_(return != FALSE)
static BOOL DerFind(_In_ NK_DER in, _In_ BYTE tag, _Out_ NK_DER* pValue)
{
    BYTE t = 0;
    NK_DER v = { NULL, 0 };
    BOOL fFound = FALSE;

    pValue->pb = NULL;
    pValue->cb = 0;
    while (!fFound && DerRead(&in, &t, &v))
    {
        if (t == tag)
        {
            *pValue = v;
            fFound = TRUE;
        }
    }
    return fFound;
}

static DWORD ReadLe32(_In_reads_bytes_(4) const BYTE* pb)
{
    DWORD dw = 0;

    CopyMemory(&dw, pb, sizeof(dw));
    return dw;
}

// --- the acceptor certificate in a token ------------------------------------------------

// NegoEx authentication scheme of PKU2U, and the GSS mechanism of its tokens
static const GUID s_Pku2uScheme = { 0x0d53335c, 0xf9ea, 0x4d0d, { 0xb2, 0xec, 0x4a, 0xe3, 0x78, 0x6e, 0xc3, 0x08 } };
static const BYTE s_Pku2uOid[] = { 0x2B, 0x06, 0x01, 0x05, 0x02, 0x07 };                       // 1.3.6.1.5.2.7
static const BYTE s_SignedDataOid[] = { 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02 };  // 1.2.840.113549.1.7.2

#define NK_NEGOEX_HEADER        40      // signature, type, sequence, header and message lengths, conversation
#define NK_NEGOEX_CHALLENGE     4
#define NK_NEGOEX_AP_REQUEST    5
#define NK_PA_PK_AS_REP         17

// The certificate that signed this signed data (PKCS #7 ContentInfo), the
// signature verified with it.
_Must_inspect_result_
static HRESULT SignerCertificate(_In_reads_bytes_(cb) const BYTE* pb, _In_ DWORD cb, _Outptr_ PCCERT_CONTEXT* ppCert)
{
    const DWORD dwEncoding = X509_ASN_ENCODING | PKCS_7_ASN_ENCODING;
    HCRYPTMSG hMsg = NULL;
    PCERT_INFO pSigner = NULL;
    DWORD cbSigner = 0;
    HCERTSTORE hStore = NULL;
    PCCERT_CONTEXT pCert = NULL;
    HRESULT hr = S_OK;

    *ppCert = NULL;
    hMsg = CryptMsgOpenToDecode(dwEncoding, 0, 0, 0, NULL, NULL);
    if (hMsg == NULL)
    {
        hr = NK_TRACE_HR(NkHrLast(), L"CryptMsgOpenToDecode");
        goto Cleanup;
    }
    if (!CryptMsgUpdate(hMsg, pb, cb, TRUE))
    {
        hr = NK_TRACE_HR(NkHrLast(), L"CryptMsgUpdate(signed data of %lu bytes)", cb);
        goto Cleanup;
    }
    if (!CryptMsgGetParam(hMsg, CMSG_SIGNER_CERT_INFO_PARAM, 0, NULL, &cbSigner))
    {
        hr = NK_TRACE_HR(NkHrLast(), L"CryptMsgGetParam(CMSG_SIGNER_CERT_INFO_PARAM, size)");
        goto Cleanup;
    }
    pSigner = (PCERT_INFO)NkAlloc(cbSigner);
    if (pSigner == NULL)
    {
        hr = NK_TRACE_HR(E_OUTOFMEMORY, L"NkAlloc(%lu bytes)", cbSigner);
        goto Cleanup;
    }
    if (!CryptMsgGetParam(hMsg, CMSG_SIGNER_CERT_INFO_PARAM, 0, pSigner, &cbSigner))
    {
        hr = NK_TRACE_HR(NkHrLast(), L"CryptMsgGetParam(CMSG_SIGNER_CERT_INFO_PARAM)");
        goto Cleanup;
    }
    hStore = CertOpenStore(CERT_STORE_PROV_MSG, dwEncoding, 0, 0, hMsg);
    if (hStore == NULL)
    {
        hr = NK_TRACE_HR(NkHrLast(), L"CertOpenStore(CERT_STORE_PROV_MSG)");
        goto Cleanup;
    }
    pCert = CertGetSubjectCertificateFromStore(hStore, dwEncoding, pSigner);
    if (pCert == NULL)
    {
        hr = NK_TRACE_HR(NkHrLast(), L"CertGetSubjectCertificateFromStore(signer of the reply)");
        goto Cleanup;
    }
    // the target holds the key of this certificate: it signed this very reply
    if (!CryptMsgControl(hMsg, 0, CMSG_CTRL_VERIFY_SIGNATURE, pCert->pCertInfo))
    {
        hr = NK_TRACE_HR(NkHrLast(), L"CryptMsgControl(CMSG_CTRL_VERIFY_SIGNATURE)");
        goto Cleanup;
    }
    *ppCert = pCert;
    pCert = NULL;

Cleanup:
    if (pCert != NULL)
    {
        (VOID)CertFreeCertificateContext(pCert);
    }
    if (hStore != NULL)
    {
        (VOID)CertCloseStore(hStore, 0);
    }
    NkFree(pSigner);
    if (hMsg != NULL)
    {
        (VOID)CryptMsgClose(hMsg);
    }
    return hr;
}

// dhSignedData: Windows sends the SignedData itself, RFC 4556 a ContentInfo
_Must_inspect_result_
static HRESULT SignedDataCertificate(_In_ NK_DER sd, _Outptr_ PCCERT_CONTEXT* ppCert)
{
    NK_DER v = { NULL, 0 };
    NK_DER oid = { NULL, 0 };
    BYTE tag = 0;
    PBYTE pb = NULL;
    DWORD cbOid = 0;
    DWORD cbExplicit = 0;
    DWORD cbContent = 0;
    DWORD cb = 0;
    NK_WRITER writer;
    HRESULT hr = S_OK;

    *ppCert = NULL;
    if (DerEnter(sd, 0x30, &v) && DerRead(&v, &tag, &oid) && tag == 0x06 && oid.cb == sizeof(s_SignedDataOid) &&
        memcmp(oid.pb, s_SignedDataOid, sizeof(s_SignedDataOid)) == 0)
    {
        hr = SignerCertificate(sd.pb, sd.cb, ppCert);
        goto Cleanup;
    }
    // ContentInfo { contentType signedData, content [0] EXPLICIT SignedData }
    hr = NkTlvSize(sizeof(s_SignedDataOid), &cbOid);
    if (SUCCEEDED(hr))
    {
        hr = NkTlvSize(sd.cb, &cbExplicit);
    }
    if (SUCCEEDED(hr))
    {
        hr = NkSizeAdd(cbOid, cbExplicit, &cbContent);
    }
    if (SUCCEEDED(hr))
    {
        hr = NkTlvSize(cbContent, &cb);
    }
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    pb = (PBYTE)NkAlloc(cb);
    if (pb == NULL)
    {
        hr = NK_TRACE_HR(E_OUTOFMEMORY, L"NkAlloc(%lu bytes)", cb);
        goto Cleanup;
    }
    NkWriterInit(&writer, pb, cb, L"PKCS #7 ContentInfo");
    NkWriterPutHeader(&writer, 0x30, cbContent);
    NkWriterPutHeader(&writer, 0x06, sizeof(s_SignedDataOid));
    NkWriterPut(&writer, s_SignedDataOid, sizeof(s_SignedDataOid));
    NkWriterPutHeader(&writer, 0xA0, sd.cb);
    NkWriterPut(&writer, sd.pb, sd.cb);
    hr = NkWriterEnd(&writer);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    hr = SignerCertificate(pb, cb, ppCert);

Cleanup:
    NkFree(pb);
    return hr;
}

// GSS token of PKU2U: [APPLICATION 0] { mechanism, TOK_ID, KRB-AS-REP }.
// S_FALSE when it carries no PA-PK-AS-REP.
_Must_inspect_result_
static HRESULT GssTokenCertificate(_In_ NK_DER gss, _Outptr_result_maybenull_ PCCERT_CONTEXT* ppCert)
{
    NK_DER v = { NULL, 0 };
    NK_DER oid = { NULL, 0 };
    NK_DER pa = { NULL, 0 };
    BYTE tag = 0;
    HRESULT hr = S_FALSE;

    *ppCert = NULL;
    if (!DerEnter(gss, 0x60, &v) || !DerRead(&v, &tag, &oid) || tag != 0x06 || oid.cb != sizeof(s_Pku2uOid) ||
        memcmp(oid.pb, s_Pku2uOid, sizeof(s_Pku2uOid)) != 0 || v.cb < 2)
    {
        goto Cleanup;
    }
    v.pb += 2;
    v.cb -= 2;
    // AS-REP [APPLICATION 11] { pvno [0], msg-type [1], padata [2] SEQUENCE OF PA-DATA, ... }
    if (!DerEnter(v, 0x6B, &v) || !DerEnter(v, 0x30, &v) || !DerFind(v, 0xA2, &v) || !DerEnter(v, 0x30, &v))
    {
        goto Cleanup;
    }
    while (DerRead(&v, &tag, &pa))
    {
        NK_DER type = { NULL, 0 };
        NK_DER value = { NULL, 0 };
        NK_DER dh = { NULL, 0 };
        NK_DER sd = { NULL, 0 };

        if (tag != 0x30 || !DerFind(pa, 0xA1, &type) || !DerEnter(type, 0x02, &type) || type.cb != 1 || type.pb[0] != NK_PA_PK_AS_REP ||
            !DerFind(pa, 0xA2, &value) || !DerEnter(value, 0x04, &value))
        {
            continue;
        }
        // PA-PK-AS-REP: dhInfo [0] DHRepInfo { dhSignedData [0] IMPLICIT, serverDHNonce [1] }
        if (!DerEnter(value, 0xA0, &dh) || !DerEnter(dh, 0x30, &dh) || !DerRead(&dh, &tag, &sd) || (tag != 0x80 && tag != 0xA0))
        {
            hr = NK_TRACE_HR(NK_E_BAD_FORMAT, L"PA-PK-AS-REP without dhSignedData");
            goto Cleanup;
        }
        hr = SignedDataCertificate(sd, ppCert);
        goto Cleanup;
    }

Cleanup:
    return hr;
}

// The certificate of the acceptor in one of its tokens, signature verified;
// S_FALSE when this token carries no AS-REP.
_Must_inspect_result_
static HRESULT TokenCertificate(_In_reads_bytes_(cb) const BYTE* pb, _In_ DWORD cb, _Outptr_result_maybenull_ PCCERT_CONTEXT* ppCert)
{
    NK_DER token = { pb, cb };
    NK_DER v = { NULL, 0 };
    HRESULT hr = S_FALSE;

    *ppCert = NULL;
    // SPNEGO NegTokenResp [1] { negState [0], supportedMech [1], responseToken [2] OCTET STRING, ... }
    if (!DerEnter(token, 0xA1, &v) || !DerEnter(v, 0x30, &v) || !DerFind(v, 0xA2, &v) || !DerEnter(v, 0x04, &v))
    {
        goto Cleanup;
    }
    // NegoEx messages, one after the other
    for (DWORD off = 0; v.cb - off >= NK_NEGOEX_HEADER;)
    {
        const BYTE* m = v.pb + off;
        DWORD type = 0;
        DWORD cbMessage = 0;

        if (memcmp(m, "NEGOEXTS", 8) != 0)
        {
            goto Cleanup;
        }
        type = ReadLe32(m + 8);
        cbMessage = ReadLe32(m + 20);
        if (cbMessage < NK_NEGOEX_HEADER || cbMessage > v.cb - off)
        {
            hr = NK_TRACE_HR(NK_E_BAD_FORMAT, L"NegoEx message of %lu bytes, %lu left", cbMessage, v.cb - off);
            goto Cleanup;
        }
        // exchange message: authentication scheme, then the offset and length of the exchange
        if ((type == NK_NEGOEX_CHALLENGE || type == NK_NEGOEX_AP_REQUEST) && cbMessage >= NK_NEGOEX_HEADER + 24 &&
            memcmp(m + NK_NEGOEX_HEADER, &s_Pku2uScheme, sizeof(GUID)) == 0)
        {
            DWORD o = ReadLe32(m + NK_NEGOEX_HEADER + 16);
            DWORD c = ReadLe32(m + NK_NEGOEX_HEADER + 20);
            if (o <= cbMessage && c <= cbMessage - o)
            {
                NK_DER gss = { m + o, c };
                hr = GssTokenCertificate(gss, ppCert);
                if (hr != S_FALSE)
                {
                    goto Cleanup;
                }
            }
        }
        off += cbMessage;
    }

Cleanup:
    return hr;
}

// --- TLS (Remote Desktop) ---------------------------------------------------------------

// One round of the handshake: the token of InitializeSecurityContextW sent,
// what follows the message consumed. *pss: the status of the round.
_Must_inspect_result_
static HRESULT TlsRound(_Inout_ NK_TRANSPORT* p, _In_ BOOL fFirst, _Out_ SECURITY_STATUS* pss)
{
    // the RDP certificate is self-signed: what it is matters, not who issued it
    const DWORD dwReq = ISC_REQ_SEQUENCE_DETECT | ISC_REQ_REPLAY_DETECT | ISC_REQ_CONFIDENTIALITY | ISC_REQ_EXTENDED_ERROR |
        ISC_REQ_ALLOCATE_MEMORY | ISC_REQ_STREAM | ISC_REQ_MANUAL_CRED_VALIDATION;
    SecBuffer rgIn[2] = { { p->cbIn, SECBUFFER_TOKEN, p->pbIn }, { 0, SECBUFFER_EMPTY, NULL } };
    SecBufferDesc inDesc = { SECBUFFER_VERSION, 2, rgIn };
    SecBuffer out = { 0, SECBUFFER_TOKEN, NULL };
    SecBufferDesc outDesc = { SECBUFFER_VERSION, 1, &out };
    TimeStamp ts;
    DWORD dwAttr = 0;
    SECURITY_STATUS ss = SEC_E_OK;
    HRESULT hr = S_OK;

    ss = InitializeSecurityContextW(&p->hTlsCred, fFirst ? NULL : &p->hTls, p->szHost, dwReq, 0, 0, fFirst ? NULL : &inDesc, 0, &p->hTls, &outDesc,
        &dwAttr, &ts);
    *pss = ss;
    if (ss == SEC_E_OK || ss == SEC_I_CONTINUE_NEEDED || ss == SEC_I_INCOMPLETE_CREDENTIALS)
    {
        // the context exists from the first call that does not fail
        p->fTls = TRUE;
    }
    if (out.pvBuffer != NULL && out.cbBuffer > 0)
    {
        hr = SendAll(p->s, (const BYTE*)out.pvBuffer, out.cbBuffer);
        if (FAILED(hr))
        {
            goto Cleanup;
        }
    }
    if (ss == SEC_E_INCOMPLETE_MESSAGE)
    {
        goto Cleanup;
    }
    if (ss != SEC_E_OK && ss != SEC_I_CONTINUE_NEEDED && ss != SEC_I_INCOMPLETE_CREDENTIALS)
    {
        hr = NK_TRACE_HR(HrSecurity(ss), L"InitializeSecurityContextW(TLS, %s)", p->szHost);
        goto Cleanup;
    }
    // what was not part of this handshake message stays for the next call
    if (!fFirst && rgIn[1].BufferType == SECBUFFER_EXTRA)
    {
        Consume(p, p->cbIn - rgIn[1].cbBuffer);
    }
    else if (!fFirst)
    {
        p->cbIn = 0;
    }

Cleanup:
    if (out.pvBuffer != NULL)
    {
        (VOID)FreeContextBuffer(out.pvBuffer);
    }
    return hr;
}

_Must_inspect_result_
static HRESULT TlsHandshake(_Inout_ NK_TRANSPORT* p)
{
    SCHANNEL_CRED sc = { 0 };
    TimeStamp ts;
    SECURITY_STATUS ss = SEC_E_OK;
    HRESULT hr = S_OK;

    sc.dwVersion = SCHANNEL_CRED_VERSION;
    sc.dwFlags = SCH_CRED_MANUAL_CRED_VALIDATION | SCH_CRED_NO_DEFAULT_CREDS;
    ss = AcquireCredentialsHandleW(NULL, (LPWSTR)UNISP_NAME_W, SECPKG_CRED_OUTBOUND, NULL, &sc, NULL, NULL, &p->hTlsCred, &ts);
    if (ss != SEC_E_OK)
    {
        hr = NK_TRACE_HR(HrSecurity(ss), L"AcquireCredentialsHandleW(%s)", UNISP_NAME_W);
        goto Cleanup;
    }
    p->fTlsCred = TRUE;
    p->cbIn = 0;
    for (BOOL fFirst = TRUE;; fFirst = FALSE)
    {
        hr = TlsRound(p, fFirst, &ss);
        if (FAILED(hr))
        {
            goto Cleanup;
        }
        if (ss == SEC_E_OK)
        {
            break;
        }
        // an incomplete message, or nothing left for the next round: more from the target
        if (ss == SEC_E_INCOMPLETE_MESSAGE || p->cbIn == 0)
        {
            hr = ReceiveMore(p);
            if (FAILED(hr))
            {
                goto Cleanup;
            }
        }
    }
    ss = QueryContextAttributesW(&p->hTls, SECPKG_ATTR_STREAM_SIZES, &p->Sizes);
    if (ss != SEC_E_OK)
    {
        hr = NK_TRACE_HR(HrSecurity(ss), L"QueryContextAttributesW(SECPKG_ATTR_STREAM_SIZES)");
        goto Cleanup;
    }
    ss = QueryContextAttributesW(&p->hTls, SECPKG_ATTR_REMOTE_CERT_CONTEXT, (PVOID)&p->pServerCert);
    if (ss != SEC_E_OK)
    {
        p->pServerCert = NULL;
        hr = NK_TRACE_HR(HrSecurity(ss), L"QueryContextAttributesW(SECPKG_ATTR_REMOTE_CERT_CONTEXT)");
        goto Cleanup;
    }

Cleanup:
    return hr;
}

_Must_inspect_result_
static HRESULT TlsSend(_Inout_ NK_TRANSPORT* p, _In_reads_bytes_(cb) const BYTE* pb, _In_ DWORD cb)
{
    const DWORD cbRecord = p->Sizes.cbHeader + p->Sizes.cbMaximumMessage + p->Sizes.cbTrailer;
    PBYTE pbRecord = NULL;
    HRESULT hr = S_OK;

    pbRecord = (PBYTE)NkAlloc(cbRecord);
    if (pbRecord == NULL)
    {
        hr = NK_TRACE_HR(E_OUTOFMEMORY, L"NkAlloc(%lu bytes)", cbRecord);
        goto Cleanup;
    }
    while (cb > 0)
    {
        DWORD cbPart = min(cb, p->Sizes.cbMaximumMessage);
        SECURITY_STATUS ss = SEC_E_OK;

        CopyMemory(pbRecord + p->Sizes.cbHeader, pb, cbPart);
        SecBuffer rg[4] = {
            { p->Sizes.cbHeader, SECBUFFER_STREAM_HEADER, pbRecord },
            { cbPart, SECBUFFER_DATA, pbRecord + p->Sizes.cbHeader },
            { p->Sizes.cbTrailer, SECBUFFER_STREAM_TRAILER, pbRecord + p->Sizes.cbHeader + cbPart },
            { 0, SECBUFFER_EMPTY, NULL } };
        SecBufferDesc desc = { SECBUFFER_VERSION, 4, rg };
        ss = EncryptMessage(&p->hTls, 0, &desc, 0);
        if (ss != SEC_E_OK)
        {
            hr = NK_TRACE_HR(HrSecurity(ss), L"EncryptMessage(%lu bytes)", cbPart);
            goto Cleanup;
        }
        hr = SendAll(p->s, pbRecord, rg[0].cbBuffer + rg[1].cbBuffer + rg[2].cbBuffer);
        if (FAILED(hr))
        {
            goto Cleanup;
        }
        pb += cbPart;
        cb -= cbPart;
    }

Cleanup:
    NkFree(pbRecord);
    return hr;
}

// one TLS record decrypted from pbIn into pbPlain
_Must_inspect_result_
static HRESULT TlsDecryptRecord(_Inout_ NK_TRANSPORT* p, _Out_ SECURITY_STATUS* pss)
{
    SecBuffer rg[4] = { { p->cbIn, SECBUFFER_DATA, p->pbIn }, { 0, SECBUFFER_EMPTY, NULL }, { 0, SECBUFFER_EMPTY, NULL },
        { 0, SECBUFFER_EMPTY, NULL } };
    SecBufferDesc desc = { SECBUFFER_VERSION, 4, rg };
    DWORD cbExtra = 0;
    SECURITY_STATUS ss = DecryptMessage(&p->hTls, &desc, 0, NULL);
    HRESULT hr = S_OK;

    *pss = ss;
    if (ss == SEC_E_INCOMPLETE_MESSAGE)
    {
        goto Cleanup;
    }
    if (ss == SEC_I_CONTEXT_EXPIRED)
    {
        hr = NK_TRACE_WIN32(WSAECONNRESET, L"%s closed the TLS session", p->szHost);
        goto Cleanup;
    }
    if (ss != SEC_E_OK)
    {
        hr = NK_TRACE_HR(HrSecurity(ss), L"DecryptMessage(%lu bytes)", p->cbIn);
        goto Cleanup;
    }
    for (int i = 1; i < 4; i++)
    {
        if (rg[i].BufferType == SECBUFFER_DATA)
        {
            if (rg[i].cbBuffer > NK_IO_BUFFER - p->cbPlain)
            {
                hr = NK_TRACE_WIN32(ERROR_INSUFFICIENT_BUFFER, L"%s: more than %u bytes decrypted", p->szHost, NK_IO_BUFFER);
                goto Cleanup;
            }
            CopyMemory(p->pbPlain + p->cbPlain, rg[i].pvBuffer, rg[i].cbBuffer);
            p->cbPlain += rg[i].cbBuffer;
        }
        else if (rg[i].BufferType == SECBUFFER_EXTRA)
        {
            cbExtra = rg[i].cbBuffer;
        }
    }
    Consume(p, p->cbIn - cbExtra);

Cleanup:
    return hr;
}

// exactly cb bytes of plaintext
_Must_inspect_result_
static HRESULT TlsReceive(_Inout_ NK_TRANSPORT* p, _Out_writes_bytes_all_(cb) PBYTE pb, _In_ DWORD cb)
{
    HRESULT hr = S_OK;

    ZeroMemory(pb, cb);
    if (cb > NK_IO_BUFFER)
    {
        hr = NK_TRACE_WIN32(ERROR_INSUFFICIENT_BUFFER, L"%s: %lu bytes awaited", p->szHost, cb);
        goto Cleanup;
    }
    while (p->cbPlain < cb)
    {
        SECURITY_STATUS ss = SEC_E_OK;

        if (p->cbIn == 0)
        {
            hr = ReceiveMore(p);
            if (FAILED(hr))
            {
                goto Cleanup;
            }
        }
        hr = TlsDecryptRecord(p, &ss);
        if (FAILED(hr))
        {
            goto Cleanup;
        }
        if (ss == SEC_E_INCOMPLETE_MESSAGE)
        {
            hr = ReceiveMore(p);
            if (FAILED(hr))
            {
                goto Cleanup;
            }
        }
    }
    CopyMemory(pb, p->pbPlain, cb);
    MoveMemory(p->pbPlain, p->pbPlain + cb, p->cbPlain - cb);
    p->cbPlain -= cb;

Cleanup:
    return hr;
}

// X.224 connection request asking for CredSSP (and TLS), then the TLS handshake
_Must_inspect_result_
static HRESULT RdpOpen(_Inout_ NK_TRANSPORT* p)
{
    // TPKT, X.224 CR, RDP_NEG_REQ with PROTOCOL_SSL | PROTOCOL_HYBRID
    static const BYTE s_Request[] = { 0x03, 0x00, 0x00, 0x13, 0x0E, 0xE0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x08, 0x00, 0x03,
        0x00, 0x00, 0x00 };
    DWORD cbTpkt = 0;
    HRESULT hr = SendAll(p->s, s_Request, sizeof(s_Request));

    if (FAILED(hr))
    {
        goto Cleanup;
    }
    while (p->cbIn < 4 || p->cbIn < (DWORD)((p->pbIn[2] << 8) | p->pbIn[3]))
    {
        hr = ReceiveMore(p);
        if (FAILED(hr))
        {
            goto Cleanup;
        }
    }
    // X.224 CC then RDP_NEG_RSP (type 2) selecting PROTOCOL_HYBRID (2); RDP_NEG_FAILURE is type 3
    cbTpkt = ((DWORD)p->pbIn[2] << 8) | p->pbIn[3];
    if (cbTpkt < 19 || p->pbIn[5] != 0xD0 || p->pbIn[11] != 0x02 || (ReadLe32(p->pbIn + 15) & 0x2) == 0)
    {
        hr = NK_TRACE_HR(NK_E_NO_PKU2U_SERVICE, L"%s: Remote Desktop without CredSSP (TPKT of %lu bytes)", p->szHost, cbTpkt);
        goto Cleanup;
    }
    Consume(p, cbTpkt);
    hr = TlsHandshake(p);

Cleanup:
    return hr;
}

// CredSSP TSRequest { version [0], negoTokens [1] SEQUENCE OF SEQUENCE { negoToken [0] OCTET STRING } }
_Must_inspect_result_
static HRESULT RdpSend(_Inout_ NK_TRANSPORT* p, _In_reads_bytes_(cb) const BYTE* pb, _In_ DWORD cb)
{
    static const BYTE s_Version[] = { 0xA0, 0x03, 0x02, 0x01, 0x06 };
    // from the outside in: negoTokens [1], NegoData, its item, negoToken [0], OCTET STRING
    static const BYTE s_rgTags[] = { 0xA1, 0x30, 0x30, 0xA0, 0x04 };
    DWORD rgcbValue[ARRAYSIZE(s_rgTags)] = { 0 };
    DWORD cbTokens = 0;
    DWORD cbBody = 0;
    DWORD cbAll = 0;
    PBYTE pbAll = NULL;
    NK_WRITER writer;
    HRESULT hr = S_OK;

    // each value is the TLV nested in it, the innermost one the token
    rgcbValue[ARRAYSIZE(rgcbValue) - 1] = cb;
    for (DWORD i = ARRAYSIZE(rgcbValue) - 1; i > 0 && SUCCEEDED(hr); i--)
    {
        hr = NkTlvSize(rgcbValue[i], &rgcbValue[i - 1]);
    }
    if (SUCCEEDED(hr))
    {
        hr = NkTlvSize(rgcbValue[0], &cbTokens);
    }
    if (SUCCEEDED(hr))
    {
        hr = NkSizeAdd(sizeof(s_Version), cbTokens, &cbBody);
    }
    if (SUCCEEDED(hr))
    {
        hr = NkTlvSize(cbBody, &cbAll);
    }
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    pbAll = (PBYTE)NkAlloc(cbAll);
    if (pbAll == NULL)
    {
        hr = NK_TRACE_HR(E_OUTOFMEMORY, L"NkAlloc(%lu bytes)", cbAll);
        goto Cleanup;
    }
    NkWriterInit(&writer, pbAll, cbAll, L"CredSSP TSRequest");
    NkWriterPutHeader(&writer, 0x30, cbBody);
    NkWriterPut(&writer, s_Version, sizeof(s_Version));
    for (DWORD i = 0; i < ARRAYSIZE(s_rgTags); i++)
    {
        NkWriterPutHeader(&writer, s_rgTags[i], rgcbValue[i]);
    }
    NkWriterPut(&writer, pb, cb);
    hr = NkWriterEnd(&writer);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    hr = TlsSend(p, pbAll, cbAll);

Cleanup:
    NkFree(pbAll);
    return hr;
}

// The token of a TSRequest, or the NTSTATUS of its errorCode [4] (the acceptor failed).
_Must_inspect_result_
static HRESULT TsRequestToken(_In_ NK_DER all, _Outptr_result_bytebuffer_(*pcb) PBYTE* ppb, _Out_ DWORD* pcb)
{
    NK_DER v = { NULL, 0 };
    NK_DER error = { NULL, 0 };
    NK_DER token = { NULL, 0 };
    HRESULT hr = S_OK;

    *ppb = NULL;
    *pcb = 0;
    if (!DerEnter(all, 0x30, &v))
    {
        hr = NK_TRACE_HR(NK_E_BAD_FORMAT, L"TSRequest of %lu bytes", all.cb);
        goto Cleanup;
    }
    if (DerFind(v, 0xA4, &error) && DerEnter(error, 0x02, &error) && error.cb >= 1 && error.cb <= 4)
    {
        LONG status = (error.pb[0] & 0x80) ? -1 : 0;
        for (DWORD i = 0; i < error.cb; i++)
        {
            status = (LONG)(((ULONG)status << 8) | error.pb[i]);
        }
        hr = HRESULT_FROM_NT(status);
        if (SUCCEEDED(hr))
        {
            // an errorCode that says no error is no token either
            hr = NK_E_BAD_FORMAT;
        }
        hr = NK_TRACE_HR(hr, L"TSRequest errorCode 0x%08X", (ULONG)status);
        goto Cleanup;
    }
    if (!DerFind(v, 0xA1, &token) || !DerEnter(token, 0x30, &token) || !DerEnter(token, 0x30, &token) || !DerEnter(token, 0xA0, &token) ||
        !DerEnter(token, 0x04, &token))
    {
        hr = NK_TRACE_HR(NK_E_BAD_FORMAT, L"TSRequest without negoToken");
        goto Cleanup;
    }
    *ppb = (PBYTE)NkAlloc(token.cb);
    if (*ppb == NULL)
    {
        hr = NK_TRACE_HR(E_OUTOFMEMORY, L"NkAlloc(%lu bytes)", token.cb);
        goto Cleanup;
    }
    CopyMemory(*ppb, token.pb, token.cb);
    *pcb = token.cb;

Cleanup:
    return hr;
}

_Must_inspect_result_
static HRESULT RdpReceive(_Inout_ NK_TRANSPORT* p, _Outptr_result_bytebuffer_(*pcb) PBYTE* ppb, _Out_ DWORD* pcb)
{
    BYTE rgbHeader[5];
    DWORD cbHeader = 2;
    DWORD cbBody = 0;
    PBYTE pbAll = NULL;
    NK_DER all = { NULL, 0 };
    HRESULT hr = S_OK;

    *ppb = NULL;
    *pcb = 0;
    hr = TlsReceive(p, rgbHeader, 2);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    // short form, or long form on 1 to 3 bytes
    if (rgbHeader[0] != 0x30 || ((rgbHeader[1] & 0x80) && ((rgbHeader[1] & 0x7F) == 0 || (rgbHeader[1] & 0x7F) > 3)))
    {
        hr = NK_TRACE_HR(NK_E_BAD_FORMAT, L"TSRequest header %02X %02X", rgbHeader[0], rgbHeader[1]);
        goto Cleanup;
    }
    cbBody = rgbHeader[1];
    if (rgbHeader[1] & 0x80)
    {
        DWORD n = rgbHeader[1] & 0x7F;
        hr = TlsReceive(p, rgbHeader + 2, n);
        if (FAILED(hr))
        {
            goto Cleanup;
        }
        cbBody = 0;
        for (DWORD i = 0; i < n; i++)
        {
            cbBody = (cbBody << 8) | rgbHeader[2 + i];
        }
        cbHeader += n;
    }
    if (cbBody > NK_IO_BUFFER)
    {
        hr = NK_TRACE_HR(NK_E_BAD_FORMAT, L"TSRequest of %lu bytes", cbBody);
        goto Cleanup;
    }
    pbAll = (PBYTE)NkAlloc((SIZE_T)cbHeader + cbBody);
    if (pbAll == NULL)
    {
        hr = NK_TRACE_HR(E_OUTOFMEMORY, L"NkAlloc(%lu bytes)", cbHeader + cbBody);
        goto Cleanup;
    }
    CopyMemory(pbAll, rgbHeader, cbHeader);
    hr = TlsReceive(p, pbAll + cbHeader, cbBody);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    all.pb = pbAll;
    all.cb = cbHeader + cbBody;
    hr = TsRequestToken(all, ppb, pcb);

Cleanup:
    NkFree(pbAll);
    return hr;
}

// --- HTTP (WinRM) ---------------------------------------------------------------------------

_Must_inspect_result_
static HRESULT HttpSend(_Inout_ NK_TRANSPORT* p, _In_reads_bytes_(cb) const BYTE* pb, _In_ DWORD cb)
{
    CHAR szHost[NK_MAX_HOST + 1];
    DWORD cch64 = 0;
    DWORD cch = 0;
    DWORD cchAll = 0;
    PSTR pszAll = NULL;
    size_t cchHead = 0;
    size_t cchSend = 0;
    HRESULT hr = S_OK;

    if (WideCharToMultiByte(CP_ACP, 0, p->szHost, -1, szHost, sizeof(szHost), NULL, NULL) == 0)
    {
        hr = NK_TRACE_HR(NkHrLast(), L"WideCharToMultiByte(%s)", p->szHost);
        goto Cleanup;
    }
    if (!CryptBinaryToStringA(pb, cb, CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF, NULL, &cch64))
    {
        hr = NK_TRACE_HR(NkHrLast(), L"CryptBinaryToStringA(size, %lu bytes)", cb);
        goto Cleanup;
    }
    cchAll = cch64 + 512;
    pszAll = (PSTR)NkAlloc(cchAll);
    if (pszAll == NULL)
    {
        hr = NK_TRACE_HR(E_OUTOFMEMORY, L"NkAlloc(%lu bytes)", cchAll);
        goto Cleanup;
    }
    // the same connection carries every round: Negotiate is per connection
    hr = StringCchPrintfA(pszAll, cchAll,
        "POST /wsman HTTP/1.1\r\nHost: %s:5985\r\nConnection: Keep-Alive\r\nUser-Agent: NeversKey\r\n"
        "Content-Type: application/soap+xml;charset=UTF-8\r\nContent-Length: 0\r\nAuthorization: Negotiate ", szHost);
    if (FAILED(hr))
    {
        hr = NK_TRACE_HR(hr, L"StringCchPrintfA(HTTP head for %s)", p->szHost);
        goto Cleanup;
    }
    hr = StringCchLengthA(pszAll, cchAll, &cchHead);
    if (FAILED(hr))
    {
        hr = NK_TRACE_HR(hr, L"StringCchLengthA(HTTP head)");
        goto Cleanup;
    }
    cch = cch64;
    if (!CryptBinaryToStringA(pb, cb, CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF, pszAll + cchHead, &cch))
    {
        hr = NK_TRACE_HR(NkHrLast(), L"CryptBinaryToStringA(%lu bytes)", cb);
        goto Cleanup;
    }
    hr = StringCchCatA(pszAll, cchAll, "\r\n\r\n");
    if (FAILED(hr))
    {
        hr = NK_TRACE_HR(hr, L"StringCchCatA(end of the HTTP head)");
        goto Cleanup;
    }
    hr = StringCchLengthA(pszAll, cchAll, &cchSend);
    if (FAILED(hr))
    {
        hr = NK_TRACE_HR(hr, L"StringCchLengthA(HTTP request)");
        goto Cleanup;
    }
    hr = SendAll(p->s, (const BYTE*)pszAll, (DWORD)cchSend);

Cleanup:
    NkFree(pszAll);
    return hr;
}

// the value of a header of an HTTP head (NUL terminated), NULL when absent
_Ret_maybenull_
static PCSTR HttpHeader(_In_z_ PCSTR pszHead, _In_z_ PCSTR szName, _Out_ DWORD* pcch)
{
    const size_t cchName = strlen(szName);
    PCSTR pszValue = NULL;

    *pcch = 0;
    for (PCSTR p = strstr(pszHead, "\r\n"); p != NULL && pszValue == NULL; p = strstr(p + 2, "\r\n"))
    {
        if (_strnicmp(p + 2, szName, cchName) == 0 && p[2 + cchName] == ':')
        {
            PCSTR e = NULL;
            pszValue = p + 3 + cchName;
            while (*pszValue == ' ')
            {
                pszValue++;
            }
            e = strstr(pszValue, "\r\n");
            if (e != NULL)
            {
                *pcch = (DWORD)(e - pszValue);
            }
            else
            {
                *pcch = (DWORD)strlen(pszValue);
            }
        }
    }
    return pszValue;
}

// the head of the next HTTP answer (NkFree), consumed from pbIn with its blank line
_Must_inspect_result_
static HRESULT HttpReceiveHead(_Inout_ NK_TRANSPORT* p, _Outptr_result_z_ PSTR* ppszHead)
{
    PBYTE pbEnd = NULL;
    PSTR pszHead = NULL;
    DWORD cbHead = 0;
    HRESULT hr = S_OK;

    *ppszHead = NULL;
    while (pbEnd == NULL)
    {
        for (DWORD i = 0; i + 4 <= p->cbIn && pbEnd == NULL; i++)
        {
            if (memcmp(p->pbIn + i, "\r\n\r\n", 4) == 0)
            {
                pbEnd = p->pbIn + i;
            }
        }
        if (pbEnd == NULL)
        {
            hr = ReceiveMore(p);
            if (FAILED(hr))
            {
                goto Cleanup;
            }
        }
    }
    // the head with the line end of its last header
    cbHead = (DWORD)(pbEnd - p->pbIn) + 2;
    pszHead = (PSTR)NkAlloc((SIZE_T)cbHead + 1);
    if (pszHead == NULL)
    {
        hr = NK_TRACE_HR(E_OUTOFMEMORY, L"NkAlloc(%lu bytes)", cbHead + 1);
        goto Cleanup;
    }
    CopyMemory(pszHead, p->pbIn, cbHead);
    pszHead[cbHead] = '\0';
    Consume(p, cbHead + 2);
    *ppszHead = pszHead;
    pszHead = NULL;

Cleanup:
    NkFree(pszHead);
    return hr;
}

_Must_inspect_result_
static HRESULT HttpReceive(_Inout_ NK_TRANSPORT* p, _Outptr_result_bytebuffer_(*pcb) PBYTE* ppb, _Out_ DWORD* pcb)
{
    PSTR pszHead = NULL;
    PCSTR pszLength = NULL;
    PCSTR pszAuth = NULL;
    DWORD cch = 0;
    DWORD cbBody = 0;
    DWORD cb = 0;
    PBYTE pb = NULL;
    HRESULT hr = S_OK;

    *ppb = NULL;
    *pcb = 0;
    hr = HttpReceiveHead(p, &pszHead);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    pszLength = HttpHeader(pszHead, "Content-Length", &cch);
    if (pszLength != NULL)
    {
        cbBody = (DWORD)strtoul(pszLength, NULL, 10);
    }
    // the body is not needed
    while (cbBody > 0)
    {
        DWORD c = 0;
        if (p->cbIn == 0)
        {
            hr = ReceiveMore(p);
            if (FAILED(hr))
            {
                goto Cleanup;
            }
        }
        c = min(cbBody, p->cbIn);
        Consume(p, c);
        cbBody -= c;
    }
    pszAuth = HttpHeader(pszHead, "WWW-Authenticate", &cch);
    if (pszAuth == NULL || cch <= 10 || _strnicmp(pszAuth, "Negotiate ", 10) != 0)
    {
        // no Negotiate round: WinRM off, or Negotiate refused
        hr = NK_TRACE_HR(NK_E_NO_PKU2U_SERVICE, L"%s: WinRM answer without Negotiate", p->szHost);
        goto Cleanup;
    }
    if (!CryptStringToBinaryA(pszAuth + 10, cch - 10, CRYPT_STRING_BASE64, NULL, &cb, NULL, NULL))
    {
        hr = NK_TRACE_HR(NkHrLast(), L"CryptStringToBinaryA(Negotiate token, size)");
        goto Cleanup;
    }
    pb = (PBYTE)NkAlloc(cb);
    if (pb == NULL)
    {
        hr = NK_TRACE_HR(E_OUTOFMEMORY, L"NkAlloc(%lu bytes)", cb);
        goto Cleanup;
    }
    if (!CryptStringToBinaryA(pszAuth + 10, cch - 10, CRYPT_STRING_BASE64, pb, &cb, NULL, NULL))
    {
        hr = NK_TRACE_HR(NkHrLast(), L"CryptStringToBinaryA(Negotiate token)");
        goto Cleanup;
    }
    *ppb = pb;
    pb = NULL;
    *pcb = cb;

Cleanup:
    NkFree(pb);
    NkFree(pszHead);
    return hr;
}

// --- transports ---------------------------------------------------------------------------

_Must_inspect_result_
HRESULT NkTransportOpen(_In_ NK_TRANSPORT_KIND kind, _In_z_ PCWSTR szHost, _Outptr_ NK_TRANSPORT** ppTransport)
{
    WSADATA wsa;
    NK_TRANSPORT* p = NULL;
    int iResult = 0;
    HRESULT hr = S_OK;

    *ppTransport = NULL;
    p = (NK_TRANSPORT*)NkAlloc(sizeof(NK_TRANSPORT));
    if (p == NULL)
    {
        hr = NK_TRACE_HR(E_OUTOFMEMORY, L"NkAlloc(%Iu bytes)", sizeof(NK_TRANSPORT));
        goto Cleanup;
    }
    p->Kind = kind;
    p->s = INVALID_SOCKET;
    iResult = WSAStartup(MAKEWORD(2, 2), &wsa);
    if (iResult != 0)
    {
        hr = NK_TRACE_WIN32(iResult, L"WSAStartup");
        goto Cleanup;
    }
    p->fWsa = TRUE;
    p->pbIn = (PBYTE)NkAlloc(NK_IO_BUFFER);
    p->pbPlain = (PBYTE)NkAlloc(NK_IO_BUFFER);
    if (p->pbIn == NULL || p->pbPlain == NULL)
    {
        hr = NK_TRACE_HR(E_OUTOFMEMORY, L"NkAlloc(2 x %u bytes)", NK_IO_BUFFER);
        goto Cleanup;
    }
    hr = StringCchCopyW(p->szHost, ARRAYSIZE(p->szHost), szHost);
    if (FAILED(hr))
    {
        hr = NK_TRACE_HR(hr, L"StringCchCopyW(host %s)", szHost);
        goto Cleanup;
    }
    hr = Connect(szHost, (kind == NkTransportRdp) ? NK_RDP_PORT : NK_WINRM_PORT, &p->s);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    if (kind == NkTransportRdp)
    {
        hr = RdpOpen(p);
        if (FAILED(hr))
        {
            goto Cleanup;
        }
    }
    *ppTransport = p;
    p = NULL;

Cleanup:
    NkTransportClose(p);
    return hr;
}

_Ret_maybenull_
PCCERT_CONTEXT NkTransportTlsCertificate(_In_ const NK_TRANSPORT* pTransport)
{
    return pTransport->pServerCert;
}

VOID NkTransportClose(_In_opt_ NK_TRANSPORT* p)
{
    if (p != NULL)
    {
        if (p->s != INVALID_SOCKET)
        {
            (VOID)closesocket(p->s);
        }
        if (p->fTls)
        {
            (VOID)DeleteSecurityContext(&p->hTls);
        }
        if (p->fTlsCred)
        {
            (VOID)FreeCredentialsHandle(&p->hTlsCred);
        }
        if (p->pServerCert != NULL)
        {
            (VOID)CertFreeCertificateContext(p->pServerCert);
        }
        NkFree(p->pbIn);
        NkFree(p->pbPlain);
        if (p->fWsa)
        {
            (VOID)WSACleanup();
        }
        NkFree(p);
    }
}

_Must_inspect_result_
static HRESULT TransportSend(_Inout_ NK_TRANSPORT* p, _In_reads_bytes_(cb) const BYTE* pb, _In_ DWORD cb)
{
    HRESULT hr = S_OK;

    if (p->Kind == NkTransportRdp)
    {
        hr = RdpSend(p, pb, cb);
    }
    else
    {
        hr = HttpSend(p, pb, cb);
    }
    return hr;
}

_Must_inspect_result_
static HRESULT TransportReceive(_Inout_ NK_TRANSPORT* p, _Outptr_result_bytebuffer_(*pcb) PBYTE* ppb, _Out_ DWORD* pcb)
{
    HRESULT hr = S_OK;

    if (p->Kind == NkTransportRdp)
    {
        hr = RdpReceive(p, ppb, pcb);
    }
    else
    {
        hr = HttpReceive(p, ppb, pcb);
    }
    return hr;
}

// --- the exchange -----------------------------------------------------------------------------

// A throw-away first token: the first PKU2U mapping after a boot fails, and the
// call makes LSASS read Local Cert Issuer again, where connect just pinned the
// stand-in. Best effort: the exchange that follows reports what fails.
static VOID PrimePku2u(_In_ PCredHandle phCred, _In_z_ PCWSTR szSpn)
{
    SecBuffer out = { 0, SECBUFFER_TOKEN, NULL };
    SecBufferDesc outDesc = { SECBUFFER_VERSION, 1, &out };
    CtxtHandle hContext = { 0 };
    TimeStamp expiry;
    ULONG attributes = 0;
    SECURITY_STATUS ss = SEC_E_OK;

    Sleep(NK_PRIME_DELAY);
    ss = InitializeSecurityContextW(phCred, NULL, (PWSTR)szSpn, ISC_REQ_CONNECTION | ISC_REQ_ALLOCATE_MEMORY, 0, SECURITY_NATIVE_DREP, NULL, 0,
        &hContext, &outDesc, &attributes, &expiry);
    if (out.pvBuffer != NULL)
    {
        (VOID)FreeContextBuffer(out.pvBuffer);
    }
    if (ss == SEC_E_OK || ss == SEC_I_CONTINUE_NEEDED)
    {
        (VOID)DeleteSecurityContext(&hContext);
    }
    else
    {
        NK_TRACE(NkTraceVerbose, L"first PKU2U token for %s refused: 0x%08X", szSpn, (HRESULT)ss);
    }
}

// The rounds of Negotiate until the acceptor presents its certificate.
_Must_inspect_result_
static HRESULT ExchangeTokens(_Inout_ NK_TRANSPORT* pTransport, _In_ PCredHandle phCred, _In_z_ PCWSTR szSpn,
    _Outptr_ PCCERT_CONTEXT* ppCert)
{
    CtxtHandle hContext = { 0 };
    BOOL fContext = FALSE;
    TimeStamp expiry;
    ULONG attributes = 0;
    PBYTE pbIn = NULL;
    DWORD cbIn = 0;
    HRESULT hr = S_OK;

    *ppCert = NULL;
    for (DWORD dwRound = 0; dwRound < NK_MAX_ROUNDS && *ppCert == NULL; dwRound++)
    {
        SecBuffer in = { cbIn, SECBUFFER_TOKEN, pbIn };
        SecBufferDesc inDesc = { SECBUFFER_VERSION, 1, &in };
        SecBuffer out = { 0, SECBUFFER_TOKEN, NULL };
        SecBufferDesc outDesc = { SECBUFFER_VERSION, 1, &out };
        SECURITY_STATUS ss = InitializeSecurityContextW(phCred, fContext ? &hContext : NULL, (PWSTR)szSpn, ISC_REQ_CONNECTION | ISC_REQ_ALLOCATE_MEMORY,
            0, SECURITY_NATIVE_DREP, fContext ? &inDesc : NULL, 0, &hContext, &outDesc, &attributes, &expiry);

        NkFree(pbIn);
        pbIn = NULL;
        cbIn = 0;
        if (ss == SEC_E_OK || ss == SEC_I_CONTINUE_NEEDED)
        {
            fContext = TRUE;
            hr = S_OK;
            if (out.cbBuffer > 0)
            {
                hr = TransportSend(pTransport, (const BYTE*)out.pvBuffer, out.cbBuffer);
            }
        }
        else
        {
            // the workstation refused the acceptor before it presented a certificate
            hr = NK_TRACE_HR(HrSecurity(ss), L"InitializeSecurityContextW(Negotiate, %s, round %lu)", szSpn, dwRound);
        }
        if (out.pvBuffer != NULL)
        {
            (VOID)FreeContextBuffer(out.pvBuffer);
        }
        if (FAILED(hr))
        {
            goto Cleanup;
        }
        if (ss == SEC_E_OK)
        {
            hr = NK_TRACE_WIN32(ERROR_NOT_FOUND, L"Negotiate with %s done without an acceptor certificate", szSpn);
            goto Cleanup;
        }
        hr = TransportReceive(pTransport, &pbIn, &cbIn);
        if (FAILED(hr))
        {
            goto Cleanup;
        }
        // the AS-REP of PKU2U, in the second acceptor token
        hr = TokenCertificate(pbIn, cbIn, ppCert);
        if (FAILED(hr))
        {
            goto Cleanup;
        }
    }
    if (*ppCert == NULL)
    {
        hr = NK_TRACE_WIN32(ERROR_NOT_FOUND, L"no acceptor certificate from %s in %u rounds", szSpn, NK_MAX_ROUNDS);
        goto Cleanup;
    }
    hr = S_OK;

Cleanup:
    NkFree(pbIn);
    if (fContext)
    {
        (VOID)DeleteSecurityContext(&hContext);
    }
    return hr;
}

_Must_inspect_result_
HRESULT NkAcquirePku2uCredentials(_Out_ struct _SecHandle* phCred)
{
    WCHAR szPackages[] = NK_PKU2U_PACKAGES;
    SEC_WINNT_AUTH_IDENTITY_EXW identity = { 0 };
    TimeStamp expiry;
    SECURITY_STATUS ss = SEC_E_OK;
    HRESULT hr = S_OK;

    SecInvalidateHandle(phCred);
    identity.Version = SEC_WINNT_AUTH_IDENTITY_VERSION;
    identity.Length = sizeof(identity);
    identity.Flags = SEC_WINNT_AUTH_IDENTITY_UNICODE;
    identity.PackageList = (unsigned short*)szPackages;
    identity.PackageListLength = (unsigned long)wcslen(szPackages);
    ss = AcquireCredentialsHandleW(NULL, (LPWSTR)L"Negotiate", SECPKG_CRED_OUTBOUND, NULL, &identity, NULL, NULL, phCred, &expiry);
    if (ss != SEC_E_OK)
    {
        hr = NK_TRACE_HR(HrSecurity(ss), L"AcquireCredentialsHandleW(Negotiate, %s)", szPackages);
        SecInvalidateHandle(phCred);
        goto Cleanup;
    }

Cleanup:
    return hr;
}

_Must_inspect_result_
HRESULT NkRetrieveServerPku2uCertificate(_Inout_ NK_TRANSPORT* pTransport, _Outptr_ PCCERT_CONTEXT* ppCert)
{
    WCHAR szSpn[NK_MAX_HOST + 16];
    CredHandle hCred = { 0 };
    BOOL fCred = FALSE;
    PCWSTR szService = L"WSMAN";
    PCCERT_CONTEXT pCert = NULL;
    HRESULT hr = S_OK;

    *ppCert = NULL;
    // PKU2U refuses HTTP/ service names; WSMAN/ is the one of the WinRM client
    if (pTransport->Kind == NkTransportRdp)
    {
        szService = L"TERMSRV";
    }
    hr = StringCchPrintfW(szSpn, ARRAYSIZE(szSpn), L"%s/%s", szService, pTransport->szHost);
    if (FAILED(hr))
    {
        hr = NK_TRACE_HR(hr, L"StringCchPrintfW(SPN of %s)", pTransport->szHost);
        goto Cleanup;
    }
    hr = NkAcquirePku2uCredentials(&hCred);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    fCred = TRUE;
    PrimePku2u(&hCred, szSpn);
    hr = ExchangeTokens(pTransport, &hCred, szSpn, &pCert);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    *ppCert = pCert;

Cleanup:
    if (fCred)
    {
        (VOID)FreeCredentialsHandle(&hCred);
    }
    return hr;
}
