// Text forms shared by the command line, the windows, connect, the check of this
// machine and the deployment exports: certificate thumbprints in uppercase
// hexadecimal (as Windows shows them and as registry certificate stores name
// their keys), dates as ISO 8601, and the serialized form a registry
// certificate store keeps.

#pragma once

#include "nk.h"

#define NK_SHA1_HEX_CCH     41
#define NK_SHA256_HEX_CCH   65

#define NK_TIME_LOCAL       0x1     // local time instead of UTC
#define NK_TIME_MINUTES     0x2     // "2026-12-10 16:42" instead of "2026-12-10"

_Must_inspect_result_
HRESULT NkCertSha1Text(_In_ PCCERT_CONTEXT pCert, _Out_writes_z_(NK_SHA1_HEX_CCH) PWSTR szSha1);
_Must_inspect_result_
HRESULT NkCertSha256Text(_In_ PCCERT_CONTEXT pCert, _Out_writes_z_(NK_SHA256_HEX_CCH) PWSTR szSha256);
_Must_inspect_result_
HRESULT NkFileTimeText(_In_ const FILETIME* pft, _In_ DWORD dwFlags, _Out_writes_z_(cch) PWSTR sz, _In_ DWORD cch);
// the same for a text shown to the user: "?" when the time cannot be converted
VOID NkFileTimeDisplay(_In_ const FILETIME* pft, _In_ DWORD dwFlags, _Out_writes_z_(cch) PWSTR sz, _In_range_(>, 0) DWORD cch);
// the certificate as the "Blob" value of a registry certificate store holds it (NkFree)
_Must_inspect_result_
HRESULT NkCertStoreBlob(_In_ PCCERT_CONTEXT pCert, _Outptr_result_bytebuffer_(*pcbBlob) PBYTE* ppbBlob, _Out_ DWORD* pcbBlob);
