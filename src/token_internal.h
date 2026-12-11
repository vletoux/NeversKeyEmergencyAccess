// Internal declarations shared by token.c (key request, state file, TPM,
// dispatch by token kind) and piv.c (the PIV card: APDUs, management key,
// slot 9E).

#pragma once

#include "nk.h"

#define NK_RSA_MAX_MODULUS  512
#define NK_RSA_MAX_EXPONENT 8

// an RSA public key, big-endian integers
typedef struct _NK_RSA_PUBLIC {
    BYTE Modulus[NK_RSA_MAX_MODULUS];
    DWORD cbModulus;
    BYTE Exponent[NK_RSA_MAX_EXPONENT];
    DWORD cbExponent;
} NK_RSA_PUBLIC;

// The first reader whose card answers the PIV application, and the certificate
// of its slot 9E (*ppCert NULL when the slot is empty or unreadable). Fails
// when there is no PIV card.
_Must_inspect_result_
HRESULT NkPivReadCertificate(_Out_writes_z_(cchReader) PWSTR szReader, _In_ DWORD cchReader, _Outptr_result_maybenull_ PCCERT_CONTEXT* ppCert);

// the name shown for the card of a reader
VOID NkPivName(_In_z_ PCWSTR szReader, _Out_writes_z_(cch) PWSTR sz, _In_ DWORD cch);

// A new key pair in slot 9E of the first PIV card, the certificate of the key
// it replaces emptied. pbManagementKey: the 9B key, NULL for the default one.
_Must_inspect_result_
HRESULT NkPivGenerate(_In_reads_bytes_opt_(NK_PIV_ADMIN_KEY_LEN) const BYTE* pbManagementKey, _Out_writes_z_(cchReader) PWSTR szReader,
    _In_ DWORD cchReader, _Out_ NK_RSA_PUBLIC* pPublic);

// the certificate written to the 9E certificate object of the card of szReader
_Must_inspect_result_
HRESULT NkPivWriteCertificate(_In_z_ PCWSTR szReader, _In_reads_bytes_opt_(NK_PIV_ADMIN_KEY_LEN) const BYTE* pbManagementKey,
    _In_ PCCERT_CONTEXT pCert);

// End of crisis on the first PIV card: its 9E certificate emptied, its 9E key
// replaced by one nobody holds a certificate for.
_Must_inspect_result_
HRESULT NkPivEnd(_In_reads_bytes_opt_(NK_PIV_ADMIN_KEY_LEN) const BYTE* pbManagementKey);
