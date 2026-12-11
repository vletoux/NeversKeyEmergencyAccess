// Crisis card helpers shared by issue.c (ceremony), card_request.c (requests,
// sealed responses, installation on the remote workstation) and token.c (key
// requests of a TPM or a PIV card).

#pragma once

#include "nk.h"
#include "eidvprov.h"

// Where a card goes: the USB key plugged in on a drive of this machine.
typedef struct _NK_CARD_TARGET {
    EIDV_DEVICE_ID Id;
    WCHAR szFolder[MAX_PATH];       // "E:\"
    WCHAR szDrive[3];               // "E:"
    WCHAR szContainerFile[MAX_PATH];
} NK_CARD_TARGET;

// Reads the identity of the USB key and refuses to replace a card unless asked.
_Must_inspect_result_
HRESULT NkCardTarget(_In_z_ PCWSTR szDrive, _In_ BOOL fOverwrite, _Out_ NK_CARD_TARGET* pTarget);

// Checks a card: a PIV card whose 9E certificate object is pCert, and whose
// 9E key signs without PIN with the key of that certificate.
_Must_inspect_result_
HRESULT NkCardCheck(_In_ EIDV_CARD* pCard, _In_ PCCERT_CONTEXT pCert);

// Writes the card to the USB key, reloads it as the reader will and checks it;
// an unusable card is deleted. *pfLoaded: the EIDVirtual reader of this machine took it.
_Must_inspect_result_
HRESULT NkCardWrite(_In_ EIDV_CARD* pCard, _In_ const NK_CARD_TARGET* pTarget, _In_ PCCERT_CONTEXT pCert, _Out_ BOOL* pfLoaded);

// card_request.c: the request of a remote workstation, read before the root comes out
typedef struct _NK_REQUEST {
    BYTE Id[16];
    BYTE PublicKey[64];             // ECDH P-256, X || Y
    WCHAR szCode[20];               // XXXX-XXXX-XXXX-XXXX, compared by phone
} NK_REQUEST;

_Must_inspect_result_
HRESULT NkReadRequest(_In_z_ PCWSTR szPath, _Out_ NK_REQUEST* pRequest);
_Must_inspect_result_
HRESULT NkSealCard(_In_ const NK_REQUEST* pRequest, _In_ EIDV_CARD* pCard, _In_ PCCERT_CONTEXT pCert, _In_z_ PCWSTR szResponseFile);

// The requests of card_request.c and token.c share their text form and their code.
#define NK_REQUEST_CODE_CCH 20

// the code of a request, read out by phone: XXXX-XXXX-XXXX-XXXX, its SHA-256 shortened
_Must_inspect_result_
HRESULT NkRequestCode(_In_reads_bytes_(cb) const BYTE* pb, _In_ DWORD cb, _Out_writes_z_(NK_REQUEST_CODE_CCH) PWSTR szCode);
// The text of a request (szPrefix, then the Base45 of the data) written to a
// new file with a line end; *ppszText: the same text without the line end (NkFree).
_Must_inspect_result_
HRESULT NkWriteRequestText(_In_z_ PCSTR szPrefix, _In_reads_bytes_(cb) const BYTE* pb, _In_ DWORD cb, _In_z_ PCWSTR szOutFile,
    _Outptr_result_z_ PSTR* ppszText);
// The data of a request file: NK_E_BAD_FORMAT when the file is no request of
// the kind szPrefix announces.
_Must_inspect_result_
HRESULT NkReadRequestText(_In_z_ PCWSTR szPath, _In_z_ PCSTR szPrefix, _Out_writes_bytes_to_(cbMax, *pcb) BYTE* pb, _In_ DWORD cbMax,
    _Out_ DWORD* pcb);
