// EIDVirtual provisioning library: C API.
//
// Builds an EIDVirtual card (GIDS or PIV applet) in memory, exposes it to the inbox
// Windows smart card stack of the calling process (Microsoft Smart Card Key
// Storage Provider, Base CSP, msclmd.dll) and writes it as the container file
// that the EIDVirtual reader loads from a USB volume.
//
// Typical use:
//   EidvGetDeviceId(L"E:", &id);
//   EidvCardCreate("123456", adminKey, &card);
//   EidvCardAttach(card, &reader);
//     NCryptOpenStorageProvider(MS_SMART_CARD_KEY_STORAGE_PROVIDER), create a key
//     in L"\\\\.\\<reader>\\<container>", set NCRYPT_CERTIFICATE_PROPERTY...
//   EidvCardDetach(card);
//   EidvCardSave(card, &id, L"E:\\");
//   EidvCardFree(card);
//
// The smart card stack is redirected by patching the WinSCard imports of
// scksp.dll, basecsp.dll and msclmd.dll in the calling process only: no
// reader, driver or service is needed. One card can be attached at a time,
// and the calling thread must not use real smart cards while it is attached.

#pragma once

#include <windows.h>

#ifdef __cplusplus
extern "C" {
#endif

#define EIDV_ADMIN_KEY_LEN     24      // GIDS admin key, 3DES
#define EIDV_PIN_MIN           4
#define EIDV_PIN_MAX           16
#define EIDV_ID_MAX            260     // MAX_PATH, as the device query

// Container file name, written at the root of the USB volume.
#define EIDV_CONTAINER_FILE    L"EIDVirtual2.bin"

// Identity of the USB device that carries the card: the container is
// encrypted with a key derived from it, so it only loads from that device.
typedef struct _EIDV_DEVICE_ID
{
    CHAR Vendor[EIDV_ID_MAX];
    CHAR Product[EIDV_ID_MAX];
    CHAR Revision[EIDV_ID_MAX];
    CHAR Serial[EIDV_ID_MAX];
} EIDV_DEVICE_ID;

typedef struct _EIDV_CARD EIDV_CARD;

// Reads the identity of the device behind a drive ("E:" or "E:\").
HRESULT WINAPI EidvGetDeviceId(
    _In_z_ PCWSTR pszDrive,
    _Out_ EIDV_DEVICE_ID* pId);

// Creates a GIDS card in memory: file system, user PIN (ASCII, 4 to 16
// characters) and admin key. The card has no key and no certificate yet.
HRESULT WINAPI EidvCardCreate(
    _In_z_ PCSTR pszPin,
    _In_reads_bytes_(EIDV_ADMIN_KEY_LEN) const BYTE* pbAdminKey,
    _Outptr_ EIDV_CARD** ppCard);

// Loads the container of a device: pszFolder is the folder that holds
// EIDV_CONTAINER_FILE (the volume root for a USB key).
HRESULT WINAPI EidvCardLoad(
    _In_ const EIDV_DEVICE_ID* pId,
    _In_z_ PCWSTR pszFolder,
    _Outptr_ EIDV_CARD** ppCard);

// Redirects the smart card stack of this process to the card. *ppszReader
// is the only reader the stack sees while attached (valid until detach).
HRESULT WINAPI EidvCardAttach(
    _In_ EIDV_CARD* pCard,
    _Outptr_ PCWSTR* ppszReader);

// Restores the smart card stack. The KSP handles opened while attached
// must be freed before.
VOID WINAPI EidvCardDetach(
    _In_ EIDV_CARD* pCard);

// Writes pszFolder\EIDV_CONTAINER_FILE, encrypted for the device.
HRESULT WINAPI EidvCardSave(
    _In_ EIDV_CARD* pCard,
    _In_ const EIDV_DEVICE_ID* pId,
    _In_z_ PCWSTR pszFolder);

// Card state in clear (private keys and PIN included), for a card built on
// one machine and written on another: the caller protects it in transit and
// releases it with EidvFree, which wipes it.
HRESULT WINAPI EidvCardExport(
    _In_ EIDV_CARD* pCard,
    _Outptr_result_bytebuffer_(*pcbState) PBYTE* ppbState,
    _Out_ DWORD* pcbState);
HRESULT WINAPI EidvCardImport(
    _In_reads_bytes_(cbState) const BYTE* pbState,
    _In_ DWORD cbState,
    _Outptr_ EIDV_CARD** ppCard);
VOID WINAPI EidvFree(
    _In_opt_ PVOID pv,
    _In_ DWORD cb);

// --- PIV cards ---------------------------------------------------------------
//
// A PIV card is provisioned by APDU, without the smart card stack: the inbox
// PIV minidriver cannot create keys. Typical use:
//   EidvPivCardCreate("123456", managementKey, &card);
//   EidvPivGenerateKey(card, EIDV_PIV_SLOT_CARD_AUTH, 2048, &blob, &cb);
//     certificate for that public key, signed elsewhere
//   EidvPivPutCertificate(card, EIDV_PIV_SLOT_CARD_AUTH, cert, cbCert);
//   EidvCardHarden(card);
//   EidvCardSave(card, &id, L"E:\\");
// The card authentication key (9E) is used without PIN, also on a hardened
// card: it suits a logon where nobody can type a PIN (PKU2U in LSASS).

#define EIDV_PIV_PIN_MIN           6
#define EIDV_PIV_PIN_MAX           8
#define EIDV_PIV_SLOT_AUTH         0x9A
#define EIDV_PIV_SLOT_CARD_AUTH    0x9E

typedef enum _EIDV_APPLET
{
    EidvAppletGids = 0,
    EidvAppletPiv = 1,
} EIDV_APPLET;

// Applet of a card (created, loaded or imported).
HRESULT WINAPI EidvCardGetApplet(
    _In_ EIDV_CARD* pCard,
    _Out_ EIDV_APPLET* pApplet);

// Creates a PIV card in memory: PIN (6 to 8 digits), PUK blocked, card
// management key (3DES, EIDV_ADMIN_KEY_LEN bytes). The card is left
// authenticated with its management key until saved.
HRESULT WINAPI EidvPivCardCreate(
    _In_z_ PCSTR pszPin,
    _In_reads_bytes_(EIDV_ADMIN_KEY_LEN) const BYTE* pbManagementKey,
    _Outptr_ EIDV_CARD** ppCard);

// Hardens a card before EidvCardSave: its card key is no longer escrowed,
// so the file gives nothing without the PIN or the admin key, except the
// PIV 9E key. No way back. A hardened card exported then imported comes back
// locked and can no longer be saved: harden after EidvCardImport, not before
// EidvCardExport. ERROR_INVALID_STATE for a loaded card that is locked.
HRESULT WINAPI EidvCardHarden(
    _In_ EIDV_CARD* pCard);

// Generates an RSA key pair (1024 or 2048 bits) in a slot of a card created
// by EidvPivCardCreate. *ppbPublicKey is a BCRYPT_RSAPUBLIC_BLOB, released
// with EidvFree.
HRESULT WINAPI EidvPivGenerateKey(
    _In_ EIDV_CARD* pCard,
    _In_ BYTE bSlot,
    _In_ DWORD dwBits,
    _Outptr_result_bytebuffer_(*pcbPublicKey) PBYTE* ppbPublicKey,
    _Out_ DWORD* pcbPublicKey);

// Writes the certificate object of a slot (not compressed).
HRESULT WINAPI EidvPivPutCertificate(
    _In_ EIDV_CARD* pCard,
    _In_ BYTE bSlot,
    _In_reads_bytes_(cbCertificate) const BYTE* pbCertificate,
    _In_ DWORD cbCertificate);

// Reads the certificate of a slot, released with EidvFree.
HRESULT WINAPI EidvPivGetCertificate(
    _In_ EIDV_CARD* pCard,
    _In_ BYTE bSlot,
    _Outptr_result_bytebuffer_(*pcbCertificate) PBYTE* ppbCertificate,
    _Out_ DWORD* pcbCertificate);

// Raw RSA with the key of a slot, on a block already padded to the key
// size (128 or 256 bytes). Only the 9E key works without PIN; the others
// fail with SCARD_W_SECURITY_VIOLATION. Released with EidvFree.
HRESULT WINAPI EidvPivSign(
    _In_ EIDV_CARD* pCard,
    _In_ BYTE bSlot,
    _In_reads_bytes_(cbBlock) const BYTE* pbBlock,
    _In_ DWORD cbBlock,
    _Outptr_result_bytebuffer_(*pcbSignature) PBYTE* ppbSignature,
    _Out_ DWORD* pcbSignature);

// Detaches if needed and wipes the card from memory.
VOID WINAPI EidvCardFree(
    _In_opt_ EIDV_CARD* pCard);

// EIDVirtual reader of this machine, when installed (best effort):
// eject releases the volume the reader holds, swallow makes it load the
// card of a volume (NULL: the first volume with a container).
HRESULT WINAPI EidvReaderEject(VOID);
HRESULT WINAPI EidvReaderSwallow(
    _In_opt_z_ PCWSTR pszDrive);

// Optional diagnostic traces of the library (NULL: none).
typedef VOID (WINAPI *PFN_EIDV_TRACE)(_In_ UCHAR level, _In_z_ PCWSTR pszMessage);
VOID WINAPI EidvSetTrace(
    _In_opt_ PFN_EIDV_TRACE pfnTrace);

#ifdef __cplusplus
}
#endif
