// Shared declarations of NeversKey (core, ceremonies, console).

#pragma once

#include <windows.h>
#include <bcrypt.h>
#include <ncrypt.h>
#include <wincrypt.h>

#define NK_DEFAULT_KEY_BITS 3072
#define NK_DEFAULT_ROOT_YEARS 20
#define NK_PBKDF2_ITERATIONS 600000
#define NK_MIN_PASSPHRASE 12
#define NK_MAX_PASSPHRASE 256
#define NK_MAX_NAME 64
#define NK_MAX_ACCOUNT 20           // SAM account name
#define NK_DEFAULT_ACCOUNT L"Administrator"
// EIDVirtual crisis edition (PIV mode, minidriver included), opened by the Crisis page
#define NK_EIDVIRTUAL_URL L"https://www.mysmartlogon.com/eidvirtual/"
#define NK_DEFAULT_ISSUE_HOURS 8
#define NK_MAX_ISSUE_HOURS 72
#define NK_MAX_HOST 63              // DNS label
// a certificate written into a file or a message: roots and cards hold a few KB
#define NK_MAX_CERT_BYTES (64 * 1024)

// errors of our own, with their message in NkFormatError
#define NK_E_BAD_PASSPHRASE    MAKE_HRESULT(SEVERITY_ERROR, FACILITY_ITF, 0x0201)
#define NK_E_BAD_FORMAT        MAKE_HRESULT(SEVERITY_ERROR, FACILITY_ITF, 0x0202)
#define NK_E_WRONG_ROOT        MAKE_HRESULT(SEVERITY_ERROR, FACILITY_ITF, 0x0203)
#define NK_E_KEY_MISMATCH      MAKE_HRESULT(SEVERITY_ERROR, FACILITY_ITF, 0x0204)
#define NK_E_WEAK_PASSPHRASE   MAKE_HRESULT(SEVERITY_ERROR, FACILITY_ITF, 0x0205)
#define NK_E_USAGE             MAKE_HRESULT(SEVERITY_ERROR, FACILITY_ITF, 0x0206)
#define NK_E_BAD_ACCOUNT       MAKE_HRESULT(SEVERITY_ERROR, FACILITY_ITF, 0x0207)
#define NK_E_REQUEST_CODE      MAKE_HRESULT(SEVERITY_ERROR, FACILITY_ITF, 0x0209)
#define NK_E_NO_REQUEST        MAKE_HRESULT(SEVERITY_ERROR, FACILITY_ITF, 0x020A)
#define NK_E_BAD_RESPONSE      MAKE_HRESULT(SEVERITY_ERROR, FACILITY_ITF, 0x020B)
#define NK_E_NOT_FROM_ROOT     MAKE_HRESULT(SEVERITY_ERROR, FACILITY_ITF, 0x020C)
#define NK_E_ACCEPTOR_CA       MAKE_HRESULT(SEVERITY_ERROR, FACILITY_ITF, 0x020D)
#define NK_E_NO_REPORT         MAKE_HRESULT(SEVERITY_ERROR, FACILITY_ITF, 0x020F)
#define NK_E_OTHER_SHARE_SET   MAKE_HRESULT(SEVERITY_ERROR, FACILITY_ITF, 0x0210)
#define NK_E_SAME_SHARE        MAKE_HRESULT(SEVERITY_ERROR, FACILITY_ITF, 0x0211)
#define NK_E_MISSING_SHARES    MAKE_HRESULT(SEVERITY_ERROR, FACILITY_ITF, 0x0212)
#define NK_E_NO_QR             MAKE_HRESULT(SEVERITY_ERROR, FACILITY_ITF, 0x0213)
#define NK_E_NO_CAMERA         MAKE_HRESULT(SEVERITY_ERROR, FACILITY_ITF, 0x0214)
#define NK_E_NO_PKU2U_SERVICE  MAKE_HRESULT(SEVERITY_ERROR, FACILITY_ITF, 0x0215)
#define NK_E_PIV_ADMIN         MAKE_HRESULT(SEVERITY_ERROR, FACILITY_ITF, 0x0216)
#define NK_E_NOT_TRUSTED       MAKE_HRESULT(SEVERITY_ERROR, FACILITY_ITF, 0x0217)

// A root: its certificate, and its private key once reloaded from a backup.
typedef struct _NK_ROOT {
    PCCERT_CONTEXT pCert;
    NCRYPT_KEY_HANDLE hKey;
    BYTE Thumbprint[32];        // SHA-256 of the certificate
} NK_ROOT;

// what the certificate of a root is made of, besides its key: written in the
// printed backups so that they need no certificate file
typedef struct _NK_ROOT_PARAMS {
    BYTE Serial[16];            // little-endian, as in CERT_INFO
    FILETIME NotBefore;
    FILETIME NotAfter;
    WCHAR szName[NK_MAX_NAME + 1];
    BYTE Profile;               // NK_ROOT_PROFILE_*: extensions of the certificate
    WORD TemplateMajor;         // version of the NeversKey that made the root (marked profile)
    WORD TemplateMinor;
} NK_ROOT_PARAMS;

// root made before the NeversKey marking
#define NK_ROOT_PROFILE_PLAIN 0
// certificate template (NeversKey root, version) and certificate policies (CPS URL)
#define NK_ROOT_PROFILE_MARKED 1

#define NK_ROOT_PARAMS_MAX (33 + 255 + 5)

// secmem.c: locked pages, wiped on free, excluded from error reports
_Must_inspect_result_ _Ret_maybenull_ _Post_writable_byte_size_(cb)
PVOID NkSecureAlloc(_In_ SIZE_T cb);
VOID NkSecureFree(_Frees_ptr_opt_ PVOID pv, _In_ SIZE_T cb);

// util.c: memory, error codes and their messages
_Ret_maybenull_ _Post_writable_byte_size_(cb)
PVOID NkAlloc(_In_ SIZE_T cb);
VOID NkFree(_In_opt_ PVOID pv);
HRESULT NkHrFromNt(_In_ NTSTATUS status);
// the last error as an HRESULT, never a success (E_FAIL when the last error is 0)
_Post_satisfies_(return < 0)
HRESULT NkHrLast(VOID);
// the message of hr: NeversKey's own for NK_E_*, else the one of Windows, else the code
VOID NkFormatError(_In_ HRESULT hr, _Out_writes_z_(cch) PWSTR sz, _In_ DWORD cch);

// trace.c: the trace for support, events of the ETW provider of NeversKey.
// NK_TRACE_HR(hr, L"CreateFileW(%s)", szPath) writes the call, its arguments,
// the code and its message, and gives back hr; the last error is kept. Never
// trace secret material.
typedef enum _NK_TRACE_LEVEL {
    NkTraceError = 0,
    NkTraceWarning,
    NkTraceInfo,
    NkTraceVerbose
} NK_TRACE_LEVEL;

extern const GUID NK_TRACE_PROVIDER;

VOID NkTraceInit(VOID);
VOID NkTraceClose(VOID);
VOID NkTraceEx(_In_ NK_TRACE_LEVEL level, _In_z_ PCSTR szFunction, _In_ int iLine, _In_z_ _Printf_format_string_ PCWSTR szFormat, ...);
_Post_equal_to_(hr)
HRESULT NkTraceHrEx(_In_ HRESULT hr, _In_z_ PCSTR szFunction, _In_ int iLine, _In_z_ _Printf_format_string_ PCWSTR szFormat, ...);

#define NK_TRACE(level, szFormat, ...) NkTraceEx((level), __FUNCTION__, __LINE__, szFormat, ##__VA_ARGS__)
#define NK_TRACE_HR(hr, szFormat, ...) NkTraceHrEx((hr), __FUNCTION__, __LINE__, szFormat, ##__VA_ARGS__)
// a Win32 error code (LSTATUS, DWORD): traced and returned as an HRESULT
#define NK_TRACE_WIN32(dwError, szFormat, ...) NkTraceHrEx(HRESULT_FROM_WIN32(dwError), __FUNCTION__, __LINE__, szFormat, ##__VA_ARGS__)

// trace_record.c: the trace recorded on demand to %ProgramData%\NeversKey\Logs\NeversKey.etl
// (circular, 64 MB), now and at each boot. Adding and removing need administrator
// rights (HRESULT_FROM_WIN32(ERROR_ACCESS_DENIED) otherwise).
typedef struct _NK_TRACE_STATE {
    BOOL fAdded;            // the Autologger is there: the recording restarts at each boot
    BOOL fRunning;          // the session records now
    BOOL fRunningUnknown;   // not elevated: the session could not be queried
    DWORD dwBootStatus;     // the result of the start at the last boot (Win32 error code)
    WCHAR szFile[MAX_PATH]; // the file the session writes, when it runs
} NK_TRACE_STATE;

_Must_inspect_result_
HRESULT NkTraceAdd(VOID);
// S_FALSE: nothing was recorded or added
_Must_inspect_result_
HRESULT NkTraceRemove(VOID);
_Must_inspect_result_
HRESULT NkTraceQuery(_Out_ NK_TRACE_STATE* pState);
// one event of a recorded trace: UTC time, process, thread, ETW level, its text on one line
typedef VOID (WINAPI *PFN_NK_TRACE_EVENT)(_In_opt_ PVOID pvContext, _In_ const FILETIME* pftUtc, _In_ DWORD dwProcessId, _In_ DWORD dwThreadId,
    _In_ UCHAR ucLevel, _In_z_ PCWSTR szText);
// the events of szFile, else of the recorded files, the earlier boots first (the running
// session flushed; HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND) when nothing was recorded)
_Must_inspect_result_
HRESULT NkTraceDump(_In_opt_z_ PCWSTR szFile, _In_ PFN_NK_TRACE_EVENT pfnEvent, _In_opt_ PVOID pvContext);

// A code read out by phone (XXXX-XXXX-XXXX-XXXX, hexadecimal) as typed: spaces,
// dashes and case do not matter, O is read as 0, I and L as 1. NkNormalizeCode
// writes the digits typed so far in groups of four; TRUE once all 16 are there.
BOOL NkNormalizeCode(_In_z_ PCWSTR szIn, _Out_writes_z_(20) PWSTR szOut);
BOOL NkSameCode(_In_z_ PCWSTR szTyped, _In_z_ PCWSTR szCode);
// the letters of a code in the NATO alphabet, each once: "A Alfa, F Foxtrot"
VOID NkCodeSpelling(_In_z_ PCWSTR szCode, _Out_writes_z_(cch) PWSTR sz, _In_ DWORD cch);
VOID NkHex(_In_reads_bytes_(cb) const BYTE* pb, _In_ DWORD cb, _Out_writes_z_(cch) PWSTR sz, _In_ DWORD cch);
// the content and one more zero byte (NkFree)
_Must_inspect_result_
HRESULT NkReadFile(_In_z_ PCWSTR szPath, _Outptr_result_bytebuffer_(*pcb) PBYTE* ppb, _Out_ DWORD* pcb);
// CREATE_NEW: an existing file is never replaced
_Must_inspect_result_
HRESULT NkWriteNewFile(_In_z_ PCWSTR szPath, _In_reads_bytes_(cb) const BYTE* pb, _In_ DWORD cb);
BOOL NkFileExists(_In_z_ PCWSTR szPath);
// *pcb: without the terminating zero; fSecure: NkSecureAlloc (NkSecureFree(*ppsz, *pcb + 1)), else NkFree
_Must_inspect_result_
HRESULT NkUtf8FromWide(_In_z_ PCWSTR sz, _Outptr_result_bytebuffer_(*pcb + 1) PSTR* ppsz, _Out_ DWORD* pcb, _In_ BOOL fSecure);
_Must_inspect_result_
HRESULT NkPathCombine(_Out_writes_z_(cch) PWSTR szOut, _In_ DWORD cch, _In_z_ PCWSTR szDir, _In_z_ PCWSTR szFile);
_Must_inspect_result_
HRESULT NkCheckPassphrase(_In_z_ PCWSTR szPassphrase);
// written to <path>.tmp first: the previous version stays until the new one is complete
_Must_inspect_result_
HRESULT NkWriteFileReplace(_In_z_ PCWSTR szPath, _In_reads_bytes_(cb) const BYTE* pb, _In_ DWORD cb);
_Must_inspect_result_
HRESULT NkReadTextFile(_In_z_ PCWSTR szPath, _Outptr_result_z_ PWSTR* ppsz);
// HKLM\<szKey> szValue: FALSE (and 0) when absent, not traced, or unreadable, traced
_Success_(return != FALSE)
BOOL NkRegReadMachineDword(_In_z_ PCWSTR szKey, _In_z_ PCWSTR szValue, _Out_ DWORD* pdw);
_Must_inspect_result_
HRESULT NkRegWriteMachineDword(_In_z_ PCWSTR szKey, _In_z_ PCWSTR szValue, _In_ DWORD dw);

// growing text buffer: errors are kept in hr and checked once at the end
typedef struct _NK_TEXT {
    _Field_size_opt_(cchMax) PWSTR psz;
    size_t cch;
    size_t cchMax;
    HRESULT hr;
} NK_TEXT;

VOID NkTextAppend(_Inout_ NK_TEXT* pText, _In_z_ PCWSTR sz);
VOID NkTextAppendF(_Inout_ NK_TEXT* pText, _In_z_ _Printf_format_string_ PCWSTR szFormat, ...);
_Must_inspect_result_
HRESULT NkTextWrite(_In_ const NK_TEXT* pText, _In_z_ PCWSTR szPath, _In_ BOOL fBom, _In_ BOOL fReplace);

// buffer.c: checked writer of a byte layout whose size is computed first. A put
// that does not fit is recorded in hr (traced once) and the following puts do
// nothing; NkWriterEnd fails unless every put fit and the buffer is full.
typedef struct _NK_WRITER {
    _Field_size_bytes_(cbMax) PBYTE pb;
    DWORD cbMax;
    DWORD cb;                   // written so far
    HRESULT hr;
    PCWSTR szLayout;            // for the trace: L"key file"
} NK_WRITER;

VOID NkWriterInit(_Out_ NK_WRITER* pWriter, _Out_writes_bytes_(cbMax) PBYTE pb, _In_ DWORD cbMax, _In_z_ PCWSTR szLayout);
VOID NkWriterPut(_Inout_ NK_WRITER* pWriter, _In_reads_bytes_(cb) const VOID* pv, _In_ DWORD cb);
VOID NkWriterPutByte(_Inout_ NK_WRITER* pWriter, _In_ BYTE b);
// DER and BER-TLV definite length, NkTlvLengthSize(cb) bytes
VOID NkWriterPutLength(_Inout_ NK_WRITER* pWriter, _In_ DWORD cb);
// a one-byte tag and the length of a value of cbValue bytes
VOID NkWriterPutHeader(_Inout_ NK_WRITER* pWriter, _In_ BYTE tag, _In_ DWORD cbValue);
// cb bytes of the layout handed out, for a function that fills them in place (a ciphertext)
_Must_inspect_result_
HRESULT NkWriterReserve(_Inout_ NK_WRITER* pWriter, _In_ DWORD cb, _Outptr_result_bytebuffer_(cb) PBYTE* ppb);
_Must_inspect_result_
HRESULT NkWriterEnd(_Inout_ NK_WRITER* pWriter);
_Ret_range_(1, 5)
DWORD NkTlvLengthSize(_In_ DWORD cb);
// tag, length and value; fails when it does not fit in a DWORD
_Must_inspect_result_
HRESULT NkTlvSize(_In_ DWORD cbValue, _Out_ DWORD* pcbTlv);
// cbA + cbB; fails on overflow
_Must_inspect_result_
HRESULT NkSizeAdd(_In_ DWORD cbA, _In_ DWORD cbB, _Out_ DWORD* pcb);

// bignum.c: exact division of big-endian unsigned integers
_Must_inspect_result_ _Success_(return != FALSE)
BOOL NkBigDivideExact(_In_reads_bytes_(cbN) const BYTE* pbN, _In_ DWORD cbN, _In_reads_bytes_(cbD) const BYTE* pbD, _In_ DWORD cbD,
    _Out_writes_bytes_all_(cbN) BYTE* pbQ);
VOID NkBigMultiply(_In_reads_bytes_(cbA) const BYTE* pbA, _In_ DWORD cbA, _In_reads_bytes_(cbB) const BYTE* pbB, _In_ DWORD cbB,
    _Out_writes_bytes_all_(cbA + cbB) BYTE* pbN);

// base45.c (RFC 9285). What it encodes (QR codes, request files) stays far below
// NK_BASE45_MAX_BYTES, which keeps the length of the text within a DWORD.
#define NK_BASE45_MAX_BYTES (1024 * 1024)
#define NK_BASE45_MAX_CHARS (NK_BASE45_MAX_BYTES / 2 * 3)
_Ret_range_(0, NK_BASE45_MAX_CHARS)
DWORD NkBase45EncodedLength(_In_range_(0, NK_BASE45_MAX_BYTES) DWORD cb);
// the whole text and its NUL; HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER) and
// sz empty when cch is too small
_Must_inspect_result_
HRESULT NkBase45Encode(_In_reads_bytes_(cb) const BYTE* pb, _In_range_(0, NK_BASE45_MAX_BYTES) DWORD cb, _Out_writes_z_(cch) PSTR sz,
    _In_range_(>, 0) DWORD cch);
_Must_inspect_result_ _Success_(return != FALSE)
BOOL NkBase45Decode(_In_reads_(cch) PCSTR sz, _In_ DWORD cch, _Out_writes_bytes_to_(cbMax, *pcb) PBYTE pb, _In_ DWORD cbMax, _Out_ DWORD* pcb);

// rootkey.c
_Must_inspect_result_
HRESULT NkCreateRoot(_In_z_ PCWSTR szName, _In_ DWORD dwKeyBits, _In_ DWORD dwYears, _Out_ NK_ROOT* pRoot);
_Must_inspect_result_
HRESULT NkLoadRootCertificate(_In_reads_bytes_(cb) const BYTE* pb, _In_ DWORD cb, _Out_ NK_ROOT* pRoot);
_Must_inspect_result_
HRESULT NkLoadRootCertificateFile(_In_z_ PCWSTR szPath, _Out_ NK_ROOT* pRoot);
_Must_inspect_result_
HRESULT NkImportFromPrime(_Inout_ NK_ROOT* pRoot, _In_reads_bytes_(cbP) const BYTE* pbP, _In_ DWORD cbP);
VOID NkFreeRoot(_Inout_ NK_ROOT* pRoot);
VOID NkRootName(_In_ const NK_ROOT* pRoot, _Out_writes_z_(cch) PWSTR sz, _In_range_(>, 0) DWORD cch);
// SHA-1 thumbprint, as Windows shows it; empty when it cannot be computed
VOID NkRootThumbprint(_In_ const NK_ROOT* pRoot, _Out_writes_z_(cch) PWSTR sz, _In_range_(>, 0) DWORD cch);
_Must_inspect_result_
HRESULT NkExportPrimes(_In_ NCRYPT_KEY_HANDLE hKey, _Outptr_result_bytebuffer_(2 * *pcbPrime) PBYTE* ppbPQ, _Out_ DWORD* pcbPrime);
_Must_inspect_result_
HRESULT NkGetRootParams(_In_ const NK_ROOT* pRoot, _Out_ NK_ROOT_PARAMS* pParams);
_Must_inspect_result_
HRESULT NkRootFromPrimes(_In_ const NK_ROOT_PARAMS* pParams, _In_reads_bytes_(2 * cbPrime) const BYTE* pbPQ, _In_ DWORD cbPrime,
    _Out_ NK_ROOT* pRoot);
_Must_inspect_result_
HRESULT NkCheckKeyWithCertificate(_In_ NCRYPT_KEY_HANDLE hKey, _In_ PCCERT_CONTEXT pCert);
_Must_inspect_result_
HRESULT NkIssueUserCertificate(_In_ const NK_ROOT* pRoot, _In_ NCRYPT_KEY_HANDLE hSubjectKey, _In_z_ PCWSTR szAccount,
    _In_ DWORD dwHours, _Outptr_ PCCERT_CONTEXT* ppCert);

// backup.c and shamir.c: encryption of the backups. Both formats use these
// values; changing one makes the existing backups unreadable.
#define NK_SALT_BYTES 16
#define NK_NONCE_BYTES 12
#define NK_TAG_BYTES 16
#define NK_KEY_BYTES 32             // AES-256
#define NK_QR_THUMB_BYTES 8         // first bytes of the root SHA-256 in a printed backup
// the iteration count is stored in each backup, but refused above this bound (denial of service)
#define NK_MAX_ITERATIONS 10000000

// backup.c: encrypted key file and QR payload
// PBKDF2-HMAC-SHA256 of the passphrase (UTF-8)
_Must_inspect_result_
HRESULT NkDeriveBackupKey(_In_z_ PCWSTR szPassphrase, _In_reads_bytes_(NK_SALT_BYTES) const BYTE* pbSalt, _In_ DWORD dwIterations,
    _Out_writes_bytes_all_(NK_KEY_BYTES) BYTE* pbKey);
_Must_inspect_result_
HRESULT NkWriteKeyFile(_In_z_ PCWSTR szPath, _In_ const NK_ROOT* pRoot, _In_reads_bytes_(cbP) const BYTE* pbP, _In_ DWORD cbP,
    _In_z_ PCWSTR szPassphrase);
_Must_inspect_result_
HRESULT NkReadKeyFile(_In_z_ PCWSTR szPath, _In_z_ PCWSTR szPassphrase, _Out_ NK_ROOT* pRoot);
_Must_inspect_result_
HRESULT NkBuildQrText(_In_ const NK_ROOT* pRoot, _In_reads_bytes_(2 * cbPrime) const BYTE* pbPQ, _In_ DWORD cbPrime, _In_z_ PCWSTR szPassphrase,
    _Outptr_result_z_ PSTR* ppszText);
// pExpected: the root certificate given by the user, if any
_Must_inspect_result_
HRESULT NkReadQrText(_In_z_ PCSTR szText, _In_z_ PCWSTR szPassphrase, _In_opt_ const NK_ROOT* pExpected, _Out_ NK_ROOT* pRoot);
_Must_inspect_result_ _Success_(return != 0) _Ret_range_(0, NK_ROOT_PARAMS_MAX)
DWORD NkEncodeRootParams(_In_ const NK_ROOT_PARAMS* pParams, _Out_writes_bytes_to_(NK_ROOT_PARAMS_MAX, return) BYTE* pb);
_Must_inspect_result_ _Success_(return != FALSE)
BOOL NkDecodeRootParams(_In_reads_bytes_(cb) const BYTE* pb, _In_ DWORD cb, _In_ BOOL fProfile, _Out_ NK_ROOT_PARAMS* pParams,
    _Out_ DWORD* pcbUsed);
_Must_inspect_result_
HRESULT NkCheckRebuiltRoot(_In_ const NK_ROOT* pRoot, _In_reads_bytes_(NK_QR_THUMB_BYTES) const BYTE* pbThumbprint,
    _In_opt_ const NK_ROOT* pExpected);
_Must_inspect_result_
HRESULT NkDecodeBackupText(_In_z_ PCSTR szText, _Out_writes_bytes_to_(cbMax, *pcbPayload) BYTE* pbPayload, _In_ DWORD cbMax,
    _Out_ DWORD* pcbPayload);
_Must_inspect_result_
HRESULT NkEncodeBackupText(_In_reads_bytes_(cb) const BYTE* pb, _In_ DWORD cb, _Outptr_result_z_ PSTR* ppszText);

// shamir.c: k of n shares of the root key, one per custodian
#define NK_SHARE_MAX_COUNT 16
#define NK_SHARE_MAX_BYTES 512      // p || q of RSA 4096
#define NK_SHARE_SET_ID_BYTES 8

typedef enum _NK_BACKUP_KIND {
    NkBackupUnknown = 0,
    NkBackupRootQr = 1,
    NkBackupShare = 2,
} NK_BACKUP_KIND;

typedef struct _NK_SHARE_INFO {
    BYTE Index;
    BYTE Threshold;
    BYTE Count;
    BOOL fPassphrase;           // protected by its custodian's passphrase
    BYTE SetId[NK_SHARE_SET_ID_BYTES];
} NK_SHARE_INFO;

// shares collected to rebuild the key: NkShareSetInit, NkShareAdd, NkShareSetFree
typedef struct _NK_SHARE_SET {
    BYTE SetId[NK_SHARE_SET_ID_BYTES];
    BYTE Threshold;
    BYTE Count;
    DWORD cbData;
    DWORD cShares;
    BYTE Index[NK_SHARE_MAX_COUNT];
    BYTE Thumbprint[NK_QR_THUMB_BYTES];
    NK_ROOT_PARAMS Params;
    _Field_size_bytes_(NK_SHARE_MAX_COUNT * NK_SHARE_MAX_BYTES) PBYTE pbData;   // locked: NK_SHARE_MAX_BYTES per share
} NK_SHARE_SET;

NK_BACKUP_KIND NkBackupKind(_In_z_ PCSTR szText);
_Must_inspect_result_
HRESULT NkShareInspect(_In_z_ PCSTR szText, _In_opt_ const NK_ROOT* pExpected, _Out_ NK_SHARE_INFO* pInfo);
_Must_inspect_result_
HRESULT NkShareSplit(_In_ const NK_ROOT* pRoot, _In_reads_bytes_(2 * cbPrime) const BYTE* pbPQ, _In_ DWORD cbPrime, _In_ BYTE threshold, _In_ BYTE count,
    _In_reads_(count) const PCWSTR* rgszPassphrase, _Out_writes_(count) PSTR* rgpszText);
_Must_inspect_result_
HRESULT NkShareSetInit(_Out_ NK_SHARE_SET* pSet);
VOID NkShareSetFree(_Inout_ NK_SHARE_SET* pSet);
BOOL NkShareSetHas(_In_ const NK_SHARE_SET* pSet, _In_ BYTE index);
// S_FALSE: the set already had enough shares, this one was not needed
_Must_inspect_result_
HRESULT NkShareAdd(_Inout_ NK_SHARE_SET* pSet, _In_opt_ const NK_ROOT* pExpected, _In_z_ PCSTR szText, _In_opt_z_ PCWSTR szPassphrase);
_Must_inspect_result_
HRESULT NkShareCombine(_In_ const NK_SHARE_SET* pSet, _In_opt_ const NK_ROOT* pExpected, _Out_ NK_ROOT* pRoot);

// qr_encode.c
#define NK_QR_BUFFER_LEN 3918   // qrcodegen_BUFFER_LEN_MAX
_Must_inspect_result_ _Success_(return != FALSE)
BOOL NkQrEncode(_In_z_ PCSTR szText, _Out_writes_bytes_(NK_QR_BUFFER_LEN) BYTE* pbQr);
int NkQrSize(_In_reads_bytes_(NK_QR_BUFFER_LEN) const BYTE* pbQr);
BOOL NkQrModule(_In_reads_bytes_(NK_QR_BUFFER_LEN) const BYTE* pbQr, _In_ int x, _In_ int y);
_Must_inspect_result_
HRESULT NkWriteQrSvg(_In_z_ PCWSTR szPath, _In_z_ PCSTR szText, _In_z_ PCWSTR szTitle, _In_z_ PCWSTR szLine1, _In_z_ PCWSTR szLine2,
    _In_z_ PCWSTR szLine3);

// qr_decode.c: NeversKey QR codes ("NK:") found in an image; return FALSE to stop
typedef BOOL (WINAPI *PFN_NK_QR_FOUND)(_In_opt_ PVOID pvContext, _In_z_ PCSTR szText, _In_reads_(4) const POINT* rgCorners);

_Must_inspect_result_
HRESULT NkQrDecodeGray(_In_reads_bytes_(stride * height) const BYTE* pbGray, _In_ int width, _In_ int height, _In_ int stride,
    _In_ PFN_NK_QR_FOUND pfnFound, _In_opt_ PVOID pvContext, _Out_opt_ DWORD* pcFound);
// the same for a camera frame: a code seen but not read is given a short time only
_Must_inspect_result_
HRESULT NkQrDecodeFrame(_In_reads_bytes_(stride * height) const BYTE* pbGray, _In_ int width, _In_ int height, _In_ int stride,
    _In_ PFN_NK_QR_FOUND pfnFound, _In_opt_ PVOID pvContext, _Out_opt_ DWORD* pcFound);
_Must_inspect_result_
HRESULT NkLoadGrayImage(_In_z_ PCWSTR szPath, _Outptr_result_bytebuffer_(*pWidth * *pHeight) PBYTE* ppbGray, _Out_ int* pWidth,
    _Out_ int* pHeight);
// NK_E_NO_QR when the image holds none
_Must_inspect_result_
HRESULT NkQrReadImageFile(_In_z_ PCWSTR szPath, _In_ PFN_NK_QR_FOUND pfnFound, _In_opt_ PVOID pvContext);

// camera.c: default camera, grayscale frames
typedef struct _NK_CAMERA NK_CAMERA;

_Must_inspect_result_
HRESULT NkCameraOpen(_Outptr_ NK_CAMERA** ppCamera);
// the frame stays valid until the next read
_Must_inspect_result_
HRESULT NkCameraRead(_Inout_ NK_CAMERA* pCamera, _Outptr_result_bytebuffer_(*pWidth * *pHeight) const BYTE** ppbGray, _Out_ int* pWidth,
    _Out_ int* pHeight);
VOID NkCameraClose(_In_opt_ _Post_invalid_ NK_CAMERA* pCamera);

// where the private key of a root is reloaded from: exactly one of the four
typedef struct _NK_ROOT_SOURCE {
    PCWSTR szKeyFile;           // key file (.nkroot)
    PCWSTR szQrTextFile;        // QR code text file
    PCSTR pszQrText;            // QR code read from an image or the camera
    const NK_SHARE_SET* pShares;// shares collected beforehand
    PCWSTR szPassphrase;        // of the key file or the QR code
    PCWSTR szOrigin;            // image, file or folder read: the issuance log goes next to it
} NK_ROOT_SOURCE;

// backup_collect.c: a root QR code, or enough shares, from text files, images, camera frames
typedef BOOL (WINAPI *PFN_NK_SHARE_PASSPHRASE)(_In_opt_ PVOID pvContext, _In_ const NK_SHARE_INFO* pInfo, _Out_writes_(cch) PWSTR sz,
    _In_ DWORD cch);
// pInfo NULL: a root QR code, or a code that is not a share of this root
typedef VOID (WINAPI *PFN_NK_COLLECT_EVENT)(_In_opt_ PVOID pvContext, _In_opt_ const NK_SHARE_INFO* pInfo, _In_ HRESULT hr,
    _In_ DWORD cShares);

typedef struct _NK_COLLECTOR {
    NK_ROOT Expected;           // certificate given by the user, if any
    BOOL fExpected;
    NK_SHARE_SET Shares;
    PSTR pszRootQr;
    PFN_NK_SHARE_PASSPHRASE pfnPassphrase;
    PFN_NK_COLLECT_EVENT pfnEvent;
    PVOID pvContext;
    HRESULT hrLast;
} NK_COLLECTOR;

_Must_inspect_result_
HRESULT NkCollectorInit(_Out_ NK_COLLECTOR* pCollector, _In_opt_z_ PCWSTR szCertFile, _In_opt_ PFN_NK_SHARE_PASSPHRASE pfnPassphrase,
    _In_opt_ PFN_NK_COLLECT_EVENT pfnEvent, _In_opt_ PVOID pvContext);
VOID NkCollectorFree(_Inout_ NK_COLLECTOR* pCollector);
BOOL NkCollectorDone(_In_ const NK_COLLECTOR* pCollector);
VOID NkCollectorSource(_In_ const NK_COLLECTOR* pCollector, _Out_ NK_ROOT_SOURCE* pSource);
// a PFN_NK_QR_FOUND, pvContext = the collector; FALSE once the collector needs no more codes
BOOL WINAPI NkCollectText(_In_opt_ PVOID pv, _In_z_ PCSTR szText, _In_reads_opt_(4) const POINT* rgCorners);
// a text or image file, or every such file of a folder
_Must_inspect_result_
HRESULT NkCollectPath(_Inout_ NK_COLLECTOR* pCollector, _In_z_ PCWSTR szFileOrFolder);

// deploy_reg.c
_Must_inspect_result_
HRESULT NkWriteDeployReg(_In_z_ PCWSTR szPath, _In_ const NK_ROOT* pRoot);

// ceremony.c: the operations shared by the GUI and the command line
typedef struct _NK_INIT_RESULT {
    WCHAR szKeyFile[MAX_PATH];
    WCHAR szCertFile[MAX_PATH];
    WCHAR szQrTextFile[MAX_PATH];
    WCHAR szQrSvgFile[MAX_PATH];
    WCHAR szRootName[NK_MAX_NAME + 1];
    BYTE Thumbprint[32];
    WCHAR szThumbprint[41];     // SHA-1, as Windows shows it
    PSTR pszQrText;             // NkFree
} NK_INIT_RESULT;

// fBackupFiles: also the encrypted key file and the text of the QR code (the printed page is the backup)
// NkRunInit: a new root and its first backup; NkRunBackup: a backup of a root whose key is in memory
_Must_inspect_result_
HRESULT NkRunBackup(_In_ const NK_ROOT* pRoot, _In_z_ PCWSTR szDir, _In_z_ PCWSTR szPassphrase, _In_ BOOL fBackupFiles,
    _Out_ NK_INIT_RESULT* pResult);
// <name>.cer in szDir; one already there is kept if it is this root's
_Must_inspect_result_
HRESULT NkSaveRootCertificate(_In_z_ PCWSTR szDir, _In_ const NK_ROOT* pRoot, _Out_writes_z_(MAX_PATH) PWSTR szCertFile);
_Must_inspect_result_
HRESULT NkRunInit(_In_z_ PCWSTR szDir, _In_z_ PCWSTR szName, _In_ DWORD dwKeyBits, _In_ DWORD dwYears, _In_z_ PCWSTR szPassphrase,
    _In_ BOOL fBackupFiles, _Out_ NK_INIT_RESULT* pResult);

typedef struct _NK_SPLIT_RESULT {
    WCHAR szTextFile[NK_SHARE_MAX_COUNT][MAX_PATH];
    WCHAR szSvgFile[NK_SHARE_MAX_COUNT][MAX_PATH];
    PSTR rgpszText[NK_SHARE_MAX_COUNT];   // NkFreeSplitResult
    WCHAR szThumbprint[41];
} NK_SPLIT_RESULT;

// szCertFile: optional, the root is then the one of the backup
_Must_inspect_result_
HRESULT NkRunVerify(_In_opt_z_ PCWSTR szCertFile, _In_ const NK_ROOT_SOURCE* pSource, _Out_ NK_ROOT* pRoot);
// the same, the root expected already loaded; the test goes to the issuance log of szLogDir
_Must_inspect_result_
HRESULT NkRunVerifyEx(_In_opt_ const NK_ROOT* pExpected, _In_z_ PCWSTR szLogDir, _In_ const NK_ROOT_SOURCE* pSource, _Out_ NK_ROOT* pRoot);
// where the issuance log of a backup goes: next to the certificate or the backup read, else
// the current folder (".", when even that cannot be read)
VOID NkBackupFolder(_In_opt_z_ PCWSTR szCertFile, _In_ const NK_ROOT_SOURCE* pSource, _Out_writes_z_(cch) PWSTR szDir,
    _In_range_(>, 1) DWORD cch);
_Must_inspect_result_
HRESULT NkSplitRoot(_In_ const NK_ROOT* pRoot, _In_z_ PCWSTR szDir, _In_ BYTE threshold, _In_ BYTE count,
    _In_reads_(count) const PCWSTR* rgszPassphrase, _Out_ NK_SPLIT_RESULT* pResult);
// rgszPassphrase: one per custodian, NULL or empty for a share without passphrase
_Must_inspect_result_
HRESULT NkRunSplit(_In_opt_z_ PCWSTR szCertFile, _In_ const NK_ROOT_SOURCE* pSource, _In_z_ PCWSTR szDir, _In_ BYTE threshold, _In_ BYTE count,
    _In_reads_(count) const PCWSTR* rgszPassphrase, _Out_ NK_SPLIT_RESULT* pResult);
VOID NkFreeSplitResult(_Inout_ NK_SPLIT_RESULT* pResult);
// deploy_reg.c
_Must_inspect_result_
HRESULT NkRunExportDeploy(_In_z_ PCWSTR szCertFile, _In_z_ PCWSTR szRegFile);
// One line of the issuance log of szDir, the audit trail of the ceremony. An
// operation whose line cannot be written fails: an issuance writes its line
// before the certificate leaves the vault.
_Must_inspect_result_
HRESULT NkAppendLog(_In_z_ PCWSTR szDir, _In_z_ PCWSTR szLine);

// issue.c: crisis card
typedef struct _NK_ISSUE_PARAMS {
    PCWSTR szCertFile;
    NK_ROOT_SOURCE Source;
    PCWSTR szAccount;
    DWORD dwHours;
    PCWSTR szDrive;             // USB key plugged in here ("E:"), or
    PCWSTR szRequestFile;       // the request of a remote workstation (request),
    PCWSTR szRequestCode;       // its code, read out by phone by the requester,
    PCWSTR szResponseFile;      // and the sealed card to send back (install)
    BOOL fOverwrite;            // replace a card already on the key
} NK_ISSUE_PARAMS;

// what a crisis certificate says
typedef struct _NK_CARD_INFO {
    WCHAR szAccount[NK_MAX_ACCOUNT + 1];
    FILETIME NotBefore;
    FILETIME NotAfter;
    BYTE Serial[20];            // most significant byte first
    DWORD cbSerial;
    BYTE Thumbprint[32];        // SHA-256 of the certificate
} NK_CARD_INFO;

typedef struct _NK_ISSUE_RESULT {
    NK_CARD_INFO Card;
    WCHAR szOutputFile[MAX_PATH];       // card on the USB key, or sealed response
    WCHAR szIssuedCertFile[MAX_PATH];   // copy next to the issuance log
    WCHAR szDevice[2 * 260 + 2];
    WCHAR szRequestCode[20];
    BOOL fReaderLoaded;         // the EIDVirtual reader of this machine took the card
    BOOL fKeyRequest;           // a certificate for a key of a TPM or a PIV card (szOutputFile)
} NK_ISSUE_RESULT;

// szRequestFile: a card request (.nkreq, "NKREQ:"), or a key request ("NKKEY:")
// whose response is a certificate
_Must_inspect_result_
HRESULT NkRunIssue(_In_ const NK_ISSUE_PARAMS* pParams, _Out_ NK_ISSUE_RESULT* pResult);
// what can be checked before the root comes out
_Must_inspect_result_
HRESULT NkIssueCheck(_In_ const NK_ISSUE_PARAMS* pParams);
// The root already in memory (Source and szCertFile of pParams are not used).
// The issuance is written to the log of szLogDir before the certificate leaves.
_Must_inspect_result_
HRESULT NkIssueWithRoot(_In_ const NK_ROOT* pRoot, _In_ const NK_ISSUE_PARAMS* pParams, _In_z_ PCWSTR szLogDir, _Out_ NK_ISSUE_RESULT* pResult);
_Must_inspect_result_
HRESULT NkDescribeDrive(_In_ WCHAR letter, _Out_writes_z_(cch) PWSTR sz, _In_range_(>, 0) DWORD cch);
// the thumbprint is left zero when it cannot be computed (traced)
VOID NkDescribeCertificate(_In_ PCCERT_CONTEXT pCert, _Out_ NK_CARD_INFO* pInfo);
// the traces of the EIDVirtual library forwarded to the trace of NeversKey, from start to exit
VOID NkCardTraceStart(VOID);
VOID NkCardTraceStop(VOID);

// card_request.c: a card for a workstation with no link to the ceremony
typedef struct _NK_REQUEST_RESULT {
    WCHAR szCode[20];           // to read out by phone to the ceremony
    PSTR pszText;               // the request (NkFree), also shown as a QR code
} NK_REQUEST_RESULT;

typedef struct _NK_INSTALL_RESULT {
    NK_CARD_INFO Card;
    WCHAR szContainerFile[MAX_PATH];
    WCHAR szDevice[2 * 260 + 2];
    BOOL fReaderLoaded;
} NK_INSTALL_RESULT;

_Must_inspect_result_
HRESULT NkRunRequest(_In_z_ PCWSTR szOutFile, _Out_ NK_REQUEST_RESULT* pResult);
_Must_inspect_result_
HRESULT NkRunInstall(_In_z_ PCWSTR szResponseFile, _In_z_ PCWSTR szRootCertFile, _In_z_ PCWSTR szDrive, _In_ BOOL fOverwrite,
    _Out_ NK_INSTALL_RESULT* pResult);
// requests waiting for their response on this account; fDelete: cancelled
DWORD NkPendingCardRequests(_In_ BOOL fDelete);
// whether a drive holds a card file
BOOL NkDriveHoldsCard(_In_ WCHAR letter);
// the card of the USB key on a drive (S_FALSE: none); *pfFromRoot: issued by pRoot
_Must_inspect_result_
HRESULT NkUsbCardInfo(_In_ WCHAR letter, _In_opt_ const NK_ROOT* pRoot, _Out_ NK_CARD_INFO* pInfo, _Out_ BOOL* pfFromRoot);
_Must_inspect_result_
HRESULT NkUsbCardDelete(_In_ WCHAR letter);
#ifdef NK_TEST_HOOKS
// test build only: a PIV card that is not hardened, default management key
_Must_inspect_result_
HRESULT NkWriteTestPivCard(_In_z_ PCWSTR szDrive, _In_ BOOL fOverwrite);
#endif

// token.c: a NeversKey whose key is born on the TPM of the workstation or on a
// PIV card (YubiKey), never leaving it; the vault only signs its certificate
typedef enum _NK_TOKEN_KIND {
    NkTokenNone = 0,
    NkTokenTpm = 1,
    NkTokenPiv = 2,
    NkTokenUsb = 3,             // EIDVirtual card on a USB key (issue.c, card_request.c)
} NK_TOKEN_KIND;

#define NK_KEY_REQUEST_PREFIX "NKKEY:"
#define NK_PIV_ADMIN_KEY_LEN 24

typedef struct _NK_KEY_REQUEST {
    BYTE Kind;
    BYTE Id[16];
    BYTE Exponent[8];
    DWORD cbExponent;
    BYTE Modulus[512];          // big-endian
    DWORD cbModulus;
    WCHAR szCode[20];           // read out by phone
} NK_KEY_REQUEST;

typedef struct _NK_TOKEN_INFO {
    NK_TOKEN_KIND Kind;
    BOOL fPresent;
    WCHAR szName[96];
    WCHAR szDetail[96];
    WCHAR szReader[MAX_PATH];   // PIV
    BOOL fKey;                  // a key generated for NeversKey
    BOOL fPending;              // its request written, waiting for the certificate
    WCHAR szCode[20];
    BOOL fCard;                 // a certificate of the root on it
    BOOL fExpired;
    NK_CARD_INFO Card;
} NK_TOKEN_INFO;

PCWSTR NkTokenKindName(_In_ BYTE kind);
_Must_inspect_result_
HRESULT NkReadKeyRequest(_In_z_ PCWSTR szPath, _Out_ NK_KEY_REQUEST* pRequest);
_Must_inspect_result_
HRESULT NkSignKeyRequest(_In_ const NK_ROOT* pRoot, _In_ const NK_KEY_REQUEST* pRequest, _In_z_ PCWSTR szAccount, _In_ DWORD dwHours,
    _Outptr_ PCCERT_CONTEXT* ppCert);
// pRoot: certificates of other roots are not counted. A token that is absent
// or unreadable is described as such: only an unknown kind fails.
_Must_inspect_result_
HRESULT NkTokenProbe(_In_ NK_TOKEN_KIND kind, _In_opt_ const NK_ROOT* pRoot, _Out_ NK_TOKEN_INFO* pInfo);
// pbManagementKey: PIV 9B key, NULL for the default one
_Must_inspect_result_
HRESULT NkTokenGenerate(_In_ NK_TOKEN_KIND kind, _In_reads_bytes_opt_(NK_PIV_ADMIN_KEY_LEN) const BYTE* pbManagementKey);
_Must_inspect_result_
HRESULT NkTokenRequest(_In_ NK_TOKEN_KIND kind, _In_z_ PCWSTR szOutFile, _Out_ NK_REQUEST_RESULT* pResult);
_Must_inspect_result_
HRESULT NkTokenInstall(_In_ NK_TOKEN_KIND kind, _In_z_ PCWSTR szCertFile, _In_z_ PCWSTR szRootCertFile,
    _In_reads_bytes_opt_(NK_PIV_ADMIN_KEY_LEN) const BYTE* pbManagementKey, _Out_ NK_CARD_INFO* pCard);
// fails while a certificate or the key is left on the token; what is already
// gone is not a failure, so that the end can be done again
_Must_inspect_result_
HRESULT NkTokenEnd(_In_ NK_TOKEN_KIND kind, _In_reads_bytes_opt_(NK_PIV_ADMIN_KEY_LEN) const BYTE* pbManagementKey);
_Must_inspect_result_
HRESULT NkTokenFindTpmCertificate(_In_ const NK_ROOT* pRoot, _Outptr_ PCCERT_CONTEXT* ppCert);
_Must_inspect_result_
HRESULT NkTokenOpenTpmKey(_Out_ NCRYPT_PROV_HANDLE* phProvider, _Out_ NCRYPT_KEY_HANDLE* phKey);
PCWSTR NkTpmKeyName(VOID);
// piv.c: the key is wiped when the text is not a 24-byte key
_Success_(return != FALSE) _Must_inspect_result_
BOOL NkParseManagementKey(_In_z_ PCWSTR szHex, _Out_writes_bytes_all_(NK_PIV_ADMIN_KEY_LEN) BYTE* pbKey);
BOOL NkEidvReaderInstalled(VOID);

// enroll_script.c: the enrolment script of a root
typedef struct _NK_SCRIPTS_RESULT {
    WCHAR szEnrollFile[MAX_PATH];
} NK_SCRIPTS_RESULT;

_Must_inspect_result_
HRESULT NkRunExportScripts(_In_z_ PCWSTR szCertFile, _In_z_ PCWSTR szDir, _In_ BOOL fReplace, _Out_ NK_SCRIPTS_RESULT* pResult);
_Must_inspect_result_
HRESULT NkGetEnrollScript(_In_ const NK_ROOT* pRoot, _Out_ NK_TEXT* pText);

// cert_rights.c
// TRUE when the certificate may issue certificates, or when that cannot be told
BOOL NkHasCaRights(_In_ PCCERT_CONTEXT pCert);
typedef HRESULT (*PFN_NK_INPUT_FILE)(_In_z_ PCWSTR szPath, _In_ PVOID pvContext);
// pfnFile for szInput, or for every file of szInput when it is a folder; stops at the first failure
_Must_inspect_result_
HRESULT NkForEachInputFile(_In_z_ PCWSTR szInput, _In_ PFN_NK_INPUT_FILE pfnFile, _In_ PVOID pvContext);

// check_eval.c
typedef enum _NK_FINDING_LEVEL {
    NkFindingInfo = 0,
    NkFindingWarning = 1,
    NkFindingBlocking = 2,      // the machine cannot be recovered
    NkFindingSecurity = 3,      // a logon CA that should not be there
} NK_FINDING_LEVEL;

typedef VOID (WINAPI *PFN_NK_FINDING)(_In_ PVOID pvContext, _In_ NK_FINDING_LEVEL level, _In_z_ PCWSTR szText);

typedef struct _NK_LOCAL_AUDIT_RESULT {
    WCHAR szHost[NK_MAX_HOST + 1];
    WCHAR szLine[4096];
    BOOL fRecoverable;
    DWORD cSecurity;
} NK_LOCAL_AUDIT_RESULT;

// what a finding is about: one line of the check of a machine
typedef enum _NK_CHECK {
    NkCheckReport = 0,          // the report itself (none since the line is made in this process)
    NkCheckRoot,                // T1 the root in Local Cert Issuer
    NkCheckIdp,                 // T2 the built-in local identity provider
    NkCheckOnlineId,            // T4 PKU2U online identities
    NkCheckRestrictedAdmin,     // T4 Restricted Admin mode
    NkCheckRdp,                 // Remote Desktop
    NkCheckNla,                 // Network Level Authentication
    NkCheckAccount,             // T3 the local account
    NkCheckAcceptor,            // T5 the acceptor certificate
    NkCheckOtherCert,           // another certificate of Local Cert Issuer
    NkCheckCount,
} NK_CHECK;

typedef VOID (WINAPI *PFN_NK_CHECK_FINDING)(_In_ PVOID pvContext, _In_ NK_CHECK check, _In_ NK_FINDING_LEVEL level, _In_z_ PCWSTR szText);

// TRUE: a crisis logon can reach the machine
_Must_inspect_result_
BOOL NkAuditEvaluate(_In_z_ PCWSTR szLine, _In_z_ PCWSTR szRootSha1, _In_opt_ PFN_NK_FINDING pfnFinding, _In_opt_ PVOID pvContext,
    _Out_opt_ DWORD* pcSecurity);
// the same, each finding with the check it is about
_Must_inspect_result_
BOOL NkAuditEvaluateEx(_In_z_ PCWSTR szLine, _In_z_ PCWSTR szRootSha1, _In_opt_ PFN_NK_CHECK_FINDING pfnFinding, _In_opt_ PVOID pvContext,
    _Out_opt_ DWORD* pcSecurity);
// the value of a key of a report line, empty when absent
VOID NkAuditField(_In_z_ PCWSTR szLine, _In_z_ PCWSTR szKey, _Out_writes_z_(cch) PWSTR sz, _In_ DWORD cch);
// this machine, read natively (check_probe.c); szAccount NULL: the built-in administrator
_Must_inspect_result_
HRESULT NkRunAuditLocal(_In_z_ PCWSTR szCertFile, _In_opt_z_ PCWSTR szAccount, _In_opt_ PFN_NK_FINDING pfnFinding, _In_opt_ PVOID pvContext,
    _Out_ NK_LOCAL_AUDIT_RESULT* pResult);

// check_probe.c: this machine as a target, read natively
typedef enum _NK_CERT_KIND {
    NkCertVaultRoot = 0,        // the root of the vault loaded
    NkCertAcceptor,             // an acceptor certificate of this machine
    NkCertOtherRoot,            // a NeversKey root of another vault
    NkCertOtherCa,              // any other CA: a logon CA for every local account
    NkCertLeaf,                 // a certificate without CA rights
} NK_CERT_KIND;

typedef struct _NK_LOCAL_CERT {
    WCHAR szName[128];
    WCHAR szSha1[41];
    FILETIME NotAfter;
    NK_CERT_KIND Kind;
    BOOL fGpo;                  // in the GPO physical store (a policy may put it back)
} NK_LOCAL_CERT;

typedef struct _NK_LOCAL_STATE {
    WCHAR szHost[NK_MAX_HOST + 1];
    WCHAR szAccount[NK_MAX_ACCOUNT + 1];    // checked: given, else the built-in administrator
    WCHAR szRootSha1[41];       // empty: no root given
    BOOL fRdpPolicy;            // Remote Desktop set by a policy: not changed here
    BOOL fNlaPolicy;
    WCHAR szLine[4096];         // the NKAUDIT: line, without the prefix
    _Field_size_(cCerts) NK_LOCAL_CERT* pCerts;     // Local Cert Issuer
    DWORD cCerts;
} NK_LOCAL_STATE;

_Must_inspect_result_
HRESULT NkLocalProbe(_In_opt_ const NK_ROOT* pRoot, _In_opt_z_ PCWSTR szAccount, _Out_ NK_LOCAL_STATE* pState);
VOID NkLocalFree(_Inout_ NK_LOCAL_STATE* pState);

typedef enum _NK_LOCAL_FIX {
    NkFixRoot = 0,              // the root in the GPO store of Local Cert Issuer (pRoot)
    NkFixIdp,
    NkFixOnlineId,
    NkFixRestrictedAdmin,
    NkFixRdp,                   // Remote Desktop and its firewall rules
    NkFixNla,
    NkFixAccount,               // enable szArg, add it to Administrators
    NkFixAcceptor,              // the enrolment script of pRoot
    NkFixRemoveCert,            // szArg: SHA-1 of a certificate of Local Cert Issuer
    NkFixTokenFilter,           // LocalAccountTokenFilterPolicy = 1: a full token over the network for every local administrator
    NkFixCount,
} NK_LOCAL_FIX;

// check_fix.c, elevated; acceptor_cert.c and winrm_enable.c do two of the fixes
_Must_inspect_result_
HRESULT NkLocalFix(_In_ NK_LOCAL_FIX fix, _In_opt_ const NK_ROOT* pRoot, _In_opt_z_ PCWSTR szArg);
PCWSTR NkLocalFixName(_In_ NK_LOCAL_FIX fix);
_Success_(return != FALSE) _Must_inspect_result_
BOOL NkLocalFixFromName(_In_z_ PCWSTR szName, _Out_ NK_LOCAL_FIX* pFix);

// connect.c, connect_card.c: administrator workstation
typedef enum _NK_STEP_STATUS {
    NkStepOk = 0,
    NkStepWarning = 1,
    NkStepFailed = 2,
} NK_STEP_STATUS;

typedef VOID (WINAPI *PFN_NK_STEP)(_In_ PVOID pvContext, _In_ NK_STEP_STATUS status, _In_z_ PCWSTR szText);

#define NK_CONNECT_LAUNCH       0x1     // start mstsc
#define NK_CONNECT_MACHINE_ONLY 0x2     // only the changes of this workstation (root, local IdP, online identities): elevated, no target
#define NK_CONNECT_RETRIEVE     0x4     // read the acceptor certificate from the target again, pin it, stop there (elevated)
#define NK_CONNECT_WINRM        0x8     // read it through WinRM only (else Remote Desktop, then WinRM)
#define NK_CONNECT_POWERSHELL   0x10    // PowerShell remoting instead of mstsc; with MACHINE_ONLY and a host: the
                                        // host added to TrustedHosts of WinRM (elevated, undone by the cleanup)
#define NK_CONNECT_FILES        0x20    // the Explorer on \\host\C$ instead of mstsc (SMB)
#define NK_CONNECT_MANAGE       0x40    // Computer Management of the host instead of mstsc (RPC, DCOM)

// the WinRM client of this workstation sends the NeversKey to this host (TrustedHosts)
BOOL NkConnectTrustsHost(_In_z_ PCWSTR szHost);

// an IPv4 or IPv6 address rather than a machine name: refused, a crisis logon works by name only
BOOL NkHostIsIpAddress(_In_z_ PCWSTR szHost);

// Trust. A certificate becomes trusted on this workstation (the root of the vault,
// the acceptor of a machine, in Local Cert Issuer) only once someone validated
// it: its thumbprint given beforehand, or a person who looked at it (pfnAsk),
// never by itself.
typedef enum _NK_TRUST_KIND {
    NkTrustRoot = 0,            // compared with the thumbprint printed on the backup page
    NkTrustAcceptor = 1,        // compared with the one Check this PC lists on the machine
} NK_TRUST_KIND;

typedef struct _NK_TRUST_ASK {
    NK_TRUST_KIND Kind;
    PCWSTR szHost;              // NkTrustAcceptor: its machine
    PCCERT_CONTEXT pCert;
    WCHAR szSha1[41];
    WCHAR szSha256[65];
    WCHAR szPrevious[41];       // NkTrustAcceptor: the one pinned before for that machine, else empty
} NK_TRUST_ASK;

// TRUE: the person trusts it
typedef BOOL (WINAPI *PFN_NK_ASK_TRUST)(_In_opt_ PVOID pvContext, _Inout_ NK_TRUST_ASK* pAsk);

typedef struct _NK_TRUST {
    PCWSTR szRootThumbprint;    // the root validated beforehand: SHA-1 or SHA-256, hexadecimal (spaces and colons ignored)
    PCWSTR szThumbprint;        // the acceptor validated beforehand
    PFN_NK_ASK_TRUST pfnAsk;    // NULL: only the thumbprints given decide
    PVOID pvAsk;
} NK_TRUST;

VOID NkTrustAskInit(_Out_ NK_TRUST_ASK* pAsk, _In_ NK_TRUST_KIND kind, _In_opt_z_ PCWSTR szHost, _In_ PCCERT_CONTEXT pCert);
// "3FA2 7B9C ..." groups of four
VOID NkFormatThumbprint(_In_z_ PCWSTR szHex, _Out_writes_z_(cch) PWSTR sz, _In_ DWORD cch);

BOOL NkIsElevated(VOID);
// szHost: the target, NULL with NK_CONNECT_MACHINE_ONLY. A target not added yet is added when elevated:
// its acceptor certificate is read from it (retrieve server PKU2U certificate) and pinned once validated
// (pTrust; NULL: nothing new is trusted).
_Must_inspect_result_
HRESULT NkRunConnect(_In_z_ PCWSTR szCertFile, _In_opt_z_ PCWSTR szHost, _In_ DWORD dwFlags, _In_opt_ const NK_TRUST* pTrust,
    _In_opt_ PFN_NK_STEP pfnStep, _In_opt_ PVOID pvContext);
// the changes of this workstation connect still has to make, one pfnChange call each (they need elevation)
_Must_inspect_result_
HRESULT NkConnectMachineChanges(_In_z_ PCWSTR szCertFile, _In_opt_ PFN_NK_STEP pfnChange, _In_opt_ PVOID pvContext, _Out_ DWORD* pcChanges);
// the machines added on this workstation, with the acceptor certificate pinned for each
typedef VOID (WINAPI *PFN_NK_MACHINE)(_In_opt_ PVOID pvContext, _In_z_ PCWSTR szHost, _In_z_ PCWSTR szSha1, _In_ BOOL fPinned);
_Must_inspect_result_
HRESULT NkConnectListMachines(_In_ PFN_NK_MACHINE pfnMachine, _In_opt_ PVOID pvContext);
// fUserOnly: leave the machine changes, for an elevated cleanup
_Must_inspect_result_
HRESULT NkRunConnectCleanup(_In_ BOOL fUserOnly, _In_opt_ PFN_NK_STEP pfnStep, _In_opt_ PVOID pvContext);
// machine changes of connect are recorded: undoing them needs elevation
BOOL NkConnectHasMachineState(VOID);
// Retrieve server PKU2U certificate: add a target (elevated), connect with NK_CONNECT_RETRIEVE;
// szOutFile: also write the certificate pinned
_Must_inspect_result_
HRESULT NkRunRetrieveServerCertificate(_In_z_ PCWSTR szCertFile, _In_z_ PCWSTR szHost, _In_ BOOL fWinRm, _In_opt_z_ PCWSTR szOutFile,
    _In_opt_ const NK_TRUST* pTrust, _In_opt_ PFN_NK_STEP pfnStep, _In_opt_ PVOID pvContext);

// pku2u_retrieve.c: the acceptor certificate of a target, read from its PKU2U reply
typedef enum _NK_TRANSPORT_KIND {
    NkTransportRdp = 0,     // TCP 3389: X.224, TLS, CredSSP
    NkTransportWinRm = 1,   // TCP 5985: HTTP, Authorization: Negotiate
} NK_TRANSPORT_KIND;

typedef struct _NK_TRANSPORT NK_TRANSPORT;

// Negotiate restricted to what is left without a domain: PKU2U, through NegoEx
#define NK_PKU2U_PACKAGES L"!kerberos,!ntlm"

_Must_inspect_result_
HRESULT NkTransportOpen(_In_ NK_TRANSPORT_KIND kind, _In_z_ PCWSTR szHost, _Outptr_ NK_TRANSPORT** ppTransport);
// Remote Desktop: the certificate of the TLS handshake (the one mstsc warns about), else NULL
_Ret_maybenull_
PCCERT_CONTEXT NkTransportTlsCertificate(_In_ const NK_TRANSPORT* pTransport);
VOID NkTransportClose(_In_opt_ NK_TRANSPORT* pTransport);
// One PKU2U exchange through the transport, stopped once the acceptor has
// presented its certificate; the signature of its reply is verified with it.
_Must_inspect_result_
HRESULT NkRetrieveServerPku2uCertificate(_Inout_ NK_TRANSPORT* pTransport, _Outptr_ PCCERT_CONTEXT* ppCert);
// outbound credentials of Negotiate restricted to NK_PKU2U_PACKAGES (FreeCredentialsHandle);
// struct _SecHandle is the CredHandle of sspi.h, which only the SSPI callers include
struct _SecHandle;
_Must_inspect_result_
HRESULT NkAcquirePku2uCredentials(_Out_ struct _SecHandle* phCred);

// backup.c: AES-256-GCM; pbTag written when encrypting, checked when decrypting
_Must_inspect_result_
HRESULT NkAesGcm(_In_ BOOL fEncrypt, _In_reads_bytes_(NK_KEY_BYTES) const BYTE* pbKey, _In_reads_bytes_(NK_NONCE_BYTES) const BYTE* pbNonce,
    _In_reads_bytes_(cbAad) const BYTE* pbAad, _In_ DWORD cbAad, _In_reads_bytes_(cb) const BYTE* pbIn, _Out_writes_bytes_(cb) BYTE* pbOut, _In_ DWORD cb,
    _Inout_updates_bytes_(NK_TAG_BYTES) BYTE* pbTag);

// console.c: console of the command line mode
VOID NkConsoleInit(VOID);
// the output goes to this file (UTF-8), replaced
_Must_inspect_result_
HRESULT NkConsoleToFile(_In_z_ PCWSTR szPath);
// a failed write is traced, once
VOID NkPrint(_In_z_ _Printf_format_string_ PCWSTR szFormat, ...);
VOID NkPrintError(_In_z_ PCWSTR szContext, _In_ HRESULT hr);
// one line of the console (not echoed) or of the redirected input; FALSE with the
// last error ERROR_INSUFFICIENT_BUFFER when it is longer than cch - 1 characters:
// it is then read to its end and wiped, never cut
_Success_(return != FALSE)
BOOL NkReadPassphrase(_In_z_ PCWSTR szPrompt, _Out_writes_z_(cch) PWSTR sz, _In_ DWORD cch);
// a person can answer: input and output are the console
BOOL NkConsoleCanAsk(VOID);
// one line typed in the console, echoed; too long: as NkReadPassphrase
_Success_(return != FALSE)
BOOL NkReadLine(_In_z_ PCWSTR szPrompt, _Out_writes_z_(cch) PWSTR sz, _In_ DWORD cch);

// cli.c / vault_app.c, station_app.c: each executable has its own
int NkCliMain(_In_ int argc, _In_reads_(argc) PWSTR* argv);
int NkGuiMain(_In_ HINSTANCE hInstance);
#if !defined(NK_APP_VAULT)
// station_app.c: the certificate of the vault a command line worked with, for the window
VOID NkStationRememberCertificate(_In_z_ PCWSTR szPath);
#endif

// the product, and the two executables built from the same sources (NK_APP_VAULT or NK_APP_STATION)
#define NK_PRODUCT_NAME L"NeversKey Emergency Access"
#if defined(NK_APP_VAULT)
#define NK_APP_NAME NK_PRODUCT_NAME L" Vault"
#else
#define NK_APP_NAME NK_PRODUCT_NAME
#endif
