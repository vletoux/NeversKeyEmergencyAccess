// Deployment settings of a root as a .reg file (export-deploy), for regedit,
// GPO Preferences or Intune. The same values are written by the "root" and
// "acceptor" fixes (check_fix.c) and by scripts\Enroll.ps1: the three stay the same.

#include "nk.h"
#include "cert_format.h"
#include <strsafe.h>

#define NK_LOCAL_IDP L"{6D0F37E4-4FAC-4E44-9C07-6B8343FE4953}"

// regedit format: 25 bytes per line, continued with a backslash
static VOID AppendHex(_Inout_ NK_TEXT* pText, _In_reads_bytes_(cb) const BYTE* pb, _In_ DWORD cb)
{
    NkTextAppend(pText, L"\"Blob\"=hex:");
    for (DWORD i = 0; i < cb; i++)
    {
        if (i > 0 && (i % 25) == 0)
        {
            NkTextAppend(pText, L"\\\r\n  ");
        }
        NkTextAppendF(pText, L"%02x", pb[i]);
        if (i + 1 < cb)
        {
            NkTextAppend(pText, L",");
        }
    }
    NkTextAppend(pText, L"\r\n\r\n");
}

_Must_inspect_result_
HRESULT NkWriteDeployReg(_In_z_ PCWSTR szPath, _In_ const NK_ROOT* pRoot)
{
    NK_TEXT text = { NULL, 0, 0, S_OK };
    WCHAR szSha1[NK_SHA1_HEX_CCH];
    WCHAR szSha256[NK_SHA256_HEX_CCH];
    WCHAR szName[NK_MAX_NAME + 1];
    PBYTE pbBlob = NULL;
    DWORD cbBlob = 0;
    HRESULT hr = S_OK;

    // the registry key of a certificate is named by its SHA-1 thumbprint
    hr = NkCertSha1Text(pRoot->pCert, szSha1);
    if (FAILED(hr))
    {
        goto Cleanup;
    }
    NkHex(pRoot->Thumbprint, sizeof(pRoot->Thumbprint), szSha256, ARRAYSIZE(szSha256));
    NkRootName(pRoot, szName, ARRAYSIZE(szName));
    hr = NkCertStoreBlob(pRoot->pCert, &pbBlob, &cbBlob);
    if (FAILED(hr))
    {
        goto Cleanup;
    }

    NkTextAppend(&text, L"\xFEFFWindows Registry Editor Version 5.00\r\n\r\n");
    NkTextAppendF(&text, L"; NeversKey deployment settings for root \"%s\"\r\n", szName);
    NkTextAppendF(&text, L"; root SHA-256 %s\r\n", szSha256);
    NkTextAppend(&text, L"; Not covered here: an enabled local account named as the crisis certificates,\r\n"
        L"; Remote Desktop enabled with NLA, and the acceptor certificate of the machine.\r\n\r\n");

    // LSASS reads the stores of Local Cert Issuer at the first PKU2U use after it
    // starts, then watches only the .Default store, and only if it existed then;
    // a change there reloads every physical store, the GPO one included
    NkTextAppend(&text, L"; T1 root in Local Cert Issuer, GPO physical store (no other certificate may be added there)\r\n");
    NkTextAppendF(&text, L"[HKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\Microsoft\\SystemCertificates\\Local Cert Issuer\\Certificates\\%s]\r\n", szSha1);
    AppendHex(&text, pbBlob, cbBlob);
    NkTextAppend(&text, L"; T1 empty .Default store of Local Cert Issuer, so that LSASS watches it\r\n"
        L"[HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\SystemCertificates\\Local Cert Issuer\\Certificates]\r\n\r\n"
        L"[HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\SystemCertificates\\Local Cert Issuer\\CRLs]\r\n\r\n"
        L"[HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\SystemCertificates\\Local Cert Issuer\\CTLs]\r\n\r\n");
    NkTextAppend(&text, L"; T2 built-in local identity provider\r\n"
        L"[HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\IdentityStore\\LoadParameters\\" NK_LOCAL_IDP L"]\r\n"
        L"\"Enabled\"=dword:00000001\r\n\r\n");
    NkTextAppend(&text, L"; T4 PKU2U online identities (contradicts DISA STIG WN11-SO-000185 and CIS 2.3.11.3)\r\n"
        L"[HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Control\\Lsa\\pku2u]\r\n"
        L"\"AllowOnlineID\"=dword:00000001\r\n\r\n");
    NkTextAppend(&text, L"; T4 Restricted Admin mode: the RDP session reuses the PKU2U logon, no password\r\n"
        L"[HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Control\\Lsa]\r\n"
        L"\"DisableRestrictedAdmin\"=dword:00000000\r\n\r\n");
    NkTextAppend(&text, L"; T1 a key created then deleted in the watched .Default store makes LSASS reload the\r\n"
        L"; GPO store at once when it already watches .Default; otherwise the root is used from\r\n"
        L"; the next boot\r\n"
        L"[HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\SystemCertificates\\Local Cert Issuer\\Certificates\\NeversKeyReload]\r\n\r\n"
        L"[-HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\SystemCertificates\\Local Cert Issuer\\Certificates\\NeversKeyReload]\r\n");

    hr = text.hr;
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"NkTextAppend(.reg of the root %s)", szSha1);
        goto Cleanup;
    }
    if (text.psz == NULL)
    {
        hr = NK_TRACE_HR(E_UNEXPECTED, L"empty .reg");
        goto Cleanup;
    }
    hr = NkWriteNewFile(szPath, (const BYTE*)text.psz, (DWORD)(text.cch * sizeof(WCHAR)));
    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"NkWriteNewFile(%s)", szPath);
        goto Cleanup;
    }
    NK_TRACE(NkTraceInfo, L"deployment settings of the root %s written to %s", szSha1, szPath);

Cleanup:
    NkFree(text.psz);
    NkFree(pbBlob);
    return hr;
}

_Must_inspect_result_
HRESULT NkRunExportDeploy(_In_z_ PCWSTR szCertFile, _In_z_ PCWSTR szRegFile)
{
    NK_ROOT root = { 0 };
    HRESULT hr = NkLoadRootCertificateFile(szCertFile, &root);

    if (FAILED(hr))
    {
        NK_TRACE_HR(hr, L"NkLoadRootCertificateFile(%s)", szCertFile);
        goto Cleanup;
    }
    hr = NkWriteDeployReg(szRegFile, &root);

Cleanup:
    NkFreeRoot(&root);
    return hr;
}
