// Declarations shared by the check of this machine as a target: the reading
// (check_probe.c) and the changes that make it recoverable (check_fix.c,
// acceptor_cert.c, winrm_enable.c).

#pragma once

#include "nk.h"
#include "cert_format.h"

#define NK_FRIENDLY_ACCEPTOR    L"NeversKey acceptor"
#define NK_STORE_TRUST          L"Local Cert Issuer"
#define NK_KEY_TRUST_GPO        L"SOFTWARE\\Policies\\Microsoft\\SystemCertificates\\Local Cert Issuer"
#define NK_KEY_TRUST_DEFAULT    L"SOFTWARE\\Microsoft\\SystemCertificates\\Local Cert Issuer"
#define NK_KEY_IDP              L"SOFTWARE\\Microsoft\\IdentityStore\\LoadParameters\\{6D0F37E4-4FAC-4E44-9C07-6B8343FE4953}"
#define NK_KEY_LSA              L"SYSTEM\\CurrentControlSet\\Control\\Lsa"
#define NK_KEY_PKU2U            L"SYSTEM\\CurrentControlSet\\Control\\Lsa\\pku2u"
#define NK_KEY_TS_POLICY        L"SOFTWARE\\Policies\\Microsoft\\Windows NT\\Terminal Services"
#define NK_KEY_TS               L"SYSTEM\\CurrentControlSet\\Control\\Terminal Server"
#define NK_KEY_RDP_TCP          L"SYSTEM\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp"
#define NK_KEY_SYSTEM_POLICY    L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System"

// firewall rule groups, named by their resource so that the language does not matter
#define NK_FW_GROUP_RDP         L"@FirewallAPI.dll,-28752"      // Remote Desktop
#define NK_FW_GROUP_FILES       L"@FirewallAPI.dll,-28502"      // File and Printer Sharing
#define NK_FW_GROUP_SERVICES    L"@FirewallAPI.dll,-29502"      // Remote Service Management
#define NK_FW_GROUP_WMI         L"@FirewallAPI.dll,-34251"      // Windows Management Instrumentation
#define NK_FW_GROUP_EVENTLOG    L"@FirewallAPI.dll,-29252"      // Remote Event Log Management
#define NK_FW_GROUP_WINRM       L"@FirewallAPI.dll,-30267"      // Windows Remote Management

// HNetCfg.FwPolicy2 and INetFwPolicy2 (netfw.h declares them without defining them)
static const CLSID s_clsidNkFwPolicy2 = { 0xE2B3C97F, 0x6AE1, 0x41AC, { 0x81, 0x7A, 0xF6, 0xF9, 0x21, 0x66, 0xD7, 0xDD } };
static const IID s_iidNkFwPolicy2 = { 0x98325047, 0xC671, 0x4174, { 0x8D, 0x81, 0xDE, 0xFC, 0xD3, 0xF0, 0x31, 0x86 } };

// check_probe.c
// PowerShell remoting usable: WinRM starts by itself, runs and listens on its port
BOOL NkProbeWinRmOn(VOID);
// a certificate of LocalMachine\My made by the enrolment script or the acceptor fix
BOOL NkProbeIsAcceptor(_In_ PCCERT_CONTEXT pCert);
BOOL NkProbeHasPrivateKey(_In_ PCCERT_CONTEXT pCert);
// the name of the Administrators group, localized
_Must_inspect_result_
HRESULT NkProbeAdministratorsName(_Out_writes_z_(cch) PWSTR sz, _In_ DWORD cch);

// check_fix.c
// the deployment settings of the .reg and of the enrolment script, in their order:
// the root in the GPO store, the empty .Default store, the local identity provider,
// PKU2U online identities, Restricted Admin mode, then the reload of LSASS
_Must_inspect_result_
HRESULT NkFixDeploymentSettings(_In_ const NK_ROOT* pRoot);

// acceptor_cert.c: what scripts\Enroll.ps1 does, natively
_Must_inspect_result_
HRESULT NkFixAcceptorCertificate(_In_ const NK_ROOT* pRoot);
// The security descriptor pSd with read access for pSid added to its DACL,
// as a new self-relative security descriptor (NkFree) that keeps
// SE_DACL_PROTECTED. *ppSdNew NULL when pSd already lets pSid read, or has
// no DACL.
_Must_inspect_result_
HRESULT NkSdWithReadAccess(_In_ PSECURITY_DESCRIPTOR pSd, _In_ PSID pSid, _Outptr_result_maybenull_ PSECURITY_DESCRIPTOR* ppSdNew,
    _Out_ DWORD* pcbSdNew);
// whether NT SERVICE\EventLog reads the key of the acceptor pCert (remote
// Event Viewer); fGrant gives it read access when it does not
_Must_inspect_result_
HRESULT NkAcceptorEventLogAccess(_In_ PCCERT_CONTEXT pCert, _In_ BOOL fGrant, _Out_ BOOL* pfReadable);

// winrm_enable.c: what Enable-PSRemoting -SkipNetworkProfileCheck does, natively
_Must_inspect_result_
HRESULT NkFixEnableRemoting(VOID);
