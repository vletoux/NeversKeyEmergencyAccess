// Declarations shared by connect.c (the changes of the workstation, the launch,
// the cleanup) and connect_card.c (the crisis card, the TPM key or the PIV
// card found in the readers).

#pragma once

#include "nk.h"
#include "cert_format.h"

// one connect, cleanup or retrieve run: where its steps go, and who validates trust
typedef struct _NK_CONNECT_RUN {
    PFN_NK_STEP pfnStep;
    PVOID pvContext;
    const NK_TRUST* pTrust;
} NK_CONNECT_RUN;

typedef struct _NK_FOUND_CARD {
    WCHAR szReader[MAX_PATH];
    WCHAR szContainer[MAX_PATH];
    DWORD dwKeySpec;
    PCCERT_CONTEXT pCert;
    BOOL fTpm;                  // a key of the TPM, its user store entry already bound to it
} NK_FOUND_CARD;

// A step shown to the user and written to the trace (succeeded: info, warning,
// failed: error). A failed step carries its code, appended to the text.
VOID NkConnectStepEx(_In_ NK_CONNECT_RUN* pRun, _In_ NK_STEP_STATUS status, _In_ HRESULT hr, _In_z_ PCSTR szFunction, _In_ int iLine,
    _In_z_ _Printf_format_string_ PCWSTR szFormat, ...);

#define NK_STEP(pRun, status, szFormat, ...) \
    NkConnectStepEx((pRun), (status), S_OK, __FUNCTION__, __LINE__, szFormat, ##__VA_ARGS__)
#define NK_STEP_FAILED(pRun, hr, szFormat, ...) \
    NkConnectStepEx((pRun), NkStepFailed, (hr), __FUNCTION__, __LINE__, szFormat, ##__VA_ARGS__)
// succeeded or failed as hr
#define NK_STEP_RESULT(pRun, hr, szFormat, ...) \
    NkConnectStepEx((pRun), SUCCEEDED(hr) ? NkStepOk : NkStepFailed, (hr), __FUNCTION__, __LINE__, szFormat, ##__VA_ARGS__)

// connect_card.c: a card inserted (USB key in the EIDVirtual reader, PIV card)
// first, else the NeversKey of the TPM; the failure is a step
_Must_inspect_result_
HRESULT NkConnectFindCard(_In_ NK_CONNECT_RUN* pRun, _In_ const NK_ROOT* pRoot, _Out_ NK_FOUND_CARD* pFound);
VOID NkConnectFreeCard(_Inout_ NK_FOUND_CARD* pCard);
