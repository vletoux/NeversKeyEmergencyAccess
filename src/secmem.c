// Memory for private material: locked pages (no paging), wiped on free, kept out
// of Windows Error Reporting dumps.

#include "nk.h"
#include <werapi.h>

// WerRegisterExcludedMemoryBlock / WerUnregisterExcludedMemoryBlock are not in the
// KERNEL32 of Windows 10 1607 / Windows Server 2016 (14393): imported statically,
// they kept NeversKey from starting there (STATUS_ENTRYPOINT_NOT_FOUND). Looked up
// once instead; where they are absent the buffers are still locked and wiped, only
// not excluded from the dumps.
typedef HRESULT (WINAPI *PFN_WER_REGISTER_EXCLUDED)(_In_ PVOID pvAddress, _In_ DWORD dwSize);
typedef HRESULT (WINAPI *PFN_WER_UNREGISTER_EXCLUDED)(_In_ PVOID pvAddress);

static INIT_ONCE g_werOnce = INIT_ONCE_STATIC_INIT;
static PFN_WER_REGISTER_EXCLUDED g_pfnWerRegister;
static PFN_WER_UNREGISTER_EXCLUDED g_pfnWerUnregister;

static BOOL CALLBACK LoadWer(_Inout_ PINIT_ONCE pInitOnce, _Inout_opt_ PVOID pParameter, _Out_opt_ PVOID* ppContext)
{
    UNREFERENCED_PARAMETER(pInitOnce);
    UNREFERENCED_PARAMETER(pParameter);
    if (ppContext != NULL)
    {
        *ppContext = NULL;
    }
    HMODULE hKernel32 = GetModuleHandleW(L"kernel32.dll");
    if (hKernel32 == NULL)
    {
        NK_TRACE_HR(NkHrLast(), L"GetModuleHandleW(kernel32.dll)");
    }
    else
    {
        g_pfnWerRegister = (PFN_WER_REGISTER_EXCLUDED)(void*)GetProcAddress(hKernel32, "WerRegisterExcludedMemoryBlock");
        g_pfnWerUnregister = (PFN_WER_UNREGISTER_EXCLUDED)(void*)GetProcAddress(hKernel32, "WerUnregisterExcludedMemoryBlock");
        if (g_pfnWerRegister == NULL || g_pfnWerUnregister == NULL)
        {
            NK_TRACE(NkTraceInfo, L"no WER memory exclusion on this Windows: secrets are locked and wiped, not excluded from dumps");
            g_pfnWerRegister = NULL;
            g_pfnWerUnregister = NULL;
        }
    }
    // the buffers work without the exclusion: the initialization never fails
    return TRUE;
}

static VOID LoadWerOnce(VOID)
{
    if (!InitOnceExecuteOnce(&g_werOnce, LoadWer, NULL, NULL))
    {
        NK_TRACE_HR(NkHrLast(), L"InitOnceExecuteOnce(LoadWer)");
    }
}

_Must_inspect_result_ _Ret_maybenull_ _Post_writable_byte_size_(cb)
PVOID NkSecureAlloc(_In_ SIZE_T cb)
{
    PVOID pv = VirtualAlloc(NULL, cb, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (pv == NULL)
    {
        NK_TRACE_HR(NkHrLast(), L"VirtualAlloc(%Iu bytes)", cb);
        return NULL;
    }
    // best effort: the working set may be too small to lock, the buffer is still wiped
    if (!VirtualLock(pv, cb))
    {
        NK_TRACE(NkTraceWarning, L"VirtualLock(%Iu bytes) failed: 0x%08X, the secret may be paged out", cb, (DWORD)NkHrLast());
    }
    LoadWerOnce();
    if (g_pfnWerRegister != NULL)
    {
        HRESULT hr = g_pfnWerRegister(pv, (DWORD)cb);
        if (FAILED(hr))
        {
            NK_TRACE(NkTraceWarning, L"WerRegisterExcludedMemoryBlock(%Iu bytes) failed: 0x%08X, the secret may be in a dump", cb,
                (DWORD)hr);
        }
    }
    return pv;
}

VOID NkSecureFree(_Frees_ptr_opt_ PVOID pv, _In_ SIZE_T cb)
{
    if (pv == NULL)
    {
        return;
    }
    SecureZeroMemory(pv, cb);
    LoadWerOnce();
    if (g_pfnWerUnregister != NULL)
    {
        HRESULT hr = g_pfnWerUnregister(pv);
        if (FAILED(hr))
        {
            NK_TRACE(NkTraceWarning, L"WerUnregisterExcludedMemoryBlock failed: 0x%08X", (DWORD)hr);
        }
    }
    // fails when the lock failed at allocation (traced then): nothing more to do
    (VOID)VirtualUnlock(pv, cb);
    if (!VirtualFree(pv, 0, MEM_RELEASE))
    {
        NK_TRACE_HR(NkHrLast(), L"VirtualFree(%Iu bytes)", cb);
    }
}
