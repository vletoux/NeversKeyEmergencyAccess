// Entry point of NeversKeyEmergencyAccess.exe and NeversKeyEmergencyAccessVault.exe: the window without
// arguments, the command line otherwise.

#include "nk.h"
#include <shellapi.h>

// the declaration of wWinMain in WinBase.h fixes its parameters and their annotations
int WINAPI wWinMain(_In_ HINSTANCE hInstance, _In_opt_ HINSTANCE hPrevInstance, _In_ PWSTR pCmdLine, _In_ int nCmdShow)
{
    PWSTR* argv = NULL;
    int argc = 0;
    int ret = 0;

    UNREFERENCED_PARAMETER(hPrevInstance);
    UNREFERENCED_PARAMETER(pCmdLine);
    UNREFERENCED_PARAMETER(nCmdShow);

    NkTraceInit();
    NkCardTraceStart();
    if (!HeapSetInformation(NULL, HeapEnableTerminationOnCorruption, NULL, 0))
    {
        NK_TRACE_HR(NkHrLast(), L"HeapSetInformation(HeapEnableTerminationOnCorruption)");
    }
    // DLLs are never searched in the current directory
    if (!SetDllDirectoryW(L""))
    {
        NK_TRACE_HR(NkHrLast(), L"SetDllDirectoryW(\"\")");
    }
    // the window still opens without its arguments
    argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    if (argv == NULL)
    {
        NK_TRACE_HR(NkHrLast(), L"CommandLineToArgvW");
    }
    if (argv != NULL && argc > 1)
    {
        ret = NkCliMain(argc, argv);
    }
    else
    {
        ret = NkGuiMain(hInstance);
    }
    if (argv != NULL)
    {
        (VOID)LocalFree(argv);
    }
    NK_TRACE(NkTraceInfo, L"exit %d", ret);
    NkCardTraceStop();
    NkTraceClose();
    return ret;
}
