# The unit tests (tests\unit) built with AddressSanitizer and run: a read or a
# write past a buffer in the common code, the parsers of what comes from outside
# above all (photos, shares, requests), stops the run with its stack.
#   .\tests\Test-Asan.ps1
# Built with cl directly into build\asan (the projects stay as they are), with
# the heap of Windows (HeapAlloc, used by NkAlloc) instrumented too.

$ErrorActionPreference = 'Stop'
$root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$out = Join-Path $root 'build\asan'
New-Item -ItemType Directory $out -Force | Out-Null

$vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
$vs = & $vswhere -latest -prerelease -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
$vcvars = Join-Path $vs 'VC\Auxiliary\Build\vcvars64.bat'

# the sources of NeversKeyEmergencyAccessCore, as its project lists them
$project = [xml](Get-Content (Join-Path $root 'src\NeversKeyEmergencyAccessCore.vcxproj'))
$sources = @($project.Project.ItemGroup.ClCompile.Include | Where-Object { $_ } | ForEach-Object { Join-Path (Join-Path $root 'src') $_ })
$sources += Join-Path $root 'tests\unit\NkUnitTests.c'
if (-not (Test-Path (Join-Path $root 'src\version.h'))) {
    & (Join-Path $root 'GenerateVersion.ps1') -outPath (Join-Path $root 'src\version.h')
}

$includes = 'src', 'third_party\qrcodegen', 'third_party\quirc', 'lib\eidvirtual' | ForEach-Object { '/I"' + (Join-Path $root $_) + '"' }
$libs = @("`"$(Join-Path $root 'lib\eidvirtual\x64\Release\EIDVirtualProvision.lib')`"") + ('winscard cabinet bcrypt ncrypt crypt32 comctl32 uxtheme dwmapi ' +
    'comdlg32 shell32 shlwapi ole32 uuid wer mfplat mf mfreadwrite mfuuid windowscodecs user32 gdi32 advapi32').Split(' ') |
    ForEach-Object { if ($_ -like '*.lib*') { $_ } else { "$_.lib" } }
$defines = 'WIN32_LEAN_AND_MEAN', '_WIN32_WINNT=0x0A00', 'NTDDI_VERSION=0x0A00000A', 'UNICODE', '_UNICODE', 'NDEBUG' | ForEach-Object { "/D$_" }
# /Gy and /OPT:REF: only what the tests call is linked (the windows need a manifest)
$cl = "cl /nologo /fsanitize=address /Zi /O1 /Gy /MT /TC /W3 $($defines -join ' ') $($includes -join ' ') " +
    (($sources | ForEach-Object { "`"$_`"" }) -join ' ') + " /Fe:NkUnitTestsAsan.exe /link /SUBSYSTEM:CONSOLE /OPT:REF /ignore:4099 /ignore:4255 " +
    ($libs -join ' ')
# vcvars64 may complain on stderr (vswhere not on the PATH) while it succeeds
Set-Content (Join-Path $out 'build.cmd') "@call `"$vcvars`" >nul 2>nul`r`n@cd /d `"$out`"`r`n@$cl 2>&1" -Encoding ASCII
cmd /c (Join-Path $out 'build.cmd') | Where-Object { $_ -match 'error|warning C' }
if ($LASTEXITCODE -ne 0) {
    Write-Host 'ASan build failed' -ForegroundColor Red
    exit 1
}

# the runtime of this compiler next to the executable
$runtime = Get-ChildItem (Join-Path $vs 'VC\Tools\MSVC') -Directory | Sort-Object { [version]$_.Name } -Descending | Select-Object -First 1
Copy-Item (Join-Path $runtime.FullName 'bin\Hostx64\x64\clang_rt.asan_dynamic-x86_64.dll') $out -Force

$env:ASAN_OPTIONS = 'windows_hook_rtl_allocators=true'
try {
    & (Join-Path $out 'NkUnitTestsAsan.exe')
    $code = $LASTEXITCODE
} finally {
    Remove-Item env:ASAN_OPTIONS
}
if ($code -ne 0) {
    Write-Host "unit tests under ASan failed ($code)" -ForegroundColor Red
    exit 1
}
Write-Host 'Unit tests passed under ASan' -ForegroundColor Green
