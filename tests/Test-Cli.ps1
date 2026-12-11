# End-to-end tests of the command lines of NeversKey Vault and NeversKey.
#   .\tests\Test-Cli.ps1 [-Exe .\x64\Release-TestHooks\NeversKeyEmergencyAccess.exe] [-VaultExe .\x64\Release-TestHooks\NeversKeyEmergencyAccessVault.exe]
# Creates roots in a temporary folder, reloads every backup, checks the failure
# cases and the content of the generated certificate and settings. The commands
# of the vault (init, verify-backup, split, check-share, issue) go to
# NeversKeyEmergencyAccessVault.exe, the others to NeversKeyEmergencyAccess.exe.
# Runs the test build (msbuild /p:NkTestHooks=true): only its executables read
# NEVERSKEY_TEST_CAMERA, NEVERSKEY_TEST_DEVICE and NEVERSKEY_TEST_PIV.
param([string]$Exe = (Join-Path $PSScriptRoot '..\x64\Release-TestHooks\NeversKeyEmergencyAccess.exe'), [string]$VaultExe = '')

$ErrorActionPreference = 'Stop'
$Exe = (Resolve-Path $Exe).Path
if (-not $VaultExe) { $VaultExe = Join-Path (Split-Path $Exe) 'NeversKeyEmergencyAccessVault.exe' }
$VaultExe = (Resolve-Path $VaultExe).Path
$vaultCommands = 'init', 'verify-backup', 'split', 'check-share', 'issue', 'vault-unknown'

# the unit tests of the common code first, when they were built next to the executables
$unit = Join-Path (Split-Path $Exe) 'NkUnitTests.exe'
$unitFailed = $false
if (Test-Path $unit) {
    & $unit
    $unitFailed = $LASTEXITCODE -ne 0
} else {
    Write-Host "     $unit not built: unit tests skipped"
}

$work = Join-Path ([IO.Path]::GetTempPath()) ("nk-test-" + [guid]::NewGuid().ToString('N').Substring(0, 8))
New-Item -ItemType Directory $work | Out-Null
$script:failures = 0

# Runs NeversKey with the given arguments and standard input; the program is a GUI
# subsystem executable, so a Process object is used to wait for it.
function Invoke-Nk([string[]]$Arguments, [string]$Stdin = '') {
    $psi = New-Object System.Diagnostics.ProcessStartInfo $(if ($Arguments[0] -in $vaultCommands) { $VaultExe } else { $Exe })
    $psi.Arguments = ($Arguments | ForEach-Object { if ($_ -match '\s') { '"' + $_ + '"' } else { $_ } }) -join ' '
    $psi.UseShellExecute = $false
    $psi.RedirectStandardInput = $true
    $psi.RedirectStandardOutput = $true
    $psi.StandardOutputEncoding = [Text.Encoding]::UTF8
    $p = [System.Diagnostics.Process]::Start($psi)
    $p.StandardInput.Write($Stdin)
    $p.StandardInput.Close()
    # a camera that never reads its code would wait forever: stopped after 2 minutes
    $read = $p.StandardOutput.ReadToEndAsync()
    if (-not $p.WaitForExit(120000)) {
        $p.Kill()
        $p.WaitForExit()
        return [pscustomobject]@{ Code = -1; Out = $read.Result + ' (timed out)' }
    }
    [pscustomobject]@{ Code = $p.ExitCode; Out = $read.Result }
}

function Check([string]$Name, [bool]$Condition, [string]$Detail = '') {
    if ($Condition) {
        Write-Host "PASS $Name"
    } else {
        Write-Host "FAIL $Name $Detail" -ForegroundColor Red
        $script:failures++
    }
}

$pass = 'correct horse battery staple'
$sw = [Diagnostics.Stopwatch]::StartNew()
$r = Invoke-Nk @('init', '--name', 'Contoso Rescue Root', '--out', $work, '--backup-files') "$pass`n$pass`n"
Check 'init succeeds' ($r.Code -eq 0) $r.Out
Write-Host "     init took $([int]$sw.Elapsed.TotalMilliseconds) ms"
$base = Join-Path $work 'Contoso-Rescue-Root'
foreach ($suffix in '.nkroot', '.cer', '-qr.txt', '-qr.svg') {
    Check "init writes $suffix" (Test-Path "$base$suffix")
}
Check 'init writes no deployment settings: NeversKey does' (-not (Test-Path "$base-deploy.reg"))
Check 'init writes the issuance log' ((Get-Content (Join-Path $work 'NeversKey-log.txt') -Raw) -match 'init root="Contoso Rescue Root"')

$r = Invoke-Nk @('verify-backup', '--cert', "$base.cer", '--key-file', "$base.nkroot") "$pass`n"
Check 'key file reloads' ($r.Code -eq 0 -and $r.Out -match '^OK') $r.Out
Check 'a backup test is written to the issuance log' ((Get-Content (Join-Path $work 'NeversKey-log.txt') -Raw) -match 'verify root="Contoso Rescue Root" sha256=[0-9A-F]{64} backup=file')
$r = Invoke-Nk @('verify-backup', '--cert', "$base.cer", '--qr-text', "$base-qr.txt") "$pass`n"
Check 'QR text reloads' ($r.Code -eq 0 -and $r.Out -match '^OK') $r.Out
# the printed code is the whole backup: no certificate needed, and it rebuilds the same one
$r = Invoke-Nk @('verify-backup', '--qr-text', "$base-qr.txt", '--out', "$work\rebuilt.cer") "$pass`n"
Check 'QR text reloads without the certificate' ($r.Code -eq 0 -and $r.Out -match 'thumbprint [0-9A-F]{40}\.') $r.Out
Check 'the certificate rebuilt from the QR code is the root certificate' ((Get-FileHash "$work\rebuilt.cer").Hash -eq (Get-FileHash "$base.cer").Hash)
$r = Invoke-Nk @('verify-backup', '--qr-text', "$base-qr.txt", '--out', "$work\rebuilt.cer") "$pass`n"
Check 'verify-backup --out never overwrites' ($r.Code -ne 0 -and $r.Out -match '0x80070050') $r.Out
$r = Invoke-Nk @('init', '--name', 'Paper Root', '--out', $work) "$pass`n$pass`n"
Check 'init without --backup-files writes no key file and no QR text' ($r.Code -eq 0 -and (Test-Path "$work\Paper-Root-qr.svg") -and
    -not (Test-Path "$work\Paper-Root.nkroot") -and -not (Test-Path "$work\Paper-Root-qr.txt")) $r.Out

$r = Invoke-Nk @('verify-backup', '--cert', "$base.cer", '--key-file', "$base.nkroot") "wrong passphrase!!`n"
Check 'wrong passphrase refused (file)' ($r.Code -ne 0 -and $r.Out -match 'Wrong passphrase') $r.Out
$r = Invoke-Nk @('verify-backup', '--cert', "$base.cer", '--qr-text', "$base-qr.txt") "wrong passphrase!!`n"
Check 'wrong passphrase refused (QR)' ($r.Code -ne 0 -and $r.Out -match 'Wrong passphrase') $r.Out

# tampering with one ciphertext byte must fail authentication
$bytes = [IO.File]::ReadAllBytes("$base.nkroot")
$bytes[$bytes.Length - 20] = $bytes[$bytes.Length - 20] -bxor 1
[IO.File]::WriteAllBytes("$work\tampered.nkroot", $bytes)
$r = Invoke-Nk @('verify-backup', '--cert', "$base.cer", '--key-file', "$work\tampered.nkroot") "$pass`n"
Check 'tampered key file refused' ($r.Code -ne 0) $r.Out

# a second root: its certificate must not accept the first root's backups
$r = Invoke-Nk @('init', '--name', 'Other Root', '--out', $work, '--bits', '4096', '--years', '5', '--backup-files') "$pass`n$pass`n"
Check 'init RSA 4096 succeeds' ($r.Code -eq 0) $r.Out
$r = Invoke-Nk @('verify-backup', '--cert', "$work\Other-Root.cer", '--qr-text', "$base-qr.txt") "$pass`n"
Check 'QR of another root refused' ($r.Code -ne 0 -and $r.Out -match 'another root') $r.Out
$r = Invoke-Nk @('verify-backup', '--cert', "$work\Other-Root.cer", '--key-file', "$base.nkroot") "$pass`n"
Check 'key file of another root refused' ($r.Code -ne 0 -and $r.Out -match 'another root') $r.Out
$r = Invoke-Nk @('verify-backup', '--cert', "$work\Other-Root.cer", '--key-file', "$work\Other-Root.nkroot") "$pass`n"
Check 'RSA 4096 key file reloads' ($r.Code -eq 0) $r.Out

# a name with accents: UTF-8 in the printed code, the certificate rebuilt from it byte for byte
# (built from its code points: the script stays ASCII, PowerShell 5.1 reads it as ANSI)
$accents = 'Racine de secours Contoso ' + (-join ([char[]](0xC9, 0xC8, 0xE7, 0xE0, 0xF9)))
$r = Invoke-Nk @('init', '--name', $accents, '--out', $work, '--backup-files') "$pass`n$pass`n"
$accentBase = Get-ChildItem $work -Filter 'Racine-de-secours-Contoso*.cer' | Select-Object -First 1
Check 'init with accents in the name' ($r.Code -eq 0 -and $accentBase) $r.Out
if ($accentBase) {
    $accentCert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 $accentBase.FullName
    Check 'the subject keeps the accents' ($accentCert.Subject -eq "CN=$accents") $accentCert.Subject
    $qrText = $accentBase.FullName -replace '\.cer$', '-qr.txt'
    $r = Invoke-Nk @('verify-backup', '--qr-text', $qrText, '--out', "$work\accents-rebuilt.cer") "$pass`n"
    Check 'a name with accents rebuilds the same certificate from the printed code' ($r.Code -eq 0 -and
        (Get-FileHash "$work\accents-rebuilt.cer").Hash -eq (Get-FileHash $accentBase.FullName).Hash) $r.Out
}
$r = Invoke-Nk @('init', '--name', ('N' * 64), '--out', $work, '--no-passphrase')
Check 'a name of 64 characters accepted' ($r.Code -eq 0) $r.Out
$r = Invoke-Nk @('init', '--name', ('M' * 65), '--out', $work, '--no-passphrase')
Check 'a name of 65 characters refused' ($r.Code -ne 0 -and -not (Test-Path "$work\$('M' * 65).cer")) $r.Out

$r = Invoke-Nk @('init', '--name', 'Contoso Rescue Root', '--out', $work) "$pass`n$pass`n"
Check 'init never overwrites' ($r.Code -ne 0 -and $r.Out -match '0x80070050') $r.Out
$r = Invoke-Nk @('init', '--name', 'Short', '--out', $work) "short`nshort`n"
Check 'short passphrase refused' ($r.Code -ne 0 -and $r.Out -match '12 characters') $r.Out
$r = Invoke-Nk @('init', '--name', 'Mismatch', '--out', $work) "$pass`n$pass-other`n"
Check 'different confirmation refused' ($r.Code -ne 0 -and $r.Out -match 'differ') $r.Out
# no passphrase: only when asked for, and the page then says it is the key itself
$r = Invoke-Nk @('init', '--name', 'Empty', '--out', $work) "`n`n"
Check 'empty passphrase refused without --no-passphrase' ($r.Code -ne 0 -and $r.Out -match '--no-passphrase') $r.Out
$r = Invoke-Nk @('init', '--name', 'Safe Root', '--out', $work, '--no-passphrase', '--backup-files')
Check 'init --no-passphrase succeeds' ($r.Code -eq 0) $r.Out
Check 'the page of a root without passphrase says so' ((Get-Content "$work\Safe-Root-qr.svg" -Raw) -match 'No passphrase: this page alone is the root key')
$r = Invoke-Nk @('verify-backup', '--qr-text', "$work\Safe-Root-qr.txt") "`n"
Check 'root without passphrase reloads with an empty one' ($r.Code -eq 0 -and $r.Out -match 'OK: the backup holds') $r.Out
$r = Invoke-Nk @('verify-backup', '--qr-text', "$work\Safe-Root-qr.txt") "$pass`n"
Check 'root without passphrase refuses a passphrase' ($r.Code -ne 0 -and $r.Out -match 'Wrong passphrase') $r.Out

# Shamir shares: 3 of 5 without passphrase, 2 of 3 with custodian passphrases
$shares = Join-Path $work 'shares'
New-Item -ItemType Directory $shares | Out-Null
$r = Invoke-Nk @('split', '--cert', "$base.cer", '--key-file', "$base.nkroot", '--threshold', '3', '--count', '5', '--out', $shares) "$pass`n"
Check 'split 3 of 5 succeeds' ($r.Code -eq 0 -and $r.Out -match '5 shares written, any 3') $r.Out
Check 'split writes 5 texts and 5 pages' (@(Get-ChildItem $shares -Filter 'Contoso-Rescue-Root-share-*-of-5.*').Count -eq 10)
Check 'split writes the issuance log' ((Get-Content (Join-Path $shares 'NeversKey-log.txt') -Raw) -match 'split root="Contoso Rescue Root" .* threshold=3 count=5')
$share1 = (Get-Content "$shares\Contoso-Rescue-Root-share-1-of-5.txt" -Raw)
Check 'share is Base45 with the NK: prefix' ($share1 -cmatch '^NK:[0-9A-Z $%*+\-./:]+$')
Write-Host "     share payload: $($share1.Length) characters"
$r = Invoke-Nk @('verify-backup', '--shares', $shares)
Check 'shares rebuild the key' ($r.Code -eq 0 -and $r.Out -match '3 of the 3 needed' -and $r.Out -match 'OK: the backup holds') $r.Out
$two = Join-Path $work 'two'
New-Item -ItemType Directory $two | Out-Null
Copy-Item "$shares\Contoso-Rescue-Root-share-2-of-5.txt", "$shares\Contoso-Rescue-Root-share-5-of-5.txt" $two
$r = Invoke-Nk @('verify-backup', '--cert', "$base.cer", '--shares', $two)
Check 'two shares are not enough' ($r.Code -ne 0 -and $r.Out -match 'Not enough shares') $r.Out
$r = Invoke-Nk @('split', '--cert', "$base.cer", '--qr-text', "$base-qr.txt", '--threshold', '3', '--count', '5', '--out', $shares) "$pass`n"
Check 'split never overwrites' ($r.Code -ne 0 -and $r.Out -match '0x80070050') $r.Out
$other = Join-Path $work 'other-split'
New-Item -ItemType Directory $other | Out-Null
Invoke-Nk @('split', '--cert', "$base.cer", '--key-file', "$base.nkroot", '--threshold', '3', '--count', '5', '--out', $other) "$pass`n" | Out-Null
Copy-Item "$other\Contoso-Rescue-Root-share-3-of-5.txt" "$two\z-other.txt"
$r = Invoke-Nk @('verify-backup', '--cert', "$base.cer", '--shares', $two)
Check 'a share of another split is refused' ($r.Code -ne 0 -and $r.Out -match 'another split') $r.Out
$damaged = $share1.Substring(0, 60) + $(if ($share1[60] -eq 'A') { 'B' } else { 'A' }) + $share1.Substring(61)
Set-Content "$two\a-damaged.txt" $damaged -NoNewline -Encoding ASCII
Remove-Item "$two\z-other.txt"
$r = Invoke-Nk @('verify-backup', '--cert', "$base.cer", '--shares', $two)
Check 'a damaged share is refused' ($r.Code -ne 0 -and $r.Out -match 'Share 1 of 5 refused') $r.Out
$r = Invoke-Nk @('verify-backup', '--cert', "$work\Other-Root.cer", '--shares', $shares)
Check 'shares of another root are refused' ($r.Code -ne 0 -and $r.Out -match 'another root') $r.Out
$custodians = Join-Path $work 'custodians'
New-Item -ItemType Directory $custodians | Out-Null
$p1 = 'first custodian passphrase'; $p2 = 'second custodian passphrase'; $p3 = 'third custodian passphrase'
$r = Invoke-Nk @('split', '--cert', "$base.cer", '--key-file', "$base.nkroot", '--threshold', '2', '--count', '3', '--out', $custodians,
    '--passphrases') "$pass`n$p1`n$p1`n$p2`n$p2`n$p3`n$p3`n"
Check 'split with custodian passphrases' ($r.Code -eq 0) $r.Out
Remove-Item "$custodians\Contoso-Rescue-Root-share-2-of-3.txt"
$r = Invoke-Nk @('verify-backup', '--cert', "$base.cer", '--shares', $custodians) "$p1`n$p3`n"
Check 'custodian shares rebuild the key' ($r.Code -eq 0 -and $r.Out -match 'OK: the backup holds') $r.Out
$r = Invoke-Nk @('verify-backup', '--cert', "$base.cer", '--shares', $custodians) "$p1`n$p2`n"
Check 'wrong custodian passphrase refused' ($r.Code -ne 0 -and $r.Out -match 'Share 3 of 3 refused: Wrong passphrase') $r.Out
# a custodian alone checks their share: it opens, the key is not rebuilt
$mine = "$custodians\Contoso-Rescue-Root-share-1-of-3.txt"
$r = Invoke-Nk @('check-share', '--cert', "$base.cer", '--shares', $mine) "$p1`n"
Check 'check-share opens one share alone' ($r.Code -eq 0 -and $r.Out -match 'OK: 1 share\(s\) open' -and $r.Out -notmatch 'the backup holds') $r.Out
$r = Invoke-Nk @('check-share', '--cert', "$base.cer", '--shares', $mine) "$p2`n"
Check 'check-share refuses a wrong passphrase' ($r.Code -eq 1 -and $r.Out -match 'Wrong passphrase') $r.Out
$r = Invoke-Nk @('check-share', '--cert', "$work\Other-Root.cer", '--shares', $mine) "$p1`n"
Check 'check-share refuses a share of another root' ($r.Code -eq 1 -and $r.Out -match 'another root') $r.Out
$r = Invoke-Nk @('check-share', '--cert', "$base.cer")
Check 'check-share without --shares gives usage' ($r.Code -eq 2) $r.Out
foreach ($bad in @('1', '3'), @('4', '3'), @('2', '17'), @('0', '0'), @('x', '5')) {
    $r = Invoke-Nk @('split', '--cert', "$base.cer", '--key-file', "$base.nkroot", '--threshold', $bad[0], '--count', $bad[1], '--out', $work) "$pass`n"
    Check "split $($bad[0]) of $($bad[1]) refused before anything is read" ($r.Code -eq 2 -and $r.Out -match '2 <= threshold <= count <= 16') $r.Out
}
$r = Invoke-Nk @('split', '--cert', "$base.cer", '--key-file', "$base.nkroot", '--threshold', '2', '--count', '2', '--out', $work,
    '--passphrases') "$pass`nshort`nshort`n"
Check 'short custodian passphrase refused' ($r.Code -ne 0 -and $r.Out -match '12 characters') $r.Out

# QR codes read from images: the printable pages drawn as a scan would be
Add-Type -AssemblyName System.Drawing
function Draw-QrPage([string]$Svg, [System.Drawing.Graphics]$G, [int]$X, [int]$Y, [int]$Module) {
    [xml]$doc = Get-Content $Svg -Raw
    $inner = $doc.svg.svg
    foreach ($m in [regex]::Matches($inner.path.d, 'M(\d+) (\d+)')) {
        $G.FillRectangle([System.Drawing.Brushes]::Black, $X + [int]$m.Groups[1].Value * $Module, $Y + [int]$m.Groups[2].Value * $Module, $Module, $Module)
    }
    [int]($inner.viewBox.Split(' ')[2]) * $Module
}
# The codes are drawn straight, then the whole image is turned with bicubic
# interpolation, as a photo would be (grey edges, no seam between modules),
# around the centre of the first code and with room for it at any angle.
function New-QrImage([string]$Path, [string[]]$Svgs, [float]$Angle = 0, [int]$Module = 6) {
    $flat = New-Object System.Drawing.Bitmap (1300 * $Svgs.Count), 1300
    $g = [System.Drawing.Graphics]::FromImage($flat)
    $g.Clear([System.Drawing.Color]::White)
    $centre = 0
    for ($i = 0; $i -lt $Svgs.Count; $i++) {
        $size = Draw-QrPage $Svgs[$i] $g (300 + 1300 * $i) 300 $Module
        if ($i -eq 0) { $centre = 300 + $size / 2 }
    }
    $g.Dispose()
    $bmp = New-Object System.Drawing.Bitmap $flat.Width, $flat.Height
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $g.Clear([System.Drawing.Color]::White)
    $g.InterpolationMode = [System.Drawing.Drawing2D.InterpolationMode]::HighQualityBicubic
    $g.TranslateTransform($centre, $centre); $g.RotateTransform($Angle); $g.TranslateTransform(-$centre, -$centre)
    $g.DrawImage($flat, 0, 0, $flat.Width, $flat.Height)
    $bmp.Save($Path, [System.Drawing.Imaging.ImageFormat]::Png)
    $g.Dispose(); $bmp.Dispose(); $flat.Dispose()
}
New-QrImage "$work\root-qr.png" @("$base-qr.svg") 7
$r = Invoke-Nk @('verify-backup', '--cert', "$base.cer", '--qr-image', "$work\root-qr.png") "$pass`n"
Check 'root QR code read from an image' ($r.Code -eq 0 -and $r.Out -match 'Root QR code read' -and $r.Out -match 'OK: the backup holds') $r.Out
# a page photographed a few degrees off: the reader once lost the large root
# code at 6 or 8 degrees (finder patterns not grouped) and at small modules
$angles = @()
foreach ($case in @(6, 6), @(8, 6), @(45, 6), @(-15, 6), @(10, 3), @(25, 3), @(10, 4)) {
    New-QrImage "$work\root-angle.png" @("$base-qr.svg") $case[0] $case[1]
    $r = Invoke-Nk @('verify-backup', '--cert', "$base.cer", '--qr-image', "$work\root-angle.png") "$pass`n"
    if ($r.Code -ne 0) { $angles += "$($case[0]) deg at $($case[1]) px" }
}
Check 'root QR code read turned 6 to 45 degrees, modules of 3 to 6 pixels' ($angles.Count -eq 0) ($angles -join ', ')
$photos = Join-Path $work 'photos'
New-Item -ItemType Directory $photos | Out-Null
foreach ($n in 1, 3, 4) {
    New-QrImage "$photos\share-$n.png" @("$shares\Contoso-Rescue-Root-share-$n-of-5.svg") ($n - 2)
}
$r = Invoke-Nk @('verify-backup', '--cert', "$base.cer", '--shares', $photos)
Check 'shares read from a folder of photos' ($r.Code -eq 0 -and $r.Out -match 'OK: the backup holds') $r.Out
$r = Invoke-Nk @('verify-backup', '--cert', "$base.cer", '--qr-image', "$base-qr.svg")
Check 'a file that is no image is refused' ($r.Code -ne 0 -and $r.Out -match 'No NeversKey backup found') $r.Out
# camera: NEVERSKEY_TEST_CAMERA shows the images in turn
New-QrImage "$work\cam-2.png" @("$shares\Contoso-Rescue-Root-share-2-of-5.svg") -4
New-QrImage "$work\cam-5.png" @("$shares\Contoso-Rescue-Root-share-5-of-5.svg") 2
$env:NEVERSKEY_TEST_CAMERA = "$work\cam-2.png;$work\cam-5.png;$photos\share-1.png"
$r = Invoke-Nk @('verify-backup', '--cert', "$base.cer", '--qr')
Check 'camera: shares shown one after the other' ($r.Code -eq 0 -and $r.Out -match 'Share 5 of 5 read: 2 of the 3' -and $r.Out -match 'OK: the backup holds') $r.Out
$env:NEVERSKEY_TEST_CAMERA = "$work\root-qr.png"
$r = Invoke-Nk @('verify-backup', '--cert', "$base.cer", '--qr') "$pass`n"
Check 'camera: root QR code' ($r.Code -eq 0 -and $r.Out -match 'Root QR code read' -and $r.Out -match 'OK: the backup holds') $r.Out
Remove-Item env:NEVERSKEY_TEST_CAMERA
# a webcam is in the Camera class, or in the Image class with the USB video
# driver (a scanner is in Image too)
$webcam = Get-PnpDevice -Class Camera, Image -PresentOnly -ErrorAction SilentlyContinue |
    Where-Object { $_.Class -eq 'Camera' -or $_.Service -eq 'usbvideo' }
if (-not $webcam) {
    $r = Invoke-Nk @('verify-backup', '--cert', "$base.cer", '--qr')
    Check 'no camera reported' ($r.Code -ne 0 -and $r.Out -match 'No camera') $r.Out
}

# certificate content
$cert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 "$base.cer"
$bc = $cert.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.19' }
Check 'root is a CA with path length 0' ($bc -and $bc.Critical -and $bc.CertificateAuthority -and $bc.HasPathLengthConstraint -and $bc.PathLengthConstraint -eq 0)
Check 'no CDP / AIA' (-not ($cert.Extensions | Where-Object { $_.Oid.Value -in '2.5.29.31', '1.3.6.1.5.5.7.1.1' }))
$serial = $cert.GetSerialNumber()     # little-endian
Check 'serial is positive' (($serial[$serial.Length - 1] -band 0x80) -eq 0)
Check 'RSA 3072, SHA-256' ($cert.PublicKey.Key.KeySize -eq 3072 -and $cert.SignatureAlgorithm.FriendlyName -match 'sha256')
Check 'subject' ($cert.Subject -eq 'CN=Contoso Rescue Root')
# NeversKey marking: certificate template (OID, version of the exe) and certificate
# policies with the CPS URL. Format() is localised: only the OID and URL are matched,
# the version is read from the DER tail (INTEGER major, INTEGER minor)
$nkArc = '1.3.6.1.4.1.311.21.8.3840272.4802507.1638820.5585073.1528787.6340709'
$exeVersion = (Get-Item $Exe).VersionInfo
function Test-Marking($Certificate, [string]$TemplateOid) {
    $template = $Certificate.Extensions | Where-Object { $_.Oid.Value -eq '1.3.6.1.4.1.311.21.7' }
    $policies = $Certificate.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.32' }
    if (-not $template -or -not $policies -or $template.Critical -or $policies.Critical) { return $false }
    $raw = $template.RawData
    $tail = $raw[($raw.Length - 6)..($raw.Length - 1)] -join ','
    $template.Format($false) -match [regex]::Escape($TemplateOid) -and
        $tail -eq "2,1,$($exeVersion.FileMajorPart),2,1,$($exeVersion.FileMinorPart)" -and
        $policies.Format($false) -match [regex]::Escape("$nkArc.267.80804580") -and
        $policies.Format($false) -match 'https://www\.mysmartlogon\.com'
}
Check 'root marked: NeversKey template, version of the exe, CPS URL' (Test-Marking $cert "$nkArc.844.30505871")
$years = ($cert.NotAfter - $cert.NotBefore).TotalDays / 365.25
Check 'validity 20 years, starts in the past' ($years -gt 19.9 -and $years -lt 20.1 -and $cert.NotBefore -lt (Get-Date))
# the root is not trusted on this machine: the only accepted chain error is UntrustedRoot
$chain = New-Object System.Security.Cryptography.X509Certificates.X509Chain
$chain.ChainPolicy.RevocationMode = 'NoCheck'
$chain.ChainPolicy.VerificationFlags = 'AllowUnknownCertificateAuthority'
$built = $chain.Build($cert)
$errors = @($chain.ChainStatus | Where-Object { $_.Status -ne 'UntrustedRoot' })
Check 'self-signature verifies' ($built -and $errors.Count -eq 0) ($errors | ForEach-Object Status)

# deployment settings: the Blob holds the certificate, under its SHA-1 key
$r = Invoke-Nk @('export-deploy', '--cert', "$base.cer", '--out', "$base-deploy.reg")
Check 'export-deploy succeeds' ($r.Code -eq 0) $r.Out
$reg = Get-Content "$base-deploy.reg" -Raw -Encoding Unicode
Check '.reg names the SHA-1 key' ($reg -match [regex]::Escape("Local Cert Issuer\Certificates\$($cert.Thumbprint)]"))
$hex = ([regex]::Match($reg, '"Blob"=hex:([0-9a-f,\\\s]+)').Groups[1].Value) -replace '[,\\\s]', ''
$blob = [byte[]]::new($hex.Length / 2)
for ($i = 0; $i -lt $blob.Length; $i++) { $blob[$i] = [Convert]::ToByte($hex.Substring(2 * $i, 2), 16) }
$der = $cert.RawData
$tail = $blob[($blob.Length - $der.Length)..($blob.Length - 1)]
Check '.reg Blob ends with the certificate DER' ([Convert]::ToBase64String($tail) -eq [Convert]::ToBase64String($der))
Check '.reg enables the local IdP' ($reg -match '\{6D0F37E4-4FAC-4E44-9C07-6B8343FE4953\}\]\s+"Enabled"=dword:00000001')
Check '.reg sets AllowOnlineID and Restricted Admin' ($reg -match '"AllowOnlineID"=dword:00000001' -and $reg -match '"DisableRestrictedAdmin"=dword:00000000')

$r = Invoke-Nk @('export-deploy', '--cert', "$base.cer", '--out', "$work\again.reg")
Check 'export-deploy gives the same settings again' ($r.Code -eq 0 -and (Get-Content "$work\again.reg" -Raw -Encoding Unicode) -eq $reg) $r.Out
$r = Invoke-Nk @('export-deploy', '--cert', "$base.cer", '--out', "$work\again.reg")
Check 'export-deploy never overwrites' ($r.Code -ne 0) $r.Out

$qr = (Get-Content "$base-qr.txt" -Raw)
Check 'QR payload is Base45 with the NK: prefix' ($qr -cmatch '^NK:[0-9A-Z $%*+\-./:]+$')
Write-Host "     QR payload: $($qr.Length) characters"
[xml]$svg = Get-Content "$base-qr.svg" -Raw
Check 'QR page is valid SVG' ($svg.svg.width -eq '210mm')

# Crisis cards. No USB key is needed: NEVERSKEY_TEST_DEVICE stands for one
# (vendor|product|revision|serial, SCSI padding kept) and --drive is a folder.
$env:NEVERSKEY_TEST_DEVICE = 'Kingston|DataTraveler 3.0 |PMAP|60A44C3FAE22EEA0797900F7'
$pendingFolder = Join-Path $env:LOCALAPPDATA 'NeversKey'
$testStart = Get-Date
$usb = Join-Path $work 'usb'
New-Item -ItemType Directory $usb | Out-Null
$issue = @('issue', '--cert', "$base.cer", '--key-file', "$base.nkroot", '--drive', $usb)
$sw.Restart()
$r = Invoke-Nk ($issue + @('--hours', '4', '--account', 'nkrescue')) "$pass`n"
Check 'issue succeeds' ($r.Code -eq 0 -and $r.Out -match 'Crisis card for the account "nkrescue"') $r.Out
Write-Host "     issue took $([int]$sw.Elapsed.TotalMilliseconds) ms"
Check 'issue writes the card file' ((Get-Item "$usb\EIDVirtual2.bin" -ErrorAction SilentlyContinue).Length -gt 1000)
$issued = Get-ChildItem $work -Filter 'NeversKey-issued-*.cer' | Select-Object -First 1
Check 'issue keeps a copy of the certificate' ($null -ne $issued)
Check 'issue writes the issuance log' ((Get-Content (Join-Path $work 'NeversKey-log.txt') -Raw) -match 'issue account="nkrescue" hours=4 .* card=usb')
if ($issued) {
    $user = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 $issued.FullName
    Check 'crisis certificate subject and issuer' ($user.Subject -eq 'CN=nkrescue' -and $user.Issuer -eq 'CN=Contoso Rescue Root')
    $hours = ($user.NotAfter - (Get-Date)).TotalHours
    Check 'crisis certificate valid 4 hours' ($hours -gt 3.9 -and $hours -lt 4.01 -and $user.NotBefore -lt (Get-Date))
    $eku = ($user.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.37' }).EnhancedKeyUsages | ForEach-Object Value
    Check 'crisis certificate EKU smart card logon + client auth' ('1.3.6.1.4.1.311.20.2.2' -in $eku -and '1.3.6.1.5.5.7.3.2' -in $eku)
    $ubc = $user.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.19' }
    Check 'crisis certificate is an end entity, RSA 2048' ($ubc -and -not $ubc.CertificateAuthority -and $user.PublicKey.Key.KeySize -eq 2048)
    Check 'crisis certificate has no CDP / AIA' (-not ($user.Extensions | Where-Object { $_.Oid.Value -in '2.5.29.31', '1.3.6.1.5.5.7.1.1' }))
    Check 'crisis certificate marked: NeversKey user template, CPS URL' (Test-Marking $user "$nkArc.979.54528241")
    $chain = New-Object System.Security.Cryptography.X509Certificates.X509Chain
    $chain.ChainPolicy.RevocationMode = 'NoCheck'
    $chain.ChainPolicy.VerificationFlags = 'AllowUnknownCertificateAuthority'
    $chain.ChainPolicy.ExtraStore.Add($cert) | Out-Null
    $built = $chain.Build($user)
    $errors = @($chain.ChainStatus | Where-Object { $_.Status -ne 'UntrustedRoot' })
    Check 'crisis certificate chains to the root' ($built -and $errors.Count -eq 0 -and $chain.ChainElements.Count -eq 2) ($errors | ForEach-Object Status)
}

$r = Invoke-Nk $issue "$pass`n"
Check 'issue never replaces a card silently' ($r.Code -ne 0 -and $r.Out -match '0x80070050') $r.Out
$before = [IO.File]::ReadAllBytes("$usb\EIDVirtual2.bin")
$r = Invoke-Nk @('issue', '--cert', "$base.cer", '--qr-text', "$base-qr.txt", '--drive', $usb, '--overwrite') "$pass`n"
Check 'issue --overwrite from the QR backup' ($r.Code -eq 0) $r.Out
$after = [IO.File]::ReadAllBytes("$usb\EIDVirtual2.bin")
Check 'the card was replaced' ([Convert]::ToBase64String($before) -ne [Convert]::ToBase64String($after))
$r = Invoke-Nk @('issue', '--shares', $shares, '--drive', $usb, '--overwrite', '--hours', '2')
Check 'issue --overwrite from Shamir shares' ($r.Code -eq 0 -and $r.Out -match '3 of the 3 needed') $r.Out
Check 'issue without certificate logs next to the shares' ((Get-Content "$shares\NeversKey-log.txt" -Raw) -match 'issue account="Administrator" hours=2')
$after = [IO.File]::ReadAllBytes("$usb\EIDVirtual2.bin")
$r = Invoke-Nk ($issue + @('--overwrite')) "wrong passphrase!!`n"
Check 'issue: wrong passphrase refused' ($r.Code -ne 0 -and $r.Out -match 'Wrong passphrase') $r.Out
$r = Invoke-Nk ($issue + @('--overwrite', '--account', 'bad/name')) "$pass`n"
Check 'issue: invalid account refused' ($r.Code -ne 0 -and $r.Out -match 'account name') $r.Out
$r = Invoke-Nk ($issue + @('--overwrite', '--hours', '73')) "$pass`n"
Check 'issue: more than 72 hours refused' ($r.Code -eq 2) $r.Out
$r = Invoke-Nk @('issue', '--cert', "$work\Other-Root.cer", '--key-file', "$base.nkroot", '--drive', $usb, '--overwrite') "$pass`n"
Check 'issue: backup of another root refused' ($r.Code -ne 0 -and $r.Out -match 'another root') $r.Out
Check 'failed issuances left the card in place' ([Convert]::ToBase64String([IO.File]::ReadAllBytes("$usb\EIDVirtual2.bin")) -eq [Convert]::ToBase64String($after))

# remote workstation: request, sealed response, install
$req = Join-Path $work 'remote.nkreq'
$r = Invoke-Nk @('request', '--out', $req)
$code = [regex]::Match($r.Out, 'request code\s+([0-9A-F]{4}(-[0-9A-F]{4}){3})').Groups[1].Value
Check 'request succeeds and gives a code' ($r.Code -eq 0 -and $code) $r.Out
$reqText = (Get-Content $req -Raw).Trim()
Check 'request holds only an identifier and a public key' ($reqText -cmatch '^NKREQ:[0-9A-Z $%*+\-./:]+$' -and $reqText.Length -eq 6 + 125)
Check 'request names nothing of the USB key' ($reqText -notmatch 'Kingston|60A44C3F')
$response = Join-Path $work 'remote.nkcard'
$remoteIssue = @('issue', '--cert', "$base.cer", '--key-file', "$base.nkroot", '--request', $req, '--out', $response, '--account', 'nkrescue')
$r = Invoke-Nk ($remoteIssue + @('--code', '0000-0000-0000-0000')) "$pass`n"
Check 'issue: wrong request code refused' ($r.Code -ne 0 -and $r.Out -match 'request code differs' -and -not (Test-Path $response)) $r.Out
$r = Invoke-Nk ($remoteIssue + @('--code', "$code-7")) "$pass`n"
Check 'issue: a digit typed beyond the code refused' ($r.Code -ne 0 -and $r.Out -match 'request code differs' -and -not (Test-Path $response)) $r.Out
# as typed by phone: lower case, spaces for dashes, O for 0
$r = Invoke-Nk ($remoteIssue + @('--code', (($code.ToLower() -replace '-', ' ') -replace '0', 'o'))) "$pass`n"
Check 'issue for a request succeeds, code typed loosely' ($r.Code -eq 0 -and (Test-Path $response)) $r.Out
Check 'the issuance log names the request' ((Get-Content (Join-Path $work 'NeversKey-log.txt') -Raw) -match "card=request=$code")
$remote = Join-Path $work 'remote-usb'
New-Item -ItemType Directory $remote | Out-Null
$bytes = [IO.File]::ReadAllBytes($response)
$bytes[$bytes.Length - 40] = $bytes[$bytes.Length - 40] -bxor 1
[IO.File]::WriteAllBytes("$work\tampered.nkcard", $bytes)
$r = Invoke-Nk @('install', '--response', "$work\tampered.nkcard", '--cert', "$base.cer", '--drive', $remote)
Check 'install: altered response refused' ($r.Code -ne 0 -and $r.Out -match 'altered' -and -not (Test-Path "$remote\EIDVirtual2.bin")) $r.Out
$r = Invoke-Nk @('install', '--response', $response, '--cert', "$work\Other-Root.cer", '--drive', $remote)
Check 'install: card of another root refused' ($r.Code -ne 0 -and $r.Out -match 'not issued by this root' -and -not (Test-Path "$remote\EIDVirtual2.bin")) $r.Out
$r = Invoke-Nk @('install', '--response', $response, '--cert', "$base.cer", '--drive', $remote)
Check 'install succeeds' ($r.Code -eq 0 -and $r.Out -match '"nkrescue"' -and (Get-Item "$remote\EIDVirtual2.bin").Length -gt 1000) $r.Out
$r = Invoke-Nk @('install', '--response', $response, '--cert', "$base.cer", '--drive', $remote, '--overwrite')
Check 'install: a response installs once' ($r.Code -ne 0 -and $r.Out -match 'No pending request') $r.Out

# pending requests of this run
Get-ChildItem $pendingFolder -Filter '*.nkpending' -ErrorAction SilentlyContinue | Where-Object { $_.CreationTime -ge $testStart } |
    Remove-Item -Force
Remove-Item env:NEVERSKEY_TEST_DEVICE
# deployment script
$scripts = Join-Path $work 'scripts'
New-Item -ItemType Directory $scripts | Out-Null
$r = Invoke-Nk @('export-scripts', '--cert', "$base.cer", '--out', $scripts)
Check 'export-scripts succeeds' ($r.Code -eq 0 -and (Test-Path "$scripts\NeversKey-Enroll.ps1") -and -not (Test-Path "$scripts\NeversKey-Audit.ps1")) $r.Out
$enroll = Get-Content "$scripts\NeversKey-Enroll.ps1" -Raw
Check 'script has every placeholder filled' ($enroll -notmatch '__NK_')
$scriptBlob = [regex]::Match($enroll, "RootBlob = '([0-9A-Fa-f]+)'").Groups[1].Value
Check 'deployment script holds the root as the .reg does' ($scriptBlob -and $scriptBlob -eq (($blob | ForEach-Object { $_.ToString('X2') }) -join ''))
Check 'deployment script writes the settings of the .reg' ($enroll -match 'AllowOnlineID' -and $enroll -match 'DisableRestrictedAdmin' -and
    $enroll -match '6D0F37E4-4FAC-4E44-9C07-6B8343FE4953')
Check 'script is UTF-8 with BOM' ((Get-Content "$scripts\NeversKey-Enroll.ps1" -Encoding Byte -TotalCount 3) -join ',' -eq '239,187,191')
$errors = $null
[System.Management.Automation.Language.Parser]::ParseFile("$scripts\NeversKey-Enroll.ps1", [ref]$null, [ref]$errors) | Out-Null
Check 'NeversKey-Enroll.ps1 parses' ($errors.Count -eq 0) ($errors | Out-String)
$r = Invoke-Nk @('export-scripts', '--cert', "$base.cer", '--out', $scripts)
Check 'export-scripts never replaces the script' ($r.Code -ne 0 -and $r.Out -match '0x80070050') $r.Out
$r = Invoke-Nk @('export-scripts', '--cert', "$base.cer", '--out', $scripts, '--overwrite')
Check 'export-scripts --overwrite replaces the script' ($r.Code -eq 0) $r.Out
$r = Invoke-Nk @('export-scripts', '--cert', "$base.cer", '--out', $scripts, '--audit')
Check 'export-scripts: --audit is gone' ($r.Code -eq 2) $r.Out
$r = Invoke-Nk @('audit', '--cert', "$base.cer", '--in', $work, '--out', "$work\audit.html")
Check 'audit is gone' ($r.Code -eq 2) $r.Out

# this machine, read-only: it has no NeversKey configuration
$r = Invoke-Nk @('check', '--cert', "$base.cer", '--account', 'nkrescue')
Check 'check reads this machine' ($r.Code -eq 1 -and $r.Out -match 'NOT recoverable' -and $r.Out -match "NKAUDIT:v=1;rootsha1=$($cert.Thumbprint);host=$env:COMPUTERNAME") $r.Out
$r = Invoke-Nk @('check', '--cert', "$base.cer")
Check 'check: the built-in administrator by default' ($r.Out -match 'account=[^;]+;accountstate=' -and $r.Out -match 'builtinadmin=') $r.Out
Check 'check reads PowerShell remoting' ($r.Out -match ';winrm=[01];remoteadmin=[01];tokenfilter=') $r.Out

# local-fix: refused before anything changes
$r = Invoke-Nk @('local-fix', '--fix', 'unknown')
Check 'local-fix: unknown change refused' ($r.Code -eq 2) $r.Out
$r = Invoke-Nk @('local-fix', '--fix', 'root', '--cert', "$base.cer")
Check 'local-fix root: the root thumbprint is required' ($r.Code -eq 2) $r.Out
$r = Invoke-Nk @('local-fix', '--fix', 'root', '--cert', "$base.cer", '--root-thumbprint', '00')
Check 'local-fix root: another thumbprint refused' ($r.Code -eq 1 -and $r.Out -match 'nothing was changed') $r.Out
$r = Invoke-Nk @('local-fix', '--fix', 'remove', '--thumbprint', 'xyz')
Check 'local-fix remove: needs elevation or a SHA-1' ($r.Code -eq 1) $r.Out

# connect: no card of this test root here, nothing changed before the card is found
$r = Invoke-Nk @('connect', '--cert', "$base.cer", '--target', 'HOST2')
Check 'connect without a card of the root changes nothing' ($r.Code -eq 1 -and $r.Out -match 'FAILED\s+No (NeversKey|smart card reader|card in any reader|usable crisis card)') $r.Out
$r = Invoke-Nk @('connect', '--cert', "$base.cer", '--target', 'bad/host')
Check 'connect: invalid host refused' ($r.Code -eq 1) $r.Out
$r = Invoke-Nk @('connect', '--cert', "$base.cer", '--target', 'HOST1', '--machine-only')
Check 'connect: --target and --machine-only together refused' ($r.Code -eq 2) $r.Out
$r = Invoke-Nk @('connect', '--cert', "$base.cer", '--machine-only', '--powershell', '--target', 'HOST 1')
Check 'connect --machine-only --powershell: invalid host refused' ($r.Code -eq 1) $r.Out
$r = Invoke-Nk @('connect', '--cert', "$base.cer", '--inventory', "$work\x.nkinv", '--target', 'HOST1')
Check 'connect: --inventory is gone' ($r.Code -eq 2) $r.Out
$r = Invoke-Nk @('connect', '--cleanup', '--target', 'HOST1')
Check 'connect --cleanup takes no other option' ($r.Code -eq 2) $r.Out
$r = Invoke-Nk @('import-inventory', '--inventory', "$work\x.nkinv", '--in', $work)
Check 'import-inventory is gone' ($r.Code -eq 2) $r.Out
$r = Invoke-Nk @('retrieve-server-cert', '--cert', "$base.cer")
Check 'retrieve-server-cert without --target gives usage' ($r.Code -eq 2) $r.Out
$r = Invoke-Nk @('retrieve-server-cert', '--cert', "$base.cer", '--target', 'HOST2', '--log', "$work\retrieve.log")
Check 'retrieve-server-cert without a card or elevation changes nothing' ($r.Code -eq 1) $r.Out
Check '--log writes the output to the file' ((Get-Content "$work\retrieve.log" -Raw -Encoding UTF8) -match 'FAILED') $r.Out
# the trust options (what the window passes to its elevated part) are accepted
$r = Invoke-Nk @('retrieve-server-cert', '--cert', "$base.cer", '--target', 'HOST2', '--root-thumbprint', '00', '--ask-window',
    '--thumbprint', '11')
Check 'retrieve-server-cert takes the trust options' ($r.Code -eq 1 -and $r.Out -notmatch 'Unknown') $r.Out
$r = Invoke-Nk @('connect', '--cert', "$base.cer", '--machine-only', '--root-thumbprint', '00', '--ask-window')
Check 'connect --machine-only takes the trust options' ($r.Code -ne 2 -and $r.Out -notmatch 'Unknown') $r.Out

$r = Invoke-Nk @('frobnicate')
Check 'unknown command gives usage' ($r.Code -eq 2 -and $r.Out -match 'connect --cert' -and $r.Out -notmatch 'verify-backup')
$r = Invoke-Nk @('vault-unknown')
Check 'unknown command of the vault gives its usage' ($r.Code -eq 2 -and $r.Out -match 'verify-backup' -and $r.Out -notmatch 'connect --cert')
$r = Invoke-Nk @('issue', '--cert', "$base.cer")
Check 'issue is a command of the vault only' ($r.Code -eq 2 -and $r.Out -notmatch 'Unknown command') $r.Out
$psi = New-Object System.Diagnostics.ProcessStartInfo -ArgumentList $VaultExe, 'connect --cleanup'
$psi.UseShellExecute = $false; $psi.RedirectStandardOutput = $true; $psi.StandardOutputEncoding = [Text.Encoding]::UTF8
$p = [System.Diagnostics.Process]::Start($psi); $out = $p.StandardOutput.ReadToEnd(); $p.WaitForExit()
Check 'the vault has no connect' ($p.ExitCode -eq 2 -and $out -match 'verify-backup') $out

# NeversKey in the TPM: generate, request, the vault signs, install, end
$r = Invoke-Nk @('token-status')
Check 'token-status runs' ($r.Code -eq 0 -and $r.Out -match 'EIDVirtual reader') $r.Out
if ($r.Out -match 'TPM of this PC') {
    $r = Invoke-Nk @('token-generate', '--tpm')
    Check 'token-generate --tpm' ($r.Code -eq 0) $r.Out
    $keyReq = Join-Path $work 'tpm.nkreq'
    $r = Invoke-Nk @('token-request', '--tpm', '--out', $keyReq)
    $keyCode = [regex]::Match($r.Out, 'request code\s+([0-9A-F]{4}(-[0-9A-F]{4}){3})').Groups[1].Value
    Check 'token-request --tpm gives a key request and its code' ($r.Code -eq 0 -and $keyCode -and (Get-Content $keyReq -Raw) -cmatch '^NKKEY:') $r.Out
    $r = Invoke-Nk @('token-status', '--cert', "$base.cer")
    Check 'token-status: the request waits' ($r.Out -match "waiting for its certificate \(code $keyCode\)") $r.Out
    $keyCert = Join-Path $work 'tpm.cer'
    $r = Invoke-Nk @('issue', '--cert', "$base.cer", '--key-file', "$base.nkroot", '--request', $keyReq, '--code', '0000-0000-0000-0000', '--out', $keyCert) "$pass`n"
    Check 'issue: wrong code of a key request refused' ($r.Code -ne 0 -and -not (Test-Path $keyCert)) $r.Out
    $r = Invoke-Nk @('issue', '--cert', "$base.cer", '--key-file', "$base.nkroot", '--request', $keyReq, '--code', $keyCode, '--out', $keyCert,
        '--account', 'nkrescue', '--hours', '2') "$pass`n"
    Check 'issue for a key request writes its certificate' ($r.Code -eq 0 -and $r.Out -match 'certificate' -and (Test-Path $keyCert)) $r.Out
    Check 'the issuance log names the key request' ((Get-Content (Join-Path $work 'NeversKey-log.txt') -Raw) -match "card=tpm request=$keyCode")
    $r = Invoke-Nk @('token-install', '--tpm', '--response', $keyCert, '--cert', "$work\Other-Root.cer")
    Check 'token-install: certificate of another root refused' ($r.Code -ne 0) $r.Out
    $r = Invoke-Nk @('token-install', '--tpm', '--response', $keyCert, '--cert', "$base.cer")
    Check 'token-install --tpm binds the certificate' ($r.Code -eq 0 -and $r.Out -match '"nkrescue"') $r.Out
    $bound = Get-ChildItem Cert:\CurrentUser\My | Where-Object { $_.Subject -eq 'CN=nkrescue' -and $_.Issuer -eq 'CN=Contoso Rescue Root' }
    Check 'the certificate is in the user store, with its TPM key' ($bound -and $bound.HasPrivateKey)
    $r = Invoke-Nk @('token-status', '--cert', "$base.cer")
    Check 'token-status: valid' ($r.Out -match 'state\s+valid') $r.Out
    $r = Invoke-Nk @('token-end', '--tpm')
    Check 'token-end --tpm' ($r.Code -eq 0) $r.Out
    $bound = Get-ChildItem Cert:\CurrentUser\My | Where-Object { $_.Subject -eq 'CN=nkrescue' -and $_.Issuer -eq 'CN=Contoso Rescue Root' }
    $r = Invoke-Nk @('token-status', '--cert', "$base.cer")
    Check 'token-end removes the certificate and the key' (-not $bound -and $r.Out -match 'TPM 2\.0\)\s+state\s+no NeversKey') $r.Out
} else {
    Write-Host '     no TPM: the TPM NeversKey is not tested'
}

Remove-Item -Recurse -Force $work
if ($unitFailed) {
    Write-Host 'unit tests failed (NkUnitTests.exe)' -ForegroundColor Red
    $script:failures++
}
if ($script:failures -gt 0) {
    Write-Host "$script:failures test(s) failed" -ForegroundColor Red
    exit 1
}
Write-Host 'All tests passed' -ForegroundColor Green
