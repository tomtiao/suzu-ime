#Requires -RunAsAdministrator
param([Parameter(Mandatory=$true)][ValidateSet('Test','Restore')][string]$Mode)
$ErrorActionPreference = 'Stop'
if (![Environment]::Is64BitProcess) { throw 'Run in 64-bit PowerShell.' }
$root = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'Suzu'
$original = Join-Path $root 'tip'
$arches = 'x86','x64'
function Register-Tip([string]$Folder) {
    foreach ($arch in $arches) {
        $system = if ($arch -eq 'x86') { 'SysWOW64' } else { 'System32' }
        $dll = Join-Path $Folder "$arch\SuzuTIP.dll"
        $p = Start-Process -FilePath "$env:SystemRoot\$system\regsvr32.exe" -ArgumentList ('/s "' + $dll + '"') -Wait -PassThru
        if ($p.ExitCode) { throw "Registration failed: $dll ($($p.ExitCode))" }
    }
}
foreach ($arch in $arches) {
    if (!(Test-Path -LiteralPath "$original\$arch\SuzuTIP.dll" -PathType Leaf)) { throw 'Requires an existing Suzu installation.' }
}
if ($Mode -eq 'Restore') {
    Register-Tip $original
} else {
    $test = Join-Path $root ('IndicatorTest-' + [guid]::NewGuid().ToString('N'))
    New-Item -Type Directory -Path $test | Out-Null
    foreach ($arch in $arches) {
        $dest = Join-Path $test $arch
        New-Item -Type Directory -Path $dest | Out-Null
        Copy-Item -LiteralPath "$PSScriptRoot\tip\$arch\SuzuTIP.dll" -Destination $dest
        $core = "$PSScriptRoot\tip\$arch\SuzuTipCore.dll"
        $hash = (Get-FileHash -LiteralPath $core).Hash.Substring(0,12).ToLowerInvariant()
        $name = "SuzuTipCore-$hash.dll"
        Copy-Item -LiteralPath $core -Destination "$dest\$name"
        Set-Content -LiteralPath "$dest\current.txt" -Encoding ASCII -Value "current=$name","hot_switch=0"
    }
    Write-Host "Test DLLs: $test"
    try { Register-Tip $test } catch { Register-Tip $original; throw }
}
Write-Host 'Registration complete. Sign out and back in to reload TSF.'
