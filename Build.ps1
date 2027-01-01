$ErrorActionPreference='Stop'
$compiler=Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
Push-Location $PSScriptRoot
try {
    & $compiler /nologo /target:winexe /platform:anycpu /optimize+ /win32manifest:app.manifest /reference:System.Windows.Forms.dll /reference:System.Drawing.dll /reference:System.Web.Extensions.dll /out:YVPN-Host.exe App.cs
    if($LASTEXITCODE) { throw 'Build failed' }
    Copy-Item -LiteralPath YVPN-Host.exe -Destination YVPN-Client.exe -Force
    & $compiler /nologo /target:exe /platform:anycpu /optimize+ /reference:System.Core.dll /out:YVPN-UdpMonitor.exe UdpMonitor.cs
    if($LASTEXITCODE) { throw 'UDP monitor build failed' }
} finally { Pop-Location }
