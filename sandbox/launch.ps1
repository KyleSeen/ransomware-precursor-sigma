# Starts the false-positive run in Windows Sandbox. Run on the host:  powershell -File sandbox\launch.ps1
# The .wsb is generated per run as sandbox\out\<run>.wsb (git-ignored) because it holds absolute host paths.
# It sits beside the run folder, not in it: the Sandbox can write to the run folder, and must not be able to
# rewrite a config that maps host folders.
$ErrorActionPreference = 'Stop'
if (-not (Test-Path "$env:windir\System32\WindowsSandbox.exe")) { throw 'Windows Sandbox is not enabled on this PC.' }
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$out = Join-Path $here ('out\' + (Get-Date -Format 'yyyyMMdd-HHmmss'))
New-Item -ItemType Directory -Force $out | Out-Null
$gitRoot = Split-Path -Parent (Split-Path -Parent (Get-Command git.exe).Source)   # ...\Git\cmd\git.exe -> ...\Git

$wsb = @"
<Configuration>
  <Networking>Default</Networking>
  <vGPU>Disable</vGPU>
  <MemoryInMB>8192</MemoryInMB>
  <MappedFolders>
    <MappedFolder><HostFolder>$here</HostFolder><SandboxFolder>C:\fp\in</SandboxFolder><ReadOnly>true</ReadOnly></MappedFolder>
    <MappedFolder><HostFolder>$out</HostFolder><SandboxFolder>C:\fp\out</SandboxFolder><ReadOnly>false</ReadOnly></MappedFolder>
    <MappedFolder><HostFolder>$gitRoot</HostFolder><SandboxFolder>C:\Tools\Git</SandboxFolder><ReadOnly>true</ReadOnly></MappedFolder>
  </MappedFolders>
  <LogonCommand>
    <Command>cmd.exe /c start "False-positive run" powershell.exe -NoExit -ExecutionPolicy Bypass -File C:\fp\in\fp-run.ps1</Command>
  </LogonCommand>
</Configuration>
"@
$wsbPath = "$out.wsb"
[IO.File]::WriteAllText($wsbPath, $wsb)
Start-Process $wsbPath
Write-Output $out
