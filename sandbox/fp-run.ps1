# Runs INSIDE Windows Sandbox (started by launch.ps1). Installs Sysmon, runs everyday workloads,
# then exports Sysmon process (ID 1) and file (ID 11) events to C:\fp\out for replay on the host.
# Nothing here touches the host except the mapped output folder.
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$Host.UI.RawUI.WindowTitle = 'False-positive run'

$in = 'C:\fp\in'; $out = 'C:\fp\out'; $tools = 'C:\fp\tools'; $work = 'C:\fp\work'
$git = 'C:\Tools\Git\cmd\git.exe'
New-Item -ItemType Directory -Force $tools, $work | Out-Null
$timeline = New-Object System.Collections.ArrayList

function Say($text, $color = 'Gray') {
    Write-Host $text -ForegroundColor $color
    Add-Content -Path "$out\progress.log" -Value ("{0:HH:mm:ss} {1}" -f (Get-Date), $text.Trim())   # lets the host watch progress
}

function Step($name, [scriptblock]$body) {
    Say "`n=== $name ===" Cyan
    $start = [DateTime]::UtcNow; $status = 'ok'; $err = $null
    try { & $body } catch { $status = 'failed'; $err = $_.Exception.Message; Say "    FAILED: $err" Red }
    $end = [DateTime]::UtcNow
    [void]$timeline.Add([pscustomobject]@{ workload = $name; start = $start.ToString('o'); end = $end.ToString('o'); status = $status; error = $err })
    if ($status -eq 'ok') { Say ("    done in {0:N0} s" -f ($end - $start).TotalSeconds) Green }
}

function Fetch($url, $file) {
    Say "    downloading $url"
    Invoke-WebRequest -UseBasicParsing -Uri $url -OutFile (Join-Path $tools $file)
}

# ---------- setup (events from here are labelled "setup", not a workload) ----------
# shortcut: these are the latest builds, not pinned or hash-checked. They only ever run inside this throwaway
# Sandbox, and only data files come out. Pin versions and check SHA256 if a run must be exactly reproducible.
Say 'Setting up: downloading tools and installing Sysmon' Yellow
Fetch 'https://download.sysinternals.com/files/Sysmon.zip' 'Sysmon.zip'
Fetch 'https://www.7-zip.org/a/7zr.exe' '7zr.exe'
Fetch 'https://github.com/BtbN/FFmpeg-Builds/releases/latest/download/ffmpeg-master-latest-win64-gpl.zip' 'ffmpeg.zip'
tar.exe -xf (Join-Path $tools 'Sysmon.zip') -C $tools
tar.exe -xf (Join-Path $tools 'ffmpeg.zip') -C $tools
$ffmpeg = (Get-ChildItem $tools -Recurse -Filter ffmpeg.exe | Select-Object -First 1).FullName
& (Join-Path $tools 'Sysmon64.exe') -accepteula -i (Join-Path $in 'sysmon-fp.xml') | Out-Null
if ($LASTEXITCODE -ne 0) { Say "Sysmon install failed (exit $LASTEXITCODE); stopping." Red; return }
wevtutil sl Microsoft-Windows-Sysmon/Operational /ms:536870912   # 512 MB, so the log does not roll over
Start-Sleep -Seconds 5
$runStart = [DateTime]::UtcNow
Say 'Sysmon is logging. Starting workloads.' Yellow

# ---------- workloads ----------
Step 'Generate 500 everyday files' {
    $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
    $folders = 'Documents', 'Finance', 'Photos', 'Projects\website', 'Projects\website\docs', 'IT'
    $names = @('report-{0:000}.docx', 'budget-2026-{0:000}.xlsx', 'IMG_{0:0000}.jpg', 'notes-{0:000}.txt', 'slides-{0:000}.pptx', 'invoice-{0:000}.pdf')
    $i = 0
    foreach ($n in 1..494) {
        $dir = Join-Path "$work\data" $folders[$n % $folders.Count]
        New-Item -ItemType Directory -Force $dir | Out-Null
        $bytes = New-Object byte[] (Get-Random -Minimum 4096 -Maximum 65536); $rng.GetBytes($bytes)
        [IO.File]::WriteAllBytes((Join-Path $dir ($names[$n % $names.Count] -f $n)), $bytes)
        $i++
    }
    # a few names that look like ransomware wording but are ordinary files
    foreach ($f in 'Projects\website\README.md', 'Projects\website\docs\HOW_TO_RELEASE.md', 'IT\Recovery_plan.docx',
                   'IT\Restore files checklist.docx', 'Documents\decrypt_tool_manual.pdf', 'Documents\readme.txt') {
        [IO.File]::WriteAllText((Join-Path "$work\data" $f), "ordinary file`n"); $i++
    }
    Say "    $i files written"
}

Step '7-Zip: archive the files' {
    & (Join-Path $tools '7zr.exe') a -mx=9 "$work\backup.7z" "$work\data\*" | Out-Null
}

Step '7-Zip: extract the archive' {
    & (Join-Path $tools '7zr.exe') x "$work\backup.7z" "-o$work\restore" -y | Out-Null
}

Step 'Robocopy mirror' {
    robocopy "$work\data" "$work\mirror" /MIR /NFL /NDL /NJH /NJS /NP | Out-Null
}

Step 'ffmpeg: make and transcode a 30 s video' {
    & $ffmpeg -hide_banner -loglevel error -f lavfi -i testsrc2=duration=30:size=1280x720:rate=30 -f lavfi -i sine=frequency=440:duration=30 -c:v libx264 -c:a aac -shortest "$work\source.mp4"
    & $ffmpeg -hide_banner -loglevel error -i "$work\source.mp4" -vf scale=640:360 -c:v libx264 -crf 30 -c:a aac "$work\output.mp4"
}

Step 'git clone (SigmaHQ, shallow)' {
    & $git clone --quiet --depth 1 https://github.com/SigmaHQ/sigma.git "$work\sigma"
    Say ("    {0} files cloned" -f (Get-ChildItem "$work\sigma" -Recurse -File).Count)
}

Step 'Read-only admin commands (the look-alikes, run for real)' {
    # Each runs as its own process so Sysmon records the real command line. Missing tools are skipped.
    $cmds = @(
        @('vssadmin.exe', 'list shadows'),
        @('vssadmin.exe', 'list shadowstorage'),
        @('wmic.exe', 'shadowcopy list brief'),
        @('bcdedit.exe', '/enum'),
        @('bcdedit.exe', '/enum all'),
        @('wbadmin.exe', 'get versions'),
        @('powershell.exe', '-NoProfile -Command "(Get-CimInstance Win32_ShadowCopy).Count"'),
        @('powershell.exe', '-NoProfile -Command "Get-CimInstance Win32_ShadowCopy | Select-Object InstallDate,VolumeName"')
    )
    foreach ($c in $cmds) {
        if (-not (Get-Command $c[0] -ErrorAction SilentlyContinue)) { Say "    skipped (not on this build): $($c[0])" DarkYellow; continue }
        Start-Process -FilePath $c[0] -ArgumentList $c[1] -Wait -WindowStyle Hidden
        Say "    ran: $($c[0]) $($c[1])"
    }
}

# ---------- export ----------
Say "`nExporting Sysmon events..." Yellow
Start-Sleep -Seconds 5
$events = Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-Sysmon/Operational'; Id = 1, 11 }
$lines = foreach ($e in $events) {
    $d = @{}; foreach ($n in ([xml]$e.ToXml()).Event.EventData.Data) { $d[$n.Name] = $n.'#text' }
    $o = [ordered]@{ EventID = $e.Id; UtcTime = $d['UtcTime']; Image = $d['Image'] }
    if ($e.Id -eq 1) { $o.OriginalFileName = $d['OriginalFileName']; $o.CommandLine = $d['CommandLine']; $o.ParentImage = $d['ParentImage'] }
    else { $o.TargetFilename = $d['TargetFilename'] }
    [pscustomobject]$o | ConvertTo-Json -Compress
}
$utf8 = New-Object Text.UTF8Encoding $false
[IO.File]::WriteAllLines("$out\events.jsonl", [string[]]$lines, $utf8)
[IO.File]::WriteAllText("$out\timeline.json", (@{ run_start = $runStart.ToString('o'); workloads = $timeline } | ConvertTo-Json -Depth 4), $utf8)
[IO.File]::WriteAllText("$out\done.txt", "ok`n", $utf8)

$p = @($events | Where-Object Id -eq 1).Count; $f = @($events | Where-Object Id -eq 11).Count
Say "`nCaptured $p process events and $f file events." Green
Say 'Results copied to the host. You can close this Sandbox window (everything inside it is discarded).' Green
