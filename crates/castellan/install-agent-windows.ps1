$ErrorActionPreference = "Stop"
$bin = "$env:LOCALAPPDATA\personae\bin"
$mere = (Resolve-Path "$PSScriptRoot\..\..\..").Path

Write-Host "building the personae bins (castellan, release, agent feature) from $mere"
Push-Location $mere
try {
    cargo build -p castellan --features agent --release
} finally {
    Pop-Location
}

$agentExe = Join-Path $mere "target\release\personae-agent.exe"
$vaultExe = Join-Path $mere "target\release\personae-vault.exe"

New-Item -ItemType Directory -Force $bin | Out-Null

try { Stop-ScheduledTask -TaskName "personae-agent" } catch {}
Stop-Process -Name personae-agent -Force -ErrorAction SilentlyContinue
Start-Sleep -Seconds 2

Copy-Item $agentExe (Join-Path $bin "personae-agent.exe") -Force
Copy-Item $vaultExe (Join-Path $bin "personae-vault.exe") -Force
Write-Host "installed to $bin"

$vbs = @"
Set shell = CreateObject("WScript.Shell")
Do
  shell.Run """$bin\personae-agent.exe"" --log-file ""$env:LOCALAPPDATA\personae\agent.log""", 0, True
  WScript.Sleep 5000
Loop
"@
Set-Content (Join-Path $bin "personae-agent.vbs") -Value $vbs -Encoding ASCII

if (-not (Get-ScheduledTask -TaskName "personae-agent" -ErrorAction SilentlyContinue)) {
    Write-Host "registering logon scheduled task"
    $action = New-ScheduledTaskAction -Execute "wscript.exe" -Argument "`"$bin\personae-agent.vbs`""
    $trigger = New-ScheduledTaskTrigger -AtLogOn -User $env:USERNAME
    $settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Seconds 0) `
        -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
    $principal = New-ScheduledTaskPrincipal -UserId $env:USERNAME -LogonType Interactive -RunLevel Limited
    Register-ScheduledTask -TaskName "personae-agent" -Action $action -Trigger $trigger `
        -Settings $settings -Principal $principal `
        -Description "personae vault SSH agent on the OpenSSH pipe (interim; the mere/Graphshell host will serve it in-process)" | Out-Null
}

Start-ScheduledTask -TaskName "personae-agent"
Start-Sleep -Seconds 3
Write-Host "agent restarted; `ssh-add -l` should list vault keys"
