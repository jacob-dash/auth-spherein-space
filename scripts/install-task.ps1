# Registers the "SphereAuth" scheduled task: starts the gateway at logon, hidden,
# restarts it every minute if it stops (same shape as the cloudflared-sphere task).
$ErrorActionPreference = 'Stop'
$vbs = Join-Path $PSScriptRoot 'sphere-auth-hidden.vbs'
$action = New-ScheduledTaskAction -Execute 'wscript.exe' -Argument "//B //Nologo `"$vbs`""
$trigger = New-ScheduledTaskTrigger -AtLogOn -User "$env:USERDOMAIN\$env:USERNAME"
$settings = New-ScheduledTaskSettingsSet -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) `
  -ExecutionTimeLimit ([TimeSpan]::Zero) -MultipleInstances IgnoreNew -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
Register-ScheduledTask -TaskName 'SphereAuth' -Action $action -Trigger $trigger -Settings $settings `
  -Description 'sphere-auth: single sign-on gateway for *.spherein.space (127.0.0.1:8700)' -Force | Out-Null
Start-ScheduledTask -TaskName 'SphereAuth'
Write-Host 'SphereAuth task registered and started.'
