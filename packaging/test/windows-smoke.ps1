# Installs the real setup program and checks it on a real Windows: at login, at boot, upload, uninstall.
param([Parameter(Mandatory)] [string] $Setup)
$ErrorActionPreference = 'Stop'
$app = "$env:LOCALAPPDATA\Programs\DeadDrop"
$data = "$env:LOCALAPPDATA\DeadDrop"
$out = "$env:USERPROFILE\DeadDrop"
$cli = "$app\deaddrop-cli.exe"
$url = 'http://127.0.0.1:18080'

function Check($ok, $what) { if (-not $ok) { throw "FAILED: $what" }; Write-Host "ok: $what" }
function Invoke-DeadDrop { & $cli @args; if ($LASTEXITCODE -ne 0) { throw "deaddrop-cli $args failed: $LASTEXITCODE" } }
function WaitForServer {
    foreach ($i in 1..120) {
        try { Invoke-WebRequest "$url/keys/all.asc" -UseBasicParsing -OutFile keys.asc; return } catch { Start-Sleep 1 }
    }
    Get-Content "$data\activity.log" -ErrorAction SilentlyContinue
    throw 'FAILED: the server does not answer'
}
function Upload($name) {
    Set-Content -Path $name -Value "content of $name"
    Invoke-DeadDrop encrypt keys.asc $name
    $answer = curl.exe -s -w '%{http_code}' -T "$name.pgp" "$url/upload/"
    Check ($answer -match '200$') "upload $name"
    Check ((Get-Content "$out\$name") -eq "content of $name") "decrypted $name"
    Check ((curl.exe -s -o NUL -w '%{http_code}' -T $name "$url/upload/") -eq '422') 'plain file rejected'
}

$p = Start-Process $Setup -ArgumentList '/S' -Wait -PassThru
Check ($p.ExitCode -eq 0) 'installed'
Invoke-DeadDrop config port=18080

Invoke-DeadDrop autostart login
WaitForServer
Check ((Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run').DeadDrop -like '*serve*') 'login entry'
Upload 'login test.txt'
$acl = Get-Acl "$data\keys\key-1.secret"
Check (@($acl.Access).Count -eq 1) 'only the owner can read the keys'

Invoke-DeadDrop autostart boot
WaitForServer
Check (-not (Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run').DeadDrop) 'login entry removed'
$task = Get-ScheduledTask | Where-Object TaskName -like 'DeadDrop-*'
Check ($task.Principal.LogonType -eq 'S4U' -and $task.State -eq 'Running') 'boot task runs without login'
Upload 'boot test.txt'

Invoke-DeadDrop stop
Check ((Get-ScheduledTask $task.TaskName).State -ne 'Running') 'stopped on request'

$p = Start-Process "$app\uninstall.exe" -ArgumentList '/S', "_?=$app" -Wait -PassThru
Check ($p.ExitCode -eq 0) 'uninstalled'
Check (-not (Get-ScheduledTask | Where-Object TaskName -like 'DeadDrop-*')) 'boot task removed'
Check (-not (Test-Path "$app\runtime")) 'program files removed'
Check (Test-Path "$data\keys\key-1.secret") 'keys kept'
