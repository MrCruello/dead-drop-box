# Installs the real setup program and checks it on a real Windows: at login, at boot, upload, uninstall.
param([Parameter(Mandatory)] [string] $Setup, [Parameter(Mandatory)] [string] $EncryptZip,
    [Parameter(Mandatory)] [string] $OfflineZip)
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
# The address goes into the keys, so that the sender app can send by itself.
Invoke-DeadDrop config port=18080 "publicUrl=$url"

Invoke-DeadDrop autostart login
WaitForServer
Check ((Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run').DeadDrop -like '*serve*') 'login entry'
Upload 'login test.txt'

# The encryption app for senders, without Java installed for it.
curl.exe -sf -o downloaded.zip "$url/apps/DeadDropEncrypt-portable.zip"
Check ((Get-FileHash downloaded.zip).Hash -eq (Get-FileHash $EncryptZip).Hash) 'sender app downloads from the drop box'
Expand-Archive downloaded.zip -DestinationPath sender
$sender = Resolve-Path sender\DeadDropEncrypt
$name = "sender t`u{e9}st.txt"
Set-Content -Path $name -Value 'from the sender'
& "$sender\deaddrop-encrypt-cli.exe" --send keys.asc $name
Check ($LASTEXITCODE -eq 0) 'sender app encrypts and sends'
Check ((Get-Content "$out\$name") -eq 'from the sender') 'sender app file decrypted'

# Only signed files from approved senders. The running drop box notices the change by itself.
'a long passphrase' | & "$sender\deaddrop-encrypt-cli.exe" --new-key Alice
Check ($LASTEXITCODE -eq 0) 'signing key created'
Invoke-DeadDrop config acceptKeys=true
foreach ($i in 1..60) { if ((curl.exe -s "$url/") -match 'Submit public key') { break }; Start-Sleep 1 }
Check ((curl.exe -s -o NUL -w '%{http_code}' -T 'Alice private signing key.asc' "$url/key/") -eq '422') 'private key rejected'
& "$sender\deaddrop-encrypt-cli.exe" --send-key 'Alice private signing key.asc' keys.asc
Check ($LASTEXITCODE -eq 0) 'sender app sends its public key'
$waiting = @(Get-ChildItem "$out\Pending_Public_Key")
Check ($waiting.Count -eq 1 -and $waiting[0].Name -match '^Alice public key_([0-9A-F]{64})\.asc$') 'public key waits'
Invoke-DeadDrop senders approve $Matches[1]
Check (@(Get-ChildItem "$out\Pending_Public_Key").Count -eq 0) 'approved key no longer waits'
Invoke-DeadDrop config requireSignature=true
foreach ($i in 1..60) { if ((curl.exe -s "$url/") -match 'approved senders') { break }; Start-Sleep 1 }
Check ((curl.exe -s -o NUL -w '%{http_code}' -T "$name.pgp" "$url/upload/") -eq '422') 'unsigned file rejected'
Set-Content -Path signed.txt -Value 'signed'
'a long passphrase' | & "$sender\deaddrop-encrypt-cli.exe" --send --sign 'Alice private signing key.asc' keys.asc signed.txt
Check ($LASTEXITCODE -eq 0) 'sender app signs and sends'
Check ((Get-Content "$out\Alice\signed.txt") -eq 'signed') 'saved in the folder of the sender'
Invoke-DeadDrop config requireSignature=false
foreach ($i in 1..60) { if (-not ((curl.exe -s "$url/") -match 'approved senders')) { break }; Start-Sleep 1 }

# Key 4 comes and goes with its setting, and stays the same key.
curl.exe -sf -o 4.asc "$url/keys/4.asc"
Check ((curl.exe -s -o NUL -w '%{http_code}' "$url/keys/3.asc") -eq '404') 'key 3 is retired'
& "$sender\deaddrop-encrypt-cli.exe" 4.asc signed.txt four.pgp
Check ($LASTEXITCODE -eq 0) 'sender app encrypts to key 4'
Invoke-DeadDrop config offerP521=false
foreach ($i in 1..60) { if ((curl.exe -s -o NUL -w '%{http_code}' "$url/keys/4.asc") -eq '404') { break }; Start-Sleep 1 }
Check ((curl.exe -s -T four.pgp "$url/upload/" | Out-String) -match 'encrypted to key 4') 'key 4 switched off'
Invoke-DeadDrop config offerP521=true
foreach ($i in 1..60) { if ((curl.exe -s -o again.asc -w '%{http_code}' "$url/keys/4.asc") -eq '200') { break }; Start-Sleep 1 }
Check ((Get-FileHash again.asc).Hash -eq (Get-FileHash 4.asc).Hash) 'key 4 is the same again'
Check ((curl.exe -s -o NUL -w '%{http_code}' -T four.pgp "$url/upload/") -eq '200') 'file for key 4 accepted'

# HTTPS with the bundled Java. This key contains the address of a web server that is no drop box and answers 404 or similar.
$answer = & "$sender\deaddrop-encrypt-cli.exe" --send "$PSScriptRoot\https-key.asc" signed.txt https.pgp 2>&1 | Out-String
Check ($LASTEXITCODE -eq 1 -and $answer -match 'no drop box at this address|refused with code|another address|does not come from') "HTTPS works: $answer"

Expand-Archive $OfflineZip -DestinationPath offline
& offline\DeadDropEncrypt-offline\deaddrop-encrypt-offline-cli.exe keys.asc signed.txt offline.pgp
Check ($LASTEXITCODE -eq 0) 'offline copy encrypts'
$answer = & offline\DeadDropEncrypt-offline\deaddrop-encrypt-offline-cli.exe --send keys.asc signed.txt never.pgp 2>&1 | Out-String
Check ($LASTEXITCODE -eq 1 -and $answer -match 'offline copy' -and -not (Test-Path never.pgp)) 'offline copy cannot send'

Start-Process "$sender\DeadDropEncrypt.exe"
Start-Sleep 6
$window = Get-Process javaw | Where-Object Path -like "$sender*"
Check ($window.MainWindowTitle -eq 'Dead Drop Encrypt') 'sender app window opens'
$window | Stop-Process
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
