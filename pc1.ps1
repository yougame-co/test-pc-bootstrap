# setup-pc1.ps1 (YouGame): run once on the freshly reset pc1. It asks Windows for administrator rights itself.
#   1. checks free space before anything is downloaded
#   2. makes the agents' Windows user "ygagent" (random password nobody sees, key-only SSH, hidden from the sign-in screen)
#   3. installs OpenSSH Server, open to the home network and Tailscale only
#   4. keeps the PC awake while plugged in (the screen still turns off)
#   5. installs Tailscale and opens its sign-in page
# You do the sign-in. Nothing here reads or asks for a password. Running it again is safe.
$ErrorActionPreference = 'Stop'; $ProgressPreference = 'SilentlyContinue'
$key = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINAGB7HytjO3PayBgW02GlnMXNiBHphXQJ8UIcccznUv'
$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $admin) {
  Start-Process powershell.exe -Verb RunAs -ArgumentList ('-NoProfile -ExecutionPolicy Bypass -File "{0}"' -f $PSCommandPath)
  'Click Yes. The setup continues in the new window.'; return
}
function SshdConfig([string[]]$old) {  # our lines first (sshd keeps the first value it sees), the key file above any other Match
  $old = @($old | Where-Object { $_ -notmatch '# yougame$' })
  $i = 0; while ($i -lt $old.Count -and $old[$i] -notmatch '^\s*Match\s') { $i++ }
  $top = @('AllowUsers ygagent # yougame', 'PasswordAuthentication no # yougame')
  $m = @('Match User ygagent # yougame', '  AuthorizedKeysFile __PROGRAMDATA__/ssh/ygagent_authorized_keys # yougame')
  $top + @(if ($i -gt 0) { $old[0..($i - 1)] }) + $m + @(if ($i -lt $old.Count) { $old[$i..($old.Count - 1)] })
}
try {
  '1 of 5  Free space'
  $free = [math]::Round((Get-PSDrive C).Free / 1GB)
  if ($free -lt 20) { throw "drive C: has only $free GB free and this needs 20 GB" }
  "        $free GB free on C:"

  '2 of 5  Agents'' Windows user'
  $u = 'ygagent'
  if (-not (Get-LocalUser $u -ErrorAction SilentlyContinue)) {
    $b = New-Object byte[] 32; [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($b)
    $pw = ConvertTo-SecureString ([Convert]::ToBase64String($b) + 'aZ9!') -AsPlainText -Force; $b = $null
    New-LocalUser $u -Password $pw -FullName 'YouGame agent' -Description 'YouGame agents only' -PasswordNeverExpires -AccountNeverExpires | Out-Null; $pw = $null
  }
  $sid = (Get-LocalUser $u).SID.Value
  if (-not (Get-LocalGroupMember -SID 'S-1-5-32-544' | Where-Object { $_.SID.Value -eq $sid })) { Add-LocalGroupMember -SID 'S-1-5-32-544' -Member $u }
  $k = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\SpecialAccounts\UserList'
  if (-not (Test-Path $k)) { New-Item $k -Force | Out-Null }
  New-ItemProperty $k -Name $u -Value 0 -PropertyType DWord -Force | Out-Null

  '3 of 5  OpenSSH (a few minutes, Windows downloads it)'
  if ((Get-WindowsCapability -Online -Name 'OpenSSH.Server~~~~0.0.1.0').State -ne 'Installed') { Add-WindowsCapability -Online -Name 'OpenSSH.Server~~~~0.0.1.0' | Out-Null }
  $d = "$env:ProgramData\ssh"; $cf = "$d\sshd_config"
  Set-Service sshd -StartupType Automatic
  if (-not (Test-Path $cf)) { Start-Service sshd; Start-Sleep 3 }
  if (-not (Test-Path $cf)) { throw 'OpenSSH did not create its settings file' }
  $kf = "$d\ygagent_authorized_keys"
  Set-Content -LiteralPath $kf -Value $key -Encoding ASCII
  icacls $kf /inheritance:r /grant '*S-1-5-18:F' '*S-1-5-32-544:F' | Out-Null
  $old = @(Get-Content -LiteralPath $cf)
  Set-Content -LiteralPath $cf -Value (SshdConfig $old) -Encoding ASCII
  & "$env:SystemRoot\System32\OpenSSH\sshd.exe" -t
  if ($LASTEXITCODE -ne 0) { Set-Content -LiteralPath $cf -Value $old -Encoding ASCII; throw 'OpenSSH refused the new settings, so they were put back' }
  Restart-Service sshd
  Get-NetFirewallRule -Name 'OpenSSH-Server-In-TCP' -ErrorAction SilentlyContinue | Remove-NetFirewallRule
  New-NetFirewallRule -Name 'OpenSSH-Server-In-TCP' -DisplayName 'OpenSSH Server (home network and Tailscale)' -Direction Inbound -Action Allow `
    -Protocol TCP -LocalPort 22 -Profile Any -RemoteAddress LocalSubnet, '100.64.0.0/10' | Out-Null

  '4 of 5  Stay awake while plugged in'
  powercfg /change standby-timeout-ac 0; powercfg /change hibernate-timeout-ac 0

  '5 of 5  Tailscale'
  $ts = "$env:ProgramFiles\Tailscale\tailscale.exe"
  if (-not (Test-Path $ts)) {
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    $base = 'https://pkgs.tailscale.com/stable/'
    $f = [string](Invoke-RestMethod -UseBasicParsing ($base + '?mode=json')).MSIs.amd64
    if ($f -notmatch '^tailscale-setup-[0-9.]+-amd64\.msi$') { throw 'the Tailscale download page changed' }
    $dir = Join-Path $env:SystemRoot ('Temp\yg-' + [Guid]::NewGuid().ToString('N')); New-Item -ItemType Directory $dir | Out-Null
    $msi = Join-Path $dir $f
    Invoke-WebRequest -UseBasicParsing ($base + $f) -OutFile $msi
    $sig = Get-AuthenticodeSignature -LiteralPath $msi
    if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch 'O="?Tailscale Inc') { throw 'the Tailscale download is not signed by Tailscale' }
    $p = Start-Process msiexec.exe -Wait -PassThru -ArgumentList "/i `"$msi`" /quiet /norestart TS_UNATTENDEDMODE=always TS_NOLAUNCH=true"
    if ($p.ExitCode -notin 0, 3010) { throw "the Tailscale installer stopped with code $($p.ExitCode)" }
    Remove-Item $dir -Recurse -Force -ErrorAction SilentlyContinue
  }
  function TsState { try { (& $ts status --json) -join "`n" | ConvertFrom-Json } catch { $null } }
  for ($i = 0; $i -lt 30 -and -not (TsState); $i++) { Start-Sleep 2 }
  if ((TsState).BackendState -ne 'Running') {
    Start-Process $ts -WindowStyle Hidden -ArgumentList 'up --unattended --accept-routes=false --hostname=yg-pc1'
    $url = $null
    for ($i = 0; $i -lt 30 -and -not $url; $i++) { Start-Sleep 2; $url = [string](TsState).AuthURL }
    if ($url -notmatch '^https://login\.tailscale\.com/') { throw 'Tailscale did not give a sign-in page' }
    '        Sign in on the page that just opened, with the same account as before.'
    explorer.exe $url
    for ($i = 0; $i -lt 300 -and (TsState).BackendState -ne 'Running'; $i++) { Start-Sleep 3 }
    if ((TsState).BackendState -ne 'Running') { throw 'Tailscale is still waiting for your sign-in' }
  }
  ''
  if ($env:COMPUTERNAME -ne 'YG-PC1') {
    Rename-Computer -NewName 'YG-PC1' -Force -WarningAction SilentlyContinue | Out-Null
    'DONE. The PC restarts in 1 minute to take its new name, YG-PC1.'
    shutdown.exe /r /t 60 | Out-Null
  } else { 'DONE.' }
  'Tell yougame-lead: pc1 is ready.'
} catch {
  ''; "STOPPED: $($_.Exception.Message)."
  "(line $($_.InvocationInfo.ScriptLineNumber)) Run the same command again. If it stops again, send yougame-lead a photo of this window."
}
Read-Host 'Press Enter to close'
