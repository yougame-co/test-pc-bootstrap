# Run only on a dedicated new test PC after review.
# Windows PowerShell 5.1, 64-bit, elevated, -NoProfile. No transcripts.
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidatePattern('^pc(?:[3-9]|[1-9][0-9]{1,8})$')][string]$Label,
    [switch]$CheckOnly,
    [switch]$NoSsh,
    [switch]$NoPrivateNetwork,
    [switch]$NoFirewallQuiet,
    [switch]$NoUpdateHours,
    [switch]$NoPower,
    [switch]$NoAutologon,
    [ValidatePattern('^(?!ygtest$)[a-z][a-z0-9]{2,19}$')][string]$AdminUser = 'ygadmin',
    [string]$PublicKey = 'ssh-ed25519 REPLACE_WITH_AGENT_PUBLIC_KEY'
)
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$script:failed = $false
$script:step = 'preflight'
$script:testPassword = $null
$script:native = $null
$script:policy = [IntPtr]::Zero
$script:initializedSsh = $false
$targetName = 'YG-' + $Label.ToUpperInvariant()
$stateKey = 'HKLM:\SOFTWARE\YouGame\TestPcBootstrap'
$winlogon = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
$sshRoot = 'C:\ProgramData\ssh'
$configPath = $sshRoot + '\sshd_config'
$keyPath = $sshRoot + '\administrators_authorized_keys'
$hostPub = $sshRoot + '\ssh_host_ed25519_key.pub'
$sshd = 'C:\Windows\System32\OpenSSH\sshd.exe'
$sidType = [Security.Principal.SecurityIdentifier]
$adminSid = [Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')
$usersSid = [Security.Principal.SecurityIdentifier]::new('S-1-5-32-545')

function Status([string]$Kind, [string]$Name, [string]$Detail = '') {
    if ($Detail) { Write-Output "$Kind $Name ($Detail)" }
    else { Write-Output "$Kind $Name" }
}
function Step([string]$Name, [bool]$Disabled, [string]$Plan, [scriptblock]$Test, [scriptblock]$Apply) {
    $script:step = $Name
    if ($Disabled) { Status 'skipped' $Name 'switch'; return }
    try {
        if (& $Test) { Status 'ok' $Name; return }
        if ($CheckOnly) { Status 'skipped' $Name ("CheckOnly: would " + $Plan); return }
        & $Apply
        if (-not (& $Test)) { throw 'Readback differs.' }
        Status 'changed' $Name
    } catch {
        # Do not format ErrorRecord/InvocationInfo: a failing credential call must not leak arguments.
        if ($CheckOnly) { Status 'FAIL' $Name 'probe failed; continuing, no exception dump' }
        else { Status 'FAIL' $Name 'stopped; inspect this step locally, no exception dump' }
        $script:failed = $true
        if (-not $CheckOnly) { throw 'Bootstrap stopped.' }
    }
}
function RegValue([string]$Path, [string]$Name) {
    if (Test-Path -LiteralPath $Path) { return (Get-Item -LiteralPath $Path).GetValue($Name, $null) }
    return $null
}
function SetReg([string]$Path, [string]$Name, $Value, [string]$Type = 'String') {
    if (-not (Test-Path -LiteralPath $Path)) { New-Item -Path $Path -Force | Out-Null }
    New-ItemProperty -LiteralPath $Path -Name $Name -Value $Value -PropertyType $Type -Force | Out-Null
}
function NoPlainPassword {
    return -not ((Get-Item -LiteralPath $winlogon).GetValueNames() -contains 'DefaultPassword')
}
function User([string]$Name) { return Get-LocalUser -Name $Name -ErrorAction SilentlyContinue }
function NewPassword {
    $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
    $bytes = [byte[]]::new(32)
    $secure = [Security.SecureString]::new()
    try {
        $rng.GetBytes($bytes)
        # Fixed complexity prefix + 192 random bits; no managed plaintext password string.
        foreach ($c in @([char]'A', [char]'z', [char]'7', [char]'!')) { $secure.AppendChar($c) }
        $alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_'
        foreach ($b in $bytes) { $secure.AppendChar($alphabet[[int]$b -band 63]) }
        $secure.MakeReadOnly()
        return $secure
    } catch { $secure.Dispose(); throw 'Password generation failed.' }
    finally { [Array]::Clear($bytes, 0, $bytes.Length); $rng.Dispose() }
}
function AccountOK([string]$Name, [Security.Principal.SecurityIdentifier]$Group) {
    $u = User $Name
    if (-not $u) { return $false }
    if ((RegValue $stateKey ($Name + 'Sid')) -ne $u.SID.Value) { return $false }
    if (-not $u.Enabled -or $u.PasswordRequired -ne $true -or $u.PasswordExpires) { return $false }
    $groups = @(Get-LocalGroup | Where-Object {
        @(Get-LocalGroupMember -SID $_.SID | Where-Object { $_.SID.Value -eq $u.SID.Value }).Count -gt 0
    })
    return ($groups.Count -eq 1 -and $groups[0].SID.Value -eq $Group.Value)
}
function EnsureAccount([string]$Name, [Security.Principal.SecurityIdentifier]$Group) {
    $u = User $Name
    if ($u -and (RegValue $stateKey ($Name + 'Sid')) -ne $u.SID.Value) {
        throw 'Existing unmanaged account: stop, do not take it over.'
    }
    if (-not $u) {
        $p = NewPassword
        try {
            New-LocalUser -Name $Name -Password $p -PasswordNeverExpires -AccountNeverExpires | Out-Null
            $u = User $Name
            SetReg $stateKey ($Name + 'Sid') $u.SID.Value
            if ($Name -eq 'ygtest' -and -not $NoAutologon) { $script:testPassword = $p; $p = $null }
        } finally { if ($p) { $p.Dispose() } }
    }
    if (-not $u.Enabled) { Enable-LocalUser -SID $u.SID }
    Set-LocalUser -SID $u.SID -PasswordNeverExpires $true -AccountNeverExpires
    foreach ($g in @(Get-LocalGroup)) {
        $member = @(Get-LocalGroupMember -SID $g.SID | Where-Object { $_.SID.Value -eq $u.SID.Value })
        if ($g.SID.Value -ne $Group.Value -and $member.Count) { Remove-LocalGroupMember -SID $g.SID -Member $u }
    }
    if (-not @(Get-LocalGroupMember -SID $Group | Where-Object { $_.SID.Value -eq $u.SID.Value }).Count) {
        Add-LocalGroupMember -SID $Group -Member $u
    }
}
function AssertNoReparse([string]$Path) {
    $p = $Path
    while ($p) {
        if (Test-Path -LiteralPath $p) {
            if ((Get-Item -Force -LiteralPath $p).Attributes -band [IO.FileAttributes]::ReparsePoint) {
                throw 'Reparse path refused.'
            }
        }
        $p = [IO.Path]::GetDirectoryName($p)
    }
}
function AdminDirectory([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path)) { return $false }
    AssertNoReparse $Path
    $i = Get-Item -Force -LiteralPath $Path
    if (-not $i.PSIsContainer) { throw 'Directory expected.' }
    $a = $i.GetAccessControl([Security.AccessControl.AccessControlSections]'Access, Owner')
    if ($a.GetOwner($sidType).Value -notin @('S-1-5-32-544', 'S-1-5-18')) { throw 'Untrusted directory owner.' }
    foreach ($r in $a.GetAccessRules($true, $true, $sidType)) {
        if ($r.AccessControlType -eq 'Allow' -and $r.IdentityReference.Value -notin @('S-1-5-32-544', 'S-1-5-18') -and
            ([int]$r.FileSystemRights -band 0x000D0156)) { throw 'Untrusted directory write access.' }
    }
    return $true
}
function SecurityObject([string]$Sddl, [bool]$Directory) {
    if ($Directory) { $a = [Security.AccessControl.DirectorySecurity]::new() }
    else { $a = [Security.AccessControl.FileSecurity]::new() }
    $a.SetSecurityDescriptorSddlForm($Sddl)
    return $a
}
function AclOK([string]$Path, [string]$Sddl, [bool]$Directory) {
    if (-not (Test-Path -LiteralPath $Path)) { return $false }
    AssertNoReparse $Path
    $i = Get-Item -Force -LiteralPath $Path
    if ($i.PSIsContainer -ne $Directory) { throw 'Wrong object type.' }
    $a = $i.GetAccessControl([Security.AccessControl.AccessControlSections]'Access, Owner')
    $want = SecurityObject $Sddl $Directory
    $actualRules = @($a.GetAccessRules($true, $true, $sidType) | ForEach-Object {
        '{0}|{1}|{2}|{3}|{4}|{5}' -f $_.IdentityReference.Value, [int]$_.FileSystemRights,
            $_.AccessControlType, $_.InheritanceFlags, $_.PropagationFlags, $_.IsInherited
    } | Sort-Object)
    $wantedRules = @($want.GetAccessRules($true, $true, $sidType) | ForEach-Object {
        '{0}|{1}|{2}|{3}|{4}|{5}' -f $_.IdentityReference.Value, [int]$_.FileSystemRights,
            $_.AccessControlType, $_.InheritanceFlags, $_.PropagationFlags, $_.IsInherited
    } | Sort-Object)
    return ($a.AreAccessRulesProtected -and $a.GetOwner($sidType).Value -eq $adminSid.Value -and
        ($actualRules -join "`n") -ceq ($wantedRules -join "`n"))
}

# Reflection.Emit creates P/Invoke stubs in memory, with no Add-Type/compiler/TEMP writes.
# The read-only path opens LSA with LOOKUP_NAMES only. No secret retrieval API exists here.
function OpenLsa {
    if ($script:policy -ne [IntPtr]::Zero) { return }
    $an = [Reflection.AssemblyName]::new('YouGameBootstrapNative' + [Guid]::NewGuid().ToString('N'))
    $ab = [AppDomain]::CurrentDomain.DefineDynamicAssembly($an, [Reflection.Emit.AssemblyBuilderAccess]::Run)
    $mb = $ab.DefineDynamicModule('Native')
    $tb = $mb.DefineType('Lsa', [Reflection.TypeAttributes]'Public, Abstract, Sealed')
    $ip = [IntPtr]; $u32 = [uint32]
    $signatures = @(
        @('LsaOpenPolicy', @($ip, $ip, $u32, $ip.MakeByRefType())),
        @('LsaClose', @($ip)),
        @('LsaFreeMemory', @($ip)),
        @('LsaNtStatusToWinError', @($u32)),
        @('LsaEnumerateAccountRights', @($ip, [byte[]], $ip.MakeByRefType(), $u32.MakeByRefType())),
        @('LsaAddAccountRights', @($ip, [byte[]], $ip, $u32)),
        @('LsaStorePrivateData', @($ip, $ip, $ip))
    )
    foreach ($s in $signatures) {
        $m = $tb.DefinePInvokeMethod($s[0], 'C:\Windows\System32\advapi32.dll', [Reflection.MethodAttributes]'Public, Static, PinvokeImpl',
            [Reflection.CallingConventions]::Standard, $u32, [Type[]]$s[1],
            [Runtime.InteropServices.CallingConvention]::Winapi, [Runtime.InteropServices.CharSet]::Unicode)
        $m.SetImplementationFlags($m.GetMethodImplementationFlags() -bor [Reflection.MethodImplAttributes]::PreserveSig)
    }
    foreach ($s in @(
        @('PowerGetActiveScheme', 'C:\Windows\System32\powrprof.dll', @($ip, $ip.MakeByRefType()), $u32),
        @('PowerReadACValueIndex', 'C:\Windows\System32\powrprof.dll', @($ip, [byte[]], [byte[]], [byte[]], $u32.MakeByRefType()), $u32),
        @('LocalFree', 'C:\Windows\System32\kernel32.dll', @($ip), $ip)
    )) {
        $m = $tb.DefinePInvokeMethod($s[0], $s[1], [Reflection.MethodAttributes]'Public, Static, PinvokeImpl',
            [Reflection.CallingConventions]::Standard, $s[3], [Type[]]$s[2],
            [Runtime.InteropServices.CallingConvention]::Winapi, [Runtime.InteropServices.CharSet]::Unicode)
        $m.SetImplementationFlags($m.GetMethodImplementationFlags() -bor [Reflection.MethodImplAttributes]::PreserveSig)
    }
    $script:native = $tb.CreateType()
    $oa = [Runtime.InteropServices.Marshal]::AllocHGlobal(48)
    try {
        for ($i = 0; $i -lt 48; $i++) { [Runtime.InteropServices.Marshal]::WriteByte($oa, $i, 0) }
        [Runtime.InteropServices.Marshal]::WriteInt32($oa, 48)
        $access = [uint32]0x800 # POLICY_LOOKUP_NAMES
        if (-not $CheckOnly) { $access = [uint32]0x810 } # plus POLICY_CREATE_ACCOUNT, for new rights
        CheckNt ($script:native::LsaOpenPolicy([IntPtr]::Zero, $oa, $access, [ref]$script:policy))
    } finally { [Runtime.InteropServices.Marshal]::FreeHGlobal($oa) }
}
function CheckNt([uint32]$Code) {
    if ($Code -ne 0) { throw ('LSA error ' + $script:native::LsaNtStatusToWinError($Code)) }
}
function SidBytes($Sid) {
    $b = [byte[]]::new($Sid.BinaryLength)
    $Sid.GetBinaryForm($b, 0)
    return ,$b
}
function LsaString([IntPtr]$Buffer, [int]$Characters) {
    $p = [Runtime.InteropServices.Marshal]::AllocHGlobal(16)
    for ($i = 0; $i -lt 16; $i++) { [Runtime.InteropServices.Marshal]::WriteByte($p, $i, 0) }
    [Runtime.InteropServices.Marshal]::WriteInt16($p, 0, [int16]($Characters * 2))
    [Runtime.InteropServices.Marshal]::WriteInt16($p, 2, [int16](($Characters + 1) * 2))
    [Runtime.InteropServices.Marshal]::WriteIntPtr($p, 8, $Buffer)
    return $p
}
function Rights($Sid) {
    OpenLsa
    $p = [IntPtr]::Zero; $count = [uint32]0
    $code = $script:native::LsaEnumerateAccountRights($script:policy, (SidBytes $Sid), [ref]$p, [ref]$count)
    # STATUS_OBJECT_NAME_NOT_FOUND means this SID has no direct rights yet.
    if ($code -eq [uint32]3221225524) { return }
    CheckNt $code
    try {
        for ($i = 0; $i -lt $count; $i++) {
            $entry = [IntPtr]::Add($p, $i * 16)
            $len = [Runtime.InteropServices.Marshal]::ReadInt16($entry)
            [Runtime.InteropServices.Marshal]::PtrToStringUni([Runtime.InteropServices.Marshal]::ReadIntPtr($entry, 8), $len / 2)
        }
    } finally { if ($p -ne [IntPtr]::Zero) { [void]$script:native::LsaFreeMemory($p) } }
}
function AddRight($Sid, [string]$Right) {
    $b = [Runtime.InteropServices.Marshal]::StringToHGlobalUni($Right)
    $s = LsaString $b $Right.Length
    try { CheckNt ($script:native::LsaAddAccountRights($script:policy, (SidBytes $Sid), $s, 1)) }
    finally { [Runtime.InteropServices.Marshal]::FreeHGlobal($s); [Runtime.InteropServices.Marshal]::FreeHGlobal($b) }
}
function RightsOK {
    foreach ($pair in @(@($AdminUser, 'SeDenyInteractiveLogonRight'), @($AdminUser, 'SeDenyRemoteInteractiveLogonRight'),
                        @('ygtest', 'SeDenyNetworkLogonRight'), @('ygtest', 'SeDenyRemoteInteractiveLogonRight'))) {
        $u = User $pair[0]
        if (-not $u -or @((Rights $u.SID)) -notcontains $pair[1]) { return $false }
    }
    return $true
}
function PasswordStamp {
    $u = User 'ygtest'
    if (-not $u -or -not $u.PasswordLastSet) { return '' }
    return $u.SID.Value + ':' + $u.PasswordLastSet.ToUniversalTime().Ticks
}
function StoreAutologonPassword([Security.SecureString]$Password) {
    OpenLsa
    # Separate least-privilege policy handle; never opened in CheckOnly or NoAutologon.
    $h = [IntPtr]::Zero; $oa = [Runtime.InteropServices.Marshal]::AllocHGlobal(48)
    $nameBuffer = [IntPtr]::Zero; $name = [IntPtr]::Zero; $secret = [IntPtr]::Zero; $data = [IntPtr]::Zero
    try {
        for ($i = 0; $i -lt 48; $i++) { [Runtime.InteropServices.Marshal]::WriteByte($oa, $i, 0) }
        [Runtime.InteropServices.Marshal]::WriteInt32($oa, 48)
        CheckNt ($script:native::LsaOpenPolicy([IntPtr]::Zero, $oa, [uint32]0x20, [ref]$h))
        $nameBuffer = [Runtime.InteropServices.Marshal]::StringToHGlobalUni('DefaultPassword')
        $name = LsaString $nameBuffer 15
        $secret = [Runtime.InteropServices.Marshal]::SecureStringToGlobalAllocUnicode($Password)
        $data = LsaString $secret $Password.Length
        CheckNt ($script:native::LsaStorePrivateData($h, $name, $data))
    } finally {
        if ($secret -ne [IntPtr]::Zero) { [Runtime.InteropServices.Marshal]::ZeroFreeGlobalAllocUnicode($secret) }
        foreach ($p in @($nameBuffer, $name, $data, $oa)) {
            if ($p -ne [IntPtr]::Zero) { [Runtime.InteropServices.Marshal]::FreeHGlobal($p) }
        }
        if ($h -ne [IntPtr]::Zero) { [void]$script:native::LsaClose($h) }
    }
}
function ConfigText([string]$Text) {
    $lines = @($Text -split '\r?\n')
    $matches = @($lines | Where-Object { $_ -match '^\s*Match(?:\s+|=)' })
    if ($matches.Count -ne 1 -or $matches[0] -notmatch '^\s*Match(?:\s+|\s*=\s*)Group\s+administrators\s*$') {
        throw 'Only the stock administrators Match block is supported.'
    }
    if (@($lines | Where-Object { $_ -match '^\s*Include(?:\s+|=)' }).Count) { throw 'Include configuration requires review.' }
    $global = [Collections.Generic.List[string]]::new()
    foreach ($line in $lines) {
        if ($line -match '^\s*Match(?:\s+|=)') { break }
        if ($line -notmatch '^\s*(AllowUsers|PasswordAuthentication|PubkeyAuthentication)(?:\s+|=)' -and
            $line -notmatch '^\s*Subsystem(?:\s+|\s*=\s*)sftp(?:\s+|=)') { $global.Add($line) }
    }
    # Replace the stock block, so per-Match overrides cannot undo the global policy.
    $prefix = ($global -join "`r`n").TrimEnd([char[]]"`r`n")
    return $prefix + "`r`nAllowUsers $AdminUser`r`nPasswordAuthentication no`r`nPubkeyAuthentication yes`r`n" +
        "Subsystem sftp C:/Windows/System32/OpenSSH/sftp-server.exe`r`n`r`nMatch Group administrators`r`n" +
        "    AuthorizedKeysFile __PROGRAMDATA__/ssh/administrators_authorized_keys`r`n"
}
function FirewallOK {
    $r = @(Get-NetFirewallRule -PolicyStore PersistentStore -Name 'OpenSSH-Server-In-TCP' -ErrorAction SilentlyContinue)
    if ($r.Count -ne 1) { return $false }
    $p = $r[0] | Get-NetFirewallPortFilter
    $a = $r[0] | Get-NetFirewallAddressFilter
    return ([string]$r[0].Profile -eq 'Private' -and [string]$r[0].Enabled -eq 'True' -and
        [string]$r[0].Direction -eq 'Inbound' -and [string]$r[0].Action -eq 'Allow' -and
        [string]$r[0].EdgeTraversalPolicy -eq 'Block' -and
        @($a.RemoteAddress).Count -eq 1 -and [string]$a.RemoteAddress -eq 'LocalSubnet' -and
        [string]$p.Protocol -in @('TCP', '6') -and [string]$p.LocalPort -eq '22')
}
function PowerValues {
    OpenLsa
    $p = [IntPtr]::Zero
    if ($script:native::PowerGetActiveScheme([IntPtr]::Zero, [ref]$p) -ne 0) { throw 'Power scheme read failed.' }
    try {
        $scheme = [byte[]]::new(16)
        [Runtime.InteropServices.Marshal]::Copy($p, $scheme, 0, 16)
        # Native reads avoid localized powercfg text and do not change the active plan.
        foreach ($pair in @(
            @('238c9fa8-0aad-41ed-83f4-97be242c8f20', '29f6c1db-86da-48c5-9fdb-f2b67b1f44da'),
            @('238c9fa8-0aad-41ed-83f4-97be242c8f20', '9d7815a6-7ee4-497e-8888-515a05f02364'),
            @('7516b95f-f776-4464-8c53-06167f40cc99', '3c0bc021-c8a8-4e07-a973-6b14cbcb2b7e')
        )) {
            $value = [uint32]0
            $sub = ([Guid]$pair[0]).ToByteArray(); $setting = ([Guid]$pair[1]).ToByteArray()
            if ($script:native::PowerReadACValueIndex([IntPtr]::Zero, $scheme, $sub, $setting, [ref]$value) -ne 0) {
                throw 'Power setting read failed.'
            }
            $value
        }
    } finally { if ($p -ne [IntPtr]::Zero) { [void]$script:native::LocalFree($p) } }
}

try {
    if ($PSVersionTable.PSVersion.Major -ne 5 -or $PSVersionTable.PSVersion.Minor -ne 1 -or
        -not [Environment]::Is64BitProcess -or [IntPtr]::Size -ne 8) { throw 'Requires 64-bit Windows PowerShell 5.1.' }
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    if (-not ([Security.Principal.WindowsPrincipal]::new($identity)).IsInRole($adminSid)) { throw 'Requires administrator.' }
    if ([Environment]::GetFolderPath('Windows') -ne 'C:\Windows') { throw 'Requires C:\Windows.' }
    Status 'ok' 'preflight'

    # Validate public data only; never read any client key file. Reject the placeholder on real SSH runs.
    $keyValid = $false
    if (-not $NoSsh) {
        try {
            $PublicKey = $PublicKey.Trim()
            if ($PublicKey -cmatch '^ssh-ed25519 ([A-Za-z0-9+/]+={0,2})(?: [\x20-\x7e]*)?$') {
                $blob = [Convert]::FromBase64String($Matches[1])
                $keyValid = ($blob.Length -eq 51 -and [BitConverter]::ToString($blob, 0, 4) -eq '00-00-00-0B' -and
                    [Text.Encoding]::ASCII.GetString($blob, 4, 11) -ceq 'ssh-ed25519' -and
                    [BitConverter]::ToString($blob, 15, 4) -eq '00-00-00-20')
                if ($keyValid) { $PublicKey = 'ssh-ed25519 ' + [Convert]::ToBase64String($blob) }
            }
        } catch { $keyValid = $false }
        if (-not $keyValid -and -not $CheckOnly) { $script:step = 'ssh-public-key'; throw 'Approved public key required.' }
    }

    Step "account-$AdminUser" $false 'create a managed admin account or stop on an unmanaged namesake' {
        AccountOK $AdminUser $adminSid
    } { EnsureAccount $AdminUser $adminSid }
    Step 'account-ygtest' $false 'create a managed standard account, Users only' {
        AccountOK 'ygtest' $usersSid
    } { EnsureAccount 'ygtest' $usersSid }
    Step 'logon-rights' $false "deny local/RDP logon to $AdminUser, network/RDP logon to ygtest" { RightsOK } {
        OpenLsa
        foreach ($pair in @(@($AdminUser, 'SeDenyInteractiveLogonRight'), @($AdminUser, 'SeDenyRemoteInteractiveLogonRight'),
                            @('ygtest', 'SeDenyNetworkLogonRight'), @('ygtest', 'SeDenyRemoteInteractiveLogonRight'))) {
            $u = User $pair[0]
            if (@((Rights $u.SID)) -notcontains $pair[1]) { AddRight $u.SID $pair[1] }
        }
    }
    Step 'c-src' $false 'create C:\src atomically with BA owner, protected BA/SY Full and ygtest RX here only; refuse drift' {
        $u = User 'ygtest'
        if (-not $u) { return $false }
        AclOK 'C:\src' ('O:BAG:SYD:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)(A;;0x1200a9;;;' + $u.SID.Value + ')') $true
    } {
        AssertNoReparse 'C:\src'
        if (Test-Path -LiteralPath 'C:\src') { throw 'Existing C:\src ACL differs: no automatic migration.' }
        $sddl = 'O:BAG:SYD:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)(A;;0x1200a9;;;' + (User 'ygtest').SID.Value + ')'
        [void][IO.Directory]::CreateDirectory('C:\src', (SecurityObject $sddl $true))
    }

    Step 'ssh-capability' $NoSsh 'install only OpenSSH.Server from Windows Update' {
        (Get-WindowsCapability -Online -Name 'OpenSSH.Server~~~~0.0.1.0').State -eq 'Installed'
    } {
        $r = Add-WindowsCapability -Online -Name 'OpenSSH.Server~~~~0.0.1.0'
        if ($r.RestartNeeded) { throw 'Capability requires a reboot: stop before continuing.' }
    }
    Step 'ssh-directory' $NoSsh 'create an admin-only SSH directory atomically, or refuse an unsafe existing directory' {
        AdminDirectory $sshRoot
    } {
        AssertNoReparse $sshRoot
        if (Test-Path -LiteralPath $sshRoot) { throw 'Existing SSH directory needs review.' }
        [void][IO.Directory]::CreateDirectory($sshRoot, (SecurityObject 'O:BAG:SYD:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)' $true))
    }
    Step 'ssh-first-start' $NoSsh 'disable the SSH firewall rule, start once to generate config/host keys, then stop' {
        (Test-Path -LiteralPath $configPath -PathType Leaf) -and (Test-Path -LiteralPath $hostPub -PathType Leaf)
    } {
        AssertNoReparse $sshRoot
        Get-NetFirewallRule -PolicyStore PersistentStore -Name 'OpenSSH-Server-In-TCP' -ErrorAction SilentlyContinue |
            Disable-NetFirewallRule | Out-Null
        try {
            Start-Service -Name sshd
            $script:initializedSsh = $true
            $wait = [Diagnostics.Stopwatch]::StartNew()
            while (-not (Test-Path -LiteralPath $hostPub -PathType Leaf) -and $wait.Elapsed.TotalSeconds -lt 30) {
                Start-Sleep -Milliseconds 200
            }
            $wait.Stop()
            if (-not (Test-Path -LiteralPath $hostPub -PathType Leaf)) { throw 'Host public key generation timed out.' }
        }
        finally { Stop-Service -Name sshd -ErrorAction SilentlyContinue }
    }
    $keySddl = 'O:BAG:SYD:P(A;;FA;;;BA)(A;;FA;;;SY)'
    Step 'ssh-public-key' $NoSsh 'write approved ASCII public key and protected BA/SY-only ACL (placeholder must be replaced)' {
        if (-not $keyValid) { throw 'Approved public key required.' }
        if (-not (AclOK $keyPath $keySddl $false)) { return $false }
        [IO.File]::ReadAllText($keyPath) -ceq ($PublicKey + "`r`n")
    } {
        AssertNoReparse $keyPath
        if (-not (Test-Path -LiteralPath $keyPath)) {
            $f = [IO.File]::Create($keyPath, 4096, [IO.FileOptions]::None, (SecurityObject $keySddl $false)); $f.Dispose()
        } else { Set-Acl -LiteralPath $keyPath -AclObject (SecurityObject $keySddl $false) }
        [IO.File]::WriteAllText($keyPath, $PublicKey + "`r`n", [Text.Encoding]::ASCII)
    }
    Step 'ssh-config' $NoSsh 'set global AllowUsers/key-only/full sftp path above stock Match, validate before restart' {
        if (-not (Test-Path -LiteralPath $configPath)) { return $false }
        AssertNoReparse $configPath
        $old = [IO.File]::ReadAllText($configPath)
        $old -ceq (ConfigText $old)
    } {
        $old = [IO.File]::ReadAllText($configPath)
        $oldBytes = [IO.File]::ReadAllBytes($configPath)
        $new = ConfigText $old
        try {
            [IO.File]::WriteAllText($configPath, $new, [Text.Encoding]::ASCII)
            $null = & $sshd -t -f $configPath 2>&1
            if ($LASTEXITCODE -ne 0) { throw 'sshd rejected configuration.' }
            $script:initializedSsh = $true
        } catch { [IO.File]::WriteAllBytes($configPath, $oldBytes); throw 'Config validation failed; restored.' }
    }
    Step 'ssh-service' $NoSsh 'validate sshd -t, set Automatic and start/restart only if needed' {
        $s = Get-Service -Name sshd -ErrorAction SilentlyContinue
        if (-not $s -or $s.Status -ne 'Running' -or $s.StartType -ne 'Automatic' -or $script:initializedSsh) { return $false }
        $null = & $sshd -t -f $configPath 2>&1
        if ($LASTEXITCODE -ne 0) { throw 'sshd rejected configuration.' }
        return $true
    } {
        $null = & $sshd -t -f $configPath 2>&1
        if ($LASTEXITCODE -ne 0) { throw 'sshd rejected configuration.' }
        if ((Get-Service -Name sshd).StartType -ne 'Automatic') { Set-Service -Name sshd -StartupType Automatic }
        if ((Get-Service -Name sshd).Status -eq 'Running') { Restart-Service -Name sshd }
        else { Start-Service -Name sshd }
        $script:initializedSsh = $false
    }
    Step 'ssh-firewall' $NoSsh 'create/narrow OpenSSH-Server-In-TCP to inbound Allow TCP 22 Private LocalSubnet, edge traversal blocked' { FirewallOK } {
        if (Get-NetFirewallRule -PolicyStore PersistentStore -Name 'OpenSSH-Server-In-TCP' -ErrorAction SilentlyContinue) {
            Set-NetFirewallRule -PolicyStore PersistentStore -Name 'OpenSSH-Server-In-TCP' -Direction Inbound -Action Allow `
                -Protocol TCP -LocalPort 22 -Profile Private -RemoteAddress LocalSubnet -EdgeTraversalPolicy Block -Enabled True | Out-Null
        } else {
            New-NetFirewallRule -PolicyStore PersistentStore -Name 'OpenSSH-Server-In-TCP' -DisplayName 'OpenSSH Server (sshd)' `
                -Direction Inbound -Action Allow -Protocol TCP -LocalPort 22 -Profile Private -RemoteAddress LocalSubnet -EdgeTraversalPolicy Block -Enabled True | Out-Null
        }
    }
    Step 'private-network' $NoPrivateNetwork 'set every current connection profile to Private' {
        @(Get-NetConnectionProfile | Where-Object { $_.NetworkCategory -ne 'Private' }).Count -eq 0
    } {
        Get-NetConnectionProfile | Where-Object { $_.NetworkCategory -ne 'Private' } |
            Set-NetConnectionProfile -NetworkCategory Private
    }
    Step 'firewall-quiet' $NoFirewallQuiet 'set NotifyOnListen False on Domain,Private,Public' {
        @(Get-NetFirewallProfile -PolicyStore ActiveStore | Where-Object { [string]$_.NotifyOnListen -ne 'False' }).Count -eq 0 -and
        @(Get-NetFirewallProfile -PolicyStore PersistentStore | Where-Object { [string]$_.NotifyOnListen -ne 'False' }).Count -eq 0
    } { Set-NetFirewallProfile -PolicyStore PersistentStore -Profile Domain,Private,Public -NotifyOnListen False }
    Step 'eastern-time' $NoUpdateHours 'set Eastern Standard Time (with DST)' {
        (Get-TimeZone).Id -eq 'Eastern Standard Time'
    } { Set-TimeZone -Id 'Eastern Standard Time' }
    $updateKey = 'HKLM:\SOFTWARE\Microsoft\WindowsUpdate\UX\Settings'
    Step 'update-hours' $NoUpdateHours 'set active hours 8-2 and SmartActiveHoursState=0' {
        (RegValue $updateKey 'ActiveHoursStart') -eq 8 -and (RegValue $updateKey 'ActiveHoursEnd') -eq 2 -and
        (RegValue $updateKey 'SmartActiveHoursState') -eq 0
    } {
        SetReg $updateKey 'ActiveHoursStart' 8 'DWord'
        SetReg $updateKey 'ActiveHoursEnd' 2 'DWord'
        SetReg $updateKey 'SmartActiveHoursState' 0 'DWord'
    }
    Step 'ac-power' $NoPower 'set AC sleep, hibernate and monitor timeouts to zero' {
        @((PowerValues) | Where-Object { $_ -ne 0 }).Count -eq 0
    } {
        foreach ($setting in @('standby-timeout-ac', 'hibernate-timeout-ac', 'monitor-timeout-ac')) {
            $null = & 'C:\Windows\System32\powercfg.exe' /change $setting 0 2>&1
            if ($LASTEXITCODE -ne 0) { throw 'Power change failed.' }
        }
    }
    Step 'computer-name' $false ('rename to ' + $targetName) {
        (RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\ComputerName\ComputerName' 'ComputerName') -eq $targetName
    } { Rename-Computer -NewName $targetName -Force | Out-Null }
    Step 'autologon' $NoAutologon 'store random ygtest password only via LSA; enable ygtest sign-in; remove plaintext value by name' {
        $stamp = PasswordStamp
        $stamp -and (RegValue $stateKey 'AutologonPasswordStamp') -eq $stamp -and (NoPlainPassword) -and
        (RegValue $winlogon 'AutoAdminLogon') -eq '1' -and (RegValue $winlogon 'DefaultUserName') -eq 'ygtest' -and
        (RegValue $winlogon 'DefaultDomainName') -eq $targetName
    } {
        $stamp = PasswordStamp
        # A receipt avoids retrieving a credential to compare it. Never reset a password on a clean rerun.
        if ((RegValue $stateKey 'AutologonPasswordStamp') -ne $stamp) {
            if (-not $script:testPassword) {
                $script:testPassword = NewPassword
                Set-LocalUser -Name 'ygtest' -Password $script:testPassword
            }
            StoreAutologonPassword $script:testPassword
            SetReg $stateKey 'AutologonPasswordStamp' (PasswordStamp)
        }
        if (-not (NoPlainPassword)) { Remove-ItemProperty -LiteralPath $winlogon -Name 'DefaultPassword' }
        SetReg $winlogon 'DefaultUserName' 'ygtest'
        SetReg $winlogon 'DefaultDomainName' $targetName
        SetReg $winlogon 'AutoAdminLogon' '1'
        if (-not (NoPlainPassword)) { throw 'Plaintext password value present.' }
        if ($script:testPassword) { $script:testPassword.Dispose(); $script:testPassword = $null }
    }
    $oobe = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\OOBE'
    Step 'privacy-screen' $NoAutologon 'set DisablePrivacyExperience=1 for first automatic sign-in' {
        (RegValue $oobe 'DisablePrivacyExperience') -eq 1
    } { SetReg $oobe 'DisablePrivacyExperience' 1 'DWord' }

    $script:step = 'identity'
    $addresses = @(Get-NetIPAddress | Where-Object {
        $_.AddressState -eq 'Preferred' -and $_.IPAddress -notlike '127.*' -and $_.IPAddress -notlike '169.254.*' -and
        $_.IPAddress -ne '0.0.0.0' -and $_.IPAddress -ne '::1' -and $_.IPAddress -ne '::' -and
        $_.IPAddress -notlike 'fe[89ab]*:*'
    } | Sort-Object InterfaceIndex, IPAddress | Select-Object -ExpandProperty IPAddress -Unique)
    $ip = 'unavailable'
    if ($addresses.Count) { $ip = $addresses -join ',' }
    $fingerprint = 'unavailable'
    if (Test-Path -LiteralPath $hostPub) {
        AssertNoReparse $hostPub
        # Only the public host key is passed to ssh-keygen; never read a private host key.
        $fp = & 'C:\Windows\System32\OpenSSH\ssh-keygen.exe' -l -E sha256 -f $hostPub 2>&1
        if ($LASTEXITCODE -ne 0 -or ($fp -join ' ') -notmatch 'SHA256:[A-Za-z0-9+/]+') { throw 'Fingerprint unavailable.' }
        $fingerprint = $Matches[0]
    }
    if (-not $CheckOnly -and (-not $addresses.Count -or (-not $NoSsh -and $fingerprint -eq 'unavailable'))) {
        throw 'No usable address or required SSH fingerprint: no success/reboot.'
    }
    if ($CheckOnly) {
        Status 'skipped' 'restart' 'CheckOnly: would restart after 60 seconds'
        $currentName = [Environment]::MachineName
        Write-Output "checkonly, would be $targetName on $currentName $ip $fingerprint"
        if ($script:failed) { exit 1 }
    } else {
        if ($script:failed) { exit 1 }
        # Schedule only after all readbacks pass. shutdown.exe does not sleep/block this process.
        $null = & 'C:\Windows\System32\shutdown.exe' /r /t 60 /d p:4:1 /c 'YouGame test PC bootstrap complete' 2>&1
        if ($LASTEXITCODE -ne 0) { $script:step = 'restart'; throw 'Restart scheduling failed.' }
        Status 'changed' 'restart' 'scheduled in 60 seconds'
        Write-Output "done, $targetName $ip $fingerprint"
    }
} catch {
    if (-not $script:failed) { Status 'FAIL' $script:step 'stopped; no reboot, no exception dump' }
    exit 1
} finally {
    if ($script:testPassword) { $script:testPassword.Dispose() }
    if ($script:policy -ne [IntPtr]::Zero) { [void]$script:native::LsaClose($script:policy) }
}
