# Native Windows PS 5.1/7 synthetic transports. Never reads/writes real user PATH.
$ErrorActionPreference = 'Stop'
if ($env:OS -ne 'Windows_NT') { throw 'test-install.ps1 requires native Windows' }
$root = Split-Path -Parent $PSScriptRoot
$installer = [IO.File]::ReadAllText((Join-Path $root 'install.ps1'))
$work = Join-Path ([IO.Path]::GetTempPath()) ('secret-installer-tests-' + [Guid]::NewGuid().ToString('N'))
# setup-go can leave several go.exe on PATH; use the first, as the shell would.
$go = (Get-Command go -CommandType Application -TotalCount 1).Source
$names = @('HOME', 'USERPROFILE', 'LOCALAPPDATA', 'APPDATA', 'PATH', 'TEMP', 'TMP', 'SECRET_VERSION',
    'SECRET_RELEASE_COMMIT', 'INSTALL_DIR', 'SECRET_INSTALL_MODE', 'SECRET_INSTALL_FIXTURES', 'SECRET_INSTALL_LOG',
    'SECRET_INSTALL_LATEST', 'SECRET_INSTALL_ASSET', 'SECRET_INSTALL_READY', 'GOCACHE', 'GOMODCACHE', 'GOTOOLCHAIN', 'GOENV', 'GOWORK', 'CGO_ENABLED')
$saved = @{}
foreach ($name in $names) { $saved[$name] = [Environment]::GetEnvironmentVariable($name, 'Process') }
$global:SecretTest_fakeUserPath = '%USERPROFILE%\synthetic-existing'
$global:SecretTest_pathWrites = 0
$global:SecretTest_environmentChanges = 0
$global:SecretTest_nativeMachine = [uint16]0 # Exercise the existing environment fallback by default.
$originalProcessPath = $env:PATH
# Registry access is shadowed only in this test process. File access stays native.
function Get-TestSha256([string]$path) {
    $stream = [IO.File]::OpenRead($path)
    try { $sha = [Security.Cryptography.SHA256]::Create(); try { -join ($sha.ComputeHash($stream) | ForEach-Object { $_.ToString('x2') }) } finally { $sha.Dispose() } }
    finally { $stream.Dispose() }
}

function Get-Item {
    [CmdletBinding()] param([string]$LiteralPath, [switch]$Force)
    if ($LiteralPath -eq 'HKCU:\Environment') {
        $key = New-Object PSObject
        $key | Add-Member ScriptMethod GetValue {
            param($name, $default, $options)
            if ($name -ne 'Path' -or $options -ne [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames) { throw 'unexpected registry read' }
            return $global:SecretTest_fakeUserPath
        }
        return $key
    }
    if ($LiteralPath.StartsWith('HKCU:')) { throw 'unexpected registry read' }
    Microsoft.PowerShell.Management\Get-Item -LiteralPath $LiteralPath -Force:$Force
}
function New-ItemProperty {
    [CmdletBinding()] param($LiteralPath, $Name, $Value, $PropertyType, [switch]$Force)
    if ($LiteralPath -ne 'HKCU:\Environment' -or $Name -ne 'Path' -or $PropertyType -ne 'ExpandString') { throw 'unexpected registry write' }
    $global:SecretTest_fakeUserPath = $Value; $global:SecretTest_pathWrites++
}
function Assert-True($condition, $message) { if (-not $condition) { throw "FAIL: $message" } }
# Shadow native detection and broadcasting, just as registry access is shadowed.
function Get-SecretNativeMachine { return $global:SecretTest_nativeMachine }
function Send-SecretEnvironmentChange {
    Assert-True ($global:SecretTest_environmentChanges -eq ($global:SecretTest_pathWrites - 1)) 'broadcast without a new user PATH write'
    $global:SecretTest_environmentChanges++
}
function Report-SecretInstallFailure([string]$category, [string]$types, [string]$hresults) {
    Assert-True ($category -cmatch '\A[a-z-]+\z') 'unsafe installer diagnostic category'
    Assert-True ($types -cmatch '\A[A-Za-z0-9_.+,]+\z') 'unsafe installer diagnostic type'
    Assert-True ($hresults -cmatch '\A[0-9A-F,]+\z') 'unsafe installer diagnostic HRESULT'
    $global:SecretTest_lastInstallFailure = "stage=$category; types=$types; hresults=$hresults"
}
function New-TestPrivateDirectory([string]$path) {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent().User
    $acl = New-Object Security.AccessControl.DirectorySecurity
    $acl.SetOwner($identity); $acl.SetAccessRuleProtection($true, $false)
    foreach ($sid in @($identity.Value, 'S-1-5-18', 'S-1-5-32-544')) {
        $principal = New-Object Security.Principal.SecurityIdentifier($sid)
        $rule = New-Object Security.AccessControl.FileSystemAccessRule($principal, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')
        $acl.AddAccessRule($rule)
    }
    if ($PSVersionTable.PSEdition -eq 'Core') {
        [IO.FileSystemAclExtensions]::Create([IO.DirectoryInfo]::new($path), $acl)
    } else { [IO.Directory]::CreateDirectory($path, $acl) | Out-Null }
}
function Get-TestAclState([string]$path) {
    $acl = Get-Acl -LiteralPath $path
    # Compare explicit ACE sets, not Windows SDDL spelling/order or re-inherited
    # entries. Numeric rights/flags also avoid FA versus hexadecimal formatting.
    $keys = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach ($rule in $acl.GetAccessRules($true, $false, [Security.Principal.SecurityIdentifier])) {
        $key = '{0}|{1}|{2}|{3}|{4}' -f $rule.IdentityReference.Value, [long]$rule.FileSystemRights, [int]$rule.AccessControlType, [int]$rule.InheritanceFlags, [int]$rule.PropagationFlags
        [void]$keys.Add($key)
    }
    [string[]]$rules = @(foreach ($key in $keys) { $key })
    [Array]::Sort($rules, [StringComparer]::Ordinal)
    [pscustomobject]@{
        Owner = $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value
        Group = $acl.GetGroup([Security.Principal.SecurityIdentifier]).Value
        Protected = $acl.AreAccessRulesProtected
        Rules = $rules
    }
}
function Assert-TestAclState([string]$path, $expected, [string]$message) {
    $actual = Get-TestAclState $path
    Assert-True ($actual.Owner -ceq $expected.Owner) "$message (owner)"
    Assert-True ($actual.Group -ceq $expected.Group) "$message (group)"
    Assert-True ($actual.Protected -eq $expected.Protected) "$message (protection)"
    Assert-True ($actual.Rules.Count -eq $expected.Rules.Count) "$message (explicit ACE count)"
    for ($index = 0; $index -lt $actual.Rules.Count; $index++) {
        Assert-True ($actual.Rules[$index] -ceq $expected.Rules[$index]) "$message (explicit ACE)"
    }
}
function Invoke-TestInstaller([string[]]$Arguments = @(), [switch]$ExpectedSuccess) {
    $global:SecretTest_lastInstallFailure = $null
    try { & ([scriptblock]::Create($installer)) @Arguments | Out-String } catch {
        if ($ExpectedSuccess) {
            if ($global:SecretTest_lastInstallFailure) { Write-Host "secret installer diagnostic: $global:SecretTest_lastInstallFailure" }
            else { Write-Host 'secret installer diagnostic: stage=bootstrap' }
        }
        throw
    }
}
function Expect-Failure([string]$label, [string[]]$Arguments = @(), [string]$ExpectedMessage = '') {
    $before = $global:SecretTest_pathWrites; $beforeBroadcasts = $global:SecretTest_environmentChanges; $failed = $false
    try { Invoke-TestInstaller $Arguments | Out-Null } catch {
        $failed = $true
        if ($ExpectedMessage) { Assert-True ($_.Exception.Message -ceq $ExpectedMessage) "$label had the wrong diagnostic" }
    }
    Assert-True $failed "$label accepted"
    Assert-True ($global:SecretTest_pathWrites -eq $before) "$label changed user PATH"
    Assert-True ($global:SecretTest_environmentChanges -eq $beforeBroadcasts) "$label broadcast an environment change"
    Assert-True (-not (Test-Path -LiteralPath (Join-Path $env:INSTALL_DIR 'secret.exe'))) "$label published binary"
    if (Test-Path -LiteralPath $env:INSTALL_DIR) {
        Assert-True (@(Get-ChildItem -LiteralPath $env:INSTALL_DIR -Force).Count -eq 0) "$label left scratch/lock"
    }
    Write-Output "PASS $label"
}
try {
    New-TestPrivateDirectory $work
    foreach ($name in @('home', 'source', 'fixtures', 'tools', 'temp', 'modules', 'build-cache')) { New-TestPrivateDirectory (Join-Path $work $name) }
    $source = Join-Path $work 'source\transport.go'
    # Native fake curl and release payloads share synthetic source. No Go subprocess is available to the installer.
    [IO.File]::WriteAllText($source, @'
package main
import (
 "encoding/json"
 "fmt"
 "os"
 "path/filepath"
 "strings"
 "time"
)
func die() { os.Exit(9) }
func val(args []string, flag string) string { for i,v := range args { if v == flag && i+1<len(args) { return args[i+1] } }; return "" }
var version = "1.0.0"
func main() {
 args:=os.Args[1:]; mode:=os.Getenv("SECRET_INSTALL_MODE")
 versionArg:="--version"; if strings.HasPrefix(version,"0.4.") { versionArg="version" }
 if len(args)==1 && args[0]==versionArg { if mode=="version" { fmt.Println("secret 9.9.9 (go)") } else { fmt.Println("secret "+version+" (go)") }; return }
 log,_:=os.OpenFile(os.Getenv("SECRET_INSTALL_LOG"), os.O_CREATE|os.O_APPEND|os.O_WRONLY,0600)
 if log!=nil { b,_:=json.Marshal(args); log.Write(append(b,'\n')); log.Close() }
 if strings.HasPrefix(filepath.Base(os.Args[0]),"curl") {
  if val(args,"--proto")!="=https" || val(args,"--proto-redir")!="=https" || val(args,"--max-redirs")!="0" || val(args,"--connect-timeout")!="10" || val(args,"--max-time")!="60" { die() }
  body:=val(args,"--output"); header:=val(args,"--dump-header"); url:=args[len(args)-1]

  os.WriteFile(body,nil,0600); os.WriteFile(header,[]byte("HTTP/1.1 200 OK\r\n\r\n"),0600)
  if strings.HasSuffix(url,"/latest") {
   location:="https://github.com/avhn/secret/releases/tag/v1.0.0"
   if os.Getenv("SECRET_INSTALL_LATEST")!="" { location=os.Getenv("SECRET_INSTALL_LATEST") }
   os.WriteFile(header,[]byte("Location: "+location+"\r\n"),0600); fmt.Print("302"); return
  }
  if mode=="network" || mode=="interrupted" { os.WriteFile(body,[]byte("partial"),0600); die() }
  if mode=="oversize" { os.WriteFile(body,make([]byte,4097),0600); fmt.Print("200"); return }
  if mode=="redirect" || mode=="redirect-loop" {
   url="https://attacker.invalid/asset"; if mode=="redirect-loop" { url="https://release-assets.githubusercontent.com/asset" }
   os.WriteFile(header,[]byte("Location: "+url+"\r\n"),0600); fmt.Print("302"); return
  }
  if mode=="stall" { os.WriteFile(os.Getenv("SECRET_INSTALL_READY"),nil,0600); time.Sleep(120*time.Second) }
  name:=url[strings.LastIndex(url,"/")+1:]; b:=[]byte("synthetic bundle")
  if !strings.HasPrefix(name,"sha256-") { var err error; b,err=os.ReadFile(filepath.Join(os.Getenv("SECRET_INSTALL_FIXTURES"),name)); if err!=nil { die() } }
  if mode=="corrupt" && name==os.Getenv("SECRET_INSTALL_ASSET") { b=[]byte("corruption") }
  os.WriteFile(body,b,0600); fmt.Print("200"); return
 }
 die()
}
'@)
    $env:HOME = Join-Path $work 'home'; $env:USERPROFILE = $env:HOME
    $env:LOCALAPPDATA = $env:HOME; $env:APPDATA = $env:HOME
    $env:TEMP = Join-Path $work 'temp'; $env:TMP = $env:TEMP
    $env:GOMODCACHE = Join-Path $work 'modules'; $env:GOCACHE = Join-Path $work 'build-cache'
    $env:GOTOOLCHAIN = 'local'; $env:GOENV = 'off'; $env:GOWORK = 'off'; $env:CGO_ENABLED = '0'
    $transport = Join-Path $work 'tools\curl.exe'
    & $go build -trimpath -buildvcs=false -o $transport $source
    if ($LASTEXITCODE -ne 0) { throw 'synthetic helper build failed' }
    $env:PATH = Join-Path $work 'tools'
    $env:SECRET_VERSION = '1.0.0'; $env:SECRET_RELEASE_COMMIT = $null
    $env:SECRET_INSTALL_FIXTURES = Join-Path $work 'fixtures'
    $env:SECRET_INSTALL_LOG = Join-Path $work 'transport.log'
    $env:SECRET_INSTALL_READY = Join-Path $work 'ready'
    $architecture = $env:PROCESSOR_ARCHITECTURE
    if ($env:PROCESSOR_ARCHITEW6432) { $architecture = $env:PROCESSOR_ARCHITEW6432 }
    $cpu = 'amd64'; if ($architecture -eq 'ARM64') { $cpu = 'arm64' }
    $env:SECRET_INSTALL_ASSET = "secret-v1.0.0-windows-$cpu.exe"
    $env:INSTALL_DIR = Join-Path $work "bin with 'quote and space"
    foreach ($system in @('darwin', 'linux', 'windows')) {
        foreach ($arch in @('amd64', 'arm64')) {
            $suffix = ''; if ($system -eq 'windows') { $suffix = '.exe' }
            Copy-Item -LiteralPath $transport -Destination (Join-Path $env:SECRET_INSTALL_FIXTURES "secret-v1.0.0-$system-$arch$suffix")
        }
    }
    [IO.File]::WriteAllText((Join-Path $env:SECRET_INSTALL_FIXTURES 'secret-v1.0.0-desktop.mcpb'), 'synthetic bundle')
    [IO.File]::WriteAllText((Join-Path $env:SECRET_INSTALL_FIXTURES 'server.json'), '{}')
    $manifest = Join-Path $env:SECRET_INSTALL_FIXTURES 'checksums-v1.0.0.txt'
    $files = @(Get-ChildItem -LiteralPath $env:SECRET_INSTALL_FIXTURES | Sort-Object Name)
    $records = @($files | ForEach-Object { (Get-TestSha256 $_.FullName) + '  ' + $_.Name })
    [IO.File]::WriteAllText($manifest, ($records -join "`n") + "`n", [Text.Encoding]::ASCII)
    $nextFixtures = Join-Path $work 'fixtures-next'; New-TestPrivateDirectory $nextFixtures
    $nextBinary = Join-Path $work 'source\next.exe'
    & $go build -trimpath -buildvcs=false '-ldflags=-X main.version=1.0.1' -o $nextBinary $source
    if ($LASTEXITCODE -ne 0) { throw 'second synthetic release build failed' }
    foreach ($file in $files) {
        $nextName = $file.Name.Replace('v1.0.0', 'v1.0.1')
        $input = $file.FullName
        if ($file.Name -like 'secret-*-windows-*.exe') { $input = $nextBinary }
        Copy-Item -LiteralPath $input -Destination (Join-Path $nextFixtures $nextName)
    }
    $nextRecords = @(Get-ChildItem -LiteralPath $nextFixtures | Sort-Object Name | ForEach-Object {
        (Get-TestSha256 $_.FullName) + '  ' + $_.Name
    })
    [IO.File]::WriteAllText((Join-Path $nextFixtures 'checksums-v1.0.1.txt'), ($nextRecords -join "`n") + "`n", [Text.Encoding]::ASCII)
    $legacyFixtures = Join-Path $work 'fixtures-legacy'; New-TestPrivateDirectory $legacyFixtures
    $legacyBinary = Join-Path $work 'source\legacy.exe'
    & $go build -trimpath -buildvcs=false '-ldflags=-X main.version=0.4.1' -o $legacyBinary $source
    if ($LASTEXITCODE -ne 0) { throw 'legacy synthetic release build failed' }
    foreach ($file in $files) {
        $legacyName = $file.Name.Replace('v1.0.0', 'v0.4.1')
        $input = $file.FullName
        if ($file.Name -like 'secret-*-windows-*.exe') { $input = $legacyBinary }
        Copy-Item -LiteralPath $input -Destination (Join-Path $legacyFixtures $legacyName)
    }
    $legacyRecords = @(Get-ChildItem -LiteralPath $legacyFixtures | Sort-Object Name | ForEach-Object {
        (Get-TestSha256 $_.FullName) + '  ' + $_.Name
    })
    [IO.File]::WriteAllText((Join-Path $legacyFixtures 'checksums-v0.4.1.txt'), ($legacyRecords -join "`n") + "`n", [Text.Encoding]::ASCII)
    $output = Invoke-TestInstaller -Arguments @('--help')
    Assert-True ($output.Contains('latest') -and -not (Test-Path -LiteralPath $env:SECRET_INSTALL_LOG)) 'help had side effects'
    Expect-Failure 'unknown argument' -Arguments @('--unknown')
    Expect-Failure 'unknown argument after help' -Arguments @('--help', '--unknown')
    foreach ($pin in @('latest', '0.03.0', '1.2.3-rc1', '../1.0.0', 'vv1.0.0')) {
        $env:SECRET_VERSION = $pin; Expect-Failure "version pin $pin"
    }
    $env:SECRET_VERSION = '1.0.0'
    foreach ($pin in @('bad', ('A' * 40), ('a' * 39))) {
        $env:SECRET_RELEASE_COMMIT = $pin; Expect-Failure 'invalid commit pin'
    }
    $env:SECRET_RELEASE_COMMIT = $null
    $safeInstallDir = $env:INSTALL_DIR
    try {
        $env:INSTALL_DIR = Join-Path $work '%LOCALAPPDATA%\secret'
        Expect-Failure 'percent in resolved directory' -ExpectedMessage 'secret: install directory must not contain %'
        Assert-True (-not (Test-Path -LiteralPath (Join-Path $work '%LOCALAPPDATA%'))) 'percent rejection created a directory'
        Assert-True (-not (Test-Path -LiteralPath $env:SECRET_INSTALL_LOG)) 'percent rejection called a transport'
        Assert-True ($global:SecretTest_pathWrites -eq 0 -and $env:PATH -ceq (Join-Path $work 'tools')) 'percent rejection changed PATH'
    } finally { $env:INSTALL_DIR = $safeInstallDir }
    $env:SECRET_RELEASE_COMMIT = 'b' * 40; Expect-Failure 'wrong commit pin'
    Expect-Failure 'conflicting commit pins' -Arguments @('--commit', ('a' * 40))
    $env:SECRET_RELEASE_COMMIT = $null
    $emulatedProcess = @{
        Architecture = $env:PROCESSOR_ARCHITECTURE; Wow = $env:PROCESSOR_ARCHITEW6432
        Asset = $env:SECRET_INSTALL_ASSET; Mode = $env:SECRET_INSTALL_MODE; Machine = $global:SecretTest_nativeMachine
    }
    try {
        $env:PROCESSOR_ARCHITECTURE = 'AMD64'; $env:PROCESSOR_ARCHITEW6432 = 'AMD64'
        $global:SecretTest_nativeMachine = [uint16]0xaa64
        $env:SECRET_INSTALL_ASSET = 'secret-v1.0.0-windows-arm64.exe'
        # Stop at checksum validation: an x64 runner cannot execute Arm64 code,
        # but the transport log must prove native, not process, asset selection.
        $env:SECRET_INSTALL_MODE = 'corrupt'
        [IO.File]::Delete($env:SECRET_INSTALL_LOG)
        Expect-Failure 'native Arm64 with an AMD64 PowerShell process'
        $selectionLog = [IO.File]::ReadAllText($env:SECRET_INSTALL_LOG)
        Assert-True ($selectionLog.Contains('https://github.com/avhn/secret/releases/download/v1.0.0/secret-v1.0.0-windows-arm64.exe')) 'emulated AMD64 process did not select Arm64 asset'
        Assert-True (-not $selectionLog.Contains('https://github.com/avhn/secret/releases/download/v1.0.0/secret-v1.0.0-windows-amd64.exe')) 'emulated AMD64 process selected process architecture'
        Write-Output 'PASS native Arm64 overrides AMD64 process architecture'
    } finally {
        $env:PROCESSOR_ARCHITECTURE = $emulatedProcess.Architecture
        $env:PROCESSOR_ARCHITEW6432 = $emulatedProcess.Wow
        $env:SECRET_INSTALL_ASSET = $emulatedProcess.Asset; $env:SECRET_INSTALL_MODE = $emulatedProcess.Mode
        $global:SecretTest_nativeMachine = $emulatedProcess.Machine
    }
    foreach ($mode in @('corrupt', 'network', 'interrupted', 'oversize', 'redirect', 'redirect-loop', 'version')) {
        $env:SECRET_INSTALL_MODE = $mode; Expect-Failure $mode
    }
    $env:SECRET_INSTALL_MODE = $null
    # Checksum a deliberately wrong PE machine to prove pre-execution inspection.
    $nativeAsset = Join-Path $env:SECRET_INSTALL_FIXTURES $env:SECRET_INSTALL_ASSET
    $nativeBytes = [IO.File]::ReadAllBytes($nativeAsset)
    $wrongBytes = [byte[]]$nativeBytes.Clone()
    $peOffset = [BitConverter]::ToUInt32($wrongBytes, 0x3c)
    $wrongMachine = [uint16]0xaa64; if ($cpu -eq 'arm64') { $wrongMachine = [uint16]0x8664 }
    [BitConverter]::GetBytes($wrongMachine).CopyTo($wrongBytes, $peOffset + 4)
    [IO.File]::WriteAllBytes($nativeAsset, $wrongBytes)
    $wrongRecords = @($files | ForEach-Object { (Get-TestSha256 $_.FullName) + '  ' + $_.Name })
    [IO.File]::WriteAllText($manifest, ($wrongRecords -join "`n") + "`n", [Text.Encoding]::ASCII)
    Expect-Failure 'wrong PE architecture'
    [IO.File]::WriteAllBytes($nativeAsset, $nativeBytes)
    [IO.File]::WriteAllText($manifest, ($records -join "`n") + "`n", [Text.Encoding]::ASCII)
    $oldArchitecture = $env:PROCESSOR_ARCHITECTURE; $oldWow = $env:PROCESSOR_ARCHITEW6432
    try {
        $env:PROCESSOR_ARCHITECTURE = 'unsupported'; $env:PROCESSOR_ARCHITEW6432 = $null
        Expect-Failure 'unsupported platform'
    } finally { $env:PROCESSOR_ARCHITECTURE = $oldArchitecture; $env:PROCESSOR_ARCHITEW6432 = $oldWow }
    $originalManifest = [IO.File]::ReadAllBytes($manifest)
    [IO.File]::WriteAllText($manifest, ([IO.File]::ReadAllText($manifest).TrimEnd("`n")), [Text.Encoding]::ASCII)
    Expect-Failure 'missing final newline'; [IO.File]::WriteAllBytes($manifest, $originalManifest)
    foreach ($bad in @(($records[0] + "`n" + ($records -join "`n") + "`n"),
            (($records -join "`n").Replace('  ', ' ') + "`n"),
            (($records[1..7] -join "`n") + "`n"))) {
        [IO.File]::WriteAllText($manifest, $bad, [Text.Encoding]::ASCII)
        Expect-Failure 'malformed or duplicate checksum records'
    }
    [IO.File]::WriteAllBytes($manifest, $originalManifest)
    $env:SECRET_VERSION = $null
    foreach ($redirect in @('http://github.com/avhn/secret/releases/tag/v1.0.0',
            'https://github.com/other/secret/releases/tag/v1.0.0',
            'https://github.com/avhn/secret/releases/tag/v01.2.3',
            'https://github.com/avhn/secret/releases/tag/v1.0.0?x=1',
            'https://github.com/avhn/secret/releases/tag/v1.0.0-rc1',
            'https://github.com@evil.invalid/avhn/secret/releases/tag/v1.0.0',
            "https://github.com/avhn/secret/releases/tag/v1.0.0`r`nLocation: https://evil.invalid/")) {
        $env:SECRET_INSTALL_LATEST = $redirect; Expect-Failure 'invalid latest redirect'
    }
    $env:SECRET_INSTALL_LATEST = $null
    $env:SECRET_VERSION = '1.0.0'
    Expect-Failure 'conflicting version pins' -Arguments @('--version', '1.0.1')
    $missing = Join-Path $env:SECRET_INSTALL_FIXTURES $env:SECRET_INSTALL_ASSET
    [IO.File]::Move($missing, ($missing + '.missing'))
    try { Expect-Failure 'missing release asset' } finally { [IO.File]::Move(($missing + '.missing'), $missing) }
    # Each fault owns a fresh directory. Never restore serialized ACLs or mutate
    # the primary installation's permissions between otherwise independent cases.
    $primaryInstallDir = $env:INSTALL_DIR
    foreach ($sid in @('S-1-1-0', 'S-1-5-32-545', 'S-1-5-11',
            'S-1-5-21-111111111-222222222-333333333-4242')) {
        foreach ($rights in @('Modify', 'AppendData', 'DeleteSubdirectoriesAndFiles')) {
            $caseDirectory = Join-Path $work ('dacl-deny-' + [Guid]::NewGuid().ToString('N'))
            New-TestPrivateDirectory $caseDirectory
            try {
                $env:INSTALL_DIR = $caseDirectory
                $unsafeAcl = Get-Acl -LiteralPath $caseDirectory
                $principal = New-Object Security.Principal.SecurityIdentifier($sid)
                $unsafeRule = New-Object Security.AccessControl.FileSystemAccessRule($principal, $rights, 'Allow')
                $unsafeAcl.AddAccessRule($unsafeRule); Set-Acl -LiteralPath $caseDirectory -AclObject $unsafeAcl
                $unsafeState = Get-TestAclState $caseDirectory
                Expect-Failure "unsafe destination DACL $sid $rights"
                Assert-TestAclState $caseDirectory $unsafeState 'DACL rejection rewrote existing permissions'
            } finally {
                $env:INSTALL_DIR = $primaryInstallDir
                Remove-Item -LiteralPath $caseDirectory -Recurse -Force
            }
        }
    }
    # Existing destinations are never repaired, aliases are refused, stale locks stay.
    if (-not (Test-Path -LiteralPath $env:INSTALL_DIR)) { New-TestPrivateDirectory $env:INSTALL_DIR }
    $lock = Join-Path $env:INSTALL_DIR '.secret.install-lock'
    [IO.File]::WriteAllText($lock, 'stale token')
    $failed = $false; try { Invoke-TestInstaller | Out-Null } catch { $failed = $true }
    Assert-True ($failed -and [IO.File]::ReadAllText($lock) -ceq 'stale token') 'stale lock stolen'
    [IO.File]::Delete($lock)
    $aliasTarget = Join-Path $work 'aliased destination'
    New-TestPrivateDirectory $aliasTarget
    [IO.Directory]::Delete($env:INSTALL_DIR)
    New-Item -ItemType Junction -Path $env:INSTALL_DIR -Target $aliasTarget | Out-Null
    Expect-Failure 'reparse destination'
    # Remove the junction only, never its target.
    [IO.Directory]::Delete($env:INSTALL_DIR)
    New-TestPrivateDirectory $env:INSTALL_DIR
    # A normal existing user-owned directory may inherit safe ACEs from its parent.
    # Accept that DACL without protecting or otherwise rewriting it.
    $inheritedAcl = Get-Acl -LiteralPath $env:INSTALL_DIR
    $inheritedAcl.SetAccessRuleProtection($false, $true)
    Set-Acl -LiteralPath $env:INSTALL_DIR -AclObject $inheritedAcl
    $inheritedAcl = Get-Acl -LiteralPath $env:INSTALL_DIR
    Assert-True (-not $inheritedAcl.AreAccessRulesProtected) 'test destination unexpectedly protected'
    $originalAclState = Get-TestAclState $env:INSTALL_DIR
    $env:SECRET_RELEASE_COMMIT = $null
    $env:SECRET_VERSION = $null
    # Real iex evaluation with registry operations shadowed in this test scope.
    $output = $installer | Invoke-Expression | Out-String
    $target = Join-Path $env:INSTALL_DIR 'secret.exe'
    Assert-True (Test-Path -LiteralPath $target) 'valid install absent'
    $currentUserSID = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    Assert-True ((Get-Acl -LiteralPath $target).GetOwner([Security.Principal.SecurityIdentifier]).Value -ceq $currentUserSID) 'first install owner is not the current user'
    Write-Output 'PASS first install current-user owner'
    Assert-True (-not $output.Contains('synthetic authenticated status')) 'installer printed authentication status output'
    Assert-TestAclState $env:INSTALL_DIR $originalAclState 'installer rewrote safe inherited DACL'
    Assert-True ($output.Contains($target) -and $output.Contains("--store 'file:C:\ABSOLUTE\STORE'")) 'missing absolute registration'
    $registration = ($output -split "`r?`n" | Where-Object { $_.StartsWith('claude mcp add ') })
    $tokens = $null; $parseErrors = $null
    $ast = [Management.Automation.Language.Parser]::ParseInput($registration, [ref]$tokens, [ref]$parseErrors)
    Assert-True ($parseErrors.Count -eq 0) 'quoted registration parse failure'
    $command = $ast.EndBlock.Statements[0].PipelineElements[0]
    Assert-True ($command.CommandElements[9].Value -ceq $target) 'quoted registration changed binary argv'
    Assert-True ($global:SecretTest_pathWrites -eq 1 -and $global:SecretTest_fakeUserPath -ceq ('%USERPROFILE%\synthetic-existing;' + $env:INSTALL_DIR)) 'user PATH changed beyond destination'
    Assert-True ($global:SecretTest_environmentChanges -eq 1) 'changed user PATH did not broadcast exactly once'
    $held = [IO.File]::Open($target, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
    $mtime = (Get-Item -LiteralPath $target).LastWriteTimeUtc
    try {
        # The open handle denies replacement, proving no-op preserves file identity.
        $env:SECRET_INSTALL_MODE = 'version'
        $noop = Invoke-TestInstaller -ExpectedSuccess
        Assert-True ($noop.Contains('secret 1.0.0 is already installed at')) 'missing no-op message'
        # File invocation retains the same synthetic registry wrappers and HOME.
        $fileOutput = & (Join-Path $root 'install.ps1') --version 1.0.0 --dir $env:INSTALL_DIR | Out-String
        Assert-True ($fileOutput.Contains('secret 1.0.0 is already installed at')) 'file parameters were not forwarded'
        Assert-True ((Get-Item -LiteralPath $target).LastWriteTimeUtc -eq $mtime) 'no-op changed mtime'
        Assert-True ($global:SecretTest_pathWrites -eq 1 -and $global:SecretTest_environmentChanges -eq 1) 'no-op changed PATH'
    } finally { $held.Dispose(); $env:SECRET_INSTALL_MODE = $null }
    $firstFixtures = $env:SECRET_INSTALL_FIXTURES
    $firstDigest = (Get-TestSha256 $target)
    $env:SECRET_INSTALL_FIXTURES = $nextFixtures
    $env:SECRET_INSTALL_LATEST = 'https://github.com/avhn/secret/releases/tag/v1.0.1'
    $upgraded = Invoke-TestInstaller -ExpectedSuccess
    Assert-True ($upgraded.Contains('Installed secret 1.0.1 at')) 'latest upgrade absent'
    Assert-True ((Get-TestSha256 $target) -cne $firstDigest) 'upgrade payloads are identical'
    $env:SECRET_INSTALL_FIXTURES = $firstFixtures
    $env:SECRET_VERSION = 'v1.0.0'
    [IO.File]::Delete($env:SECRET_INSTALL_LOG)
    Invoke-TestInstaller -Arguments @('--version', '1.0.0') -ExpectedSuccess | Out-Null
    Assert-True (-not [IO.File]::ReadAllText($env:SECRET_INSTALL_LOG).Contains('/latest')) 'pin resolved latest'
    Assert-True ((Get-TestSha256 $target) -ceq $firstDigest) 'explicit rollback failed'
    $env:SECRET_VERSION = '0.4.1'; $env:SECRET_INSTALL_FIXTURES = $legacyFixtures
    Invoke-TestInstaller -ExpectedSuccess | Out-Null
    Assert-True ((Get-TestSha256 $target) -ceq (Get-TestSha256 $legacyBinary)) 'pre-alias release rollback failed'
    $env:SECRET_VERSION = '1.0.0'; $env:SECRET_INSTALL_FIXTURES = $firstFixtures
    Invoke-TestInstaller -ExpectedSuccess | Out-Null
    $env:SECRET_VERSION = $null; $env:SECRET_INSTALL_LATEST = $null
    $before = (Get-TestSha256 $target)
    [IO.File]::AppendAllText($target, 'synthetic old payload')
    $oldDigest = (Get-TestSha256 $target)
    $env:SECRET_INSTALL_MODE = 'corrupt'
    $failed = $false; try { Invoke-TestInstaller | Out-Null } catch { $failed = $true }
    Assert-True ($failed -and (Get-TestSha256 $target) -ceq $oldDigest) 'failure damaged existing destination'
    Assert-True ($global:SecretTest_lastInstallFailure -clike 'stage=download-verification; types=*; hresults=*') 'missing path-free failure diagnostic'
    $env:SECRET_INSTALL_MODE = $null
    # Where the token permits it, seed an elevated install's Administrators owner;
    # replacement must still publish the current user as owner.
    $principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
    $administratorsOwnerApplied = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    if ($administratorsOwnerApplied) {
        $ownerOnly = New-Object Security.AccessControl.FileSecurity
        $ownerOnly.SetOwner((New-Object Security.Principal.SecurityIdentifier('S-1-5-32-544')))
        if ($PSVersionTable.PSEdition -eq 'Core') {
            [IO.FileSystemAclExtensions]::SetAccessControl([IO.FileInfo]::new($target), $ownerOnly)
        } else { (New-Object IO.FileInfo($target)).SetAccessControl($ownerOnly) }
        Assert-True ((Get-Acl -LiteralPath $target).GetOwner([Security.Principal.SecurityIdentifier]).Value -ceq 'S-1-5-32-544') 'replacement fixture is not Administrators-owned'
    } else {
        Write-Output 'SKIP Administrators-owned replacement fixture: token is not an elevated Administrator'
    }
    # Exercise File.Replace before later DACL faults. Passing $null instead of
    # NullString.Value used to pass an empty backup path to .NET.
    Invoke-TestInstaller -ExpectedSuccess | Out-Null
    Assert-True ((Get-Acl -LiteralPath $target).GetOwner([Security.Principal.SecurityIdentifier]).Value -ceq $currentUserSID) 'replacement owner is not the current user'
    if ($administratorsOwnerApplied) { Write-Output 'PASS replacement corrects Administrators owner to current user' }
    Assert-True ((Get-TestSha256 $target) -ceq $before) 'atomic replacement changed verified bytes'
    Assert-True ($global:SecretTest_pathWrites -eq 1 -and $global:SecretTest_environmentChanges -eq 1) 'atomic replacement changed PATH or broadcast again'
    Assert-TestAclState $env:INSTALL_DIR $originalAclState 'atomic replacement changed destination DACL'
    Assert-True (@(Get-ChildItem -LiteralPath $env:INSTALL_DIR -Force).Count -eq 1) 'atomic replacement left backup, lock or scratch'
    Write-Output 'PASS atomic replacement before DACL fault injection'
    # Another process may hold the installed file for a moment. The first wait releases it.
    [IO.File]::AppendAllText($target, 'synthetic old payload')
    $global:SecretTest_held = [IO.File]::Open($target, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
    $global:SecretTest_waits = 0
    function global:Start-Sleep { $global:SecretTest_waits++; $global:SecretTest_held.Dispose() }
    try { Invoke-TestInstaller -ExpectedSuccess | Out-Null } finally {
        Remove-Item -Path Function:\Start-Sleep
        $global:SecretTest_held.Dispose()
    }
    Assert-True ($global:SecretTest_waits -eq 1 -and (Get-TestSha256 $target) -ceq $before) 'a file that was in use for a moment stopped the installer'
    Write-Output 'PASS replacement after a sharing violation'
    # FILE_DELETE_CHILD (0x40) must deny for the destination and every ancestor,
    # even when that is the broad principal's only granted write-like right.
    # Each case gets an isolated parent/destination and an existing synthetic
    # binary. Never restore ACLs or alter the shared work/primary directories.
    # The unregistered synthetic local-group SID models a sandbox user group
    # such as CodexSandboxUsers, without reading or changing real group membership.
    foreach ($location in @('destination', 'ancestor')) {
        foreach ($case in @(@('S-1-1-0', 'DeleteSubdirectoriesAndFiles'),
            @('S-1-5-32-545', 'DeleteSubdirectoriesAndFiles'),
            @('S-1-5-11', 'DeleteSubdirectoriesAndFiles'),
            @('S-1-5-21-111111111-222222222-333333333-4242', 'Modify'))) {
            $sid, $rights = $case
            $caseRoot = Join-Path $work ('dacl-preserve-' + [Guid]::NewGuid().ToString('N'))
            New-TestPrivateDirectory $caseRoot
            $caseDirectory = Join-Path $caseRoot 'bin'
            New-TestPrivateDirectory $caseDirectory
            $caseBinary = Join-Path $caseDirectory 'secret.exe'
            Copy-Item -LiteralPath $target -Destination $caseBinary
            try {
                $env:INSTALL_DIR = $caseDirectory
                $unsafeDirectory = $caseDirectory
                if ($location -eq 'ancestor') { $unsafeDirectory = $caseRoot }
                $unsafeAcl = Get-Acl -LiteralPath $unsafeDirectory
                $principal = New-Object Security.Principal.SecurityIdentifier($sid)
                $deleteChild = New-Object Security.AccessControl.FileSystemAccessRule($principal, $rights, 'Allow')
                $unsafeAcl.AddAccessRule($deleteChild)
                Set-Acl -LiteralPath $unsafeDirectory -AclObject $unsafeAcl
                $unsafeState = Get-TestAclState $unsafeDirectory
                $failed = $false; try { Invoke-TestInstaller | Out-Null } catch { $failed = $true }
                Assert-True $failed "$rights accepted for $sid"
                Assert-True ((Get-TestSha256 $caseBinary) -ceq $before) 'DACL rejection damaged installed binary'
                Assert-TestAclState $unsafeDirectory $unsafeState 'DACL rejection rewrote existing permissions'
                Assert-True ($global:SecretTest_pathWrites -eq 1 -and $global:SecretTest_environmentChanges -eq 1) 'DACL rejection changed user PATH or broadcast'
                Assert-True (@(Get-ChildItem -LiteralPath $caseDirectory -Force).Count -eq 1) 'DACL rejection left scratch or lock'
                Write-Output "PASS $rights rejection preserves DACL and binary ($sid, $location)"
            } finally {
                $env:INSTALL_DIR = $primaryInstallDir
                Remove-Item -LiteralPath $caseRoot -Recurse -Force
            }
        }
    }
    # Owning a file grants no WRITE_OWNER. Replacing a current-user-owned binary
    # whose protected DACL allows only Modify must skip the no-op owner write.
    $savedPathState = $null
    $caseRoot = Join-Path $work ('owner-modify-' + [Guid]::NewGuid().ToString('N'))
    New-TestPrivateDirectory $caseRoot
    $caseDirectory = Join-Path $caseRoot 'bin'
    New-TestPrivateDirectory $caseDirectory
    $caseBinary = Join-Path $caseDirectory 'secret.exe'
    Copy-Item -LiteralPath $target -Destination $caseBinary
    [IO.File]::AppendAllText($caseBinary, 'synthetic old payload')
    try {
        $currentUser = New-Object Security.Principal.SecurityIdentifier($currentUserSID)
        $ownerOnly = New-Object Security.AccessControl.FileSecurity
        $ownerOnly.SetOwner($currentUser)
        if ($PSVersionTable.PSEdition -eq 'Core') {
            [IO.FileSystemAclExtensions]::SetAccessControl([IO.FileInfo]::new($caseBinary), $ownerOnly)
        } else { (New-Object IO.FileInfo($caseBinary)).SetAccessControl($ownerOnly) }
        $modifyOnly = Get-Acl -LiteralPath $caseBinary
        $modifyOnly.SetAccessRuleProtection($true, $false)
        foreach ($rule in @($modifyOnly.Access)) { [void]$modifyOnly.RemoveAccessRuleSpecific($rule) }
        $modifyOnly.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($currentUser, 'Modify', 'Allow')))
        Set-Acl -LiteralPath $caseBinary -AclObject $modifyOnly
        Assert-True ((Get-Acl -LiteralPath $caseBinary).GetOwner([Security.Principal.SecurityIdentifier]).Value -ceq $currentUserSID) 'modify-only fixture is not current-user owned'
        $modifyState = Get-TestAclState $caseBinary
        # A new destination appends to the synthetic PATH; restore the counters.
        $savedPathState = @($global:SecretTest_fakeUserPath, $global:SecretTest_pathWrites, $global:SecretTest_environmentChanges)
        $env:INSTALL_DIR = $caseDirectory
        Invoke-TestInstaller -ExpectedSuccess | Out-Null
        Assert-True ((Get-Acl -LiteralPath $caseBinary).GetOwner([Security.Principal.SecurityIdentifier]).Value -ceq $currentUserSID) 'modify-only replacement owner is not the current user'
        Assert-TestAclState $caseBinary $modifyState 'modify-only replacement changed binary DACL'
        Assert-True ((Get-TestSha256 $caseBinary) -ceq $before) 'modify-only replacement changed verified bytes'
        Assert-True (@(Get-ChildItem -LiteralPath $caseDirectory -Force).Count -eq 1) 'modify-only replacement left backup, lock or scratch'
        Write-Output 'PASS current-user-owned Modify-only replacement skips owner write'
    } finally {
        $env:INSTALL_DIR = $primaryInstallDir
        if ($savedPathState) { $global:SecretTest_fakeUserPath, $global:SecretTest_pathWrites, $global:SecretTest_environmentChanges = $savedPathState }
        Remove-Item -LiteralPath $caseRoot -Recurse -Force
    }
    Assert-True (@(Get-ChildItem -LiteralPath $env:INSTALL_DIR -Force).Count -eq 1) 'DACL fault injection left install scratch or lock'
    Invoke-TestInstaller -ExpectedSuccess | Out-Null
    Assert-True ((Get-Acl -LiteralPath $target).GetOwner([Security.Principal.SecurityIdentifier]).Value -ceq $currentUserSID) 'repeated replacement owner is not the current user'
    Assert-True ($global:SecretTest_pathWrites -eq 1) 'replacement duplicated PATH'
    Assert-True ($global:SecretTest_environmentChanges -eq 1) 'unchanged user PATH broadcast an environment change'
    Assert-True ($env:PATH -ceq (Join-Path $work 'tools')) 'installer edited process PATH'
    # The final name intentionally replaces the old standalone Bash-name contract.
    Assert-True (Test-Path -LiteralPath (Join-Path $env:INSTALL_DIR 'secret.exe')) 'final CLI absent'
    Assert-True (-not (Test-Path -LiteralPath (Join-Path $env:INSTALL_DIR 'compat'))) 'standalone installer published Bash fallback'
    Assert-True (@(Get-ChildItem -LiteralPath $env:INSTALL_DIR -Force).Count -eq 1) 'successful install left scratch/lock'
    # Exercise default HOME publication in a disposable directory, including spaces.
    $env:HOME = Join-Path $work 'default home with spaces'
    New-TestPrivateDirectory $env:HOME
    $env:INSTALL_DIR = $null
    $defaultOutput = Invoke-TestInstaller -ExpectedSuccess
    $defaultTarget = Join-Path $env:HOME '.local\bin\secret.exe'
    Assert-True ((Test-Path -LiteralPath $defaultTarget) -and $defaultOutput.Contains($defaultTarget)) 'HOME default destination differs'
    Assert-True ((Get-TestSha256 $defaultTarget) -ceq $before) 'HOME default payload differs'
    # Evaluate only the path-selection AST when HOME is absent. No native profile
    # file is touched and no host installer/registry action can execute here.
    $env:HOME = $null
    $tokens = $null; $parseErrors = $null
    $installerAst = [Management.Automation.Language.Parser]::ParseInput($installer, [ref]$tokens, [ref]$parseErrors)
    $defaultSelection = @($installerAst.FindAll({ param($node)
        $node -is [Management.Automation.Language.IfStatementAst] -and
        $node.Extent.Text.StartsWith('if (-not $directory) {')
    }, $true))
    Assert-True ($parseErrors.Count -eq 0 -and $defaultSelection.Count -eq 1) 'default path selection is ambiguous'
    $fallbackDirectory = & {
        $directory = $null
        . ([scriptblock]::Create($defaultSelection[0].Extent.Text))
        $directory
    }
    Assert-True ($fallbackDirectory -ceq (Join-Path ([Environment]::GetFolderPath('UserProfile')) '.local\bin')) 'native profile fallback differs'
    Write-Output 'PASS HOME default destination and side-effect-free native profile fallback'
    Write-Output 'PASS latest checksum install, quoted registration, safe ACL, replacement and synthetic user PATH'
} finally {
    foreach ($name in $names) { [Environment]::SetEnvironmentVariable($name, $saved[$name], 'Process') }
    if (Test-Path -LiteralPath $work) { Remove-Item -LiteralPath $work -Recurse -Force }
    Assert-True ($env:PATH -ceq $originalProcessPath) 'test did not restore process PATH'
}
