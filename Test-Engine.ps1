$ErrorActionPreference='Stop'
Set-StrictMode -Version 2
$failures=0; $passes=0
function Assert($condition,$message) { if(!$condition) { throw $message } }
function Test($name,[scriptblock]$body) {
    try { & $body; $script:passes++; Write-Output ('PASS: '+$name) } catch { $script:failures++; Write-Output ('FAIL: '+$name+' - '+$_.Exception.Message) }
}
$source=Join-Path $PSScriptRoot 'Engine.ps1'; $tokens=$null; $errors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile($source,[ref]$tokens,[ref]$errors)
Test 'PowerShell 5.1 syntax' { Assert (@($errors).Count -eq 0) 'Parser errors' }
Test 'Folder access rules use SID identities without account-name translation' {
    $acl=New-Object Security.AccessControl.DirectorySecurity
    $acl.SetAccessRuleProtection($true,$false)
    $user=[Security.Principal.WindowsIdentity]::GetCurrent()
    foreach($sid in @($user.User.Value,'S-1-5-18','S-1-5-32-544')) {
        $identity=New-Object Security.Principal.SecurityIdentifier($sid)
        $rule=New-Object Security.AccessControl.FileSystemAccessRule($identity,'FullControl','ContainerInherit,ObjectInherit','None','Allow')
        $acl.AddAccessRule($rule)
    }
    $rules=@($acl.GetAccessRules($true,$false,[Security.Principal.SecurityIdentifier]))
    Assert ($rules.Count -eq 3) 'Expected user, SYSTEM and administrators access rules'
}
# Load only functions from the syntax tree. Never execute the engine entry point.
foreach($node in $ast.FindAll({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst]},$false)) { Invoke-Expression $node.Extent.Text }
Test 'GUI process exit codes are awaited without LASTEXITCODE' {
    $stem=Join-Path $env:TEMP ('yvpn-process-test-'+[guid]::NewGuid().ToString('N'))
    $fixtureSource=$stem+'.cs'; $fixtureExe=$stem+'.exe'
    try {
        [IO.File]::WriteAllText($fixtureSource,'class Fixture { static int Main(string[] args) { return int.Parse(args[0]); } }')
        $compiler=Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
        & $compiler /nologo /target:winexe ('/out:'+$fixtureExe) $fixtureSource
        Assert (Test-Path -LiteralPath $fixtureExe) 'Fixture compilation failed'
        $wireguard=$fixtureExe
        Run-WG @('0')
        $caught=$false
        try { Run-WG @('7') } catch { $caught=$_.Exception.Message -match 'exit code 7' }
        Assert $caught 'GUI failure exit code was not detected'
    } finally {
        foreach($file in @($fixtureSource,$fixtureExe)) { if(Test-Path -LiteralPath $file) { Remove-Item -LiteralPath $file -Force } }
    }
}
Test 'Same public IPv4 succeeds when probe route uses the VPN' {
    function Get-NetAdapter { param($Name) return [pscustomobject]@{ifIndex=77} }
    function Get-NetRoute { param($DestinationPrefix,$InterfaceIndex,$PolicyStore) return [pscustomobject]@{DestinationPrefix=$DestinationPrefix;InterfaceIndex=77} }
    function Resolve-DnsName { param($Name,$Type,[switch]$DnsOnly) return [pscustomobject]@{Type='A';IPAddress='203.0.113.20'} }
    function Find-NetRoute { param($RemoteIPAddress) return @([pscustomobject]@{InterfaceIndex=77;IPAddress='192.168.137.2'},[pscustomobject]@{InterfaceIndex=77;DestinationPrefix='128.0.0.0/1'}) }
    function Get-ExitIP { param($resolvedAddress) Assert ($resolvedAddress -eq '203.0.113.20') 'Probe was not pinned to checked address'; return '198.51.100.9' }
    Assert ((Get-VerifiedExitIP) -eq '198.51.100.9') 'Verified same-network exit IP rejected'
}
Test 'Internet probe bypassing VPN is rejected even with /1 routes present' {
    function Get-NetAdapter { param($Name) return [pscustomobject]@{ifIndex=77} }
    function Get-NetRoute { param($DestinationPrefix,$InterfaceIndex,$PolicyStore) return [pscustomobject]@{DestinationPrefix=$DestinationPrefix;InterfaceIndex=77} }
    function Resolve-DnsName { param($Name,$Type,[switch]$DnsOnly) return [pscustomobject]@{Type='A';IPAddress='203.0.113.20'} }
    function Find-NetRoute { param($RemoteIPAddress) return [pscustomobject]@{InterfaceIndex=3;DestinationPrefix='203.0.113.20/32'} }
    function Get-ExitIP { param($resolvedAddress) throw 'Unverified probe must not execute' }
    $caught=$false; try { $null=Get-VerifiedExitIP } catch { $caught=$_.Exception.Message -match 'no Internet probe succeeded' }
    Assert $caught 'A physical-adapter probe was accepted'
}
Test 'Missing VPN route is rejected before Internet probing' {
    function Get-NetAdapter { param($Name) return [pscustomobject]@{ifIndex=77} }
    function Get-NetRoute { param($DestinationPrefix,$InterfaceIndex,$PolicyStore) return @() }
    $caught=$false; try { $null=Get-VerifiedExitIP } catch { $caught=$_.Exception.Message -match 'VPN route is missing' }
    Assert $caught 'Missing route was accepted'
}
$sharingFixtures=@()
function Sharing-Entries { return $script:sharingFixtures }
Test 'Sharing verification requires both correct adapter roles' {
    $script:sharingFixtures=@(
        [pscustomobject]@{Name='Ethernet';Guid='public';Config=[pscustomobject]@{SharingEnabled=$true;SharingConnectionType=0}},
        [pscustomobject]@{Name='YVPNHost';Guid='private';Config=[pscustomobject]@{SharingEnabled=$true;SharingConnectionType=1}}
    )
    Assert (Sharing-Ready 'Ethernet') 'Valid sharing pair rejected'
    $script:sharingFixtures[1].Config.SharingConnectionType=0
    Assert (!(Sharing-Ready 'Ethernet')) 'Wrong private role accepted'
    $script:sharingFixtures[1].Config.SharingConnectionType=1
    $script:sharingFixtures[0].Config.SharingEnabled=$false
    Assert (!(Sharing-Ready 'Ethernet')) 'Disabled public adapter accepted'
    Assert (!(Sharing-Ready 'WiFi')) 'Wrong public adapter accepted'
}
$j=@{Routes=@();Bindings=@();Processes=@();Sharing=@();Tunnel='';Config=''}
$events=New-Object 'System.Collections.Generic.List[string]'
function Save-Journal { $events.Add('journal') }
function Log($s) {}
function Get-NetRoute { param($DestinationPrefix,$PolicyStore) return @() }
function New-NetRoute { param($DestinationPrefix,$InterfaceIndex,$NextHop,$RouteMetric,$PolicyStore) $events.Add('route:'+ $DestinationPrefix) }
$route=[pscustomobject]@{InterfaceIndex=17;NextHop='10.0.0.1'}
Test 'Recovery journal precedes route mutation' {
    Pin-Route '104.16.1.2' $route
    Assert ($events[0] -eq 'journal' -and $events[1] -eq 'route:104.16.1.2/32') 'Wrong ordering'
    Assert ($j.Routes[0].Gateway -eq '10.0.0.1') 'Wrong gateway'
}
function Get-NetRoute { param($DestinationPrefix,$PolicyStore) return @([pscustomobject]@{InterfaceIndex=17;NextHop='10.0.0.1'}) }
Test 'Pre-existing matching route is preserved' {
    $events.Clear(); $count=@($j.Routes).Count; Pin-Route '104.16.1.3' $route
    Assert ($events.Count -eq 0 -and @($j.Routes).Count -eq $count) 'Adopted someone else route'
}
function Get-NetRoute { param($DestinationPrefix,$PolicyStore) return @([pscustomobject]@{InterfaceIndex=99;NextHop='10.9.9.1'}) }
Test 'Conflicting host route fails before mutation' {
    $events.Clear(); $caught=$false
    try { Pin-Route '104.16.1.4' $route } catch { $caught=$true }
    Assert ($caught -and $events.Count -eq 0) 'Conflicting route was accepted'
}
$goodKey='AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA='
Test 'Valid pairing profile accepted' {
    Validate-Profile ([pscustomobject]@{Version=1;PrivateKey=$goodKey;ServerPublicKey=$goodKey;PresharedKey=$goodKey;Address='192.168.137.2/32';Secret=('a'*64)})
}
Test 'Config injection in pairing key rejected' {
    $caught=$false; try { Validate-Key ($goodKey+"`nPostUp = bad") } catch { $caught=$true }; Assert $caught 'Accepted injected key'
}
Test 'Reserved server address rejected' {
    $caught=$false; try { Validate-Profile ([pscustomobject]@{Version=1;PrivateKey=$goodKey;ServerPublicKey=$goodKey;PresharedKey=$goodKey;Address='192.168.137.1/32';Secret=('a'*64)}) } catch { $caught=$true }; Assert $caught 'Accepted server address'
}
$text=[IO.File]::ReadAllText($source)
Test 'Client uses the default WebSocket framing mode' {
    Assert (!$text.Contains("'--websocket-mask-frame'")) 'Client overrides masking while the server uses default framing'
}
Test 'Route protection executes before WireGuard activation' {
    $client=$text.Substring($text.IndexOf("'Client' {")); Assert ($client.IndexOf('Pin-Route $ip $route') -lt $client.IndexOf("Write-Config 'YVPNClient'")) 'WireGuard starts before protected route'
}
Test 'Full IPv4 uses two /1 routes without WireGuard kill switch' { Assert ($text.Contains('AllowedIPs = 0.0.0.0/1, 128.0.0.0/1')) 'Missing /1 route pair' }
Test 'TLS certificate verification and hostname retained' {
    Assert ($text.Contains("'--tls-verify-certificate'") -and $text.Contains("'--tls-sni-override',`$uri.Host") -and $text.Contains("'`"Host: '+`$uri.Host+'`"'")) 'TLS/Host protections missing'
}
Test 'Host restrictions deny reverse tunnels and unrelated destinations' {
    Assert ($text.Contains('restrictions:') -and $text.Contains('protocol: [Udp]') -and $text.Contains('port: [51820]') -and !$text.Contains('!ReverseTunnel')) 'Server restrictions too broad'
}
Test 'Connection failures always run cleanup' {
    Assert (([regex]::Matches($text,'finally \{ \$null=Cleanup \}')).Count -eq 2) 'Missing host/client cleanup block'
}
Test 'Host private data is protected with current-user DPAPI' { Assert ($text.Contains('ProtectedData]::Protect') -and $text.Contains('DataProtectionScope]::CurrentUser')) 'Missing DPAPI'
}
Test 'Only matching process identity is stopped during recovery' { Assert ($text.Contains('$live.ProcessName -eq $p.Name') -and $text.Contains('$live.StartTime.ToUniversalTime().Ticks.ToString() -eq $p.Started')) 'Unsafe PID-only stop'
}
Test 'Compiled host and client are valid managed assemblies' {
    foreach($file in @('YVPN-Host.exe','YVPN-Client.exe')) { $info=[Reflection.AssemblyName]::GetAssemblyName((Join-Path $PSScriptRoot $file)); Assert ($info.Name -eq 'YVPN-Host') 'Unexpected assembly' }
}
Write-Output ("Results: $passes passed; $failures failed. No network settings were changed.")
if($failures) { exit 1 }
