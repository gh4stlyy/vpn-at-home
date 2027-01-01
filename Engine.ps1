param([Parameter(Mandatory=$true)][string]$Request)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2
Add-Type -AssemblyName System.Security
$req = Get-Content -LiteralPath $Request -Raw | ConvertFrom-Json
$root = Join-Path $env:LOCALAPPDATA 'YVPN'
$bin = Join-Path $root 'bin'
$journalPath = Join-Path $root 'recovery.json'
$statePath = Join-Path $root 'host.dat'
$wg = Join-Path $env:ProgramFiles 'WireGuard\wg.exe'
$wireguard = Join-Path $env:ProgramFiles 'WireGuard\wireguard.exe'
$ws = Join-Path $bin 'wstunnel.exe'
$cf = Join-Path $bin 'cloudflared.exe'
$j = @{ Routes=@(); Bindings=@(); Processes=@(); Sharing=@(); Tunnel=''; Config='' }
$mutex = New-Object System.Threading.Mutex($false, 'Global\YVPNController')
$locked = $false
function Log($s) { Write-Host ('[{0}] {1}' -f (Get-Date -Format HH:mm:ss), $s) }
function Save-Journal { $j | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $journalPath -Encoding UTF8 }
function Save-State($s) {
    $bytes = [Text.Encoding]::UTF8.GetBytes(($s | ConvertTo-Json -Depth 8))
    [IO.File]::WriteAllBytes($statePath,[Security.Cryptography.ProtectedData]::Protect($bytes,$null,[Security.Cryptography.DataProtectionScope]::CurrentUser))
}
function Read-State {
    if (!(Test-Path -LiteralPath $statePath)) {
        $key = (& $wg genkey).Trim(); if ($LASTEXITCODE) { throw 'WireGuard key generation failed.' }
        $pub = ($key | & $wg pubkey).Trim(); if ($LASTEXITCODE) { throw 'WireGuard public key generation failed.' }
        $rnd = New-Object byte[] 32; $rng=[Security.Cryptography.RandomNumberGenerator]::Create(); $rng.GetBytes($rnd); $rng.Dispose()
        $s = [pscustomobject]@{ Key=$key; PublicKey=$pub; Secret=([BitConverter]::ToString($rnd).Replace('-','').ToLower()); Peers=@() }
        Save-State $s; return $s
    }
    $bytes=[Security.Cryptography.ProtectedData]::Unprotect([IO.File]::ReadAllBytes($statePath),$null,[Security.Cryptography.DataProtectionScope]::CurrentUser)
    return ([Text.Encoding]::UTF8.GetString($bytes) | ConvertFrom-Json)
}
function Need-Tools($hostTools=$false) {
    foreach($p in @($wg,$wireguard,$ws)) { if (!(Test-Path -LiteralPath $p)) { throw 'Install dependencies first. WireGuard must be installed using its official installer.' } }
    if ($hostTools -and !(Test-Path -LiteralPath $cf)) { throw 'Install dependencies first.' }
}
function Run-WG($arguments) {
    # wireguard.exe is a GUI-subsystem executable. PowerShell 5.1 may return
    # without waiting or setting LASTEXITCODE when it is invoked with &.
    $quoted=@($arguments | ForEach-Object { '"'+($_ -replace '"','\"')+'"' })
    $p=Start-Process -FilePath $wireguard -ArgumentList $quoted -PassThru -WindowStyle Hidden
    try {
        if(!$p.WaitForExit(30000)) { throw 'WireGuard operation did not finish within 30 seconds. Use Recover before retrying.' }
        if ($p.ExitCode -ne 0) { throw ('WireGuard operation failed with exit code '+$p.ExitCode) }
    } finally { $p.Dispose() }
}
function Start-Child($exe,$arguments,$tag) {
    $out=Join-Path $root ($tag+'.out.log'); $err=Join-Path $root ($tag+'.err.log')
    $p=Start-Process -FilePath $exe -ArgumentList $arguments -PassThru -WindowStyle Hidden -RedirectStandardOutput $out -RedirectStandardError $err
    $j.Processes += @{ Id=$p.Id; Started=$p.StartTime.ToUniversalTime().Ticks.ToString(); Name=$p.ProcessName }
    Save-Journal
    return $p
}
function Wait-Adapter($name) {
    for($n=0;$n -lt 80;$n++) { $a=Get-NetAdapter -Name $name -ErrorAction SilentlyContinue; if($a) { return $a }; Start-Sleep -Milliseconds 250 }
    throw ('Adapter did not appear: '+$name)
}
function Write-Config($name,$text) {
    $path=Join-Path $root ($name+'.conf'); $j.Config=$path; $j.Tunnel=$name; Save-Journal
    [IO.File]::WriteAllText($path,$text,[Text.Encoding]::ASCII)
    Run-WG @('/installtunnelservice',$path)
    $svc=Get-Service -Name ('WireGuardTunnel$'+$name)
    Set-Service -Name $svc.Name -StartupType Manual
    $null=Wait-Adapter $name
    Remove-Item -LiteralPath $path -Force
    $j.Config=''; Save-Journal
}
function Sharing-Entries {
    $mgr=New-Object -ComObject HNetCfg.HNetShare
    foreach($c in $mgr.EnumEveryConnection) {
        $props=$mgr.NetConnectionProps.Invoke($c); $cfg=$mgr.INetSharingConfigurationForINetConnection.Invoke($c)
        [pscustomobject]@{ Name=$props.Name; Guid=$props.Guid; Config=$cfg }
    }
}
function Sharing-Ready($publicName) {
    $entries=@(Sharing-Entries)
    $public=@($entries | Where-Object { $_.Name -eq $publicName -and [bool]$_.Config.SharingEnabled -and $_.Config.SharingConnectionType -eq 0 })
    $private=@($entries | Where-Object { $_.Name -eq 'YVPNHost' -and [bool]$_.Config.SharingEnabled -and $_.Config.SharingConnectionType -eq 1 })
    return ($public.Count -eq 1 -and $private.Count -eq 1)
}
function Configure-Sharing($publicName) {
    $entries=@(Sharing-Entries)
    $pub=$entries | Where-Object { $_.Name -eq $publicName }
    $priv=$entries | Where-Object { $_.Name -eq 'YVPNHost' }
    if(!$pub -or !$priv) { throw 'Windows Internet Sharing could not find both adapters.' }
    $j.Sharing=@($pub.Guid,$priv.Guid); Save-Journal
    try {
        Log ('Enabling Internet Sharing on '+$publicName+'...')
        $pub.Config.EnableSharing(0)
        Log 'Attaching YVPNHost as the private sharing adapter...'
        $priv.Config.EnableSharing(1)
    } catch {
        Log ('Automatic Internet Sharing failed: '+$_.Exception.Message)
    }
    if(Sharing-Ready $publicName) { Log 'Internet Sharing verified on both adapters.'; return $true }
    Log 'MANUAL SHARING: The host is waiting; leave this app open.'
    Log ('Press Win+R, enter ncpa.cpl, then open Properties > Sharing on '+$publicName+'.')
    Log 'Enable Allow other network users to connect, select YVPNHost in the Home networking connection list, and click OK.'
    Log 'If sharing is already checked, uncheck it and click OK, then reopen Properties and enable it with YVPNHost selected.'
    Log 'The host will continue automatically when Windows reports the correct sharing pair. Stop cancels setup.'
    $deadline=(Get-Date).AddMinutes(10)
    while(!(Stop-Requested)) {
        if(Sharing-Ready $publicName) { Log 'Manual Internet Sharing verified. Continuing host setup.'; return $true }
        if((Get-Date) -gt $deadline) { throw 'Manual sharing setup timed out after 10 minutes.' }
        Start-Sleep -Seconds 1
    }
    return $false
}
function Cleanup {
    $errors=@()
    # Detach sharing while the private WireGuard adapter still exists.
    if(@($j.Sharing).Count) {
        try { foreach($entry in @(Sharing-Entries)) { if($j.Sharing -contains $entry.Guid -and [bool]$entry.Config.SharingEnabled) { $entry.Config.DisableSharing() } } } catch { $errors += $_.Exception.Message }
    }
    if ($j.Tunnel) {
        try { if(Get-Service -Name ('WireGuardTunnel$'+$j.Tunnel) -ErrorAction SilentlyContinue) { Run-WG @('/uninstalltunnelservice',$j.Tunnel) } } catch { $errors += $_.Exception.Message }
    }
    foreach($p in @($j.Processes)) {
        try { $live=Get-Process -Id $p.Id -ErrorAction SilentlyContinue; if($live -and $live.ProcessName -eq $p.Name -and $live.StartTime.ToUniversalTime().Ticks.ToString() -eq $p.Started) { Stop-Process -Id $live.Id -Force } } catch { $errors += $_.Exception.Message }
    }
    foreach($r in @($j.Routes)) {
        try { Get-NetRoute -DestinationPrefix $r.Prefix -InterfaceIndex $r.Index -NextHop $r.Gateway -PolicyStore ActiveStore -ErrorAction SilentlyContinue | Remove-NetRoute -Confirm:$false } catch { $errors += $_.Exception.Message }
    }
    foreach($b in @($j.Bindings)) {
        try { $a=Get-NetAdapter | Where-Object { $_.InterfaceGuid.ToString() -eq $b.Guid }; if($a) { Enable-NetAdapterBinding -Name $a.Name -ComponentID ms_tcpip6 | Out-Null } } catch { $errors += $_.Exception.Message }
    }
    if($j.Config -and (Test-Path -LiteralPath $j.Config)) { Remove-Item -LiteralPath $j.Config -Force }
    if($errors.Count) { Log ('Recovery incomplete: '+($errors -join '; ')); return $false }
    if(Test-Path -LiteralPath $journalPath) { Remove-Item -LiteralPath $journalPath -Force }
    Log 'Disconnected. Saved network settings restored.'
    return $true
}
function Pin-Route($ip,$route) {
    $prefix=$ip+'/32'
    $existing=@(Get-NetRoute -DestinationPrefix $prefix -PolicyStore ActiveStore -ErrorAction SilentlyContinue)
    if($existing.Count) {
        if(!($existing | Where-Object { $_.InterfaceIndex -eq $route.InterfaceIndex -and $_.NextHop -eq $route.NextHop })) { throw ('A conflicting route already exists for '+$ip) }
        return
    }
    $j.Routes += @{ Prefix=$prefix; Index=$route.InterfaceIndex; Gateway=$route.NextHop }; Save-Journal
    New-NetRoute -DestinationPrefix $prefix -InterfaceIndex $route.InterfaceIndex -NextHop $route.NextHop -RouteMetric 1 -PolicyStore ActiveStore | Out-Null
    Log ('Protected HTTPS route: '+$prefix+' via '+$route.NextHop)
}
function Stop-Requested {
    if(Test-Path -LiteralPath $req.StopFile) { return $true }
    $parent=Get-Process -Id $req.ParentPid -ErrorAction SilentlyContinue
    return (!$parent -or $parent.StartTime.ToUniversalTime().Ticks.ToString() -ne $req.ParentStarted)
}
function Get-ExitIP($resolvedAddress='') {
    $options=@('-4','-sS','--noproxy','*','--connect-timeout','5','--max-time','10')
    if($resolvedAddress) { $options+=@('--resolve',('ifconfig.me:443:'+$resolvedAddress)) }
    $options+='https://ifconfig.me/ip'
    $output=& "$env:SystemRoot\System32\curl.exe" @options 2>$null
    if($LASTEXITCODE -eq 0) { return ($output -join '').Trim() }; return ''
}
function Get-VerifiedExitIP {
    $adapter=Get-NetAdapter -Name YVPNClient
    foreach($prefix in @('0.0.0.0/1','128.0.0.0/1')) {
        $routes=@(Get-NetRoute -DestinationPrefix $prefix -InterfaceIndex $adapter.ifIndex -PolicyStore ActiveStore -ErrorAction SilentlyContinue)
        if(!$routes.Count) { throw ('WireGuard handshake succeeded, but VPN route is missing: '+$prefix) }
    }
    $addresses=@(Resolve-DnsName -Name ifconfig.me -Type A -DnsOnly | Where-Object { $_.Type -eq 'A' } | Select-Object -ExpandProperty IPAddress -Unique)
    foreach($ip in $addresses) {
        $best=@(Find-NetRoute -RemoteIPAddress $ip | Where-Object { $_.PSObject.Properties['DestinationPrefix'] })
        if($best.Count -eq 1 -and $best[0].InterfaceIndex -eq $adapter.ifIndex) {
            # Use exactly the address whose effective route was checked, retaining HTTPS hostname verification.
            $observed=Get-ExitIP $ip
            if($observed) { return $observed }
        }
    }
    throw 'WireGuard handshake succeeded, but no Internet probe succeeded through a verified VPN route. Check host Internet Sharing.'
}
function Validate-Key($key) { if($key -notmatch '^[A-Za-z0-9+/]{43}=$') { throw 'Invalid WireGuard key in profile.' } }
function Validate-Profile($p) {
    if($p.Version -ne 1) { throw 'Unsupported client profile.' }
    Validate-Key $p.PrivateKey; Validate-Key $p.ServerPublicKey; Validate-Key $p.PresharedKey
    if($p.Address -notmatch '^192\.168\.137\.(\d{1,3})/32$' -or [int]$Matches[1] -lt 2 -or [int]$Matches[1] -gt 254) { throw 'Invalid client address.' }
    if($p.Secret -notmatch '^[a-f0-9]{64}$') { throw 'Invalid pairing secret.' }
}
try {
    $id=[Security.Principal.WindowsIdentity]::GetCurrent()
    if(!(New-Object Security.Principal.WindowsPrincipal($id)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Run YVPN as administrator.' }
    try { $locked=$mutex.WaitOne(0) } catch [System.Threading.AbandonedMutexException] { $locked=$true }
    if(!$locked) { throw 'Another YVPN operation is running. Stop it before continuing.' }
    $null=New-Item -ItemType Directory -Path $bin -Force
    $acl=New-Object Security.AccessControl.DirectorySecurity
    $acl.SetAccessRuleProtection($true,$false)
    foreach($sid in @($id.User.Value,'S-1-5-18','S-1-5-32-544')) {
        $identity=New-Object Security.Principal.SecurityIdentifier($sid)
        $rule=New-Object Security.AccessControl.FileSystemAccessRule($identity,'FullControl','ContainerInherit,ObjectInherit','None','Allow')
        $acl.AddAccessRule($rule)
    }
    Set-Acl -LiteralPath $root -AclObject $acl
    if(Test-Path -LiteralPath $journalPath) {
        $j=Get-Content -LiteralPath $journalPath -Raw | ConvertFrom-Json
        if(!(Cleanup)) { throw 'Use Recover and resolve the logged errors before connecting.' }
        $j=@{ Routes=@(); Bindings=@(); Processes=@(); Sharing=@(); Tunnel=''; Config='' }
    }
    switch($req.Action) {
        'Install' {
            [Net.ServicePointManager]::SecurityProtocol=[Net.SecurityProtocolType]::Tls12
            if($env:PROCESSOR_ARCHITECTURE -ne 'AMD64') { throw 'This dependency installer supports x64 Windows. Other architectures need manually supplied binaries.' }
            foreach($repo in @('erebe/wstunnel','cloudflare/cloudflared')) {
                Log ('Downloading official release: '+$repo)
                $release=Invoke-RestMethod -Uri ('https://api.github.com/repos/'+$repo+'/releases/latest') -Headers @{'User-Agent'='YVPN'}
                if($repo -eq 'erebe/wstunnel') { $asset=$release.assets | Where-Object { $_.name -match '^wstunnel_.*_windows_amd64\.tar\.gz$' } | Select-Object -First 1; $destination=Join-Path $root 'wstunnel.tar.gz' }
                else { $asset=$release.assets | Where-Object { $_.name -eq 'cloudflared-windows-amd64.exe' } | Select-Object -First 1; $destination=$cf }
                if(!$asset) { throw ('No supported release asset for '+$repo) }
                Invoke-WebRequest -UseBasicParsing -Uri $asset.browser_download_url -OutFile $destination
                if($asset.PSObject.Properties['digest'] -and $asset.digest -match '^sha256:(.+)$') {
                    if((Get-FileHash -LiteralPath $destination -Algorithm SHA256).Hash.ToLower() -ne $Matches[1].ToLower()) { Remove-Item -LiteralPath $destination; throw 'Release SHA256 verification failed.' }
                    Log 'Release digest verified.'
                } else { Log 'Release has no API SHA256 digest; download used official GitHub HTTPS.' }
                if($repo -eq 'erebe/wstunnel') { & tar.exe -xzf $destination -C $bin; if($LASTEXITCODE) { throw 'wstunnel extraction failed.' }; Remove-Item -LiteralPath $destination }
                Log ($release.tag_name+' installed.')
            }
            if(!(Test-Path -LiteralPath $wireguard)) { Log 'Install WireGuard from https://www.wireguard.com/install/ and then return to YVPN.' }
            else { Log 'Dependencies ready.' }
        }
        'Enroll' {
            Need-Tools
            if($req.Name -notmatch '^[A-Za-z0-9_-]{1,30}$') { throw 'Use 1-30 letters, numbers, underscores or hyphens for the client name.' }
            $s=Read-State
            if(@($s.Peers | Where-Object { $_.Name -eq $req.Name }).Count) { throw 'That client name exists. Choose a new name; private keys are not stored on the host after export.' }
            $used=@($s.Peers | ForEach-Object { [int]$_.Octet }); $octet=2
            while($used -contains $octet) { $octet++ }; if($octet -gt 254) { throw 'No client addresses left.' }
            $private=(& $wg genkey).Trim(); $public=($private | & $wg pubkey).Trim(); $psk=(& $wg genpsk).Trim()
            Validate-Key $private; Validate-Key $public; Validate-Key $psk
            $profile=@{ Version=1; Name=$req.Name; Address=('192.168.137.'+$octet+'/32'); PrivateKey=$private; ServerPublicKey=$s.PublicKey; PresharedKey=$psk; Secret=$s.Secret; HomeIP=(Get-ExitIP) }
            if(Test-Path -LiteralPath $req.Profile) { throw 'Export target already exists. Choose a new file.' }
            [IO.File]::WriteAllText($req.Profile,($profile | ConvertTo-Json),[Text.UTF8Encoding]::new($false))
            $s.Peers=@($s.Peers)+@([pscustomobject]@{ Name=$req.Name; Octet=$octet; PublicKey=$public; PresharedKey=$psk })
            Save-State $s
            Log ('Client exported: '+$req.Profile)
            Log 'The pairing file contains this client private key. Transfer privately and delete the transfer copy.'
        }
        'Host' {
            Need-Tools $true
            $s=Read-State; if(!@($s.Peers).Count) { throw 'Create at least one client first.' }
            if(Get-Service -Name 'WireGuardTunnel$YVPNHost' -ErrorAction SilentlyContinue) { throw 'YVPNHost already exists. Stop it in WireGuard before continuing.' }
            $uplink=Get-NetAdapter -Name $req.Adapter
            $conf="[Interface]`r`nPrivateKey = $($s.Key)`r`nAddress = 192.168.137.1/24`r`nListenPort = 51822`r`nMTU = 1280`r`n"
            foreach($peer in @($s.Peers)) { $conf+="`r`n[Peer]`r`nPublicKey = $($peer.PublicKey)`r`nPresharedKey = $($peer.PresharedKey)`r`nAllowedIPs = 192.168.137.$($peer.Octet)/32`r`n" }
            $entries=@(Sharing-Entries)
            $shared=@($entries | Where-Object { [bool]$_.Config.SharingEnabled })
            if($shared.Count) { throw ('Existing Internet Sharing is enabled on: '+(($shared | ForEach-Object { $_.Name }) -join ', ')+'. Disable that sharing first so YVPN can configure and restore its own sharing.') }
            $conflict=@(Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { $_.IPAddress -like '192.168.137.*' })
            if($conflict.Count) { throw '192.168.137.0/24 is already in use. Remove the conflicting sharing/network before starting.' }
            try {
                Write-Config 'YVPNHost' $conf
                if(!(Configure-Sharing $uplink.Name)) { break }
                Start-Sleep -Seconds 2
                if(!(Get-NetIPAddress -InterfaceAlias YVPNHost -AddressFamily IPv4 | Where-Object { $_.IPAddress -eq '192.168.137.1' })) { throw 'Internet Sharing assigned an unexpected subnet. Host did not start.' }
                $monitorExe=Join-Path $PSScriptRoot 'YVPN-UdpMonitor.exe'
                if(!(Test-Path -LiteralPath $monitorExe)) { throw 'YVPN-UdpMonitor.exe is missing. Extract the entire v4 ZIP.' }
                $monitor=Start-Child $monitorExe @('run') 'host-udp'
                Start-Sleep -Milliseconds 500
                if($monitor.HasExited) { throw 'UDP monitor exited. Check whether another app uses local UDP port 51820.' }
                $restriction=Join-Path $root 'restrictions.yaml'
                $rules="restrictions:`n  - name: yvpn`n    match:`n      - !PathPrefix '^$($s.Secret)$'`n    allow:`n      - !Tunnel`n        protocol: [Udp]`n        port: [51820]`n        host: '^127\.0\.0\.1$'`n        cidr: [127.0.0.1/32]`n"
                [IO.File]::WriteAllText($restriction,$rules,[Text.Encoding]::ASCII)
                $server=Start-Child $ws @('server','--no-color','--restrict-config',('"'+$restriction+'"'),'ws://127.0.0.1:8080') 'host-wstunnel'
                Start-Sleep -Seconds 1; if($server.HasExited) { throw 'wstunnel server exited. Read its log below.' }
                $empty=Join-Path $root 'empty-cloudflared.yml'; [IO.File]::WriteAllText($empty,'', [Text.Encoding]::ASCII)
                $cloud=Start-Child $cf @('tunnel','--config',('"'+$empty+'"'),'--protocol','http2','--url','http://127.0.0.1:8080','--no-autoupdate') 'cloudflared'
                Log 'Home host started. Waiting for its public URL...'
                $announced=$false; $deadline=(Get-Date).AddSeconds(90); $monitorLines=0
                while(!(Stop-Requested)) {
                    if($server.HasExited -or $cloud.HasExited -or $monitor.HasExited) { throw 'A host transport process exited.' }
                    $udpLines=@(Get-Content -LiteralPath (Join-Path $root 'host-udp.out.log') -ErrorAction SilentlyContinue)
                    if($udpLines.Count -gt $monitorLines) {
                        $udpLines | Select-Object -Skip $monitorLines | ForEach-Object { Log $_ }
                        $monitorLines=$udpLines.Count
                    }
                    if(!$announced) {
                        $logText=Get-Content -LiteralPath (Join-Path $root 'cloudflared.err.log') -Raw -ErrorAction SilentlyContinue
                        if($logText -match 'https://[a-z0-9-]+\.trycloudflare\.com') { Log ('URL: '+$Matches[0]); Log 'Copy this URL into every client. It changes when the host restarts.'; $announced=$true }
                        elseif((Get-Date) -gt $deadline) { throw 'Cloudflare did not provide a URL within 90 seconds.' }
                    }
                    Start-Sleep -Milliseconds 500
                }
            } finally { $null=Cleanup }
        }
        'Client' {
            Need-Tools
            $profile=Get-Content -LiteralPath $req.Profile -Raw | ConvertFrom-Json; Validate-Profile $profile
            $uri=[Uri]$req.URL
            if($uri.Scheme -ne 'https' -or $uri.Host -notmatch '^[a-z0-9-]+\.trycloudflare\.com$' -or $uri.Port -ne 443 -or $uri.UserInfo -or $uri.AbsolutePath -ne '/' -or $uri.Query -or $uri.Fragment) { throw 'Enter the current https://name.trycloudflare.com URL, with no path or query.' }
            if(Get-Service -Name 'WireGuardTunnel$YVPNClient' -ErrorAction SilentlyContinue) { throw 'YVPNClient already exists. Stop it in WireGuard first.' }
            $adapter=Get-NetAdapter -Name $req.Adapter
            $route=Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -InterfaceIndex $adapter.ifIndex | Sort-Object RouteMetric | Select-Object -First 1
            if(!$route -or $route.NextHop -eq '0.0.0.0') { throw 'Select the physical Wi-Fi/Ethernet adapter with the normal network gateway.' }
            $ipList=@(Resolve-DnsName -Name $uri.Host -Type A -DnsOnly | Where-Object { $_.Type -eq 'A' } | Select-Object -ExpandProperty IPAddress -Unique)
            if(!$ipList.Count) { throw 'Tunnel name did not resolve to IPv4.' }
            $before=Get-ExitIP
            try {
                foreach($ip in $ipList) { Pin-Route $ip $route }
                foreach($a in @(Get-NetAdapter | Where-Object { $_.Status -eq 'Up' })) {
                    $binding=Get-NetAdapterBinding -Name $a.Name -ComponentID ms_tcpip6 -ErrorAction SilentlyContinue
                    if($binding -and $binding.Enabled) { $j.Bindings+=@{ Guid=$a.InterfaceGuid.ToString() }; Save-Journal; Disable-NetAdapterBinding -Name $a.Name -ComponentID ms_tcpip6 | Out-Null }
                }
                $chosen=$null
                foreach($ip in $ipList) {
                    $tcp=New-Object Net.Sockets.TcpClient
                    try { $ar=$tcp.BeginConnect($ip,443,$null,$null); if($ar.AsyncWaitHandle.WaitOne(4000)) { $tcp.EndConnect($ar); $chosen=$ip; break } } catch {} finally { $tcp.Dispose() }
                }
                if(!$chosen) { throw 'None of the resolved Cloudflare IPv4 addresses accepted TCP 443.' }
                Log ('Pinned transport address: '+$chosen+'; TLS SNI and HTTP Host: '+$uri.Host)
                $transport=Start-Child $ws @('client','--no-color','--tls-verify-certificate','--tls-sni-override',$uri.Host,'-H',('"Host: '+$uri.Host+'"'),'-P',$profile.Secret,'--websocket-ping-frequency','20s','-L','udp://127.0.0.1:51821:127.0.0.1:51820?timeout_sec=0',('wss://'+$chosen+':443')) 'client-wstunnel'
                Start-Sleep -Seconds 1; if($transport.HasExited) { throw 'wstunnel client exited. Read its log below.' }
                $conf="[Interface]`r`nPrivateKey = $($profile.PrivateKey)`r`nAddress = $($profile.Address)`r`nDNS = 1.1.1.1, 1.0.0.1`r`nMTU = 1280`r`n`r`n[Peer]`r`nPublicKey = $($profile.ServerPublicKey)`r`nPresharedKey = $($profile.PresharedKey)`r`nAllowedIPs = 0.0.0.0/1, 128.0.0.0/1`r`nEndpoint = 127.0.0.1:51821`r`nPersistentKeepalive = 15`r`n"
                Write-Config 'YVPNClient' $conf
                Log 'Tunnel started. Waiting for a WireGuard handshake...'
                $deadline=(Get-Date).AddSeconds(40); $connected=$false; $nextCheck=Get-Date
                while(!(Stop-Requested)) {
                    if($transport.HasExited) { throw 'HTTPS/WebSocket transport exited.' }
                    if((Get-Date) -ge $nextCheck) {
                        $lines=@(& $wg show YVPNClient latest-handshakes)
                        $stamp=0L; foreach($line in $lines) { $parts=$line -split '\s+'; if($parts.Count -ge 2) { [long]::TryParse($parts[1],[ref]$stamp) | Out-Null } }
                        $now=[long](([DateTime]::UtcNow - [DateTime]'1970-01-01').TotalSeconds)
                        if($stamp -gt 0 -and ($now-$stamp) -lt 180) {
                            if(!$connected) {
                                $after=Get-VerifiedExitIP
                                Log ('Connected. Public IPv4: '+$after)
                                if($before -and $after -eq $before) { Log 'Public IPv4 is unchanged; this can happen on the same home network. VPN routes and Internet probe verified.' }
                                if($profile.HomeIP -and $after -ne $profile.HomeIP) { Log 'Home IP differs from the enrollment snapshot; home ISP address may have changed. Verify it on the host.' }
                                $connected=$true
                            }
                        } elseif($connected) { throw 'WireGuard handshake became stale. Disconnecting and restoring the network.' }
                        elseif((Get-Date) -gt $deadline) { throw 'No WireGuard handshake within 40 seconds. Check host URL, running host, and matching profile.' }
                        $nextCheck=(Get-Date).AddSeconds(10)
                    }
                    Start-Sleep -Milliseconds 500
                }
            } finally { $null=Cleanup }
        }
        'Recover' { Log 'Recovery complete. No active YVPN journal remains.' }
        'Diagnose' {
            Log 'IPv4 default routes:'; Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' | Format-Table InterfaceAlias,NextHop,RouteMetric | Out-String | Write-Output
            Log ('Current public IPv4: '+(Get-ExitIP))
            if(Test-Path -LiteralPath $wg) { & $wg show all latest-handshakes; & $wg show all transfer }
            foreach($tag in @('host-wstunnel','host-udp','cloudflared','client-wstunnel')) { foreach($stream in @('out','err')) { $file=Join-Path $root ($tag+'.'+$stream+'.log'); if(Test-Path -LiteralPath $file) { Log ($tag+' '+$stream+' last messages:'); Get-Content -LiteralPath $file -Tail 12 | ForEach-Object { $_ -replace '[a-f0-9]{64}','[pairing secret]' } } } }
        }
        default { throw 'Unknown action.' }
    }
} catch {
    Log ('ERROR: '+$_.Exception.Message)
    Log ('Engine line: '+$_.InvocationInfo.ScriptLineNumber)
    foreach($tag in @('host-wstunnel','host-udp','cloudflared','client-wstunnel')) { foreach($stream in @('out','err')) { $file=Join-Path $root ($tag+'.'+$stream+'.log'); if(Test-Path -LiteralPath $file) { Log ($tag+' '+$stream+':'); Get-Content -LiteralPath $file -Tail 8 | ForEach-Object { $_ -replace '[a-f0-9]{64}','[pairing secret]' } } } }
    exit 1
} finally { if($locked) { $mutex.ReleaseMutex() }; $mutex.Dispose() }
