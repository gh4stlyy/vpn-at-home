# YVPN for Windows - first build

### v6 same-network verification fix

The client no longer treats an unchanged public IPv4 as a failed connection. Devices already sharing the home internet may have the same public IPv4 before and after connecting. It now checks that both IPv4 /1 routes exist on YVPNClient, obtains the effective route to an IPv4 address for ifconfig.me, and pins the HTTPS probe to that address only when its route uses YVPNClient. The probe bypasses HTTP proxy environment settings. A recent handshake and a successful routed Internet probe remain required. This verifies the probe route at check time, not a permanent no-leak guarantee for every application. Update the laptop only; the running v4/v5 diagnostic host and original pairing file remain compatible.

### v5 client framing test

The client no longer forces the optional wstunnel --websocket-mask-frame flag. The host used default framing while the old client forced this option. Host diagnostics observed 148-byte packets with invalid WireGuard message-type headers; removing the override is a targeted test of a possible framing mismatch, not a confirmed end-to-end fix. TLS and certificate verification remain enabled. Update the laptop package only for this test; a running v4 diagnostic host and existing pairing files remain compatible. No dependency reinstall is required. The v5 window title identifies the updated app.

### v4 diagnostic host update

The host now relays local UDP port 51820 to WireGuard on local port 51822 through YVPN-UdpMonitor.exe. Keep this helper next to Engine.ps1. Existing client apps and pairing files remain compatible. Restarting the host still changes its public URL.

The host log shows `UDP to-wireguard ... type=initiation` when the relay forwards an initiation and `UDP from-wireguard ... type=response` when a reply arrives from WireGuard. These are socket send/receive observations, not proof of kernel processing or delivery back to the laptop. It prints sizes, message-type labels and counters, never packet contents or private keys. An accepted WebSocket without a to-wireguard entry points to the outer tunnel/datagram path; a forwarded initiation without a reply points to the local WireGuard/reply path. No entry alone does not prove a particular firewall rule is responsible.

The relay supports separate sockets for concurrent clients, capped at 512 source-endpoint sessions per host run. Restart the host to release old sessions. It writes at most the first eight packets per direction, every thousandth packet, and handshake messages. UDP monitor logs are host-udp.out.log under the existing log directory.

Two native Windows apps wrap WireGuard, wstunnel and cloudflared. This build has been compiled and checked offline. It has NOT been tested end to end between a home PC and a remote laptop. Successful HTTPS tests on a network do not guarantee that its firewall will accept a long-running tunnel.

## Requirements

- Windows 10/11 x64 with administrator access on both computers.
- WireGuard for Windows installed from https://www.wireguard.com/install/.
- The entire ZIP extracted to a folder. Keep Engine.ps1 beside both EXEs.
- Home PC awake, connected to the internet, with the host app running.
- Use a different pairing file for each client. Do not share one client identity between computers.

No home router port forwarding or paid relay is required. Cloudflare Quick Tunnels are a temporary development service without a production uptime guarantee; the public URL changes on host restart.

## First setup on the home PC

1. Open **YVPN-Host.exe** and accept Windows' administrator prompt.
2. Click **Get WireGuard** and install it if needed. Click **Install dependencies** to download the official wstunnel and cloudflared releases from GitHub. The installer checks GitHub's SHA256 asset digest when provided.
3. Stop your old experimental WireGuard, wstunnel and cloudflared setup. Disable existing Internet Sharing in Windows adapter settings. This app creates its own YVPNHost tunnel and refuses to overwrite existing sharing.
4. Select the adapter that provides the home internet connection, usually Ethernet or Wi-Fi.
5. Enter a client name such as Laptop1 and click **Create client file**. Save the .yvpn file and transfer it privately to that laptop. The file contains a private key; anyone with it can use that client identity. Delete temporary transfer copies after importing it.
6. Click **Start host**. The app configures Internet Sharing and shows its current https://something.trycloudflare.com URL. Copy the URL to the laptop.
7. Leave the app open. Do not activate another WireGuard tunnel or Internet Sharing configuration at the same time.

Create additional client files while the host is stopped, then restart it. Enrolled clients keep their keys; all clients need the new URL after a host restart. Up to 253 unique IPv4 client addresses are available; this is an addressing limit, not a capacity or performance guarantee.

## On each laptop

1. Open **YVPN-Client.exe**, install WireGuard, and click **Install dependencies** once. This installer also downloads cloudflared; only the host uses it.
2. Select the physical Wi-Fi or Ethernet adapter used by the normal network connection.
3. Browse to this laptop's .yvpn pairing file.
4. Paste the current host URL, then click **Connect**.
5. Wait for **Connected. Public IPv4: ...**. The app requires a recent WireGuard handshake and an internet response before reporting a successful connection. Compare the displayed address to the home PC's current public IPv4.
6. Click **Disconnect / Stop** when finished. Closing the app also requests an orderly disconnect.

Administrator rights are essential: Windows requires them to install the WireGuard tunnel, change routes and change IPv6 bindings. This app cannot supply those rights on a managed computer.

## How the routing fix works

Before WireGuard starts, the client records the selected adapter's IPv4 gateway, resolves the tunnel hostname and adds temporary /32 routes for its Cloudflare IPv4 addresses through that gateway. It then chooses a reachable address and pins wstunnel to it for the session. TLS SNI, certificate verification and the HTTP Host header still use the actual trycloudflare.com hostname. This prevents a later DNS answer from moving the HTTPS transport to an address with no protected route.

The outer TCP connection necessarily goes to an IP address; the hostname is supplied through TLS and HTTP. If the firewall blocks that address even with the correct hostname, this implementation cannot guarantee a connection. It uses no unrelated hostname or disabled certificate verification.

WireGuard connects to a local UDP listener, which wstunnel carries inside a TLS WebSocket to Cloudflare and on to the home PC. cloudflared connects outward from the home PC, so no inbound router port is needed. The home listener accepts only authenticated-path forward UDP tunnels to its loopback WireGuard port, and denies reverse tunnels and other destinations. WireGuard also authenticates each client and encrypts its traffic.

The client uses 0.0.0.0/1 and 128.0.0.0/1 to route IPv4 traffic through home without WireGuard's /0 kill switch. It temporarily disables IPv6 bindings on adapters that are up at connect time and restores bindings it changed on disconnect. Do not switch Wi-Fi, enable another adapter or resume onto a different network while connected; disconnect and reconnect first. The app does not continuously manage newly enabled adapters. Native IPv6 is not tunneled by this build.

## Recovery and troubleshooting

- **No handshake:** check the host is running, paste its current URL, and use the client file created by this host. Inspect Diagnostics after disconnecting.
- **Handshake succeeds, internet fails:** check the selected home adapter, Internet Sharing and any host firewall/security software. The app does not turn off Windows Firewall.
- **Home will not start:** old sharing or an existing 192.168.137.0/24 network may conflict. Resolve it before retrying. Windows Internet Sharing must be available and permitted on the home PC.
- **Automatic sharing fails with 0x80040201:** the host now leaves YVPNHost available and waits up to 10 minutes. Leave the app open, press Win+R, enter ncpa.cpl, open Properties > Sharing on the selected home internet adapter, enable sharing and select YVPNHost as the home networking connection. If sharing is already checked, uncheck it and apply, then reopen and enable it with YVPNHost selected. The app continues automatically when both adapter roles are correct. Stop cancels and cleans up.
- **Disconnected after network change:** reconnect so the app can discover the new gateway and Cloudflare addresses.
- **Network remains broken after a crash:** reopen YVPN and click **Recover network**. Startup also attempts recovery from its saved journal before another operation. If cleanup fails, the journal is retained and the error is logged.
- **Dependency download fails:** install using an unrestricted permitted connection or put the official x64 wstunnel.exe and cloudflared.exe in %LOCALAPPDATA%\YVPN\bin. The downloaded release must support the flags used in Engine.ps1; future upstream changes may require an update.

Local host keys and peer configuration are protected with Windows current-user DPAPI. Working configs, recovery records and logs are under %LOCALAPPDATA%\YVPN, restricted to the current account, local administrators and SYSTEM. Exported pairing files are not encrypted; keep them private. Other users of the same Windows account and local administrators can access that account's running VPN resources.

There is no kill switch: traffic can return to the normal network when the VPN disconnects, and Windows DNS behavior with /1 routes is not a strict no-leak guarantee. The client removes its tunnel if the handshake becomes stale. It preserves matching pre-existing /32 routes, records IPv6 changes and only stops child processes whose PID, start time and name match its recovery record.

There is no autostart, automatic URL distribution, roaming support, or peer-revocation UI in this first build. To reset all pairings, stop the host and remove %LOCALAPPDATA%\YVPN\host.dat, then create new client files. This invalidates all previous clients; it cannot revoke only one peer through the GUI.

## Source and validation

- App.cs: WinForms UI; no extra .NET runtime installation is needed on normal Windows 10/11.
- Engine.ps1: Windows PowerShell 5.1 networking controller.
- Build.ps1: rebuilds both EXEs using the Windows .NET Framework compiler.
- Test-Engine.ps1: offline validation, including mocked route operations. It changes no network settings.

Build: `powershell -NoProfile -ExecutionPolicy Bypass -File .\Build.ps1`

Checks: `powershell -NoProfile -ExecutionPolicy Bypass -File .\Test-Engine.ps1`

Official references:

- https://github.com/erebe/wstunnel
- https://github.com/erebe/wstunnel/blob/main/restrictions.yaml
- https://git.zx2c4.com/wireguard-windows/about/docs/enterprise.md
- https://git.zx2c4.com/wireguard-windows/about/docs/netquirk.md
- https://developers.cloudflare.com/tunnel/get-started/quick-tunnels/

WireGuard, wstunnel and cloudflared are separate upstream projects, downloaded rather than redistributed in this ZIP. Their licenses apply to those dependencies. The YVPN wrapper is supplied with its complete source for inspection and modification.
