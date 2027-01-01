# VPN at Home

## What is VPN at Home?

VPN at Home is a personal VPN application that allows you to connect to your home computer remotely and access the internet through your home internet connection.

It uses WireGuard, wstunnel and Cloudflare Tunnel to establish an encrypted connection without requiring router port forwarding, a paid VPN subscription or a dedicated server.

## Requirements

- Windows 10 or 11 (64-bit).
- Administrator permissions on both computers.
- [WireGuard for Windows](https://www.wireguard.com/install/).
- An internet connection on both computers.
- A home computer that remains switched on while using the VPN.

Extract the entire ZIP before running either application. Keep all included files together.

## Setting up the host (Home PC)

1. Open `YVPN-Host.exe`.
2. Install WireGuard if required.
3. Click **Install dependencies**.
4. Select your home internet adapter (Wi-Fi or Ethernet).
5. Enter a name for your client device.
6. Click **Create client file** and save the `.yvpn` file.
7. Click **Start host**.
8. Copy the generated host URL.
9. Privately transfer the pairing file and URL to your client device.

Keep the host application running while using the VPN.

## Connecting a client (Laptop or other PC)

1. Open `YVPN-Client.exe`.
2. Install WireGuard if required.
3. Click **Install dependencies**.
4. Select your current Wi-Fi or Ethernet adapter.
5. Browse to your `.yvpn` pairing file.
6. Paste the host URL.
7. Click **Connect**.

Once connected, the application will display your public IPv4 address, which should match your home internet connection.

Click **Disconnect / Stop** when finished.

## Important information

- The host URL changes whenever the host restarts.
- Each client device requires its own pairing file.
- Keep pairing files private, as they contain private keys.
- Disconnect before changing Wi-Fi networks.
- No router port forwarding is required.
- No paid subscription is required.
- Cloudflare Quick Tunnels are temporary and do not guarantee uptime.
- IPv6 tunnelling and a VPN kill switch are not currently supported.

## Troubleshooting

- **Cannot connect:** Check that the host is running and you have the current host URL.
- **Connected but no internet:** Check the host's selected internet adapter and Windows Internet Sharing.
- **Internet stops working after a crash:** Reopen the application and click **Recover network**.
- **Other issues:** Check the application's diagnostic logs.

## Project status

VPN at Home is an experimental Windows VPN application. It has been compiled and tested offline, but has not yet been fully tested end to end between remote computers.

Connection reliability may vary depending on the network.
