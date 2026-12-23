# paqet - transport over raw packets

[![Go Version](https://img.shields.io/badge/go-1.27+-blue.svg)](https://golang.org)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)

paqet is a raw-packet proxy that tunnels traffic inside raw TCP packets. Instead of relying on the host's TCP/IP stack, it crafts and captures packets directly, while KCP provides fast, reliable, encrypted transport.

> [!WARNING]
> This project is in active development. APIs, configuration formats, and interfaces may change without notice. Use with caution in production environments.

## The Idea

Conventional applications rely on the host's TCP/IP stack, placing the kernel in the path of every connection, where it tracks each packet.

paqet operates on raw packets instead. It crafts TCP packets directly and uses pcap to capture inbound ones, treating each as a self-contained, stateless datagram. These packets use TCP headers but do not implement a TCP connection or handshake, and their header and timing patterns can be fingerprinted. KCP and smux provide a fast, reliable, encrypted, and multiplexed transport layer on top. paqet may bypass some forms of network filtering, which makes it useful for security research. Configuration is more complex than a VPN, but gives you finer control in return.

## Getting Started

### Prerequisites

- `libpcap` development libraries must be installed on both the client and server machines.
  - **Linux:** No prerequisites - binaries are statically linked.
  - **macOS:** Comes pre-installed with Xcode Command Line Tools. Install with `xcode-select --install`
  - **Windows:** Install Npcap. Download from [npcap.com](https://npcap.com/).

### 1. Download a Release

Download the pre-compiled binary for your client and server operating systems from the [Releases page](https://github.com/hanselime/paqet/releases/latest).

### 2. Configure the Connection

#### Finding Your Network Details

You'll need to find your network interface name, local IP, and the MAC address of your network's gateway (router).

**On Linux:**

1.  **Find Interface and Local IP:** Run `ip a`. Look for your primary network card (e.g., `eth0`, `ens3`). Its IP address is listed under `inet`.
2.  **Find Gateway MAC:**
    - First, find your gateway's IP: `ip r | grep default`
    - Then, find its MAC address with `arp -n <gateway_ip>` (e.g., `arp -n 192.168.1.1`).

**On macOS:**

1.  **Find Interface and Local IP:** Run `ifconfig`. Look for your primary interface (e.g., `en0`). Its IP is listed under `inet`.
2.  **Find Gateway MAC:**
    - First, find your gateway's IP: `netstat -rn | grep default`
    - Then, find its MAC address with `arp -n <gateway_ip>` (e.g., `arp -n 192.168.1.1`).

**On Windows:**

1. **Find Interface and Local IP:** Run `ipconfig /all` and note your active network adapter (Ethernet or Wi-Fi):
   - Its **IP Address**
   - The **Gateway IP Address**
2. **Find Interface device GUID:** Windows requires the Npcap device GUID. In PowerShell, run `Get-NetAdapter | Select-Object Name, InterfaceGuid`. Note the **Name** and **InterfaceGuid** of your active network interface, and format the GUID as `\Device\NPF_{GUID}`.
3. **Find Gateway MAC Address:** Run: `arp -a <gateway_ip>`. Note the MAC address for the gateway.

#### Client Configuration - SOCKS5 Proxy Mode

The client acts as a SOCKS5 proxy server, accepting connections from applications and dynamically forwarding them through the raw TCP packets to any destination.

#### Example Client Configuration (`config.yaml`)

```yaml
# Role must be explicitly set
role: "client"

# Logging configuration
log:
  level: "info" # none, debug, info, warn, error, fatal

# SOCKS5 proxy configuration (client mode)
socks5:
  - listen: "127.0.0.1:1080" # SOCKS5 proxy listen address

# Port forwarding configuration (can be used alongside SOCKS5)
# forward:
#   - listen: "127.0.0.1:8080"  # Local port to listen on
#     target: "127.0.0.1:80"    # Target to forward to (via server)
#     protocol: "tcp"           # Protocol (tcp/udp)

# Network interface settings
network:
  interface: "en0" # CHANGE ME: Network interface (en0, eth0, wlan0, etc.)
  # guid: "\Device\NPF_{...}" # Windows only (Npcap).
  ipv4:
    addr: "192.168.1.100:0" # CHANGE ME: Local IP (use port 0 for random port)
    router_mac: "aa:bb:cc:dd:ee:ff" # CHANGE ME: Gateway/router MAC address

# Server connection settings
server:
  addr: "10.0.0.100:9999" # CHANGE ME: paqet server address and port

# Transport protocol configuration
transport:
  protocol: "kcp" # Transport protocol (currently only "kcp" supported)
  kcp:
    block: "aes" # Encryption algorithm
    key: "your-secret-key-here" # CHANGE ME: Secret key (must match server)
```

#### Example Server Configuration (`config.yaml`)

```yaml
# Role must be explicitly set
role: "server"

# Logging configuration
log:
  level: "info" # none, debug, info, warn, error, fatal

# Server listen configuration
listen:
  addr: ":9999" # CHANGE ME: Server listen port (must match network.ipv4.addr port), WARNING: Do not use standard ports (80, 443, etc.) as iptables rules can affect outgoing server connections.

# Network interface settings
network:
  interface: "eth0" # CHANGE ME: Network interface (eth0, ens3, en0, etc.)
  ipv4:
    addr: "10.0.0.100:9999" # CHANGE ME: Server IPv4 and port (port must match listen.addr)
    router_mac: "aa:bb:cc:dd:ee:ff" # CHANGE ME: Gateway/router MAC address

# Transport protocol configuration
transport:
  protocol: "kcp" # Transport protocol (currently only "kcp" supported)
  kcp:
    block: "aes" # Encryption algorithm
    key: "your-secret-key-here" # CHANGE ME: Secret key (must match client)
```

#### Critical Firewall Configuration

Although packets are handled at a low level, the OS kernel can still see incoming packets on the connection port and generate TCP RST packets since it has no knowledge of the connection. These kernel generated resets can corrupt connection state in NAT devices and stateful firewalls, causing instability, packet drops, and premature termination.

You **must** suppress kernel resets on both Linux endpoints to prevent the kernel from interfering. Server rules alone do not protect a Linux client.

> [!IMPORTANT]
> Do not use ports 80, 443, or any other standard ports, because iptables rules can also affect outgoing connections from the server. Choose non-standard ports (e.g., 9999, 8888, or other high-numbered ports) for your server configuration.

Run these commands as root on your server:

```bash
# Replace <PORT> with your server listen port (e.g., 9999)

# 1. Bypass connection tracking (conntrack) for the connection port. This is essential.
# This tells the kernel's netfilter to ignore packets on this port for state tracking.
sudo iptables -t raw -A PREROUTING -p tcp --dport <PORT> -j NOTRACK
sudo iptables -t raw -A OUTPUT -p tcp --sport <PORT> -j NOTRACK

# 2. Prevent the kernel from sending TCP RST packets that would kill the session.
# This drops any RST packets the kernel tries to send from the connection port.
sudo iptables -t mangle -A OUTPUT -p tcp --sport <PORT> --tcp-flags RST RST -j DROP

# To make rules persistent across reboots:
# Debian/Ubuntu: sudo iptables-save > /etc/iptables/rules.v4
# RHEL/CentOS: sudo service iptables save
```

These rules bypass conntrack for the tunnel and suppress kernel-generated resets.

**On a Linux client**, scope the rules to the paqet server's IP and port. This also covers randomly selected local ports and multiple transport connections:

```bash
sudo iptables -t raw -A PREROUTING -p tcp -s <SERVER_IP> --sport <SERVER_PORT> -j NOTRACK
sudo iptables -t raw -A OUTPUT -p tcp -d <SERVER_IP> --dport <SERVER_PORT> -j NOTRACK
sudo iptables -t mangle -A OUTPUT -p tcp -d <SERVER_IP> --dport <SERVER_PORT> --tcp-flags RST RST -j DROP
```

For IPv6, use `ip6tables` and the server's IPv6 address on each endpoint. Install these rules before starting paqet and persist them using your firewall manager. Ordinary INPUT/OUTPUT ACCEPT rules do not suppress TCP resets.

**Lower-CPU alternative (Linux).** paqet captures packets with a packet socket, which sees them *before* netfilter. Dropping them in the `raw` table therefore still delivers them to paqet, but the kernel no longer pushes every packet through its TCP stack only to discard the RST it answers with. This replaces the server NOTRACK and RST DROP rules above:

```bash
sudo iptables -t raw -A PREROUTING -p tcp --dport <PORT> -j DROP
```

The corresponding client alternative is `sudo iptables -t raw -A PREROUTING -p tcp -s <SERVER_IP> --sport <SERVER_PORT> -j DROP`.

In a veth benchmark this cut paqet's CPU per transferred GB by roughly a further 30% on both ends (part of that is the receiving kernel's work, which a veth pair charges to the sender). It only applies to the paqet port, and like the rules above it must not be used on a port other services need.

### 3. Run `paqet`

Make the downloaded binary executable (`chmod +x ./paqet_linux_amd64`). You will need root privileges to use raw sockets.

**On the Server:**
_Place your server configuration file in the same directory as the binary and run:_

```bash
# Make sure to use the binary name you downloaded for your server's OS/Arch.
sudo ./paqet_linux_amd64 run -c config.yaml
```

**On the Client:**
_Place your client configuration file in the same directory as the binary and run:_

```bash
# Make sure to use the binary name you downloaded for your client's OS/Arch.
sudo ./paqet_darwin_arm64 run -c config.yaml
```

### 4. Test the Connection

Once the client and server are running, test the SOCKS5 proxy:

```bash
# Test with curl using the SOCKS5 proxy
curl -v https://httpbin.org/ip --proxy socks5h://127.0.0.1:1080
```

This request will be proxied over raw TCP packets to the server, and then forwarded according to the client mode configuration. The output should show your server's public IP address, confirming the connection is working.

## Command-Line Usage

`paqet` is a multi-command application. The primary command is `run`, which starts the proxy, but several utility commands are included to help with configuration and debugging.

The general syntax is:

```bash
sudo ./paqet <command> [arguments]
```

| Command   | Description                                                                      |
| :-------- | :------------------------------------------------------------------------------- |
| `run`     | Starts the `paqet` client or server proxy. This is the main operational command. |
| `check`   | Validates a config (users, outbounds, rules) and shows where a connection would go. |
| `secret`  | Generates a new, cryptographically secure secret key.                            |
| `ping`    | Sends a single test packet to the server to verify connectivity .                |
| `dump`    | A diagnostic tool similar to `tcpdump` that captures and decodes packets.        |
| `version` | Prints the application's version information.                                    |

## Configuration Reference

paqet uses unified YAML configuration for client and server. The `role` field must be explicitly set to either `"client"` or `"server"`.

**For complete parameter documentation, see the example files:**

- [`example/client.yaml.example`](example/client.yaml.example) - Client configuration reference
- [`example/server.yaml.example`](example/server.yaml.example) - Server configuration reference
- [`example/access.yaml.example`](example/access.yaml.example) - Server users, outbounds and routing rules

### Multiple Users and Per-User Routing

A server can be shared: each user gets their own key, and each user's connections can leave the server a different way. For example, your own traffic goes out directly while friends go out through a VPN such as Proton, so the server's address is not the one sites see for their traffic.

```yaml
# in the server config, or in a file named by access_file (reloadable)
users:
  - {name: ali, outbound: direct}                   # no key: transport.kcp.key
  - {name: reza, key: "<paqet secret>", outbound: proton}
outbounds:
  - {name: proton, type: direct, interface: wg-proton, dns: "10.2.0.1:53"}
  - {name: xray, type: socks5, addr: "127.0.0.1:10808", username: "{user}"}
rules:
  - {port: [25, 465, 587], outbound: block}
  - {users: [reza], domain: [".ir"], outbound: direct}
```

- **Users** are told apart by key, so clients need no change: a friend runs a normal paqet client with their key. Keys must be distinct, and server and clients must use `transport.kcp.block: aes-128-gcm`, the authenticated cipher. If `transport.kcp.key` is set and no user uses it, it is still accepted as the user `default`, so existing clients keep working when you add users.
- **Outbounds**: `direct` (optionally with `interface`, `mark`, `source` and `dns`; interface and mark are Linux only), `socks5` (TCP and UDP), `http` (CONNECT, TCP only) and `block`. `direct` and `block` always exist.
- **Rules** are checked in order and the first match wins; they match on `users`, `network`, `domain`, `ip` (`private` for local ranges), `port`, and send to an `outbound` and/or `redirect` to another `host:port`. Unmatched connections use the user's outbound. Rules see the destination as the client sent it: `domain` matches only names and `ip` only addresses, so `ip: [private]` does not stop a name that resolves to a private address. Block those with a host firewall (paqctl's egress guard does).
- **Reload** with `SIGHUP`: users, outbounds and rules change without dropping anyone. Sessions of removed users (or users whose key changed) are closed. An invalid file is rejected and the running configuration stays. Check first with `paqet check -c config.yaml`, and see a decision with `paqet check -c config.yaml -r "reza tcp example.com:443"`. Switching between single-key and multi-user mode needs a restart.
- With `log.stats_interval`, the server also logs sessions and traffic per user.

For a VPN outbound, bring the VPN up as an interface that carries nothing by default. For a WireGuard config (Proton and most providers offer one), add `Table = off` under `[Interface]`, delete the `DNS =` line (wg-quick would point the host's resolver into a tunnel it does not route) and give the outbound that DNS server as `dns:` instead, and add `PersistentKeepalive = 25` under `[Peer]`. Then point an outbound at it with `interface:`: if the tunnel goes down, connections through it fail instead of leaving from the server's own address. `mark:` with `ip rule add fwmark <mark> table <n>` works too, but add `unreachable default` to that table so traffic does not fall back to the main table. A full-tunnel config would move the whole server, including your SSH and the paqet listener, into the VPN.

The server identifies a client by its first packet, trying each user's key (about 0.2 µs per user); after that, packets cost the same as in single-key mode. Packets that need those trials draw on a budget (50,000 key trials a second), so a flood of invalid packets cannot take more than a sliver of the CPU. An IP that authenticated in the last day tries its last user first, outside the budget, so returning clients connect even during a flood; the server logs a warning when the budget runs out.

### Encryption Modes

The `transport.kcp.block` parameter determines the encryption method.

> [!WARNING]
> `none` and `null` modes disable authentication, anyone with your server IP and port can connect.

- **`none`** - Plaintext with protocol header (protocol-compatible)
- **`null`** - Raw data, no header (highest performance, least secure)

### TCP Flag Cycling

The `network.tcp.local_flag` and `network.tcp.remote_flag` arrays cycle through flag combinations to vary traffic patterns. Common patterns: `["PA"]` (standard data), `["S"]` (connection setup), `["A"]` (acknowledgment).

### Configuration Warnings

Unknown or misplaced keys are ignored, but paqet now logs a warning listing each one by path (for example `transport.kcp.conn`) instead of ignoring them silently. A common mistake is putting `conn` under `kcp` (it belongs at `transport.conn`) or `sockbuf` under `kcp` (it belongs at `network.pcap.sockbuf`). The manual KCP values (`nodelay`, `interval`, `resend`, `nocongestion`, `wdelay`, `acknodelay`) only apply with `mode: "manual"`, and paqet warns if they are set in any other mode.

### Performance Tuning

Set `log.stats_interval: 30` to log throughput, smoothed RTT, retransmit and loss rates every 30 seconds:

```
[STATS] sessions=8 streams=23 rtt=82ms/88ms/97ms (min/avg/max) rx=41.20Mbit/s tx=2.10Mbit/s retrans=14.2/s lost=3.1/s (fast=12 early=0)
```

- **Throughput is capped by the KCP windows.** A single stream moves at most `window × ~1300 bytes` per round trip, where the window is `min(sender sndwnd, receiver rcvwnd)`. Download speed depends on the server `sndwnd` and the client `rcvwnd`. Upload speed depends on the client `sndwnd` and the server `rcvwnd`. `streambuf` on the receiving side caps a stream in the same way. Each `transport.conn` is a separate session with its own window, but one stream only ever uses one session. The preset modes send only what the path was measured to carry, so large windows (the default is 8192) do not flood slow links. Configs that still set 1024 or 2048 limit single downloads on long paths.
- **`retrans` and `lost` are segments per second, and only for what this side sends.** Judge download health from the server's stats and upload health from the client's. Compare them with the send rate: one segment is about `mtu` bytes, so at `tx=10Mbit/s` with `mtu: 1400` roughly 900 segments/s go out.
- **Rising `retrans`/`lost` with ping spikes under load** means the link is overloaded or lossy. With `mode: "manual"` and `nocongestion: 1` the windows are larger than the link can carry: lower them. On lossy links FEC (`dshard`/`pshard`) can help.
- **`capture_drops`** appears when the kernel dropped received packets because the capture buffer was full. KCP retransmits them, so they cost bandwidth and latency. Raise `network.pcap.sockbuf` if you see it regularly.
- **Packet capture backend.** On Linux paqet uses `AF_PACKET` directly (`network.pcap.backend: auto`): packets are read from and written to memory-mapped rings shared with the kernel, with no system call per packet under load. Set `backend: libpcap` to go back to libpcap. Other systems always use libpcap/Npcap.
- **Benchmark settings without a network** using the in-memory link simulator:

  ```bash
  go test ./internal/tnet/kcp -run x -bench Throughput -benchtime 4x
  ```

# Architecture & Security Model

### The `pcap` Approach and Firewall Bypass

Understanding why standard firewalls are bypassed is key to using this tool securely.

A normal application uses the OS's TCP/IP stack. When a packet arrives, it travels up the stack where `netfilter` (the backend for `ufw`/`firewalld`) inspects it. If a firewall rule blocks the port, the packet is dropped and never reaches the application.

```
      +------------------------+
      |   Normal Application   |  <-- Data is received here
      +------------------------+
                   ^
      +------------------------+
      |    OS TCP/IP Stack     |  <-- Firewall (netfilter) runs here
      |  (Connection Tracking) |
      +------------------------+
                   ^
      +------------------------+
      |     Network Driver     |
      +------------------------+
```

`paqet` uses `pcap` to hook in at a much lower level. It requests a copy of every packet directly from the network driver, before the main OS TCP/IP stack and firewall get to process it.

```
      +------------------------+
      |    paqet Application   |  <-- Gets a packet copy immediately
      +------------------------+
              ^       \
 (pcap copy) /         \  (Original packet continues up)
            /           v
      +------------------------+
      |     OS TCP/IP Stack    |  <-- Firewall drops the original packet,
      |  (Connection Tracking) |      but paqet already has its copy.
      +------------------------+
                  ^
      +------------------------+
      |     Network Driver     |
      +------------------------+
```

This means a rule like `ufw deny <PORT>` will have no effect on the proxy's operation, as `paqet` receives and processes the packet before `ufw` can block it.

## Troubleshooting

1.  **Permission Denied:** Ensure you are running with `sudo`.
2.  **Connection Times Out:**
    - **Transport Configuration Mismatch:**
      - **KCP**: Ensure `transport.kcp.key` is exactly identical on client and server
    - **`iptables` Rules:** Did you apply the firewall rules on the server?
    - **Incorrect Network Details:** Double-check all IPs, MAC addresses, and interface names.
    - **Cloud Provider Firewalls:** Ensure your cloud provider's security group allows TCP traffic on your `listen.addr` port.
    - **NAT/Port Configuration:** For servers, ensure `listen.addr` and `network.ipv4.addr` ports match. For clients, use port `0` in `network.ipv4.addr` for automatic port assignment to avoid conflicts.
3.  **Use `ping` and `dump`:** Use `paqet ping -c config.yaml` to test the connection. Use `paqet dump -p <PORT>` on the server to see if packets are arriving.

## Acknowledgments

This work implements an idea from [gfw_resist_tcp_proxy](https://github.com/GFW-knocker/gfw_resist_tcp_proxy) by GFW-knocker, which explored the use of raw sockets to circumvent certain forms of network filtering. This project is a Go implementation of that approach.

- Uses [pcap](https://github.com/the-tcpdump-group/libpcap) for low-level packet capture and injection
- Uses [gopacket](https://github.com/gopacket/gopacket) for raw packet crafting and decoding
- Uses [kcp-go](https://github.com/xtaci/kcp-go) for reliable transport with encryption
- Uses [smux](https://github.com/xtaci/smux) for connection multiplexing

## License

This project is licensed under the MIT License. See the see [LICENSE](LICENSE) file for details.
