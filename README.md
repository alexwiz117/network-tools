# network-tools

Small, self-contained tools for inspecting and auditing a network you own.

> ⚠️ **Authorised use only.** Everything here operates on the live LAN (ARP spoofing,
> traffic interception). Run it only on networks you own or are explicitly authorised to
> test. ARP spoofing other people's networks is illegal in most places.

## `arp-dns-watch.sh`

An **interactive ARP-spoof MITM** that finds which devices on your LAN are **bypassing your
DNS** — i.e. talking to an external resolver (`8.8.8.8`, `1.1.1.1`, …) instead of your
Pi-hole/filtering DNS. Handy for validating that "DHCP hands out Pi-hole" is actually being
honored, since that's only a *suggestion* unless DNS is enforced.

### How it works
ARP has no authentication. The script forges ARP replies mapping the **gateway's IP to your
MAC**, so selected devices send their internet-bound traffic to your box. It enables IP
forwarding first so that traffic is **relayed, not dropped** (no outage), and sniffs only the
DNS in the middle. On exit it **heals the ARP tables** and restores system state.

### Usage
```bash
sudo ./arp-dns-watch.sh
```
Then:
1. It auto-detects your interface, gateway, IP/MAC and trusted DNS (from `resolv.conf`).
2. It lists discovered hosts in a numbered menu (IP / MAC / vendor).
3. Pick targets: `1,4,7` for specific devices (bidirectional), `all` for the whole LAN
   (half-duplex), or `q` to quit — then confirm.
4. Live external-DNS traffic streams to the terminal.
5. **Ctrl+C** stops it, heals ARP, resets forwarding, and prints a summary of which devices
   used an external resolver.

Override auto-detection if needed:
```bash
sudo IFACE=ens18 GATEWAY=192.168.18.1 PIHOLE=192.168.18.2 ./arp-dns-watch.sh
```
Full capture is saved to `/tmp/arp-dns-watch.<pid>.log`.

### Requirements
`dsniff` (arpspoof), `tcpdump`, `iproute2`, and `nmap` (optional; falls back to a ping sweep).
```bash
sudo apt-get install -y dsniff tcpdump iproute2 nmap     # Debian/Ubuntu/Kali
```

### What it catches (and doesn't)
- ✅ Plaintext DNS (`53`) and DNS-over-TLS (`853`) to external resolvers.
- ❌ **DoH over 443** is indistinguishable from normal HTTPS — this tool can't see it. Block
  that at the resolver with a DoH-bypass blocklist instead.

### Safety design (worth reading)
- **IP forwarding is enabled before spoofing** — forgetting this is what blackholes a network.
- Cleanup sends **SIGINT (not SIGKILL)** to `arpspoof` so it re-broadcasts the correct ARP and
  heals; a `trap` restores forwarding and the gateway ARP entry on *any* exit.
- It's a **live MITM while running** — use short windows.
