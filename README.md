# network-tools

Small, self-contained command-line tools to **audit and inspect a network you own** — find
devices **bypassing your DNS filtering** (Pi-hole / AdGuard / NextDNS), test for **DNS leaks**,
and verify your DNS is actually **encrypted**. Pure shell, Linux & macOS.

**Includes:**
- **`dns-leak-check.sh`** — non-disruptive, per-host DNS leak & privacy posture check.
- **`arp-dns-watch.sh`** — interactive monitor that finds LAN devices bypassing your resolver.

🌐 Website: https://alexwiz117.github.io/network-tools/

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
sudo IFACE=ens18 GATEWAY=192.168.1.1 PIHOLE=192.168.1.2 ./arp-dns-watch.sh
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

## `dns-leak-check.sh`

A **non-disruptive** DNS posture check for the host it runs on — no MITM, no spoofing, no
root. Complements `arp-dns-watch.sh`: that one finds *active* bypassers across the LAN; this
one audits a single device thoroughly and safely.

```bash
./dns-leak-check.sh      # no root needed — it only makes DNS queries
```
It reports:
1. The configured resolver(s) (incl. systemd-resolved, and any **fallback** that could leak).
2. Whether local filtering (Pi-hole/AdGuard) is actually working.
3. Your **encrypted upstream provider** — a NextDNS probe (`test.nextdns.io`); other providers or recursive resolvers simply show as "not NextDNS".
4. The **egress resolver IP** your queries exit from (should be your DNS provider / ISP) + the ECS
   subnet revealed upstream.
5. Whether this host **can bypass** to external DNS — plaintext `53`, DoH `443`, DoT `853`.
6. Whether a **DoH-bypass blocklist** is effective (bootstrap domains like `dns.google`,
   `cloudflare-dns.com` should resolve to `0.0.0.0`/NXDOMAIN).

Run it on each device to compare. Needs `dig`; `curl` and `openssl` enable checks 3 and 5.
Works on Linux and macOS.

## Example output

A healthy result looks roughly like this (values are illustrative):

```
== 2. Local filtering (Pi-hole/AdGuard) active? ==
  [ok] doubleclick.net blocked (-> 0.0.0.0) — filtering is working

== 3. Encrypted upstream provider (NextDNS probe) ==
  [ok] Using NextDNS  (protocol=DOH  profile=abc123)

== 4. Where do your queries exit? (recursive resolver egress) ==
   .  resolver egress IP: 203.0.113.10
   .  ECS sent upstream : 198.51.100.0/24

== 5. Can THIS host bypass to external DNS? (capability — want these blocked) ==
  [ok] plaintext 53 -> 8.8.8.8 blocked
  [ok] DoH -> cloudflare-dns.com blocked
  [ok] DoT 853 -> 1.1.1.1 blocked

== 6. DoH-bypass blocklist effective? ==
  [ok] dns.google blocked (0.0.0.0)
```

A `[! ]` on a bypass line (section 5) or an unblocked bootstrap domain (section 6) means a
device could skip your filtering.

## License

MIT — see [LICENSE](LICENSE). Authorized-use only.

## Disclaimer

These tools are provided for **education and authorized security testing only** — use them
only on networks and devices you own or have explicit written permission to test. ARP
spoofing and traffic interception are illegal on networks you do not control in most
jurisdictions. The software is provided **as is, without warranty of any kind**, and the
author accepts **no liability** for any misuse or damage. By using it you accept full
responsibility for how and where you run it.

## Contributing

Personal project shared as-is. Issues and suggestions are welcome; please open an issue to
discuss before sending a pull request.
