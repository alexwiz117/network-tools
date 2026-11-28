#!/usr/bin/env bash
# =============================================================================
# arp-dns-watch.sh — interactive ARP-spoof MITM to find which LAN devices are
# bypassing your DNS (talking to an external resolver instead of Pi-hole).
#
# How it works: ARP has no authentication, so we forge ARP replies that map the
# GATEWAY's IP to OUR MAC. Selected devices then send their internet-bound
# traffic to us; we enable IP forwarding so it's RELAYED (no outage) and sniff
# only the DNS in the middle. On exit it heals the ARP tables and resets state.
#
#   *** AUTHORISED USE ONLY — your own network, or explicit written permission. ***
# =============================================================================
set -uo pipefail

# ---------- root + deps ----------
[ "$(id -u)" = 0 ] || { echo "Run as root:  sudo $0"; exit 1; }
for b in arpspoof tcpdump ip awk; do
  command -v "$b" >/dev/null || { echo "[x] missing '$b' (install: dsniff, tcpdump, iproute2)"; exit 1; }
done

# ---------- detect network (override with IFACE=/GATEWAY=/PIHOLE= env vars) ----------
IF=${IFACE:-$(ip route | awk '/^default/{print $5; exit}')}
GW=${GATEWAY:-$(ip route | awk '/^default/{print $3; exit}')}
SELF=$(ip -4 addr show "$IF" 2>/dev/null | awk '/inet /{print $2}' | cut -d/ -f1 | head -1)
SELFMAC=$(cat /sys/class/net/"$IF"/address 2>/dev/null)
SUBNET=$(ip -4 route | awk -v i="$IF" '$0 ~ i && /\/[0-9]+ /{print $1; exit}')
# internal resolver to EXCLUDE from the capture (default: your resolv.conf, else gateway)
EXCLUDE_DNS=${PIHOLE:-$(awk '/^nameserver/{print $2; exit}' /etc/resolv.conf 2>/dev/null)}
[ -n "${EXCLUDE_DNS:-}" ] || EXCLUDE_DNS=$GW

[ -n "$IF" ] && [ -n "$GW" ] && [ -n "$SELF" ] || { echo "[x] couldn't detect iface/gateway/IP (set IFACE=, GATEWAY=)"; exit 1; }

echo "interface : $IF ($SELF, $SELFMAC)"
echo "gateway   : $GW"
echo "subnet    : $SUBNET"
echo "exclude   : $EXCLUDE_DNS  (your trusted DNS — not flagged as a bypass)"

# ---------- cleanup / heal (runs on any exit) ----------
declare -a SPOOF_PIDS=()
TCPD_PID=""
ORIG_FWD=$(cat /proc/sys/net/ipv4/ip_forward 2>/dev/null || echo 0)
PINNED=0
LOG="/tmp/arp-dns-watch.$$.log"

cleanup() {
  trap - EXIT INT TERM
  echo; echo "[*] stopping & healing ARP..."
  # SIGINT lets arpspoof re-broadcast the CORRECT mappings (never kill -9 first)
  for p in "${SPOOF_PIDS[@]:-}"; do [ -n "$p" ] && kill -INT "$p" 2>/dev/null; done
  sleep 2
  for p in "${SPOOF_PIDS[@]:-}"; do [ -n "$p" ] && kill -9 "$p" 2>/dev/null; done
  [ -n "$TCPD_PID" ] && kill "$TCPD_PID" 2>/dev/null
  [ "$PINNED" = 1 ] && ip neigh del "$GW" dev "$IF" 2>/dev/null
  sysctl -w net.ipv4.ip_forward="$ORIG_FWD" >/dev/null 2>&1
  echo "[+] ARP restored · forwarding reset to $ORIG_FWD"
  echo
  if [ -s "$LOG" ]; then
    echo "=== devices that used an EXTERNAL resolver (bypassed $EXCLUDE_DNS) ==="
    awk '/ > .*\.(53|853):/ {split($3,s,"."); split($5,d,"."); \
         print s[1]"."s[2]"."s[3]"."s[4]"  ->  "d[1]"."d[2]"."d[3]"."d[4]}' "$LOG" \
      | sort | uniq -c | sort -rn
    [ "$(wc -l < "$LOG")" = 0 ] && echo "(none)"
  else
    echo "=== no external DNS seen — no bypass in this window ==="
  fi
  echo "full capture log: $LOG"
}
trap cleanup EXIT INT TERM

# ---------- discover hosts ----------
echo; echo "[*] discovering hosts on $SUBNET ..."
declare -a IPS=() MACS=() VEND=()
if command -v nmap >/dev/null; then
  while read -r ip mac vend; do IPS+=("$ip"); MACS+=("$mac"); VEND+=("$vend"); done < <(
    nmap -sn "$SUBNET" 2>/dev/null | awk \
      '/Nmap scan report/{ip=$NF; gsub(/[()]/,"",ip)} /MAC Address:/{print ip, $3, substr($0,index($0,$4))}'
  )
else
  echo "    (nmap not found — ping sweep + ARP table fallback)"
  base=${SUBNET%.*}
  for i in $(seq 1 254); do ping -c1 -W1 "$base.$i" >/dev/null 2>&1 & done; wait
  while read -r ip mac; do IPS+=("$ip"); MACS+=("$mac"); VEND+=("?"); done < <(
    ip neigh show dev "$IF" | awk '$1 ~ /^[0-9]+\./ && /lladdr/{print $1, $3}'
  )
fi
[ ${#IPS[@]} -ge 1 ] || { echo "[x] no hosts found"; exit 1; }

echo
printf '  %-4s %-16s %-18s %s\n' "#" "IP" "MAC" "Vendor"
for i in "${!IPS[@]}"; do
  tag=""
  [ "${IPS[$i]}" = "$GW" ]   && tag="  <gateway>"
  [ "${IPS[$i]}" = "$SELF" ] && tag="  <this box>"
  printf '  %-4s %-16s %-18s %s%s\n' "$((i+1))" "${IPS[$i]}" "${MACS[$i]}" "${VEND[$i]}" "$tag"
done

# ---------- choose targets ----------
echo
echo "Select target(s):  numbers comma-separated (e.g. 1,4,7)"
echo "                   'all'  = whole-LAN (half-duplex, lighter, catches everyone)"
echo "                   'q'    = quit"
read -rp "> " CHOICE
[ "${CHOICE:-q}" = q ] && exit 0

echo
read -rp "This ARP-spoofs the selection on $IF (your traffic will relay through here). Continue? [y/N] " OK
[[ "${OK:-n}" =~ ^[Yy] ]] || exit 0

# ---------- prep: forwarding + pin the real gateway MAC ----------
sysctl -w net.ipv4.ip_forward=1 >/dev/null          # relay, don't drop (prevents outage)
iptables -P FORWARD ACCEPT 2>/dev/null || true
ping -c1 -W2 "$GW" >/dev/null 2>&1
GWMAC=$(ip neigh show "$GW" dev "$IF" | awk '{print $3}')
if [ -n "$GWMAC" ]; then
  ip neigh replace "$GW" lladdr "$GWMAC" dev "$IF" nud permanent && PINNED=1
  echo "[+] pinned real gateway $GW -> $GWMAC (so our forwarding stays correct)"
fi

# ---------- start the DNS capture ----------
echo "[*] capturing external DNS (port 53/853, excluding $EXCLUDE_DNS and self)"
tcpdump -i "$IF" -nn -l "(port 53 or port 853) and not host $EXCLUDE_DNS and not host $SELF" \
  > "$LOG" 2>/dev/null &
TCPD_PID=$!

# ---------- launch the spoof ----------
if [ "$CHOICE" = all ]; then
  echo "[*] whole-LAN half-duplex: announcing ourselves as the gateway to everyone"
  arpspoof -i "$IF" "$GW" >/dev/null 2>&1 & SPOOF_PIDS+=($!)
else
  IFS=',' read -ra SEL <<< "$CHOICE"
  for n in "${SEL[@]}"; do
    n=$(echo "$n" | tr -dc '0-9'); [ -z "$n" ] && continue
    t="${IPS[$((n-1))]:-}"; [ -z "$t" ] && continue
    if [ "$t" = "$GW" ] || [ "$t" = "$SELF" ]; then echo "  (skipping $t)"; continue; fi
    echo "  spoofing  $t  <->  $GW  (bidirectional)"
    arpspoof -i "$IF" -t "$t" -r "$GW" >/dev/null 2>&1 & SPOOF_PIDS+=($!)
  done
fi
[ ${#SPOOF_PIDS[@]} -ge 1 ] || { echo "[x] no valid targets selected"; exit 1; }

echo
echo "[+] MITM live — live DNS below. Press Ctrl+C to stop, heal, and see the summary."
echo "-------------------------------------------------------------------------------"
tail -n0 -f "$LOG"     # foreground; Ctrl+C triggers cleanup()
