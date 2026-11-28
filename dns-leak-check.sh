#!/usr/bin/env bash
# =============================================================================
# dns-leak-check.sh — non-disruptive DNS posture check for the host it runs on.
#
# No MITM, no spoofing, no root, no disruption — just queries from this machine.
# It confirms your DNS actually flows Pi-hole -> (DoT) -> NextDNS, shows where
# your queries exit, tests whether THIS host *can* bypass your filtering, and
# whether a DoH-bypass blocklist is effective. Run it on each device to compare.
#
# Works on Linux and macOS (needs `dig`; `curl` and `openssl` optional).
# =============================================================================
set -uo pipefail

if [ -t 1 ]; then G=$'\e[32m'; Y=$'\e[33m'; R=$'\e[31m'; B=$'\e[1m'; C=$'\e[36m'; Z=$'\e[0m'; else G=; Y=; R=; B=; C=; Z=; fi
ok(){   printf "  ${G}[ok]${Z} %s\n" "$*"; }
warn(){ printf "  ${Y}[! ]${Z} %s\n" "$*"; }
bad(){  printf "  ${R}[x ]${Z} %s\n" "$*"; }
info(){ printf "  ${C} · ${Z} %s\n" "$*"; }
hdr(){  printf "\n${B}== %s ==${Z}\n" "$*"; }

command -v dig >/dev/null || { echo "need 'dig' (install dnsutils / bind-tools / bind)"; exit 1; }
HAVE_CURL=$(command -v curl >/dev/null && echo 1 || echo 0)
HAVE_SSL=$(command -v openssl >/dev/null && echo 1 || echo 0)

# portable timeout — macOS ships neither `timeout` nor (usually) `gtimeout`
pt(){ local s=$1; shift
  if   command -v timeout  >/dev/null 2>&1; then timeout  "$s" "$@"
  elif command -v gtimeout >/dev/null 2>&1; then gtimeout "$s" "$@"
  else "$@" & local p=$!
       ( sleep "$s"; kill -9 "$p" 2>/dev/null ) >/dev/null 2>&1 & local w=$!; disown "$w" 2>/dev/null
       wait "$p" 2>/dev/null; local r=$?; kill "$w" 2>/dev/null; return $r; fi
}

echo "${B}DNS posture check — $(hostname) — $(date '+%Y-%m-%d %H:%M')${Z}"

# ----------------------------------------------------------------------------
hdr "1. Configured resolver(s)"
if command -v resolvectl >/dev/null 2>&1; then
  resolvectl status 2>/dev/null | grep -E "Current DNS Server|DNS Servers" | sed 's/^ */  /' | head -4
fi
grep -E '^nameserver' /etc/resolv.conf 2>/dev/null | sed 's/^/  resolv.conf: /'
SYSNS=$(awk '/^nameserver/{print $2; exit}' /etc/resolv.conf 2>/dev/null)
info "system resolver in use: ${SYSNS:-unknown}"

# ----------------------------------------------------------------------------
hdr "2. Local filtering (Pi-hole/AdGuard) active?"
blk=$(dig +short +time=2 +tries=1 doubleclick.net 2>/dev/null | head -1)
if [ "$blk" = "0.0.0.0" ] || [ "$blk" = "::" ] || [ -z "$blk" ]; then
  ok "doubleclick.net blocked (-> ${blk:-NXDOMAIN}) — filtering is working"
else
  warn "doubleclick.net -> $blk — not blocked (filter off, or this host is bypassing)"
fi

# ----------------------------------------------------------------------------
hdr "3. Encrypted upstream provider (NextDNS probe)"
if [ "$HAVE_CURL" = 1 ]; then
  nd=$(curl -s -m6 https://test.nextdns.io 2>/dev/null)
  st=$(printf '%s' "$nd" | grep -oE '"status"[: ]*"[^"]*"' | grep -oE '[^"]*"$' | tr -d '"')
  pr=$(printf '%s' "$nd" | grep -oE '"protocol"[: ]*"[^"]*"' | grep -oE '[^"]*"$' | tr -d '"')
  pf=$(printf '%s' "$nd" | grep -oE '"profile"[: ]*"[^"]*"' | grep -oE '[^"]*"$' | tr -d '"')
  if [ "$st" = "ok" ]; then
    ok "Using NextDNS  (protocol=${pr:-?}  profile=${pf:-?})"
  elif [ -n "$st" ]; then
    info "Not using NextDNS (status='$st') — fine if your upstream is another provider or recursive"
  else
    info "NextDNS probe inconclusive — a different provider, recursive, or a forwarded (e.g. Pi-hole->unbound) path the probe can't attribute"
  fi
else
  warn "curl not installed — skipping provider probe"
fi

# ----------------------------------------------------------------------------
hdr "4. Where do your queries exit? (recursive resolver egress)"
txt=$(dig +short +time=3 +tries=1 TXT o-o.myaddr.l.google.com 2>/dev/null | tr -d '"')
eip=$(printf '%s\n' "$txt" | grep -viE 'client-subnet' | grep -E '[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+|:' | head -1)
ecs=$(printf '%s\n' "$txt" | grep -iE 'client-subnet' | head -1)
info "resolver egress IP: ${eip:-unknown}  (should be your DNS provider / ISP, not a public 8.8.8.8/1.1.1.1)"
[ -n "$ecs" ] && info "ECS sent upstream : ${ecs#edns0-client-subnet }  (your subnet revealed to authoritative servers)"

# ----------------------------------------------------------------------------
hdr "5. Can THIS host bypass to external DNS? (capability — want these blocked)"
e53=$(dig +short +time=2 +tries=1 @8.8.8.8 example.com 2>/dev/null | head -1)
if [ -n "$e53" ]; then warn "plaintext 53 -> 8.8.8.8 reachable ($e53) — external DNS not blocked"
else ok "plaintext 53 -> 8.8.8.8 blocked"; fi
if [ "$HAVE_CURL" = 1 ]; then
  doh=$(curl -s -m6 -H 'accept: application/dns-json' 'https://cloudflare-dns.com/dns-query?name=example.com&type=A' 2>/dev/null | grep -o '"data"' | head -1)
  if [ -n "$doh" ]; then warn "DoH -> cloudflare-dns.com reachable — encrypted bypass open"
  else ok "DoH -> cloudflare-dns.com blocked"; fi
fi
if [ "$HAVE_SSL" = 1 ]; then
  if pt 5 sh -c 'echo | openssl s_client -connect 1.1.1.1:853 2>/dev/null | grep -q "CONNECTED\|Verify return"'; then
    warn "DoT 853 -> 1.1.1.1 reachable — encrypted bypass open"
  else ok "DoT 853 -> 1.1.1.1 blocked"; fi
fi

# ----------------------------------------------------------------------------
hdr "6. DoH-bypass blocklist effective? (these bootstrap domains should be blocked)"
for d in dns.google cloudflare-dns.com mozilla.cloudflare-dns.com use-application-dns.net; do
  r=$(dig +short +time=2 +tries=1 "$d" 2>/dev/null | head -1)
  if [ -z "$r" ] || [ "$r" = "0.0.0.0" ] || [ "$r" = "::" ]; then ok "$d blocked (${r:-NXDOMAIN})"
  else warn "$d -> $r  (DoH bootstrap NOT blocked — add a DoH-bypass blocklist to your resolver)"; fi
done

# ----------------------------------------------------------------------------
hdr "Verdict"
echo "  Healthy posture: filtering ON, encrypted upstream in use, egress = your line, and the"
echo "  bypass + DoH-bootstrap lines all 'blocked'. Any [! ] on a bypass line means a"
echo "  device on this LAN could skip your filtering. This reflects only THIS host —"
echo "  run it on each device, and use arp-dns-watch.sh to catch active bypassers."
