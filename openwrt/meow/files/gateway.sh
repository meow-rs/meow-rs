#!/bin/sh
# Transparent-proxy rules for traffic forwarded through this router
# (gateway or side-router mode). meow's built-in `inet meow_tproxy` table only
# covers the router's own output traffic; this adds `inet meow_gateway`, which
# hooks prerouting on the LAN device. See docs/tproxy-gateway.md.
#
# Modes (`option mode`):
#   tproxy    REDIRECT for TCP + kernel TPROXY for UDP (default). meow's TCP
#             listener recovers the original destination via SO_ORIGINAL_DST,
#             which only nat REDIRECT populates, so TCP is never sent through
#             kernel TPROXY; UDP has a real IP_TRANSPARENT listener.
#   redirect  nat REDIRECT, TCP only
#
# Usage: gateway.sh up|down|wait|status
# Settings come from the `tproxy` section of /etc/config/meow.

. /lib/functions.sh
. /lib/functions/network.sh

TABLE="inet meow_gateway"
RULES=/var/run/meow/gateway.nft
# Two marks, deliberately different (see docs/tproxy-gateway.md):
#   FWMARK       tags the UDP datagrams the mangle chain hands to the TPROXY
#                listener; a policy route delivers those marked packets
#                locally. TCP never uses it.
#   ROUTING_MARK meow's own outbound sockets carry this (SO_MARK, from the
#                YAML `routing-mark`), so both capture chains RETURN on it and
#                meow's own traffic is never re-proxied into a loop. This MUST
#                equal `routing-mark` in the meow YAML config (default 9527).
FWMARK=0x2333
ROUTING_MARK=0x2537
ROUTE_TABLE=233

append_interface() {
	interfaces="${interfaces:+$interfaces }$1"
}

load_config() {
	config_load meow
	interfaces=''
	config_list_foreach tproxy interface append_interface
	if [ -z "$interfaces" ]; then
		config_get interface tproxy interface lan
		interfaces="$interface"
	fi
	config_list_foreach tproxy extra_interface append_interface
	config_get extra_interface tproxy extra_interface ''
	[ -n "$extra_interface" ] && interfaces="$interfaces $extra_interface"
	config_get mode tproxy mode tproxy
	config_get tproxy_port tproxy tproxy_port 7893
	config_get_bool dns_hijack tproxy dns_hijack 1
	config_get dns_port tproxy dns_port 1053
	config_get_bool ipv6 tproxy ipv6 0
	config_get fake_ip_range6 tproxy fake_ip_range6 ''
	config_get bypass tproxy bypass ''
	config_get bypass_mac tproxy bypass_mac ''
	bypass_mac=$(echo "$bypass_mac" | tr 'A-F' 'a-f')
}

validate_config() {
    case "$mode:$ipv6" in redirect:0|redirect:1|tproxy:0|tproxy:1) ;; *)
        logger -t meow 'gateway: invalid mode/IPv6 combination'; return 1 ;; esac
    for port in "$tproxy_port" "$dns_port"; do
        case "$port" in ''|*[!0-9]*) return 1 ;; esac
        [ "$port" -ge 1 ] && [ "$port" -le 65535 ] || return 1
    done
    [ -n "$interfaces" ] || return 1
    for iface in $interfaces; do
        case "$iface" in ''|*[!a-zA-Z0-9_.:-]*) return 1 ;; esac
    done
    if [ -n "$fake_ip_range6" ]; then
        case "$fake_ip_range6" in
            *[!0-9a-fA-F:/]*) return 1 ;;
            *:*) ;;
            *) return 1 ;;
        esac
    fi
    for cidr in $bypass; do
        case "$cidr" in *[!0-9a-fA-F.:/]*|'') return 1 ;; esac
    done
    local h='[0-9a-f][0-9a-f]'
    for mac in $bypass_mac; do
        case "$mac" in $h:$h:$h:$h:$h:$h) ;; *) return 1 ;; esac
    done
}

port_listening() {
	# /proc/net/tcp{,6} list local ports in hex; state 0A is LISTEN.
	local hex
	hex=$(printf '%04X' "$1")
	grep -qE "^ *[0-9]+: [0-9A-F]+:$hex [0-9A-F]+:[0-9A-F]+ 0A" \
		/proc/net/tcp /proc/net/tcp6 2>/dev/null
}

gen_rules() {
	local devices="$1" extra4="" extra6="" macs="" cidr mac dev iface
	local iif_guard=''
	for dev in $devices; do
		iif_guard="${iif_guard:+$iif_guard }iifname != \"$dev\""
	done

	for cidr in $bypass; do
		case "$cidr" in
			*:*) extra6="$extra6, $cidr" ;;
			*) extra4="$extra4, $cidr" ;;
		esac
	done
	for mac in $bypass_mac; do
		macs="${macs:+$macs, }$mac"
	done

	# TCP goes through nat REDIRECT in BOTH modes (dstnat chain): meow's TCP
	# listener recovers the original destination with SO_ORIGINAL_DST, which
	# needs the conntrack DNAT that REDIRECT creates. Kernel TPROXY leaves no
	# conntrack entry, so a TPROXY'd TCP flow resolves to the listener's own
	# address and meow dials itself — a saturating loop. UDP has no REDIRECT
	# equivalent and a real IP_TRANSPARENT listener, so it uses TPROXY.
	cat <<-NFT
	table inet meow_gateway {
		set reserved4 {
			type ipv4_addr; flags interval; auto-merge
			elements = {
				0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8,
				169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16,
				224.0.0.0/4, 240.0.0.0/4$extra4
			}
		}
		set reserved6 {
			type ipv6_addr; flags interval; auto-merge
			elements = { ::/128, ::1/128, fc00::/7, fe80::/10, ff00::/8$extra6 }
		}
		# LAN clients (by MAC) that skip both capture and the DNS hijack.
		set bypass_src {
			type ether_addr
	NFT
	[ -n "$macs" ] && echo "		elements = { $macs }"
	cat <<-NFT
		}

		chain dstnat {
			type nat hook prerouting priority dstnat - 5; policy accept;
			$iif_guard return
			meta mark $ROUTING_MARK return
			ether saddr @bypass_src return
	NFT
	if [ "$ipv6" -eq 1 ]; then
		# Keep link-local (NDP) and multicast (mDNS/LLMNR) out of DNS hijack and capture.
		echo "		ip6 daddr fe80::/10 return"
		echo "		ip6 daddr ff00::/8 return"
	else
		echo "		meta nfproto ipv6 return"
	fi
	if [ "$dns_hijack" -eq 1 ]; then
		echo "		meta nfproto ipv4 meta l4proto udp th dport 53 redirect to :$dns_port"
		[ "$ipv6" -eq 1 ] &&
			echo "		meta nfproto ipv6 meta l4proto udp th dport 53 redirect to :$dns_port"
	fi
	echo "		fib daddr type local return"
	if [ "$ipv6" -eq 1 ] && [ -n "$fake_ip_range6" ]; then
		# Capture ULA fake-IPv6 pool before the broad fc00::/7 bypass in @reserved6.
		echo "		ip6 daddr $fake_ip_range6 meta l4proto tcp redirect to :$tproxy_port"
	fi
	cat <<-NFT
			ip daddr @reserved4 return
			ip6 daddr @reserved6 return
			meta l4proto tcp redirect to :$tproxy_port
		}
	NFT

	# redirect mode stops at TCP; tproxy mode adds the UDP TPROXY chain.
	if [ "$mode" != redirect ]; then
		cat <<-NFT

		chain mangle_tproxy {
			type filter hook prerouting priority mangle; policy accept;
			$iif_guard return
			meta mark $ROUTING_MARK return
			ether saddr @bypass_src return
		NFT
		# UDP/53 never enters TPROXY: with dns_hijack on, the dstnat
		# redirect above handles it; with it off, DNS is left alone and
		# follows normal routing, so a query to the router's own dnsmasq
		# is not stolen by a transparent reply socket that cannot bind
		# :53 (issue #743).
		echo "		meta l4proto udp th dport 53 return"
		[ "$ipv6" -eq 1 ] || echo "		meta nfproto ipv6 return"
		echo "		fib daddr type local return"
		if [ "$ipv6" -eq 1 ] && [ -n "$fake_ip_range6" ]; then
			echo "		ip6 daddr $fake_ip_range6 meta l4proto udp tproxy ip6 to :$tproxy_port meta mark set $FWMARK accept"
		fi
		# Deliberately omit a `socket transparent 1` shortcut: TCP uses REDIRECT,
		# and for UDP meow binds write-only transparent reply sockets to each
		# original destination — a socket-transparent rule matches them on packet 2+
		# and swallows sustained UDP flows into the unread reply socket (issue #1022).
		cat <<-NFT
			ip daddr @reserved4 return
			ip6 daddr @reserved6 return
			meta nfproto ipv4 meta l4proto udp tproxy ip to :$tproxy_port meta mark set $FWMARK accept
		NFT
		[ "$ipv6" -eq 1 ] &&
			echo "		meta nfproto ipv6 meta l4proto udp tproxy ip6 to :$tproxy_port meta mark set $FWMARK accept"
		cat <<-NFT
		}
		NFT
	fi

	echo "}"
}

route_up() {
	ip rule add fwmark $FWMARK lookup $ROUTE_TABLE || return 1
	ip route replace local 0.0.0.0/0 dev lo table $ROUTE_TABLE || return 1
	if [ "$ipv6" -eq 1 ]; then
		ip -6 rule add fwmark $FWMARK lookup $ROUTE_TABLE || return 1
		ip -6 route replace local ::/0 dev lo table $ROUTE_TABLE || return 1
	fi
}

route_down() {
	while ip rule del fwmark $FWMARK lookup $ROUTE_TABLE 2>/dev/null; do :; done
	ip route flush table $ROUTE_TABLE 2>/dev/null
	while ip -6 rule del fwmark $FWMARK lookup $ROUTE_TABLE 2>/dev/null; do :; done
	ip -6 route flush table $ROUTE_TABLE 2>/dev/null
	return 0
}

case "$1" in
    run)
        child=''
        trap '[ -z "$child" ] || kill "$child" 2>/dev/null; "$0" down; exit 0' TERM INT
        "$0" wait & child=$!
        wait "$child" || exit 1
        child=''
        "$0" up || exit 1
        while :; do sleep 3600 & child=$!; wait "$child"; done
        ;;
	up)
		load_config
		validate_config || { logger -t meow "gateway: invalid configuration"; exit 1; }
		devices=''
		for iface in $interfaces; do
			network_get_device dev "$iface"
			if [ -z "$dev" ]; then
				logger -t meow "gateway: no device for interface '$iface'; skipping"
				continue
			fi
			case "$dev" in *[!a-zA-Z0-9_.:-]*) exit 1 ;; esac
			devices="${devices:+$devices }$dev"
		done
		[ -n "$devices" ] || { logger -t meow "gateway: no devices"; exit 1; }
		mkdir -p "${RULES%/*}"
		gen_rules "$devices" > "$RULES"
        if ! nft -c -f "$RULES"; then
            logger -t meow 'gateway: invalid rules or missing kernel support; install kmod-nft-tproxy (opkg install, or apk add on newer OpenWrt)'
            exit 1
        fi
		nft delete table $TABLE 2>/dev/null
		route_down
		if ! nft -f "$RULES"; then
			logger -t meow "gateway: failed to load $RULES"
			exit 1
		fi
		if [ "$mode" = redirect ]; then
			logger -t meow "gateway: redirect $devices tcp -> :$tproxy_port"
		else
			route_up || { "$0" down; logger -t meow "gateway: policy routing failed"; exit 1; }
			logger -t meow "gateway: tproxy $devices tcp(redirect)+udp -> :$tproxy_port"
		fi
		;;
	down)
		nft delete table $TABLE 2>/dev/null
		route_down
		;;
	wait)
		# Block until meow binds the tproxy listener (30s cap, then load
		# anyway so the rules fail closed rather than leaking traffic).
		load_config
		i=0
		while [ $i -lt 150 ]; do
			port_listening "$tproxy_port" && exit 0
			sleep 0.2
			i=$((i + 1))
		done
		logger -t meow "gateway: :$tproxy_port not listening after 30s"
		exit 0
		;;
	status)
		nft list table $TABLE
		;;
	*)
		echo "usage: $0 up|down|wait|status" >&2
		exit 1
		;;
esac
