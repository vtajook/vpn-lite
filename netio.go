package main

import (
	"os"
	"strconv"
	"strings"
)

// virtualNIC reports interfaces that only re-count traffic the main network card already saw:
// VPN sessions and pools of this panel, containers, and tunnels to other servers.
func virtualNIC(name string) bool {
	return name == "lo" || hasAnyPrefix(name, "vl", "ppp", "vc", "docker", "veth", "br-", "virbr",
		"gre", "gretap", "erspan", "tun", "tap", "sit", "ip6tnl", "ip6gre", "ipip", "wg", "vti", "ip_vti", "xfrm")
}

// parseNetDev reads /proc/net/dev: interface name -> {rx bytes, tx bytes}.
func parseNetDev(b []byte) map[string][2]int64 {
	out := map[string][2]int64{}
	lines := strings.Split(string(b), "\n")
	if len(lines) < 3 {
		return out
	}
	for _, l := range lines[2:] {
		i := strings.IndexByte(l, ':')
		if i < 0 {
			continue
		}
		fs := strings.Fields(l[i+1:])
		if len(fs) < 9 {
			continue
		}
		r, _ := strconv.ParseInt(fs[0], 10, 64)
		t, _ := strconv.ParseInt(fs[8], 10, 64)
		out[strings.TrimSpace(l[:i])] = [2]int64{r, t}
	}
	return out
}

// defaultRouteIface returns the interface of the IPv4 default route with the lowest metric.
func defaultRouteIface(route []byte) string {
	best, bestMetric := "", int64(-1)
	lines := strings.Split(string(route), "\n")
	for _, l := range lines[min(1, len(lines)):] {
		f := strings.Fields(l)
		if len(f) < 8 || f[1] != "00000000" {
			continue
		}
		flags, err := strconv.ParseInt(f[3], 16, 64)
		if err != nil || flags&1 == 0 { // RTF_UP
			continue
		}
		m, _ := strconv.ParseInt(f[6], 10, 64)
		if bestMetric < 0 || m < bestMetric {
			best, bestMetric = f[0], m
		}
	}
	return best
}

// serverNetBytes is the real traffic of the server: the main network card only, so the number does
// not depend on tunnels, VPN sessions or containers running on the machine (a byte that passes a
// GRE tunnel or a ppp link was counted again on every layer). Order: the interface named by
// VPNLITE_NET_IFACE, the interface of the default route, then the sum of all non-virtual cards.
func serverNetBytes(devs map[string][2]int64, forced, def string) (rx, tx int64) {
	if c, ok := devs[forced]; ok && forced != "" {
		return c[0], c[1]
	}
	if c, ok := devs[def]; ok && def != "" && !virtualNIC(def) {
		return c[0], c[1]
	}
	for name, c := range devs {
		if !virtualNIC(name) {
			rx, tx = rx+c[0], tx+c[1]
		}
	}
	return rx, tx
}

func readServerNet() (rx, tx int64) {
	b, err := os.ReadFile("/proc/net/dev")
	if err != nil {
		return 0, 0
	}
	route, _ := os.ReadFile("/proc/net/route")
	return serverNetBytes(parseNetDev(b), strings.TrimSpace(os.Getenv("VPNLITE_NET_IFACE")), defaultRouteIface(route))
}
