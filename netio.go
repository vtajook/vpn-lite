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
//
// Exception: when users reach this server through GRE tunnels from a relay (a relay in front of an
// exit server), the main card carries every user byte twice (internet side and tunnel side), so RX
// and TX look equal and the real download/upload split is lost. Then the GRE tunnels are the
// measure, seen from the users: download = what the server sends into the tunnel (tunnel TX).
func serverNetBytes(devs map[string][2]int64, forced, def string, gre []string) (rx, tx int64) {
	if c, ok := devs[forced]; ok && forced != "" {
		return c[0], c[1]
	}
	if forced == "" && len(gre) > 0 {
		var n int
		for _, g := range gre {
			if c, ok := devs[g]; ok {
				rx, tx, n = rx+c[1], tx+c[0], n+1
			}
		}
		if n > 0 {
			return rx, tx
		}
		rx, tx = 0, 0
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

// greIfaces lists GRE tunnel interfaces whatever their name (ARPHRD_IPGRE = 778 in sysfs).
func greIfaces(devs map[string][2]int64) []string {
	var out []string
	for name := range devs {
		if b, err := os.ReadFile("/sys/class/net/" + name + "/type"); err == nil && strings.TrimSpace(string(b)) == "778" {
			out = append(out, name)
		}
	}
	return out
}

func readServerNet() (rx, tx int64) {
	b, err := os.ReadFile("/proc/net/dev")
	if err != nil {
		return 0, 0
	}
	route, _ := os.ReadFile("/proc/net/route")
	devs := parseNetDev(b)
	return serverNetBytes(devs, strings.TrimSpace(os.Getenv("VPNLITE_NET_IFACE")), defaultRouteIface(route), greIfaces(devs))
}
