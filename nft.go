package main

import (
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"sort"
	"strings"
)

// nftRuleset builds the host plumbing as ONE atomic nft transaction in its own table, so
// it never touches other tables (the old panel's, Docker's, ...):
//   - masquerade tunnel traffic that leaves through a non-tunnel interface
//   - clamp TCP MSS to the path MTU for forwarded SYNs
//
// nftLB spreads one public OpenVPN port over its worker daemons: the flow (source address and
// port) is hashed, so one connection always lands on the same worker and old client profiles keep
// working. Ports[0] is the public port itself.
type nftLB struct {
	Proto string // udp | tcp
	Port  int
	Ports []int
}

func (l nftLB) rule() string {
	var m []string
	for k, p := range l.Ports {
		m = append(m, fmt.Sprintf("%d : %d", k, p))
	}
	return fmt.Sprintf("\t\t%[1]s dport %[2]d redirect to :jhash ip saddr . %[1]s sport mod %[3]d seed 0x5eed map { %[4]s }\n",
		l.Proto, l.Port, len(l.Ports), strings.Join(m, ", "))
}

func nftRuleset(pools []netip.Prefix, lbs ...nftLB) string {
	ps := make([]string, 0, len(pools))
	for _, p := range pools {
		ps = append(ps, p.String())
	}
	sort.Strings(ps)
	set := strings.Join(ps, ", ")
	pre := ""
	if len(lbs) > 0 {
		var rb strings.Builder
		for _, l := range lbs {
			rb.WriteString(l.rule())
		}
		pre = "\tchain pre {\n\t\ttype nat hook prerouting priority dstnat; policy accept;\n" + rb.String() + "\t}\n"
	}
	return fmt.Sprintf(`table ip vpnlite
delete table ip vpnlite
table ip vpnlite {
%[2]s	chain post {
		type nat hook postrouting priority srcnat; policy accept;
		oifname "vl*" return
		oifname "ppp*" return
		oifname "vc*" return
		oifname "lo" return
		ip saddr { %[1]s } masquerade
	}
	chain clamp {
		type filter hook forward priority mangle; policy accept;
		ip saddr { %[1]s } tcp flags syn tcp option maxseg size > 1240 tcp option maxseg size set 1240
		ip daddr { %[1]s } tcp flags syn tcp option maxseg size > 1240 tcp option maxseg size set 1240
	}
}
`, set, pre)
}

func applyNft(pools []netip.Prefix, lbs ...nftLB) error {
	os.WriteFile("/proc/sys/net/ipv4/ip_forward", []byte("1"), 0o644)
	if len(pools) == 0 {
		exec.Command("nft", "delete", "table", "ip", "vpnlite").Run()
		return nil
	}
	cmd := exec.Command("nft", "-f", "-")
	cmd.Stdin = strings.NewReader(nftRuleset(pools, lbs...))
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("nft: %v: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}
