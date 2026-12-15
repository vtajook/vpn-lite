package main

import "testing"

const procNetDev = `Inter-|   Receive                                                |  Transmit
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
    lo:  500 5 0 0 0 0 0 0 500 5 0 0 0 0 0 0
  ens3: 1000 10 0 0 0 0 0 0 2000 20 0 0 0 0 0 0
gre-ir6: 900 9 0 0 0 0 0 0 800 8 0 0 0 0 0 0
  ppp0: 700 7 0 0 0 0 0 0 600 6 0 0 0 0 0 0
  warp0: 300 3 0 0 0 0 0 0 100 1 0 0 0 0 0 0
`

const procNetRoute = `Iface	Destination	Gateway 	Flags	RefCnt	Use	Metric	Mask		MTU	Window	IRTT
ens3	00000000	010200C0	0003	0	0	100	00000000	0	0	0
ens3	000200C0	00000000	0001	0	0	0	00FFFFFF	0	0	0
`

func TestServerNetBytes(t *testing.T) {
	devs := parseNetDev([]byte(procNetDev))
	if len(devs) != 5 || devs["ens3"] != [2]int64{1000, 2000} {
		t.Fatalf("parse: %v", devs)
	}
	if got := defaultRouteIface([]byte(procNetRoute)); got != "ens3" {
		t.Fatalf("default route iface = %q", got)
	}
	// default route interface only: tunnels, ppp and loopback are not added on top
	if rx, tx := serverNetBytes(devs, "", "ens3", nil); rx != 1000 || tx != 2000 {
		t.Fatalf("default iface: %d %d", rx, tx)
	}
	// override by name
	if rx, tx := serverNetBytes(devs, "warp0", "ens3", nil); rx != 300 || tx != 100 {
		t.Fatalf("forced iface: %d %d", rx, tx)
	}
	// no default route: non-virtual cards only (ens3 + warp0)
	if rx, tx := serverNetBytes(devs, "", "", nil); rx != 1300 || tx != 2100 {
		t.Fatalf("fallback: %d %d", rx, tx)
	}
	// default route that points at a tunnel is not trusted
	if rx, tx := serverNetBytes(devs, "", "gre-ir6", nil); rx != 1300 || tx != 2100 {
		t.Fatalf("virtual default: %d %d", rx, tx)
	}
}

func TestServerNetBytesGRE(t *testing.T) {
	devs := map[string][2]int64{"ens3": {5000, 6000}, "gre-ir6": {10, 900}}
	// users' download = tunnel TX, upload = tunnel RX
	if rx, tx := serverNetBytes(devs, "", "ens3", []string{"gre-ir6"}); rx != 900 || tx != 10 {
		t.Fatalf("gre: got %d %d", rx, tx)
	}
	// forced interface wins over GRE
	if rx, tx := serverNetBytes(devs, "ens3", "ens3", []string{"gre-ir6"}); rx != 5000 || tx != 6000 {
		t.Fatalf("forced: got %d %d", rx, tx)
	}
	// listed GRE name missing from devs -> fall back to the card
	if rx, tx := serverNetBytes(devs, "", "ens3", []string{"gone"}); rx != 5000 || tx != 6000 {
		t.Fatalf("fallback: got %d %d", rx, tx)
	}
}
