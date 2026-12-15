package main

import (
	"net/netip"
	"strings"
	"testing"
)

func ovpnTestInbound(set map[string]any) *Inbound {
	set["caCert"] = "-----BEGIN CERTIFICATE-----\nX\n-----END CERTIFICATE-----"
	return &Inbound{ID: 1, Port: 1194, Protocol: "openvpn", Remark: "t", Listen: "0.0.0.0", Settings: set}
}

func TestServerConfigNeverUsesDCO(t *testing.T) {
	defer func(f func() bool) { ovpnHasDCO = f }(ovpnHasDCO)
	ovpnHasDCO = func() bool { return true }
	c := ovpnServerConfig(ovpnTestInbound(map[string]any{}), "udp", "/d", "/r")
	if !strings.Contains(c, "disable-dco") || !strings.Contains(c, "BF-CBC") || !strings.Contains(c, "fast-io") {
		t.Fatalf("a DCO-capable binary must be told disable-dco:\n%s", c)
	}
	ovpnHasDCO = func() bool { return false } // OpenVPN 2.5 does not know the option
	if strings.Contains(ovpnServerConfig(ovpnTestInbound(map[string]any{}), "udp", "/d", "/r"), "disable-dco") {
		t.Fatal("older binary: no disable-dco")
	}
}

func TestFastProfile(t *testing.T) {
	cp, err := ovpnClientConfig(ovpnTestInbound(map[string]any{}), "fast", "h.example.com", "u", "p")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(cp, "CBC") || strings.Contains(cp, "tcp") || strings.Contains(cp, "legacy") {
		t.Fatalf("fast profile: UDP + AEAD only\n%s", cp)
	}
	if !strings.Contains(cp, "cipher AES-128-GCM") || !strings.Contains(cp, "data-ciphers AES-128-GCM:AES-256-GCM:CHACHA20-POLY1305") || !strings.Contains(cp, "remote h.example.com 1194 udp") {
		t.Fatalf("fast profile wrong\n%s", cp)
	}
	if _, err := ovpnClientConfig(ovpnTestInbound(map[string]any{"ciphers": []any{"AES-256-CBC"}}), "fast", "h", "u", "p"); err == nil {
		t.Fatal("no AEAD cipher: must refuse")
	}
	if _, err := ovpnClientConfig(ovpnTestInbound(map[string]any{"udpEnable": false}), "fast", "h", "u", "p"); err == nil {
		t.Fatal("UDP disabled: must refuse")
	}
}

func TestOvpnWorkers(t *testing.T) {
	in := ovpnTestInbound(map[string]any{"workers": 4})
	if ovpnWorkers(in, "udp") != 4 {
		t.Fatal("workers")
	}
	one := ovpnTestInbound(map[string]any{})
	if ovpnWorkers(one, "udp") != 1 || ovpnServerConfig(one, "udp", "/d", "/r") != ovpnWorkerConfig(one, "udp", 0, 1, "/d", "/r") {
		t.Fatal("default must stay one worker")
	}
	pool := ovpnPool(in, "udp")
	seen := map[string]bool{}
	ports := map[int]bool{}
	for k := 0; k < 4; k++ {
		sl := ovpnWorkerPool(in, "udp", k, 4)
		if sl.Bits() != pool.Bits()+2 || !pool.Contains(sl.Addr()) || seen[sl.String()] {
			t.Fatalf("bad slice %v of %v", sl, pool)
		}
		seen[sl.String()] = true
		ports[ovpnWorkerPort(in, "udp", k, 4)] = true
		c := ovpnWorkerConfig(in, "udp", k, 4, "/d", "/r")
		if !strings.Contains(c, "dev "+ovpnDevName(in.ID, "udp", k)+"\n") || !strings.Contains(c, ovpnWorkerKey(in.ID, "udp", k)+".sock") {
			t.Fatalf("worker %d config:\n%s", k, c)
		}
	}
	if len(ports) != 4 || ovpnWorkerPort(in, "udp", 0, 4) != in.Port {
		t.Fatal("ports")
	}
	for k := 1; k < 4; k++ {
		if strings.HasPrefix("ovpn-"+ovpnWorkerKey(in.ID, "udp", k)+"-1", "ovpn-"+ovpnWorkerKey(in.ID, "udp", 0)+"-") {
			t.Fatal("session prefix clash")
		}
	}
	in.Listen = "1.2.3.4"
	if ovpnWorkers(in, "udp") != 1 {
		t.Fatal("listen address keeps one worker")
	}
	r := nftRuleset([]netip.Prefix{pool}, nftLB{Proto: "udp", Port: 1194, Ports: []int{1194, 41001, 41002}})
	if !strings.Contains(r, "udp dport 1194 redirect to :jhash ip saddr . udp sport mod 3 seed 0x5eed map { 0 : 1194, 1 : 41001, 2 : 41002 }") {
		t.Fatal(r)
	}
	if strings.Contains(nftRuleset([]netip.Prefix{pool}), "prerouting") {
		t.Fatal("no lb, no prerouting chain")
	}
}
