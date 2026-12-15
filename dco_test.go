package main

import (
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
