package main

import (
	"strings"
	"testing"
)

func ovpnTestInbound(set map[string]any) *Inbound {
	set["caCert"] = "-----BEGIN CERTIFICATE-----\nX\n-----END CERTIFICATE-----"
	return &Inbound{ID: 1, Port: 1194, Protocol: "openvpn", Remark: "t", Listen: "0.0.0.0", Settings: set}
}

func TestDcoServerConfig(t *testing.T) {
	def := ovpnServerConfig(ovpnTestInbound(map[string]any{}), "udp", "/d", "/r")
	if !strings.Contains(def, "fast-io") || strings.Contains(def, "disable-dco") || !strings.Contains(def, "BF-CBC") {
		t.Fatal("auto mode must keep today's config")
	}
	off := ovpnServerConfig(ovpnTestInbound(map[string]any{"dco": "off"}), "udp", "/d", "/r")
	if !strings.Contains(off, "disable-dco") {
		t.Fatal("off must disable DCO")
	}
	on := ovpnServerConfig(ovpnTestInbound(map[string]any{"dco": "on"}), "udp", "/d", "/r")
	for _, bad := range []string{"fast-io", "CBC", "providers legacy", "data-ciphers-fallback", "disable-dco"} {
		if strings.Contains(on, bad) {
			t.Fatalf("dco on must not contain %q:\n%s", bad, on)
		}
	}
	if !strings.Contains(on, "data-ciphers AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305") || !strings.Contains(on, "cipher AES-256-GCM") {
		t.Fatalf("dco on: AEAD only\n%s", on)
	}
	// the matching client profile has no CBC either
	cp, err := ovpnClientConfig(ovpnTestInbound(map[string]any{"dco": "on"}), "both", "h.example.com", "u", "p")
	if err != nil || strings.Contains(cp, "CBC") {
		t.Fatalf("client profile in dco on mode: %v\n%s", err, cp)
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
