package main

import (
	"os/exec"
	"strings"
	"sync"
)

var (
	dcoOnce sync.Once
	dcoHas  bool
)

// ovpnHasDCO: this OpenVPN binary is built with DCO and would use it by itself when a kernel module
// is present. We never want that (see ovpnServerConfig), so such a binary gets "disable-dco".
// It is a variable so tests can set it.
var ovpnHasDCO = func() bool {
	dcoOnce.Do(func() {
		if bin, err := exec.LookPath("openvpn"); err == nil {
			out, _ := exec.Command(bin, "--version").CombinedOutput()
			dcoHas = strings.Contains(string(out), "[DCO]")
		}
	})
	return dcoHas
}
