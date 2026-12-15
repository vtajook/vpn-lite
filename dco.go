package main

import (
	"net/http"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"
)

// dcoInfo says whether this server could run OpenVPN's kernel data path (DCO).
type dcoInfo struct {
	Version string `json:"version"` // first line of "openvpn --version"
	Build   bool   `json:"build"`   // this OpenVPN binary was built with DCO
	Module  bool   `json:"module"`  // a kernel module / built-in driver for it is present
}

var (
	dcoMu   sync.Mutex
	dcoLast dcoInfo
	dcoAt   time.Time
)

func detectDCO() dcoInfo {
	dcoMu.Lock()
	defer dcoMu.Unlock()
	if time.Since(dcoAt) < time.Minute {
		return dcoLast
	}
	var d dcoInfo
	bin, err := exec.LookPath("openvpn")
	if err == nil {
		out, _ := exec.Command(bin, "--version").CombinedOutput()
		txt := string(out)
		if i := strings.IndexByte(txt, '\n'); i > 0 {
			d.Version = strings.TrimSpace(txt[:i])
		} else {
			d.Version = strings.TrimSpace(txt)
		}
		d.Build = strings.Contains(d.Version, "[DCO]") || strings.Contains(txt, "DCO version")
	}
	for _, m := range []string{"ovpn_dco_v2", "ovpn"} { // out-of-tree module (OpenVPN 2.6) / in-kernel driver (Linux 6.16+)
		if _, err := os.Stat("/sys/module/" + m); err == nil {
			d.Module = true
			break
		}
		if p, err := exec.LookPath("modprobe"); err == nil && exec.Command(p, "-n", "-q", m).Run() == nil {
			d.Module = true
			break
		}
	}
	dcoLast, dcoAt = d, time.Now()
	return d
}

func (a *API) uiOvpnInfo(w http.ResponseWriter, r *http.Request) {
	ok(w, "", detectDCO())
}
