package main

import (
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"
)

// AES-128-GCM first: as safe here and lighter on phones (OpenVPN decrypts on one core), so faster.
var defaultCiphers = []string{"AES-128-GCM", "AES-256-GCM", "CHACHA20-POLY1305", "AES-256-CBC", "AES-192-CBC", "AES-128-CBC", "BF-CBC", "DES-EDE3-CBC"}

func ciphersOf(m map[string]any) []string {
	var out []string
	if arr, ok := m["ciphers"].([]any); ok {
		for _, v := range arr {
			if s, ok := v.(string); ok && s != "" {
				out = append(out, s)
			}
		}
	}
	// a stored copy of the old default list (written by an earlier version or an import) is
	// not a choice of the admin: it follows the current default
	if len(out) == 0 || strings.Join(out, ":") == strings.Join(oldDefaultCiphers, ":") {
		out = defaultCiphers
	}
	return out
}

var oldDefaultCiphers = []string{"AES-256-GCM", "AES-128-GCM", "CHACHA20-POLY1305", "AES-256-CBC", "AES-192-CBC", "AES-128-CBC", "BF-CBC", "DES-EDE3-CBC"}

// aeadOnly keeps the AEAD ciphers (the only ones OpenVPN's kernel data path, DCO, can use).
func aeadOnly(c []string) []string {
	var out []string
	for _, x := range c {
		if strings.HasSuffix(x, "-GCM") || x == "CHACHA20-POLY1305" {
			out = append(out, x)
		}
	}
	return out
}

func needsLegacy(c []string) bool {
	for _, x := range c {
		if x == "BF-CBC" || x == "DES-EDE3-CBC" {
			return true
		}
	}
	return false
}

func firstCBC(c []string) string {
	for _, x := range c {
		if strings.HasSuffix(x, "-CBC") {
			return x
		}
	}
	return ""
}

func boolSetting(m map[string]any, k string, def bool) bool {
	if v, ok := m[k].(bool); ok {
		return v
	}
	return def
}

func tcpPort(in *Inbound) int {
	if boolSetting(in.Settings, "separatePorts", false) {
		if p := intSetting(in.Settings, "tcpPort", 0); p > 0 {
			return p
		}
	}
	return in.Port
}

// ovpnPool: tunnel subnet of one transport. Defaults keep UDP and TCP, and different
// inbounds, apart; 10.100+ stays clear of the old panel's 10.2.x / 10.3.x.
func ovpnPool(in *Inbound, proto string) netip.Prefix {
	key, def := "pool", fmt.Sprintf("10.%d.0.0/16", 100+in.ID%50)
	if proto == "tcp" {
		key, def = "poolTcp", fmt.Sprintf("10.%d.0.0/16", 150+in.ID%50)
	}
	p, err := netip.ParsePrefix(strSetting(in.Settings, key, def))
	if err != nil {
		p = netip.MustParsePrefix(def)
	}
	return p.Masked()
}

// ovpnWorkers is how many OpenVPN processes serve one transport of an inbound (setting "workers",
// default 1). One OpenVPN process uses one CPU core, so more workers raise the total capacity of a
// busy server; they do not make a single user faster. The public port is spread over the workers
// by nft (see nftLB), so every client profile keeps working unchanged. A listen address other
// than 0.0.0.0 and a tiny custom pool keep it at 1.
func ovpnWorkers(in *Inbound, proto string) int {
	n := intSetting(in.Settings, "workers", 1)
	if n < 1 {
		n = 1
	}
	if n > 8 {
		n = 8
	}
	if l := strings.TrimSpace(in.Listen); l != "" && l != "0.0.0.0" {
		return 1
	}
	for n > 1 && ovpnPool(in, proto).Bits()+workerBits(n) > 26 {
		n--
	}
	return n
}

func workerBits(n int) int {
	b := 0
	for 1<<b < n {
		b++
	}
	return b
}

// ovpnWorkerKey names one daemon. Worker 0 keeps the historic "<id>-<proto>" so a single-worker
// setup is byte-for-byte what it always was. The "_w" form must not start with another key + "-"
// (sessions are matched by prefix).
func ovpnWorkerKey(id int, proto string, k int) string {
	if k == 0 {
		return fmt.Sprintf("%d-%s", id, proto)
	}
	return fmt.Sprintf("%d-%s_w%d", id, proto, k)
}

func ovpnDevName(id int, proto string, k int) string {
	if k == 0 {
		return fmt.Sprintf("vl%d%s", id, proto[:1])
	}
	return fmt.Sprintf("vl%d%sw%d", id, proto[:1], k)
}

// ovpnWorkerPort: worker 0 listens on the public port (the nft map sends it a share too); the
// others on private ports that only the nft redirect uses.
func ovpnWorkerPort(in *Inbound, proto string, k, n int) int {
	pub := in.Port
	if proto == "tcp" {
		pub = tcpPort(in)
	}
	if n <= 1 || k == 0 {
		return pub
	}
	off := 0
	if proto == "tcp" {
		off = 10
	}
	return 41000 + (in.ID%50)*20 + off + k
}

// ovpnWorkerPool cuts the transport's pool into equal slices, one per worker.
func ovpnWorkerPool(in *Inbound, proto string, k, n int) netip.Prefix {
	pool := ovpnPool(in, proto)
	if n <= 1 {
		return pool
	}
	sb := workerBits(n)
	a := pool.Addr().As4()
	v := uint32(a[0])<<24 | uint32(a[1])<<16 | uint32(a[2])<<8 | uint32(a[3])
	v += uint32(k) << uint(32-pool.Bits()-sb)
	return netip.PrefixFrom(netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)}), pool.Bits()+sb)
}

func prefixMask(bits int) string {
	m := net.CIDRMask(bits, 32)
	return fmt.Sprintf("%d.%d.%d.%d", m[0], m[1], m[2], m[3])
}

// ovpnServerConfig renders the daemon config. Authentication is NOT done by hooks:
// the daemon only talks to the panel over its management socket (management-client-auth),
// so OpenVPN's single event loop never waits for an exec'd process.
func ovpnServerConfig(in *Inbound, proto, dir, runDir string) string {
	return ovpnWorkerConfig(in, proto, 0, ovpnWorkers(in, proto), dir, runDir)
}

// ovpnWorkerConfig renders worker k of n.
func ovpnWorkerConfig(in *Inbound, proto string, k, n int, dir, runDir string) string {
	s := in.Settings
	port := ovpnWorkerPort(in, proto, k, n)
	pstr := "udp"
	if proto == "tcp" {
		pstr = "tcp-server"
	}
	pool := ovpnWorkerPool(in, proto, k, n)
	dns1 := strSetting(s, "dns1", "8.8.8.8")
	dns2 := strSetting(s, "dns2", "8.8.4.4")
	mtu := intSetting(s, "mtu", 1350)
	if mtu < 1200 || mtu > 1500 {
		mtu = 1350
	}
	ciphers := ciphersOf(s)
	var b strings.Builder
	w := func(f string, a ...any) { fmt.Fprintf(&b, f+"\n", a...) }
	w("# generated by vpn-lite — do not edit")
	if listen := strings.TrimSpace(in.Listen); listen != "" && listen != "0.0.0.0" {
		w("local %s", listen)
	}
	w("port %d", port)
	w("proto %s", pstr)
	w("dev %s", ovpnDevName(in.ID, proto, k))
	w("dev-type tun")
	w("topology subnet")
	w("server %s %s", pool.Addr(), prefixMask(pool.Bits()))
	// Several devices share one username; the panel (not OpenVPN) decides who is
	// allowed to stay, so OpenVPN must not drop the old same-CN session on its own.
	w("duplicate-cn")
	w("username-as-common-name")
	w("verify-client-cert none")
	w(`push "redirect-gateway def1 bypass-dhcp"`)
	if iranDirectOn.Load() { // Iranian addresses bypass the tunnel
		for _, r := range iranRouteLines(`push "route %s %s net_gateway"`, 0) {
			w("%s", r)
		}
	}
	w(`push "dhcp-option DNS %s"`, dns1)
	w(`push "dhcp-option DNS %s"`, dns2)
	w(`push "block-ipv6"`)
	w("tun-mtu %d", mtu)
	w("mssfix %d", mtu)
	w("ca %s/ca.crt", dir)
	w("cert %s/server.crt", dir)
	w("key %s/server.key", dir)
	if strings.TrimSpace(strSetting(s, "tlsCrypt", "")) != "" {
		w("tls-crypt %s/tc.key", dir)
	}
	w("dh none")
	if needsLegacy(ciphers) {
		w("providers legacy default")
	}
	w("data-ciphers %s", strings.Join(ciphers, ":"))
	if c := firstCBC(ciphers); c != "" {
		w("data-ciphers-fallback %s", c)
	}
	w("cipher %s", ciphers[0])
	w("auth SHA256")
	w("management %s/ovpn-%s.sock unix", runDir, ovpnWorkerKey(in.ID, proto, k))
	w("management-client-auth")
	// ping every 5 s (the panel's 15 s dead-session check in enforce.go relies on it), but the
	// server waits 120 s before dropping a silent client: mobile networks in Iran and the relay
	// stall UDP for 20-60 s, and "keepalive 5 20" (40 s on the server) made every such stall a
	// reconnect. The device-cap slot is still freed after 15 s by the panel, not by this timer.
	// Dec 2026: ping every 2 s so a client can give up on a black-holed flow after 10 s
	// (pushed ping-restart, see ovpnPerClient) and the panel can judge it dead after 6 s.
	w("keepalive 2 60")
	w("sndbuf 524288") // bigger socket buffers keep a fast (1 Gbit) path from dropping bursts
	w("rcvbuf 524288")
	// Clients keep the OS default UDP buffers (~200 KB on Android): with ~100 ms to Europe a
	// 100 Mbit download needs more than that in flight, and the bursts that overflow it look like
	// loss to the inner TCP. Pushed to every client (OpenVPN 2.x cores honour it).
	w(`push "sndbuf 524288"`)
	w(`push "rcvbuf 524288"`)
	if proto == "tcp" {
		w("tcp-nodelay")
	}
	w("persist-key")
	w("persist-tun")
	if proto == "udp" {
		w("explicit-exit-notify 1")
		w("fast-io")
	}
	// Always the userspace data path. OpenVPN's kernel offload (DCO) was tried and dropped: its peer
	// statistics do not reach the management bytecount, so per-user usage would no longer be counted.
	// Only written when the binary knows the option (2.6+ built with DCO).
	if ovpnHasDCO() {
		w("disable-dco")
	}
	w("status-version 3")
	w("verb 3")
	return b.String()
}

func (a *API) ovpnFile(w http.ResponseWriter, r *http.Request) {
	proto := r.PathValue("proto")
	user, pass, base := "", "", ""
	a.st.ensureOvpnCerts(pathID(r)) // an inbound that was never started has no certificates yet
	a.st.mu.RLock()
	in := a.st.st.Inbounds[pathID(r)]
	if q := strings.TrimSpace(r.URL.Query().Get("user")); q != "" && in != nil {
		if acc := a.st.accountByIdentityLocked(in.ID, q); acc != nil && hasInt(acc.Inbounds, in.ID) {
			user, pass, base = acc.Username, acc.Password, safeName(acc.Username, in.ID)
		}
	}
	a.st.mu.RUnlock()
	if in == nil || in.Protocol != "openvpn" {
		fail(w, "Inbound not found")
		return
	}
	cfg, err := ovpnClientConfig(in, proto, r.Host, user, pass)
	if err != nil {
		fail(w, err.Error())
		return
	}
	name := safeName(in.Remark, in.ID)
	if base != "" {
		name = base
	}
	if proto != "both" && proto != "all" {
		name += "-" + proto
	}
	w.Header().Set("Content-Type", "application/x-openvpn-profile")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s.ovpn"`, name))
	w.Write([]byte(cfg))
}

func safeName(remark string, id int) string {
	var b strings.Builder
	for _, c := range remark {
		if c < 128 && (c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			b.WriteRune(c)
		}
	}
	if b.Len() == 0 {
		return fmt.Sprintf("openvpn-%d", id)
	}
	return b.String()
}

// ovpnClientConfig builds a client profile. proto is "udp", "tcp" or "both" (UDP first, TCP as
// fallback in one file). When user is set, the credentials are embedded in the profile.
func ovpnClientConfig(in *Inbound, proto, reqHost, user, pass string) (string, error) {
	s := in.Settings
	if proto == "all" {
		proto = "both"
	}
	fast := proto == "fast" // UDP only, AEAD cipher only: lightest on a weak CPU (modems, routers)
	if fast {
		proto = "udp"
	}
	if proto != "udp" && proto != "tcp" && proto != "both" {
		return "", fmt.Errorf("proto must be udp, tcp or both")
	}
	udpOn, tcpOn := boolSetting(s, "udpEnable", true), boolSetting(s, "tcpEnable", true)
	if proto == "both" {
		switch {
		case udpOn && !tcpOn:
			proto = "udp"
		case tcpOn && !udpOn:
			proto = "tcp"
		}
	}
	if proto == "udp" && !udpOn {
		return "", fmt.Errorf("UDP transport is disabled for this inbound")
	}
	if proto == "tcp" && !tcpOn {
		return "", fmt.Errorf("TCP transport is disabled for this inbound")
	}
	ca := strings.TrimSpace(strSetting(s, "caCert", ""))
	if ca == "" {
		return "", fmt.Errorf("no CA certificate: generate certificates for this inbound first")
	}
	type remote struct {
		host string
		port int // 0 = the inbound's own port for that transport
	}
	var remotes []remote
	if arr, ok := s["externalProxy"].([]any); ok {
		for _, e := range arr {
			m, _ := e.(map[string]any)
			d := strings.TrimSpace(strSetting(m, "dest", ""))
			if d == "" {
				continue
			}
			remotes = append(remotes, remote{d, intSetting(m, "port", 0)})
		}
	}
	if len(remotes) == 0 {
		h := strings.TrimSpace(strSetting(s, "connDomain", ""))
		if h == "" {
			h = strings.TrimSpace(in.Listen)
		}
		if h == "" || h == "0.0.0.0" {
			h = reqHost
			if hh, _, err := net.SplitHostPort(h); err == nil {
				h = hh
			}
		}
		if h == "" {
			return "", fmt.Errorf("could not determine server address; set an external proxy destination")
		}
		remotes = append(remotes, remote{h, 0})
	}
	ciphers := ciphersOf(s)
	if fast {
		a := aeadOnly(ciphers)
		if len(a) == 0 {
			return "", fmt.Errorf("this inbound has no AEAD (GCM) cipher enabled")
		}
		var pref []string // AES-128-GCM first: the cheapest per packet, and still strong
		for _, want := range []string{"AES-128-GCM", "AES-256-GCM", "CHACHA20-POLY1305"} {
			for _, x := range a {
				if x == want {
					pref = append(pref, x)
				}
			}
		}
		ciphers = pref
	}
	var b strings.Builder
	w := func(f string, a ...any) { fmt.Fprintf(&b, f+"\n", a...) }
	w("client")
	w("dev tun")
	transports := []string{proto}
	if proto == "both" {
		// UDP three times before TCP: a client that fails a single UDP attempt (a daemon restart,
		// a black-holed flow) moved on to TCP and stayed there, and TCP inside TCP is much slower.
		// Now it only lands on TCP when UDP keeps failing for ~30 s, i.e. UDP is really blocked.
		transports = []string{"udp", "udp", "udp", "tcp"}
	}
	for _, tr := range transports {
		for _, r := range remotes {
			p := r.port
			if p == 0 {
				p = in.Port
				if tr == "tcp" {
					p = tcpPort(in)
				}
			}
			w("remote %s %d %s", r.host, p, tr)
		}
	}
	if proto == "both" {
		w("connect-retry 2")
		w("connect-timeout 10")
	}
	w("resolv-retry infinite")
	w("nobind")
	w("persist-key")
	w("persist-tun")
	if proto == "udp" { // only valid when every remote is UDP
		w("explicit-exit-notify 3")
	}
	w("remote-cert-tls server")
	if user != "" {
		w("<auth-user-pass>\n%s\n%s\n</auth-user-pass>", user, pass)
	} else {
		w("auth-user-pass")
	}
	w("setenv CLIENT_CERT 0")
	// OpenVPN Connect names the imported profile after FRIENDLY_NAME (it wins over the file name).
	if user != "" {
		w("setenv FRIENDLY_NAME %q", user)
	} else if in.Remark != "" {
		w("setenv FRIENDLY_NAME %q", in.Remark)
	}
	joined := strings.Join(ciphers, ":")
	if needsLegacy(ciphers) {
		w("setenv opt providers legacy default")
	}
	if c := firstCBC(ciphers); c != "" {
		w("setenv opt data-ciphers %s", joined)
		w("cipher %s", c)
	} else {
		w("data-ciphers %s", joined)
		w("cipher %s", ciphers[0])
	}
	w("auth SHA256")
	w("tun-mtu %d", intSetting(s, "mtu", 1350))
	w("verb 3")
	w("<ca>\n%s\n</ca>", ca)
	if tc := strings.TrimSpace(strSetting(s, "tlsCrypt", "")); tc != "" {
		w("<tls-crypt>\n%s\n</tls-crypt>", tc)
	}
	return b.String(), nil
}
