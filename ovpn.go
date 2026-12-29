package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// OvpnManager runs one openvpn daemon per (inbound, transport) and authenticates every
// login through the daemon's management socket (management-client-auth).
//
// Why not auth-user-pass-verify / client-connect scripts: OpenVPN executes them
// synchronously in its single event loop, so each login (an exec of a large binary
// plus a database round-trip) freezes ALL tunnels of that daemon for its duration.
// Over the management socket the daemon keeps forwarding packets while the panel
// answers, and the answer is an in-memory lookup.
//
// The daemons are started with --daemon and are independent of the panel: restarting
// the panel re-adopts them and rebuilds the session table from "status 3".
type OvpnManager struct {
	st     *Store
	dir    string // /etc/vpn-lite/ovpn
	run    string // /run/vpn-lite
	logDir string
	bin    string
	mu     sync.Mutex
	inst   map[string]*ovpnInst
}

func NewOvpnManager(st *Store, dir, run, logDir string) *OvpnManager {
	bin, _ := exec.LookPath("openvpn")
	if bin == "" {
		bin = "openvpn"
	}
	os.MkdirAll(dir, 0o700)
	os.MkdirAll(run, 0o700)
	os.MkdirAll(logDir, 0o750)
	return &OvpnManager{st: st, dir: dir, run: run, logDir: logDir, bin: bin, inst: map[string]*ovpnInst{}}
}

type ovpnInst struct {
	m        *OvpnManager
	id       int
	proto    string
	key      string
	dev      string
	sock     string
	pidFile  string
	confHash string
	stop     chan struct{}
	wmu      sync.Mutex
	conn     net.Conn
}

func transports(in *Inbound) []string {
	var t []string
	if boolSetting(in.Settings, "udpEnable", true) {
		t = append(t, "udp")
	}
	if boolSetting(in.Settings, "tcpEnable", true) {
		t = append(t, "tcp")
	}
	return t
}

// Reconcile makes the running daemons match the store. Cheap and idempotent: it only
// restarts a daemon whose generated config actually changed.
func (m *OvpnManager) Reconcile() {
	collect := func() (map[string]*Inbound, []int) {
		m.st.mu.RLock()
		defer m.st.mu.RUnlock()
		want := map[string]*Inbound{}
		var need []int
		for _, in := range m.st.st.Inbounds {
			if in.Protocol == "openvpn" && in.Enable {
				c := *in
				c.Settings = cloneSettings(in.Settings)
				want[fmt.Sprint(in.ID)] = &c
				if strSetting(in.Settings, "serverCert", "") == "" || strSetting(in.Settings, "caCert", "") == "" {
					need = append(need, in.ID)
				}
			}
		}
		return want, need
	}
	want, need := collect()
	for _, id := range need { // a new inbound has no certificates yet: make them, nobody should have to click for it
		m.st.ensureOvpnCerts(id)
	}
	if len(need) > 0 {
		want, _ = collect()
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	live := map[string]bool{}
	for _, in := range want {
		if strSetting(in.Settings, "serverCert", "") == "" || strSetting(in.Settings, "caCert", "") == "" {
			Events.Add("error", "openvpn", "", "inbound %d has no certificates; not started", in.ID)
			continue
		}
		for _, proto := range transports(in) {
			n := ovpnWorkers(in, proto)
			for k := 0; k < n; k++ {
				key := ovpnWorkerKey(in.ID, proto, k)
				live[key] = true
				conf, files := m.render(in, proto, k, n)
				sum := sha256.Sum256([]byte(conf + fmt.Sprint(files)))
				h := hex.EncodeToString(sum[:8])
				if cur := m.inst[key]; cur != nil {
					if cur.confHash == h {
						continue
					}
					cur.shutdown(true)
					delete(m.inst, key)
				}
				i := m.start(in, proto, key, k, conf, files, h)
				if i != nil {
					m.inst[key] = i
				}
			}
		}
	}
	for key, i := range m.inst {
		if !live[key] {
			i.shutdown(true)
			delete(m.inst, key)
		}
	}
	// a daemon left over from a bigger worker count (the panel restarted in between) has no
	// instance here: stop it by its pid file
	if pids, _ := filepath.Glob(filepath.Join(m.run, "ovpn-*_w*.pid")); len(pids) > 0 {
		for _, pf := range pids {
			key := strings.TrimSuffix(strings.TrimPrefix(filepath.Base(pf), "ovpn-"), ".pid")
			if live[key] {
				continue
			}
			if b, err := os.ReadFile(pf); err == nil {
				if p, _ := strconv.Atoi(strings.TrimSpace(string(b))); p > 1 {
					if cl, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", p)); err == nil && strings.Contains(string(cl), "openvpn") {
						syscall.Kill(p, syscall.SIGTERM)
					}
				}
			}
			os.Remove(pf)
		}
	}
}

func (m *OvpnManager) render(in *Inbound, proto string, k, n int) (string, map[string]string) {
	d := filepath.Join(m.dir, strconv.Itoa(in.ID))
	files := map[string]string{
		"ca.crt":     strSetting(in.Settings, "caCert", ""),
		"server.crt": strSetting(in.Settings, "serverCert", ""),
		"server.key": strSetting(in.Settings, "serverKey", ""),
	}
	if tc := strSetting(in.Settings, "tlsCrypt", ""); tc != "" {
		files["tc.key"] = tc
	}
	return ovpnWorkerConfig(in, proto, k, n, d, m.run), files
}

func (m *OvpnManager) start(in *Inbound, proto, key string, k int, conf string, files map[string]string, hash string) *ovpnInst {
	d := filepath.Join(m.dir, strconv.Itoa(in.ID))
	os.MkdirAll(d, 0o700)
	for name, content := range files {
		os.WriteFile(filepath.Join(d, name), []byte(strings.TrimSpace(content)+"\n"), 0o600)
	}
	confPath := filepath.Join(d, key[len(strconv.Itoa(in.ID))+1:]+".conf")
	os.WriteFile(confPath, []byte(conf), 0o600)
	i := &ovpnInst{m: m, id: in.ID, proto: proto, key: key, dev: ovpnDevName(in.ID, proto, k), confHash: hash, stop: make(chan struct{}),
		sock:    filepath.Join(m.run, "ovpn-"+key+".sock"),
		pidFile: filepath.Join(m.run, "ovpn-"+key+".pid")}
	go i.supervise(confPath, filepath.Join(m.logDir, "openvpn-"+key+".log"))
	return i
}

func (i *ovpnInst) pid() int {
	b, err := os.ReadFile(i.pidFile)
	if err != nil {
		return 0
	}
	p, _ := strconv.Atoi(strings.TrimSpace(string(b)))
	if p > 0 && syscall.Kill(p, 0) == nil {
		// make sure the pid is really our openvpn (pids get reused)
		if cl, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", p)); err == nil && strings.Contains(string(cl), "openvpn") {
			return p
		}
	}
	return 0
}

// supervise keeps the daemon alive and the management connection attached.
func (i *ovpnInst) supervise(confPath, logPath string) {
	backoff := time.Second
	// A daemon that survived a panel restart (an update) keeps running with the config it was
	// started with: restart it once when its recorded config fingerprint differs (or was never
	// recorded), otherwise config changes shipped by an update never reach a running daemon.
	hashFile := i.pidFile + ".hash"
	if p := i.pid(); p > 0 {
		if old, _ := os.ReadFile(hashFile); strings.TrimSpace(string(old)) != i.confHash {
			Events.Add("daemon", "openvpn", "", "config changed: restarting %s", i.key)
			syscall.Kill(p, syscall.SIGTERM)
			for n := 0; n < 50 && i.pid() != 0; n++ {
				time.Sleep(100 * time.Millisecond)
			}
			if p := i.pid(); p > 0 {
				syscall.Kill(p, syscall.SIGKILL)
				time.Sleep(200 * time.Millisecond)
			}
			Sessions.mu.Lock()
			prefix := fmt.Sprintf("ovpn-%s-", i.key)
			for id := range Sessions.byID {
				if strings.HasPrefix(id, prefix) {
					delete(Sessions.byID, id)
				}
			}
			Sessions.mu.Unlock()
		}
	}
	for {
		select {
		case <-i.stop:
			return
		default:
		}
		if i.pid() == 0 {
			os.Remove(i.sock)
			cmd := exec.Command(i.m.bin, "--config", confPath, "--daemon", "--writepid", i.pidFile,
				"--log-append", logPath, "--txqueuelen", "1000")
			if out, err := cmd.CombinedOutput(); err != nil {
				Events.Add("error", "openvpn", "", "start %s failed: %v %s", i.key, err, strings.TrimSpace(string(out)))
				if !i.sleep(backoff) {
					return
				}
				if backoff < 30*time.Second {
					backoff *= 2
				}
				continue
			}
			Events.Add("daemon", "openvpn", "", "started %s", i.key)
			os.WriteFile(hashFile, []byte(i.confHash), 0o600)
		}
		backoff = time.Second
		i.attach()
		// attach returns when the management connection drops; loop checks the pid again
		if !i.sleep(time.Second) {
			return
		}
	}
}

func (i *ovpnInst) sleep(d time.Duration) bool {
	select {
	case <-i.stop:
		return false
	case <-time.After(d):
		return true
	}
}

func (i *ovpnInst) shutdown(killDaemon bool) {
	close(i.stop)
	i.wmu.Lock()
	if i.conn != nil {
		i.conn.Close()
	}
	i.wmu.Unlock()
	if killDaemon {
		if p := i.pid(); p > 0 {
			syscall.Kill(p, syscall.SIGTERM)
		}
		Sessions.mu.Lock()
		prefix := fmt.Sprintf("ovpn-%s-", i.key)
		for id := range Sessions.byID {
			if strings.HasPrefix(id, prefix) {
				delete(Sessions.byID, id)
			}
		}
		Sessions.mu.Unlock()
	}
}

func (i *ovpnInst) attach() {
	var conn net.Conn
	var err error
	for n := 0; n < 50; n++ {
		conn, err = net.Dial("unix", i.sock)
		if err == nil {
			break
		}
		if !i.sleep(200 * time.Millisecond) {
			return
		}
	}
	if err != nil {
		return
	}
	i.wmu.Lock()
	i.conn = conn
	i.wmu.Unlock()
	defer func() { conn.Close() }()
	i.send("bytecount 2") // also the liveness signal: a live client sends at least a keepalive every 2 s
	// the daemon's log lines: a client that said goodbye ("Delayed exit in 5 seconds") is
	// reported only 5 s later; its slot is freed at once so it can reconnect right away
	i.send("log on")
	i.send("status 3")
	i.readLoop(conn)
}

// send writes one management command. A daemon that stops reading must not freeze the panel:
// after 5 s the write fails, the connection is dropped and re-attached.
func (i *ovpnInst) send(format string, a ...any) {
	i.wmu.Lock()
	defer i.wmu.Unlock()
	if i.conn == nil {
		return
	}
	i.conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	if _, err := fmt.Fprintf(i.conn, format+"\n", a...); err != nil {
		i.conn.Close()
	}
}

func (i *ovpnInst) sid(cid string) string { return fmt.Sprintf("ovpn-%s-%s", i.key, cid) }

func (i *ovpnInst) readLoop(conn net.Conn) {
	sc := bufio.NewScanner(conn)
	sc.Buffer(make([]byte, 64*1024), 1<<20)
	var evt, cid, kid string
	env := map[string]string{}
	var listed map[string]bool
	for sc.Scan() {
		line := strings.TrimRight(sc.Text(), "\r")
		switch {
		case strings.HasPrefix(line, ">CLIENT:ENV,"):
			kv := line[len(">CLIENT:ENV,"):]
			if kv == "END" {
				i.dispatch(evt, cid, kid, env)
				evt = ""
				env = map[string]string{}
			} else if p := strings.IndexByte(kv, '='); p > 0 {
				env[kv[:p]] = kv[p+1:]
			}
		case strings.HasPrefix(line, ">CLIENT:"):
			parts := strings.Split(line[len(">CLIENT:"):], ",")
			evt, cid, kid = parts[0], "", ""
			if len(parts) > 1 {
				cid = parts[1]
			}
			if len(parts) > 2 {
				kid = parts[2]
			}
			if evt == "ADDRESS" { // no ENV block follows
				evt = ""
			}
		case strings.HasPrefix(line, ">LOG:"):
			i.logLine(line[len(">LOG:"):])
		case strings.HasPrefix(line, ">BYTECOUNT_CLI:"):
			p := strings.Split(line[len(">BYTECOUNT_CLI:"):], ",")
			if len(p) == 3 {
				up, _ := strconv.ParseInt(p[1], 10, 64)
				down, _ := strconv.ParseInt(p[2], 10, 64)
				i.account(i.sid(p[0]), up, down)
			}
		case strings.HasPrefix(line, "CLIENT_LIST\t"):
			if listed == nil {
				listed = map[string]bool{}
			}
			i.adopt(strings.Split(line, "\t"), listed)
		case line == "END" && listed != nil:
			i.reconcileSessions(listed)
			listed = nil
		}
	}
}

func (i *ovpnInst) account(sid string, up, down int64) {
	dUp, dDown, s := Sessions.Touch(sid, up, down)
	if s != nil {
		i.m.st.addInboundBytes(s.InboundID, dUp, dDown)
	}
	if s != nil && i.m.st.AddTraffic(s.Email, dUp, dDown) {
		Sessions.KickEmailWhy(s.Email, "quota exhausted")
	}
}

// ovpnDeviceID identifies the client device from the peer info it sends (OpenVPN Connect and
// OpenVPN for Android send IV_HWADDR, OpenVPN 3 cores also UV_UUID). Empty when unknown.
func ovpnDeviceID(env map[string]string) string {
	for _, k := range []string{"UV_UUID", "IV_HWADDR"} {
		if v := strings.TrimSpace(env[k]); v != "" && v != "00:00:00:00:00:00" {
			return k + "=" + v
		}
	}
	return ""
}

// ovpnPerClient is the client-specific config sent with every accepted login (the
// client-connect format; one option per line).
const ovpnPerClient = "push-remove ping-restart\npush \"ping-restart 30\"\n"

func (i *ovpnInst) dispatch(evt, cid, kid string, env map[string]string) {
	switch evt {
	case "CONNECT", "REAUTH":
		user, pass := env["username"], env["password"]
		verify := func(stored string) bool { return stored == pass }
		sid := i.sid(cid)
		ok, reason := false, ""
		if evt == "REAUTH" {
			res, _ := i.m.st.checkAccount(i.id, user, verify)
			ok, reason = res.Reason == "", res.Reason
		} else {
			sess := &Session{ID: sid, InboundID: i.id, Proto: "openvpn-" + i.proto, SrcIP: env["untrusted_ip"], User: user, Device: ovpnDeviceID(env), Addr: env["untrusted_ip"] + ":" + env["untrusted_port"]}
			sess.Kill = func() { i.send("client-kill %s", cid) }
			res := i.m.st.AuthorizeFn(i.id, user, verify, sess)
			ok, reason = res.OK, res.Reason
		}
		if ok {
			if evt == "CONNECT" {
				// per-client config, applied without restarting the daemon: the server config
				// pushes ping-restart 20, so a 20 s network stall (common behind the relay)
				// made every client reconnect, and the reconnect hit "device limit reached"
				// while the server (40 s) still held the old connection. Clients now wait 60 s:
				// short stalls pass unnoticed, and after a long one the server has already
				// freed the slot when the client comes back.
				// 30 s (pings every 2 s): 10 s made every short operator stall a visible
				// reconnect in the app (and a device-limit refusal in reject mode); a stall now
				// only pauses traffic, and only a flow that stays dead for 30 s reconnects.
				// Before that, 10 s (5 pings lost in a row): Iranian operators black-hole a single UDP flow (its port) while the
				// network itself still works. A client that hears nothing for 25 s reconnects on
				// a NEW source port (nobind) with its tun kept (persist-tun), so it escapes the
				// dead flow in a few seconds instead of hanging for a minute. The device cap is
				// safe: a session silent for 6 s already counts as dead and is replaced.
				i.send("client-auth %s %s\n%sEND", cid, kid, ovpnPerClient)
			} else {
				i.send("client-auth-nt %s %s", cid, kid)
			}
			return
		}
		Events.Add("reject", "openvpn", user, "%s src=%s", reason, env["untrusted_ip"])
		i.send(`client-deny %s %s "%s" "%s"`, cid, kid, strings.ReplaceAll(reason, `"`, ""), "AUTH_FAILED")
	case "ESTABLISHED":
		if s := Sessions.Get(i.sid(cid)); s != nil {
			Sessions.mu.Lock()
			s.VIP = env["ifconfig_pool_remote_ip"]
			s.Dev = i.dev
			Sessions.mu.Unlock()
			Events.Add("connect", "openvpn-"+i.proto, s.Email, "ip=%s src=%s cipher=%s", s.VIP, s.SrcIP, env["IV_CIPHERS"])
			Shaper.Apply(s)
		}
	case "DISCONNECT":
		sid := i.sid(cid)
		up, _ := strconv.ParseInt(env["bytes_received"], 10, 64)
		down, _ := strconv.ParseInt(env["bytes_sent"], 10, 64)
		i.account(sid, up, down)
		if s := Sessions.Remove(sid); s != nil {
			Shaper.Remove(s)
			Events.Add("disconnect", "openvpn-"+i.proto, s.Email, "duration=%ss up=%d down=%d", env["time_duration"], up, down)
		}
	}
}

// logLine watches the daemon's log for a client that has said goodbye (explicit exit
// notification): the daemon keeps it 5 s more, but it must not hold a device slot meanwhile,
// or the same phone reconnecting at once is refused ("device limit reached").
func (i *ovpnInst) logLine(l string) {
	// ">LOG:" time,flags,message
	parts := strings.SplitN(l, ",", 3)
	if len(parts) < 3 || !strings.Contains(parts[2], "Delayed exit in") {
		return
	}
	f := strings.Fields(parts[2])
	if len(f) == 0 {
		return
	}
	who := f[0] // "user/ip:port"
	slash := strings.IndexByte(who, '/')
	if slash < 0 {
		return
	}
	user, addr := who[:slash], who[slash+1:]
	prefix := fmt.Sprintf("ovpn-%s-", i.key)
	Sessions.mu.Lock()
	for id, s := range Sessions.byID {
		if strings.HasPrefix(id, prefix) && s.Addr == addr && strings.EqualFold(s.User, user) {
			s.dying = true
		}
	}
	Sessions.mu.Unlock()
}

// adopt registers a session found by "status 3" (panel restarted while users stayed up).
// CLIENT_LIST columns: name, real addr, virtual addr, virtual v6, bytes rx, bytes tx,
// connected since, since time_t, username, client id, peer id, cipher.
func (i *ovpnInst) adopt(f []string, listed map[string]bool) {
	if len(f) < 11 {
		return
	}
	cid, user := f[10], f[9]
	sid := i.sid(cid)
	listed[sid] = true
	if Sessions.Get(sid) != nil {
		return
	}
	i.m.st.mu.RLock()
	var email string
	for _, a := range i.m.st.st.Accounts {
		if strings.EqualFold(a.Username, user) {
			email = a.Email
			break
		}
	}
	i.m.st.mu.RUnlock()
	if email == "" {
		i.send("client-kill %s", cid)
		return
	}
	up, _ := strconv.ParseInt(f[5], 10, 64)
	down, _ := strconv.ParseInt(f[6], 10, 64)
	since, _ := strconv.ParseInt(f[8], 10, 64)
	src := f[2]
	if h, _, err := net.SplitHostPort(src); err == nil {
		src = h
	}
	s := &Session{ID: sid, Email: email, User: user, InboundID: i.id, Proto: "openvpn-" + i.proto, SrcIP: src, Addr: f[2],
		VIP: f[3], Dev: i.dev, Start: since * 1000, LastSeen: nowMs(), LastActive: nowMs(), Up: up, Down: down}
	s.Kill = func() { i.send("client-kill %s", cid) }
	Sessions.Add(s)
}

func (i *ovpnInst) reconcileSessions(listed map[string]bool) {
	prefix := fmt.Sprintf("ovpn-%s-", i.key)
	Sessions.mu.Lock()
	defer Sessions.mu.Unlock()
	for id := range Sessions.byID {
		if strings.HasPrefix(id, prefix) && !listed[id] {
			delete(Sessions.byID, id)
		}
	}
}
