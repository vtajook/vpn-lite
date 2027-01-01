package main

import (
	"bytes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// ---- a fake Telegram data centre: speaks the obfuscated2 server side and echoes everything

func mtFakeDC(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				var f mtFrame
				if _, err := io.ReadFull(c, f[:]); err != nil {
					return
				}
				dec, enc, _, dc, ok := mtClientFrame(&f, nil)
				if !ok || dc != 2 {
					return
				}
				buf := make([]byte, 8192)
				for {
					n, err := c.Read(buf)
					if n > 0 {
						dec.XORKeyStream(buf[:n], buf[:n])
						enc.XORKeyStream(buf[:n], buf[:n])
						if _, err := c.Write(buf[:n]); err != nil {
							return
						}
					}
					if err != nil {
						return
					}
				}
			}()
		}
	}()
	return ln.Addr().String()
}

// ---- a client: plain or fake TLS

type mtTestClient struct {
	c        net.Conn
	enc, dec cipher.Stream
	tls      bool
	pend     []byte
}

func mtTestHello(secret []byte, domain string) []byte {
	name := []byte(domain)
	sni := []byte{0, 0}
	sni = append(sni, byte((5+len(name))>>8), byte(5+len(name)))
	sni = append(sni, byte((3+len(name))>>8), byte(3+len(name)), 0, byte(len(name)>>8), byte(len(name)))
	sni = append(sni, name...)
	var body []byte
	body = append(body, 3, 3)
	body = append(body, make([]byte, 32)...)
	sid := make([]byte, 32)
	rand.Read(sid)
	body = append(body, 32)
	body = append(body, sid...)
	body = append(body, 0, 4, 0x13, 0x01, 0x13, 0x02, 1, 0)
	body = append(body, byte(len(sni)>>8), byte(len(sni)))
	body = append(body, sni...)
	hs := []byte{1, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}
	hs = append(hs, body...)
	rec := []byte{0x16, 3, 1, byte(len(hs) >> 8), byte(len(hs))}
	rec = append(rec, hs...)
	mac := mtHelloMAC(secret, rec, uint32(time.Now().Unix()))
	copy(rec[11:43], mac[:])
	return rec
}

func mtTestConnect(t *testing.T, local, addr string, secret [16]byte, domain string, useTLS bool, dc int) (*mtTestClient, error) {
	t.Helper()
	d := net.Dialer{Timeout: 3 * time.Second}
	if local != "" {
		d.LocalAddr = &net.TCPAddr{IP: net.ParseIP(local)}
	}
	c, err := d.Dial("tcp", addr)
	if err != nil {
		return nil, err
	}
	cl := &mtTestClient{c: c, tls: useTLS}
	c.SetDeadline(time.Now().Add(5 * time.Second))
	if useTLS {
		hello := mtTestHello(secret[:], domain)
		var random [32]byte
		copy(random[:], hello[11:43])
		c.Write(hello)
		// ServerHello, change cipher spec, application data: verify the server proved the secret
		var all []byte
		for i := 0; i < 3; i++ {
			hdr := make([]byte, 5)
			if _, err := io.ReadFull(c, hdr); err != nil {
				c.Close()
				return nil, err
			}
			body := make([]byte, binary.BigEndian.Uint16(hdr[3:]))
			if _, err := io.ReadFull(c, body); err != nil {
				c.Close()
				return nil, err
			}
			all = append(all, hdr...)
			all = append(all, body...)
		}
		got := append([]byte(nil), all[11:43]...)
		z := append([]byte(nil), all...)
		for i := 11; i < 43; i++ {
			z[i] = 0
		}
		m := hmac.New(sha256.New, secret[:])
		m.Write(random[:])
		m.Write(z)
		if !bytes.Equal(m.Sum(nil), got) {
			t.Fatal("server hello does not carry the secret's proof")
		}
	}
	var f mtFrame
	for {
		rand.Read(f[:])
		if f[0] != 0xef && binary.LittleEndian.Uint32(f[:4]) != 0x02010316 && f[4]|f[5]|f[6]|f[7] != 0 && f[0] != 0x16 {
			break
		}
	}
	copy(f[56:60], mtTagPadded[:])
	binary.LittleEndian.PutUint16(f[60:62], uint16(int16(dc)))
	plain := f
	cl.enc = mtCipher(f[8:40], f[40:56], secret[:])
	rev := f
	for i, j := 8, 55; i < j; i, j = i+1, j-1 {
		rev[i], rev[j] = rev[j], rev[i]
	}
	cl.dec = mtCipher(rev[8:40], rev[40:56], secret[:])
	cl.enc.XORKeyStream(f[:], f[:])
	copy(f[8:56], plain[8:56])
	if useTLS {
		rec := append([]byte{0x17, 3, 3, 0, 64}, f[:]...)
		c.Write(rec)
	} else {
		c.Write(f[:])
	}
	return cl, nil
}

func (c *mtTestClient) send(p []byte) error {
	b := append([]byte(nil), p...)
	c.enc.XORKeyStream(b, b)
	if c.tls {
		for len(b) > 0 {
			n := len(b)
			if n > 16000 {
				n = 16000
			}
			rec := append([]byte{0x17, 3, 3, byte(n >> 8), byte(n)}, b[:n]...)
			if _, err := c.c.Write(rec); err != nil {
				return err
			}
			b = b[n:]
		}
		return nil
	}
	_, err := c.c.Write(b)
	return err
}

func (c *mtTestClient) recv(n int) ([]byte, error) {
	out := make([]byte, 0, n)
	for len(out) < n {
		if c.tls {
			if len(c.pend) == 0 {
				hdr := make([]byte, 5)
				if _, err := io.ReadFull(c.c, hdr); err != nil {
					return out, err
				}
				c.pend = make([]byte, binary.BigEndian.Uint16(hdr[3:]))
				if _, err := io.ReadFull(c.c, c.pend); err != nil {
					return out, err
				}
			}
			k := n - len(out)
			if k > len(c.pend) {
				k = len(c.pend)
			}
			out = append(out, c.pend[:k]...)
			c.pend = c.pend[k:]
		} else {
			b := make([]byte, n-len(out))
			k, err := c.c.Read(b)
			out = append(out, b[:k]...)
			if err != nil && len(out) < n {
				return out, err
			}
		}
	}
	c.dec.XORKeyStream(out, out)
	return out, nil
}

// ---- the setup

func mtFreePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

type mtEnv struct {
	st     *Store
	m      *MtManager
	addr   string
	secret [16]byte
	stop   chan struct{}
}

func mtSetup(t *testing.T, plain bool) *mtEnv {
	t.Helper()
	st := testStore(t)
	dc := mtFakeDC(t)
	old, oldAddrs := mtDial, mtDCAddrs
	mtDial = func(string) (net.Conn, error) { return net.Dial("tcp", dc) }
	mtDCAddrs = map[int][]string{2: {"dc2"}}
	t.Cleanup(func() { mtDial, mtDCAddrs = old, oldAddrs })
	port := mtFreePort(t)
	st.mu.Lock()
	st.st.Inbounds[7] = &Inbound{ID: 7, Remark: "tg", Enable: true, Listen: "127.0.0.1", Port: port, Protocol: "mtproto",
		Settings: map[string]any{"mtDomain": "www.example.com", "mtPlain": plain}}
	st.st.Accounts["n@x"] = &Account{Email: "n@x", Username: "naser1", Password: "pw", Enable: true, Inbounds: []int{7}, LimitIP: 2}
	st.st.Global.EvictGraceSec = 0
	st.st.Global.LimitStrategy = "evict"
	st.st.Global.AllowMultiProto = true
	st.mu.Unlock()
	stop := make(chan struct{})
	t.Cleanup(func() { close(stop) })
	m := NewMtManager(st, stop)
	m.Reconcile()
	t.Cleanup(func() {
		m.mu.Lock()
		for _, l := range m.ls {
			l.ln.Close()
		}
		m.mu.Unlock()
	})
	sec := mtSecret(st.mtMaster(), 7, "naser1", "pw")
	return &mtEnv{st: st, m: m, addr: net.JoinHostPort("127.0.0.1", itoa(port)), secret: sec, stop: stop}
}

func (e *mtEnv) echo(t *testing.T, cl *mtTestClient, n int) {
	t.Helper()
	msg := make([]byte, n)
	rand.Read(msg)
	errc := make(chan error, 1)
	go func() { errc <- cl.send(msg) }()
	got, err := cl.recv(n)
	if err != nil {
		t.Fatalf("recv: %v (got %d of %d)", err, len(got), n)
	}
	if !bytes.Equal(got, msg) {
		t.Fatal("echo differs: the stream was not carried faithfully")
	}
	if err := <-errc; err != nil {
		t.Fatal(err)
	}
}

func mtSessions() (n int) {
	for _, s := range Sessions.Snapshot() {
		if s.Proto == "mtproto" {
			n++
		}
	}
	return
}

func TestMtproxyFakeTLS(t *testing.T) {
	e := mtSetup(t, false)
	cl, err := mtTestConnect(t, "", e.addr, e.secret, "www.example.com", true, 2)
	if err != nil {
		t.Fatal(err)
	}
	defer cl.c.Close()
	e.echo(t, cl, 100000)
	// a second connection of the same client is the same session (one device)
	cl2, err := mtTestConnect(t, "", e.addr, e.secret, "www.example.com", true, 2)
	if err != nil {
		t.Fatal(err)
	}
	defer cl2.c.Close()
	e.echo(t, cl2, 2000)
	e.m.tick(false)
	if mtSessions() != 1 {
		t.Fatalf("want 1 session for both connections, have %d", mtSessions())
	}
	acc := e.st.st.Accounts["n@x"]
	e.st.mu.RLock()
	up, down := acc.Up, acc.Down
	e.st.mu.RUnlock()
	if up < 102000 || down < 102000 {
		t.Fatalf("usage not counted: up=%d down=%d", up, down)
	}
	if e.st.st.Inbounds[7].Down < 102000 {
		t.Fatal("the service's own counters must move too")
	}
	// kicking the account cuts the session
	if n := Sessions.KickEmail("n@x"); n != 1 {
		t.Fatalf("kicked %d", n)
	}
	cl.c.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := cl.recv(1); err == nil {
		t.Fatal("the connection must be closed after the kick")
	}
}

func TestMtproxyPlainMode(t *testing.T) {
	e := mtSetup(t, true)
	cl, err := mtTestConnect(t, "", e.addr, e.secret, "", false, 2)
	if err != nil {
		t.Fatal(err)
	}
	defer cl.c.Close()
	e.echo(t, cl, 50000)
	e.m.tick(false)
	if mtSessions() != 1 {
		t.Fatal("plain client has no session")
	}
	// plain clients are refused when the service is fake-TLS only
	e2 := mtSetup(t, false)
	cl2, err := mtTestConnect(t, "", e2.addr, e2.secret, "", false, 2)
	if err == nil {
		defer cl2.c.Close()
		cl2.c.SetDeadline(time.Now().Add(2 * time.Second))
		cl2.send([]byte("hello"))
		if _, err := cl2.recv(5); err == nil {
			t.Fatal("a plain client must not get through a fake-TLS-only service")
		}
	}
}

func TestMtproxyWrongSecretAndSNI(t *testing.T) {
	e := mtSetup(t, false)
	// a fake "website" that the proxy forwards strangers to; it remembers what it was sent
	site, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer site.Close()
	got := make(chan []byte, 8)
	go func() {
		for {
			c, err := site.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				buf := make([]byte, 4096)
				c.SetReadDeadline(time.Now().Add(3 * time.Second))
				n, _ := c.Read(buf)
				got <- append([]byte(nil), buf[:n]...)
				c.Write([]byte("SITE"))
			}()
		}
	}()
	old := mtFrontAddr
	mtFrontAddr = func(string) string { return site.Addr().String() }
	defer func() { mtFrontAddr = old }()

	probe := func(hello []byte) []byte {
		c, err := net.DialTimeout("tcp", e.addr, 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		c.Write(hello)
		c.SetReadDeadline(time.Now().Add(3 * time.Second))
		b := make([]byte, 16)
		n, _ := c.Read(b)
		return b[:n]
	}
	isSite := func(b []byte) bool { return string(b) == "SITE" }

	var bad [16]byte
	rand.Read(bad[:])
	h1 := mtTestHello(bad[:], "www.example.com")
	if r := probe(h1); !isSite(r) {
		t.Fatalf("a wrong secret must get the real website's answer, got %q", r)
	}
	if b := <-got; !bytes.Equal(b, h1) {
		t.Fatal("the website must receive the probe's bytes untouched")
	}
	if r := probe(mtTestHello(e.secret[:], "evil.example.org")); !isSite(r) {
		t.Fatalf("a wrong SNI must be treated as a stranger, got %q", r)
	}
	<-got
	// the right hello is answered once; the same hello again is a replay and goes to the website
	hello := mtTestHello(e.secret[:], "www.example.com")
	if r := probe(hello); len(r) == 0 || isSite(r) || r[0] != 0x16 {
		t.Fatalf("the genuine hello must get the proxy's server hello, got %q", r)
	}
	if r := probe(hello); !isSite(r) {
		t.Fatalf("a replayed hello must be treated as a stranger, got %q", r)
	}
	<-got
}

func TestMtproxyRules(t *testing.T) {
	e := mtSetup(t, false)
	try := func(local string) (*mtTestClient, bool) {
		cl, err := mtTestConnect(t, local, e.addr, e.secret, "www.example.com", true, 2)
		if err != nil {
			return nil, false
		}
		cl.c.SetDeadline(time.Now().Add(2 * time.Second))
		cl.send([]byte("ping"))
		_, err = cl.recv(4)
		return cl, err == nil
	}
	// disabled, expired, depleted accounts are refused
	set := func(f func(a *Account)) {
		e.st.mu.Lock()
		f(e.st.st.Accounts["n@x"])
		e.st.mu.Unlock()
		e.m.snap(7, true)
	}
	set(func(a *Account) { a.Enable = false })
	if cl, ok := try(""); ok {
		cl.c.Close()
		t.Fatal("a disabled account got through")
	}
	set(func(a *Account) { a.Enable, a.ExpiryTime = true, nowMs()-1000 })
	if cl, ok := try(""); ok {
		cl.c.Close()
		t.Fatal("an expired account got through")
	}
	set(func(a *Account) { a.ExpiryTime, a.TotalGB, a.Down = 0, 1000, 5000 })
	if cl, ok := try(""); ok {
		cl.c.Close()
		t.Fatal("a depleted account got through")
	}
	set(func(a *Account) { a.TotalGB, a.Down, a.LimitIP = 0, 0, 1 })
	if mtSessions() != 0 {
		t.Fatalf("refused logins must leave no session (%d)", mtSessions())
	}
	// the device cap: a second address replaces the first
	cl1, ok := try("127.0.0.1")
	if !ok {
		t.Fatal("first device must work")
	}
	defer cl1.c.Close()
	time.Sleep(20 * time.Millisecond)
	cl2, ok := try("127.0.0.2")
	if !ok {
		t.Fatal("second device must work (it evicts the first)")
	}
	defer cl2.c.Close()
	cl1.c.SetDeadline(time.Now().Add(2 * time.Second))
	if err := cl1.send([]byte("ping")); err == nil {
		if _, err := cl1.recv(4); err == nil {
			t.Fatal("the evicted device must be cut off")
		}
	}
	// with the cap at 1 and a fresh device, exactly one session is live
	n := 0
	for _, s := range Sessions.Snapshot() {
		if s.Proto == "mtproto" {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("device cap 1 must leave 1 live session, have %d", n)
	}
}

func TestMtproxySpeedLimit(t *testing.T) {
	e := mtSetup(t, false)
	e.st.mu.Lock()
	e.st.st.Accounts["n@x"].SpeedDown = 200 // KB/s
	e.st.mu.Unlock()
	cl, err := mtTestConnect(t, "", e.addr, e.secret, "www.example.com", true, 2)
	if err != nil {
		t.Fatal(err)
	}
	defer cl.c.Close()
	cl.c.SetDeadline(time.Now().Add(10 * time.Second))
	start := time.Now()
	e.echo(t, cl, 150000)
	d := time.Since(start)
	if d < 400*time.Millisecond {
		t.Fatalf("150 KB at 200 KB/s finished in %v: the limit is not applied", d)
	}
	if d > 5*time.Second {
		t.Fatalf("too slow: %v", d)
	}
}

func TestMtproxyHeavyUserLimitApplies(t *testing.T) {
	st := testStore(t)
	st.mu.Lock()
	st.st.Accounts["h"] = &Account{Email: "h", Enable: true, Down: 150 * gibBytes, CycDown: 150 * gibBytes}
	st.st.Global.ThrottleOn = true
	st.st.Global.ThrottleTiers = []ThrottleTier{{100, 10}}
	st.st.Inbounds[7] = &Inbound{ID: 7, Protocol: "mtproto", Enable: true, Settings: map[string]any{}}
	st.mu.Unlock()
	s := &Session{Email: "h", InboundID: 7, Proto: "mtproto"}
	if d, u := st.sessionLimits(s); d != 1250 || u != 1250 {
		t.Fatalf("the heavy-user limit must hold the proxy too: %d/%d", d, u)
	}
	// a service ceiling applies as on the other protocols
	st.mu.Lock()
	st.st.Inbounds[7].Settings["capDownMbit"] = 4
	st.st.Accounts["h"].CycDown = 0
	st.st.Accounts["h"].Down = 0
	st.mu.Unlock()
	st.mu.Lock()
	st.st.Global.CapOff = false
	st.mu.Unlock()
	if d, _ := st.sessionLimits(s); d != 500 {
		t.Fatalf("service ceiling 4 Mbit = 500 KB/s, got %d", d)
	}
}

func TestMtFrameMatchesAgreesWithFullDecode(t *testing.T) {
	var sec [16]byte
	rand.Read(sec[:])
	for i := 0; i < 200; i++ {
		var f mtFrame
		rand.Read(f[:])
		_, _, _, _, ok := mtClientFrame(&f, sec[:])
		if ok != mtFrameMatches(&f, sec[:]) {
			t.Fatal("the quick test and the full decode disagree")
		}
	}
	// a real frame
	cl, _ := net.Pipe()
	_ = cl
	var f mtFrame
	rand.Read(f[:])
	copy(f[56:60], mtTagPadded[:])
	plain := f
	enc := mtCipher(f[8:40], f[40:56], sec[:])
	enc.XORKeyStream(f[:], f[:])
	copy(f[8:56], plain[8:56])
	if !mtFrameMatches(&f, sec[:]) {
		t.Fatal("a genuine frame must match")
	}
	if _, _, tag, _, ok := mtClientFrame(&f, sec[:]); !ok || tag != mtTagPadded {
		t.Fatal("full decode must accept a genuine frame")
	}
	var other [16]byte
	rand.Read(other[:])
	if mtFrameMatches(&f, other[:]) {
		t.Fatal("another secret must not match")
	}
}

func TestMtSecretAndLinks(t *testing.T) {
	m := []byte("master")
	a, b := mtSecret(m, 1, "u", "p"), mtSecret(m, 1, "u", "p")
	if a != b || a == mtSecret(m, 1, "u", "q") || a == mtSecret(m, 2, "u", "p") || a == mtSecret(m, 1, "v", "p") {
		t.Fatal("secret must be stable and depend on inbound, user and password")
	}
	in := &Inbound{Port: 8443, Settings: map[string]any{"mtDomain": "https://WWW.Example.com/x"}}
	tg, web, sec := mtLinks("h.example.com", in, a)
	if !strings.HasPrefix(sec, "ee") || !strings.HasSuffix(sec, "7777772e6578616d706c652e636f6d") ||
		!strings.HasPrefix(tg, "tg://proxy?server=h.example.com&port=8443&secret=ee") || !strings.HasPrefix(web, "https://t.me/proxy?") {
		t.Fatal(tg, web, sec)
	}
}

func TestMtproxySubPageAndAttach(t *testing.T) {
	st := testStore(t)
	st.mu.Lock()
	st.st.Inbounds[1] = &Inbound{ID: 1, Protocol: "openvpn", Remark: "O", Port: 1001, Enable: true, Settings: map[string]any{"caCert": "CA"}}
	st.st.Inbounds[9] = &Inbound{ID: 9, Protocol: "mtproto", Remark: "TG", Port: 8443, Enable: true,
		Settings: map[string]any{"connDomain": "p.example.com", "mtDomain": "www.example.com"}}
	st.st.Accounts["a"] = &Account{Email: "a", Username: "alice", Password: "pw", SubID: "abcdef0123456789", Enable: true, Inbounds: []int{1}}
	st.st.Accounts["b"] = &Account{Email: "b", Username: "bob", Password: "pw", SubID: "bbbbbbbb01234567", Enable: true, Inbounds: []int{1}}
	st.mu.Unlock()
	a := &API{st: st, d: noDaemonsT{}, base: "/"}

	// every account joins the service with one call
	w := httptest.NewRecorder()
	req := httptest.NewRequest("POST", "/", strings.NewReader("mode=add"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.ParseForm()
	req.SetPathValue("id", "9")
	a.uiInboundAttach(w, req)
	if !strings.Contains(w.Body.String(), `"obj":2`) || !hasInt(st.st.Accounts["a"].Inbounds, 9) || !hasInt(st.st.Accounts["b"].Inbounds, 9) {
		t.Fatal("attach did not put both accounts on the service: " + w.Body.String())
	}
	// doing it again changes nothing
	w = httptest.NewRecorder()
	a.uiInboundAttach(w, req)
	if !strings.Contains(w.Body.String(), `"obj":0`) {
		t.Fatal("second attach must be a no-op: " + w.Body.String())
	}

	// the customer's page carries the Telegram links that match the proxy's own secret check
	rec := httptest.NewRecorder()
	r2 := httptest.NewRequest("GET", "/sub/abcdef0123456789", nil)
	r2.Host = "panel.example.com:2096"
	r2.RemoteAddr = "1.2.3.4:5555"
	a.Handler().ServeHTTP(rec, r2)
	body := rec.Body.String()
	sec := mtSecret(st.mtMaster(), 9, "alice", "pw")
	_, _, hexs := mtLinks("p.example.com", st.st.Inbounds[9], sec)
	for _, want := range []string{"tg://proxy?server=p.example.com&amp;port=8443&amp;secret=" + hexs, "https://t.me/proxy?", hexs, "پروکسی تلگرام"} {
		if !strings.Contains(body, want) {
			t.Errorf("page lacks %q", want)
		}
	}
	if strings.Contains(body, "ZgotmplZ") {
		t.Error("the tg:// link was rewritten as unsafe")
	}

	// removal takes everyone off again
	w = httptest.NewRecorder()
	req2 := httptest.NewRequest("POST", "/", strings.NewReader("mode=remove"))
	req2.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req2.ParseForm()
	req2.SetPathValue("id", "9")
	a.uiInboundAttach(w, req2)
	if hasInt(st.st.Accounts["a"].Inbounds, 9) || !hasInt(st.st.Accounts["a"].Inbounds, 1) {
		t.Fatal("remove must only take the service away")
	}
}

func TestMtproxyAutoJoin(t *testing.T) {
	st := testStore(t)
	st.mu.Lock()
	st.st.Inbounds[1] = &Inbound{ID: 1, Protocol: "openvpn", Enable: true, Port: 1001, Settings: map[string]any{}}
	st.st.Inbounds[5] = &Inbound{ID: 5, Protocol: "mtproto", Enable: true, Port: 8443, Settings: map[string]any{}}
	st.st.Inbounds[6] = &Inbound{ID: 6, Protocol: "mtproto", Enable: true, Port: 8444, Settings: map[string]any{}}
	st.st.Inbounds[7] = &Inbound{ID: 7, Protocol: "mtproto", Enable: true, Port: 8445, Settings: map[string]any{"mtAuto": false}}
	defer st.mu.Unlock()
	if got := st.autoJoinLocked([]int{1}); len(got) != 2 || got[1] != 5 {
		t.Fatalf("a new account joins the first automatic proxy service: %v", got)
	}
	if got := st.autoJoinLocked([]int{1, 6}); len(got) != 2 {
		t.Fatalf("an account that has a proxy service keeps it: %v", got)
	}
	st.st.Inbounds[5].Enable = false
	if got := st.autoJoinLocked([]int{1}); got[len(got)-1] != 6 {
		t.Fatalf("a disabled service is skipped: %v", got)
	}
}

// Real ClientHellos recorded from Telegram clients (test vectors of the mtg project, see
// testdata/mtg/README.txt): an independent check of the parser and of the signature test.
func TestMtRealClientHellos(t *testing.T) {
	secret, _ := hex.DecodeString("367a189aee18fa31c190054efd4a8e95")
	files, _ := filepath.Glob("testdata/mtg/client-hello-*.json")
	if len(files) < 5 {
		t.Fatalf("test vectors missing: %v", files)
	}
	for _, f := range files {
		raw, _ := os.ReadFile(f)
		var snap struct {
			Time        int64  `json:"time"`
			Random      string `json:"random"`
			SessionID   string `json:"sessionId"`
			Host        string `json:"host"`
			CipherSuite int    `json:"cipherSuite"`
			Full        string `json:"full"`
		}
		if err := json.Unmarshal(raw, &snap); err != nil {
			t.Fatal(err)
		}
		full, _ := base64.StdEncoding.DecodeString(snap.Full)
		var taken []byte
		h, err := mtReadClientHello(bytes.NewReader(full), &taken)
		if err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		if !bytes.Equal(taken, full) {
			t.Fatalf("%s: the raw bytes kept for the fallback differ from what was read", f)
		}
		wantRandom, _ := base64.StdEncoding.DecodeString(snap.Random)
		wantSID, _ := base64.StdEncoding.DecodeString(snap.SessionID)
		if !strings.Contains(f, "-bad-") && (!bytes.Equal(h.random[:], wantRandom) || !bytes.Equal(h.session, wantSID) || int(h.cipher) != snap.CipherSuite) {
			t.Fatalf("%s: parsed fields differ", f)
		}
		if !strings.Contains(f, "-bad-") && !slicesContains(h.sni, snap.Host) {
			t.Fatalf("%s: SNI %v lacks %s", f, h.sni, snap.Host)
		}
		ok := h.check(secret, time.Unix(snap.Time, 0))
		if strings.Contains(f, "-bad-") == ok {
			t.Fatalf("%s: signature check says %v", f, ok)
		}
		if ok && h.check(secret, time.Unix(snap.Time, 0).Add(mtSkew+time.Minute)) {
			t.Fatalf("%s: a hello from the far past must be refused", f)
		}
		// and a server hello built for it carries a proof the client side can recompute
		if ok {
			sh := mtServerHello(secret, h)
			z := append([]byte(nil), sh...)
			for i := 11; i < 43; i++ {
				z[i] = 0
			}
			m := hmac.New(sha256.New, secret)
			m.Write(h.random[:])
			m.Write(z)
			if !bytes.Equal(m.Sum(nil), sh[11:43]) {
				t.Fatalf("%s: server hello proof", f)
			}
			if sh[0] != 0x16 || sh[5] != 0x02 || binary.BigEndian.Uint16(sh[43+1+len(h.session):]) != h.cipher {
				t.Fatalf("%s: server hello layout", f)
			}
		}
	}
}

// Recorded obfuscated2 handshakes (mtg test vectors): the same frame, secret and ciphertexts
// must come out of our implementation.
func TestMtRealObfuscatedFrames(t *testing.T) {
	files, _ := filepath.Glob("testdata/mtg/client-handshake-snapshot-*.json")
	if len(files) < 2 {
		t.Fatal("test vectors missing")
	}
	b64 := func(s string) []byte {
		b, err := base64.RawStdEncoding.DecodeString(strings.TrimRight(s, "="))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	for _, f := range files {
		raw, _ := os.ReadFile(f)
		var v struct {
			Secret    string `json:"secret"`
			Frame     string `json:"frame"`
			DC        int    `json:"dc"`
			Encrypted struct{ Text, Cipher string }
			Decrypted struct{ Text, Cipher string }
		}
		if err := json.Unmarshal(raw, &v); err != nil {
			t.Fatal(err)
		}
		var fr mtFrame
		copy(fr[:], b64(v.Frame))
		secret := b64(v.Secret)
		if !mtFrameMatches(&fr, secret) {
			t.Fatalf("%s: the quick test rejects a genuine frame", f)
		}
		dec, enc, tag, dc, ok := mtClientFrame(&fr, secret)
		if !ok || dc != v.DC || tag != mtTagPadded {
			t.Fatalf("%s: frame decoded as ok=%v dc=%d tag=%x", f, ok, dc, tag)
		}
		in := b64(v.Decrypted.Cipher)
		dec.XORKeyStream(in, in)
		if !bytes.Equal(in, b64(v.Decrypted.Text)) {
			t.Fatalf("%s: what the client sends is not decrypted right", f)
		}
		out := b64(v.Encrypted.Text)
		enc.XORKeyStream(out, out)
		if !bytes.Equal(out, b64(v.Encrypted.Cipher)) {
			t.Fatalf("%s: what the client receives is not encrypted right", f)
		}
	}
}
