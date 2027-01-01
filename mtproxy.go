package main

import (
	"bufio"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// MtManager runs the Telegram-proxy inbounds. It is not a daemon: the panel itself terminates
// the proxy connections, so it knows exactly who is on the line and can hold every account to the
// same rules as on the other protocols: device cap, expiry, quota, speed limits (also the
// heavy-user step limit), usage and online lists.
//
// One Session per (inbound, account, client address) stands for all the parallel connections a
// Telegram app opens; it lives as long as any of them and a few seconds longer, so the device
// cap sees one device, not ten sockets.
type MtManager struct {
	st   *Store
	stop <-chan struct{}

	mu     sync.Mutex
	ls     map[int]*mtListener
	groups map[string]*mtGroup

	smu   sync.Mutex
	snaps map[int]*mtSnap

	rmu    sync.Mutex
	replay map[[32]byte]int64
}

type mtListener struct {
	addr string
	ln   net.Listener
}

type mtUser struct {
	email, username string
	secret          [16]byte
}

// mtSnap is a read-only picture of an inbound (its settings and its accounts' secrets), refreshed
// every few seconds and whenever a login fails to match, so new accounts work at once.
type mtSnap struct {
	id     int
	domain string
	plain  bool
	users  []mtUser
	built  time.Time
}

func NewMtManager(st *Store, stop <-chan struct{}) *MtManager {
	return &MtManager{st: st, stop: stop, ls: map[int]*mtListener{}, groups: map[string]*mtGroup{},
		snaps: map[int]*mtSnap{}, replay: map[[32]byte]int64{}}
}

func mtDomain(in *Inbound) string {
	d := strings.ToLower(strings.TrimSpace(strSetting(in.Settings, "mtDomain", "")))
	d = strings.TrimPrefix(strings.TrimPrefix(d, "https://"), "http://")
	if i := strings.IndexAny(d, "/:"); i >= 0 {
		d = d[:i]
	}
	if d == "" {
		d = "www.cloudflare.com"
	}
	return d
}

// mtMaster is the key every account secret is derived from.
func (s *Store) mtMaster() []byte {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return mtMasterOf(s.st.Secret)
}

func mtMasterOf(secret string) []byte {
	m := hmac.New(sha256.New, []byte(secret))
	m.Write([]byte("mtproxy-master-v1"))
	return m.Sum(nil)
}

// mtLinks builds the links a customer pastes into Telegram.
func mtLinks(host string, in *Inbound, secret [16]byte) (tg, web, secretHex string) {
	secretHex = "ee" + hex.EncodeToString(secret[:]) + hex.EncodeToString([]byte(mtDomain(in)))
	q := fmt.Sprintf("server=%s&port=%d&secret=%s", host, in.Port, secretHex)
	return "tg://proxy?" + q, "https://t.me/proxy?" + q, secretHex
}

// mtPlainHex is the "dd" secret of a plain (not fake-TLS) client, only meaningful when the inbound allows it.
func mtPlainHex(secret [16]byte) string { return "dd" + hex.EncodeToString(secret[:]) }

func (m *MtManager) snap(id int, force bool) *mtSnap {
	m.smu.Lock()
	sn := m.snaps[id]
	m.smu.Unlock()
	if sn != nil && !force && time.Since(sn.built) < 3*time.Second {
		return sn
	}
	master := m.st.mtMaster()
	m.st.mu.RLock()
	in := m.st.st.Inbounds[id]
	if in == nil || in.Protocol != "mtproto" {
		m.st.mu.RUnlock()
		return nil
	}
	n := &mtSnap{id: id, domain: mtDomain(in), plain: boolSetting(in.Settings, "mtPlain", false), built: time.Now()}
	for _, a := range m.st.st.Accounts {
		if a.Username != "" && hasInt(a.Inbounds, id) {
			n.users = append(n.users, mtUser{email: a.Email, username: a.Username, secret: mtSecret(master, id, a.Username, a.Password)})
		}
	}
	m.st.mu.RUnlock()
	m.smu.Lock()
	m.snaps[id] = n
	m.smu.Unlock()
	return n
}

// ---------------------------------------------------------------- listeners

// Reconcile opens, moves and closes the listeners so they match the store.
func (m *MtManager) Reconcile() {
	want := map[int]string{}
	m.st.mu.RLock()
	for _, in := range m.st.st.Inbounds {
		if in.Protocol == "mtproto" && in.Enable {
			host := strings.TrimSpace(in.Listen)
			if host == "0.0.0.0" {
				host = ""
			}
			want[in.ID] = net.JoinHostPort(host, strconv.Itoa(in.Port))
		}
	}
	m.st.mu.RUnlock()

	m.mu.Lock()
	var closed []int
	for id, l := range m.ls {
		if a, ok := want[id]; !ok || a != l.addr {
			l.ln.Close()
			delete(m.ls, id)
			closed = append(closed, id)
		}
	}
	for id, addr := range want {
		if m.ls[id] != nil {
			continue
		}
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			Events.Add("error", "mtproto", "", "inbound %d cannot listen on %s: %v", id, addr, err)
			continue
		}
		m.ls[id] = &mtListener{addr: addr, ln: ln}
		go m.accept(id, ln)
		Events.Add("daemon", "mtproto", "", "inbound %d listening on %s", id, addr)
	}
	var kill []*mtGroup
	for _, g := range m.groups {
		if want[g.inbound] == "" { // the inbound was disabled or deleted: cut its users
			kill = append(kill, g)
		}
	}
	m.mu.Unlock()
	for _, g := range kill {
		g.kill()
	}
}

func (m *MtManager) accept(id int, ln net.Listener) {
	for {
		c, err := ln.Accept()
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				continue
			}
			return
		}
		go m.handle(id, c)
	}
}

// Run is the background loop: traffic accounting, limit refresh, cleanup.
func (m *MtManager) Run() {
	t := time.NewTicker(2 * time.Second)
	defer t.Stop()
	n := 0
	for {
		select {
		case <-m.stop:
			m.mu.Lock()
			for _, l := range m.ls {
				l.ln.Close()
			}
			m.ls = map[int]*mtListener{}
			m.mu.Unlock()
			return
		case <-t.C:
		}
		n++
		m.tick(n%2 == 0)
		if n%30 == 0 {
			m.pruneReplay()
		}
	}
}

// ---------------------------------------------------------------- sessions

type mtGroup struct {
	m       *MtManager
	key     string
	inbound int
	sess    *Session
	email   string

	up, down atomic.Int64 // bytes from / to the client, absolute
	bUp      mtBucket
	bDown    mtBucket

	mu     sync.Mutex
	conns  map[net.Conn]struct{}
	idleAt time.Time
	closed bool
}

func (g *mtGroup) add(c net.Conn) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed {
		return false
	}
	g.conns[c] = struct{}{}
	g.idleAt = time.Time{}
	return true
}

func (g *mtGroup) leave(c net.Conn) {
	g.mu.Lock()
	delete(g.conns, c)
	if len(g.conns) == 0 {
		g.idleAt = time.Now()
	}
	g.mu.Unlock()
}

// kill closes every connection of the session.
func (g *mtGroup) kill() {
	g.mu.Lock()
	g.closed = true
	cs := make([]net.Conn, 0, len(g.conns))
	for c := range g.conns {
		cs = append(cs, c)
	}
	if len(cs) == 0 {
		g.idleAt = time.Now().Add(-time.Hour)
	}
	g.mu.Unlock()
	for _, c := range cs {
		c.Close()
	}
}

func (g *mtGroup) applyLimits() {
	down, up := g.m.st.sessionLimits(g.sess)
	g.bDown.set(float64(down) * 1000)
	g.bUp.set(float64(up) * 1000)
}

// join attaches a connection to the account's session, creating it (and running the panel's
// rules: account state, device cap) when the client address is new.
func (m *MtManager) join(inbound int, u *mtUser, ip string, c net.Conn) (*mtGroup, string) {
	key := fmt.Sprintf("%d|%s|%s", inbound, strings.ToLower(u.email), ip)
	always := func(string) bool { return true }
	m.mu.Lock()
	defer m.mu.Unlock()
	if g := m.groups[key]; g != nil && g.add(c) {
		if res, _ := m.st.checkAccount(inbound, u.username, always); res.Reason != "" {
			g.leave(c)
			return nil, res.Reason
		}
		return g, ""
	}
	if old := m.groups[key]; old != nil { // a cut session still lingering: settle its last bytes first
		m.account(old)
		delete(m.groups, key)
	}
	sess := &Session{ID: "mt-" + key, InboundID: inbound, Proto: "mtproto", SrcIP: ip, User: u.username}
	g := &mtGroup{m: m, key: key, inbound: inbound, sess: sess, email: u.email, conns: map[net.Conn]struct{}{}}
	sess.Kill = g.kill
	res := m.st.AuthorizeFn(inbound, u.username, always, sess)
	if !res.OK {
		return nil, res.Reason
	}
	g.email = res.Email
	g.conns[c] = struct{}{}
	g.applyLimits()
	m.groups[key] = g
	Events.Add("connect", "mtproto", res.Email, "src=%s", ip)
	return g, ""
}

// account reports a group's traffic to the panel (usage, inbound totals, live counters).
func (m *MtManager) account(g *mtGroup) {
	dUp, dDown, s := Sessions.Touch(g.sess.ID, g.up.Load(), g.down.Load())
	if s == nil {
		return
	}
	if dUp != 0 || dDown != 0 {
		m.st.addInboundBytes(s.InboundID, dUp, dDown)
		if m.st.AddTraffic(s.Email, dUp, dDown) {
			Sessions.KickEmailWhy(s.Email, "quota exhausted")
		}
	}
}

func (m *MtManager) tick(refresh bool) {
	m.mu.Lock()
	gs := make([]*mtGroup, 0, len(m.groups))
	for _, g := range m.groups {
		gs = append(gs, g)
	}
	m.mu.Unlock()
	var gone []*mtGroup
	for _, g := range gs {
		m.account(g)
		if refresh {
			g.applyLimits()
		}
		g.mu.Lock()
		idle := len(g.conns) == 0 && !g.idleAt.IsZero() && time.Since(g.idleAt) > 8*time.Second
		g.mu.Unlock()
		if idle {
			gone = append(gone, g)
		}
	}
	for _, g := range gone {
		m.mu.Lock()
		g.mu.Lock()
		still := len(g.conns) == 0 && !g.idleAt.IsZero()
		if still {
			g.closed = true
			delete(m.groups, g.key)
		}
		g.mu.Unlock()
		m.mu.Unlock()
		if !still {
			continue
		}
		m.account(g)
		Sessions.Remove(g.sess.ID)
		Events.Add("disconnect", "mtproto", g.email, "src=%s up=%d down=%d", g.sess.SrcIP, g.up.Load(), g.down.Load())
	}
}

// ---------------------------------------------------------------- connections

func (m *MtManager) pruneReplay() {
	cut := time.Now().Add(-mtSkew - time.Minute).Unix()
	m.rmu.Lock()
	for k, t := range m.replay {
		if t < cut {
			delete(m.replay, k)
		}
	}
	m.rmu.Unlock()
}

// fresh records a hello; false means the same hello was seen before (a replay or a probe).
func (m *MtManager) fresh(r [32]byte) bool {
	m.rmu.Lock()
	defer m.rmu.Unlock()
	if _, ok := m.replay[r]; ok {
		return false
	}
	if len(m.replay) > 500000 {
		m.replay = map[[32]byte]int64{}
	}
	m.replay[r] = time.Now().Unix()
	return true
}

func mtIP(c net.Conn) string {
	h, _, err := net.SplitHostPort(c.RemoteAddr().String())
	if err != nil {
		return c.RemoteAddr().String()
	}
	return h
}

func (m *MtManager) handle(inbound int, c net.Conn) {
	defer c.Close()
	if tc, ok := c.(*net.TCPConn); ok {
		tc.SetNoDelay(true)
		tc.SetKeepAlive(true)
		tc.SetKeepAlivePeriod(30 * time.Second)
	}
	c.SetDeadline(time.Now().Add(15 * time.Second))
	br := bufio.NewReaderSize(c, 8192)
	sn := m.snap(inbound, false)
	if sn == nil {
		return
	}
	domain := sn.domain
	first, err := br.Peek(3)
	if err != nil {
		return
	}

	var (
		rd    io.Reader = br
		wr    io.Writer = c
		frame mtFrame
		user  *mtUser
	)
	if first[0] == mtRecHS && first[1] == 3 && first[2] == 1 {
		var raw []byte
		h, err := mtReadClientHello(br, &raw)
		if err != nil {
			if len(raw) > 0 {
				m.front(c, br, raw, domain)
			}
			return
		}
		match := func(s *mtSnap) *mtUser {
			now := time.Now()
			for i := range s.users {
				if h.check(s.users[i].secret[:], now) {
					return &s.users[i]
				}
			}
			return nil
		}
		if slicesContains(h.sni, sn.domain) {
			user = match(sn)
			if user == nil && time.Since(sn.built) > time.Second { // an account may have been added a moment ago
				if sn = m.snap(inbound, true); sn != nil {
					user = match(sn)
				}
			}
		}
		if user == nil || !m.fresh(h.random) {
			m.front(c, br, raw, domain)
			return
		}
		if _, err := c.Write(mtServerHello(user.secret[:], h)); err != nil {
			return
		}
		ts := newMtTLSStream(c, br)
		rd, wr = ts, ts
		if _, err := io.ReadFull(rd, frame[:]); err != nil {
			return
		}
	} else {
		if !sn.plain {
			return
		}
		if _, err := io.ReadFull(br, frame[:]); err != nil {
			return
		}
		find := func(s *mtSnap) *mtUser {
			for i := range s.users {
				if mtFrameMatches(&frame, s.users[i].secret[:]) {
					return &s.users[i]
				}
			}
			return nil
		}
		user = find(sn)
		if user == nil && time.Since(sn.built) > time.Second {
			if sn = m.snap(inbound, true); sn != nil {
				user = find(sn)
			}
		}
		if user == nil {
			return
		}
	}
	dec, enc, tag, dc, ok := mtClientFrame(&frame, user.secret[:])
	if !ok {
		return
	}
	if dc < 0 {
		dc = -dc
	}
	if dc == 0 {
		dc = 2
	}
	addrs := mtDCAddrs[dc]
	if len(addrs) == 0 {
		return
	}

	ip := mtIP(c)
	g, why := m.join(inbound, user, ip, c)
	if g == nil {
		Events.Add("reject", "mtproto", user.email, "%s src=%s", why, ip)
		return
	}
	defer g.leave(c)

	var up net.Conn
	for _, a := range addrs {
		if up, err = mtDial(a); err == nil {
			break
		}
	}
	if up == nil {
		return
	}
	defer up.Close()
	dcFrame, dcEnc, dcDec := mtDCFrame(dc, tag)
	up.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := up.Write(dcFrame[:]); err != nil {
		return
	}
	up.SetDeadline(time.Time{})
	c.SetDeadline(time.Time{})

	done := make(chan struct{}, 2)
	closeBoth := func() { c.Close(); up.Close() }
	// client -> Telegram (upload)
	go func() {
		m.pipe(rd, up, c, dec, dcEnc, &g.bUp, &g.up)
		closeBoth()
		done <- struct{}{}
	}()
	// Telegram -> client (download)
	go func() {
		m.pipe(up, wr, up, dcDec, enc, &g.bDown, &g.down)
		closeBoth()
		done <- struct{}{}
	}()
	<-done
	<-done
}

func slicesContains(l []string, v string) bool {
	for _, x := range l {
		if strings.EqualFold(x, v) {
			return true
		}
	}
	return false
}

// pipe moves one direction: read, decrypt with the source side's cipher, encrypt with the
// destination side's, wait for the speed limit, write. idleConn is the socket whose read
// deadline guards against silent peers.
func (m *MtManager) pipe(src io.Reader, dst io.Writer, idleConn net.Conn, from, to cipher.Stream, b *mtBucket, count *atomic.Int64) {
	buf := make([]byte, 32*1024)
	for {
		idleConn.SetReadDeadline(time.Now().Add(10 * time.Minute))
		n, err := src.Read(buf)
		if n > 0 {
			count.Add(int64(n))
			from.XORKeyStream(buf[:n], buf[:n])
			to.XORKeyStream(buf[:n], buf[:n])
			b.wait(n)
			if _, werr := dst.Write(buf[:n]); werr != nil {
				return
			}
		}
		if err != nil {
			return
		}
	}
}

// mtFrontAddr is where a probe is sent (the real website; replaced in tests).
var mtFrontAddr = func(domain string) string { return net.JoinHostPort(domain, "443") }

// front forwards a connection that did not prove the secret to the real website, byte for byte,
// so a probe sees an ordinary HTTPS server. Bounded in time and size.
func (m *MtManager) front(c net.Conn, br *bufio.Reader, raw []byte, domain string) {
	up, err := net.DialTimeout("tcp", mtFrontAddr(domain), 6*time.Second)
	if err != nil {
		return
	}
	defer up.Close()
	dl := time.Now().Add(30 * time.Second)
	c.SetDeadline(dl)
	up.SetDeadline(dl)
	up.Write(raw)
	if n := br.Buffered(); n > 0 {
		b, _ := br.Peek(n)
		up.Write(b)
	}
	done := make(chan struct{}, 2)
	go func() { io.Copy(up, io.LimitReader(c, 1<<20)); up.Close(); done <- struct{}{} }()
	go func() { io.Copy(c, io.LimitReader(up, 1<<20)); c.Close(); done <- struct{}{} }()
	<-done
}
