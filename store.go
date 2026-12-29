package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Inbound is one VPN service (an OpenVPN / L2TP / OpenConnect listener).
// Server-side settings live in Settings (a free-form map) WITHOUT the client list;
// clients are Accounts and are projected into settings.clients on the way out.
type Inbound struct {
	ID         int            `json:"id"`
	Remark     string         `json:"remark"`
	Enable     bool           `json:"enable"`
	Listen     string         `json:"listen"`
	Port       int            `json:"port"`
	Protocol   string         `json:"protocol"`
	Settings   map[string]any `json:"settings"`
	Total      int64          `json:"total"`
	ExpiryTime int64          `json:"expiryTime"`
	SortOrder  int            `json:"sortOrder"`
	// Lifetime traffic carried by this service (client->server, server->client).
	Up   int64 `json:"up"`
	Down int64 `json:"down"`
}

// Account is one sellable identity. It may be a member of several inbounds.
type Account struct {
	Email      string   `json:"email"`
	Username   string   `json:"username"` // VPN login name (client "id" in the old API)
	Password   string   `json:"password"` // identity for the credential protocols
	SubID      string   `json:"subId"`
	Enable     bool     `json:"enable"`
	TotalGB    int64    `json:"totalGB"` // bytes, despite the name
	ExpiryTime int64    `json:"expiryTime"`
	Period     int64    `json:"period,omitempty"` // ms of validity bought in total (every renewal adds to it); 0 = unlimited or unknown
	LimitIP    int      `json:"limitIp"`
	TgID       int64    `json:"tgId"`
	Comment    string   `json:"comment"`
	Reset      int      `json:"reset"`
	Up         int64    `json:"up"`
	Down       int64    `json:"down"`
	AllTime    int64    `json:"allTime"`
	LastOnline int64    `json:"lastOnline"`
	CycStart   int64    `json:"cycStart,omitempty"` // start of the current 30-day cycle (the heavy-user limit counts per cycle)
	CycUp      int64    `json:"cycUp,omitempty"`
	CycDown    int64    `json:"cycDown,omitempty"`
	Daily      []DayUse `json:"daily,omitempty"` // traffic of the last ~35 days, one entry per day
	SpeedDown  int      `json:"speedDown"`       // KB/s, 0 = unlimited (server -> client)
	SpeedUp    int      `json:"speedUp"`         // KB/s, 0 = unlimited (client -> server)
	// SingleProto: although the account is served on several protocols, only ONE protocol
	// may have live sessions at a time (OpenVPN udp+tcp count as one protocol).
	SingleProto bool  `json:"singleProto"`
	LastReset   int64 `json:"lastReset"` // unix ms of the last periodic traffic reset
	Inbounds    []int `json:"inbounds"`
	CreatedAt   int64 `json:"createdAt"`
	Owner       int   `json:"owner,omitempty"`    // reseller agent that sold it (0 = the admin)
	Customer    int   `json:"customer,omitempty"` // reseller's customer record it belongs to
}

type Admin struct {
	User string `json:"user"`
	Hash string `json:"hash"` // salted sha256 hex "salt$hash"
}

type State struct {
	Version     int                 `json:"version"`
	NextInbound int                 `json:"nextInbound"`
	Inbounds    map[int]*Inbound    `json:"inbounds"`
	Accounts    map[string]*Account `json:"accounts"` // key = lower(email)
	Admin       Admin               `json:"admin"`
	Secret      string              `json:"secret"`       // cookie signing key
	RadiusKey   string              `json:"radiusSecret"` // shared secret for RADIUS clients
	Global      GlobalSettings      `json:"global"`
	Daily       []DayUse            `json:"daily,omitempty"` // whole-server traffic per day
}

// DayUse is the traffic of one day (D = days since 1970 in Iran time, Up = from clients, Down = to clients).
type DayUse struct {
	D    int   `json:"d"`
	Up   int64 `json:"u"`
	Down int64 `json:"x"`
}

const dailyKeep = 35

func dayNum(ms int64) int { return int((ms/1000 + 12600) / 86400) } // Iran time, no DST

func addDay(list []DayUse, d int, up, down int64) []DayUse {
	if n := len(list); n > 0 && list[n-1].D == d {
		list[n-1].Up += up
		list[n-1].Down += down
		return list
	}
	list = append(list, DayUse{D: d, Up: up, Down: down})
	if len(list) > dailyKeep {
		list = append([]DayUse(nil), list[len(list)-dailyKeep:]...)
	}
	return list
}

// sumDays adds up the entries from day `from` to day `to` (inclusive).
func sumDays(list []DayUse, from, to int) (up, down int64) {
	for _, e := range list {
		if e.D >= from && e.D <= to {
			up += e.Up
			down += e.Down
		}
	}
	return
}

// usageBoth: true = an account's usage is upload + download; false (the default) = download only.
var usageBoth atomic.Bool

const cycleMs = 30 * 86400000

// The heavy-user limit is per purchased month: an account bought for N months may use N x the base amount
// before it is slowed down. The count starts at creation and at every renewal (CycStart); an account
// without an expiry date has no purchase to measure, so it gets the base amount per rolling 30 days.
func (a *Account) cycUsed(now int64) int64 {
	if (a.ExpiryTime <= 0 || throttleMonthly.Load()) && a.CycStart != 0 && now-a.CycStart >= cycleMs {
		return 0 // a new 30-day month started; rollCycle zeroes the counters
	}
	if usageBoth.Load() {
		return a.CycUp + a.CycDown
	}
	return a.CycDown
}

// months is the number of purchased months the limit is multiplied by (at least 1).
func (a *Account) months(now int64) int64 {
	if a.ExpiryTime <= 0 || throttleMonthly.Load() {
		return 1
	}
	start := a.CycStart
	if start == 0 {
		start = a.CreatedAt
	}
	if start <= 0 || start > now {
		start = now
	}
	m := (a.ExpiryTime - start + cycleMs/2) / cycleMs
	if m < 1 {
		m = 1
	}
	return m
}

func (a *Account) rollCycle(now int64) {
	if a.CycStart == 0 {
		a.CycStart = a.CreatedAt
		if a.CycStart <= 0 || a.CycStart > now {
			a.CycStart = now
		}
	}
	if (a.ExpiryTime <= 0 || throttleMonthly.Load()) && now-a.CycStart >= cycleMs {
		a.CycStart += (now - a.CycStart) / cycleMs * cycleMs
		a.CycUp, a.CycDown = 0, 0
	}
}

func (a *Account) used() int64 {
	if usageBoth.Load() {
		return a.Up + a.Down
	}
	return a.Down
}

type GlobalSettings struct {
	BasePath       string `json:"basePath"`       // "/" or "/abc/"
	Port           int    `json:"port"`           // panel listen port
	Bind           string `json:"bind"`           // panel listen address (empty = all)
	SessionMinutes int    `json:"sessionMinutes"` // cookie lifetime
	// Policy for an account's device cap (Account.LimitIP, or inbound userLimit).
	// "reject": a new login is refused while the cap is full.
	// "evict": the OLDEST session is dropped, but never one younger than EvictGraceSec;
	// a newer-than-grace oldest session turns the login into a reject (no ping-pong).
	LimitStrategy string `json:"limitStrategy"`
	EvictGraceSec int    `json:"evictGraceSec"`
	// DefaultSingleProto applies to accounts created through the API without an explicit value (the bot).
	DefaultSingleProto bool `json:"defaultSingleProto"`
	// AllowMultiProto lets one account be connected on several protocols at the same time.
	// Off (the default): while an account is connected on one protocol, a login on another is refused.
	AllowMultiProto bool `json:"allowMultiProto"`
	// IranDirect: OpenVPN and Cisco clients reach Iranian IP ranges directly instead of through the tunnel.
	IranDirect bool `json:"iranDirect"`
	// DefaultLimit is the number of simultaneous connections (all protocols together) of an
	// account whose own limit is 0.
	DefaultLimit int    `json:"defaultLimit"`
	TLSCert      string `json:"tlsCert"` // panel HTTPS certificate path (empty = HTTP or self-signed)
	TLSKey       string `json:"tlsKey"`
	// Scheduled backup to a Telegram bot.
	TgToken       string `json:"tgToken"`
	TgChat        string `json:"tgChat"`
	TgBackupHours int    `json:"tgBackupHours"` // 0 = off
	TgNoLogin     bool   `json:"tgNoLogin"`     // true = do not message panel logins
	TgCpuAlert    int    `json:"tgCpuAlert"`    // message when CPU stays above this percent (0 = off)
	TgCpuTouched  bool   `json:"tgCpuTouched"`  // set once the admin saved the field (so 0 really means off)
	// TotalUsed is the lifetime traffic of the whole server. It only ever grows: deleting an
	// account or resetting its volume never lowers it.
	TotalUsed int64 `json:"totalUsed"`
	TotalUp   int64 `json:"totalUp"`   // lifetime bytes received from clients, all services
	TotalDown int64 `json:"totalDown"` // lifetime bytes sent to clients
	// UsageBoth: usage = upload + download. Off (default): only what the customer downloads counts, for the
	// volume cap, the speed limit, the lists and the customer page.
	UsageBoth bool `json:"usageBoth"`
	// NoRenewReset: do not zero an account's usage when its time is extended.
	NoRenewReset bool `json:"noRenewReset"`
	// Heavy-user throttle, stepped: the more an account downloads, the lower its speed
	// (e.g. 70 GB -> 3, 100 GB -> 2, 130 GB -> 1.5 Mbit/s). ThrottleMode "monthly" counts every
	// 30 days from the start of the account (default); "plan" counts the whole purchase with each
	// step multiplied by the purchased months. ThrottleGB/ThrottleMbit = the first step (old API).
	ThrottleOn    bool           `json:"throttleOn"`
	ThrottleGB    int            `json:"throttleGB"`
	ThrottleMbit  int            `json:"throttleMbit"`
	ThrottleTiers []ThrottleTier `json:"throttleTiers"`
	ThrottleMode  string         `json:"throttleMode"`
	TiersInit     bool           `json:"tiersInit"` // the stepped limit replaced the single one once
	// Speed ceiling of every connection (L2TP, OpenVPN, Cisco), Mbit/s. On by default (CapOff
	// false): Irancell black-holes a UDP tunnel that runs too fast, 40/20 keeps it alive. A
	// service's own capDownMbit/capUpMbit setting overrides it; lower account limits still win.
	CapOff  bool `json:"capOff"`
	CapDown int  `json:"capDown"`
	CapUp   int  `json:"capUp"`
	// CapProtos: the protocol families the ceiling applies to (l2tp, openvpn, openconnect).
	// Default L2TP only: OpenVPN and Cisco escape a black-holed flow by reconnecting on a
	// new port on their own, L2TP (the phone's built-in client) cannot.
	CapProtos     []string `json:"capProtos"`
	CapProtosInit bool     `json:"capProtosInit"`
	TotalInit    bool `json:"totalInit"` // the counter was seeded once; a manual reset must not be undone at restart
}

type Store struct {
	mu   sync.RWMutex
	path string
	st   State
	// dirty: accounts or settings changed, saved within 3 s. trafficDirty: only usage counters
	// changed (that happens all the time), saved once a minute so the disk is not rewritten
	// every 3 s; a crash loses at most a minute of counted traffic.
	dirty, trafficDirty atomic.Bool
	flushMu             sync.Mutex // one writer of the state file at a time
	lastFlush           time.Time
	thr                 map[string]int // accounts currently held at a heavy-user speed (KB/s)
	stop                chan struct{}
	done                chan struct{}
}

const trafficFlushEvery = time.Minute

func randHex(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return hex.EncodeToString(b)
}

func OpenStore(path string) (*Store, error) {
	s := &Store{path: path, stop: make(chan struct{}), done: make(chan struct{})}
	s.st = State{Version: 1, NextInbound: 1, Inbounds: map[int]*Inbound{}, Accounts: map[string]*Account{}}
	b, err := os.ReadFile(path)
	if err == nil {
		if err := json.Unmarshal(b, &s.st); err != nil {
			return nil, err
		}
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	if s.st.Inbounds == nil {
		s.st.Inbounds = map[int]*Inbound{}
	}
	if s.st.Accounts == nil {
		s.st.Accounts = map[string]*Account{}
	}
	if s.st.NextInbound < 1 {
		s.st.NextInbound = 1
	}
	s.normalizeKeysLocked()
	for _, acc := range s.st.Accounts { // every account needs a subscription id and a known purchased period
		if acc.SubID == "" {
			acc.SubID = newSubID()
			s.dirty.Store(true)
		}
		if acc.Period == 0 && acc.ExpiryTime > 0 {
			acc.backfillPeriod(nowMs())
			s.dirty.Store(true)
		}
	}
	if s.st.Global.ThrottleGB <= 0 {
		s.st.Global.ThrottleGB = 100
	}
	if s.st.Global.ThrottleMbit <= 0 {
		s.st.Global.ThrottleMbit = 10
	}
	if s.st.Global.CapDown <= 0 {
		s.st.Global.CapDown = 40
	}
	if s.st.Global.CapUp <= 0 {
		s.st.Global.CapUp = 20
	}
	if !s.st.Global.CapProtosInit {
		s.st.Global.CapProtos, s.st.Global.CapProtosInit = []string{"l2tp"}, true
		s.dirty.Store(true)
	}
	if !s.st.Global.TiersInit { // once: the single limit becomes the stepped monthly limit
		s.st.Global.ThrottleTiers = append([]ThrottleTier(nil), defaultTiers...)
		s.st.Global.ThrottleMode = "monthly"
		s.st.Global.TiersInit = true
		s.dirty.Store(true)
	}
	s.st.Global.ThrottleTiers = cleanTiers(s.st.Global.ThrottleTiers)
	if len(s.st.Global.ThrottleTiers) == 0 {
		s.st.Global.ThrottleTiers = append([]ThrottleTier(nil), defaultTiers...)
	}
	if s.st.Global.ThrottleMode != "plan" {
		s.st.Global.ThrottleMode = "monthly"
	}
	throttleMonthly.Store(s.st.Global.ThrottleMode == "monthly")
	usageBoth.Store(s.st.Global.UsageBoth)
	if s.st.Secret == "" {
		s.st.Secret = randHex(32)
		s.dirty.Store(true)
	}
	if s.st.RadiusKey == "" {
		s.st.RadiusKey = randHex(12)
		s.dirty.Store(true)
	}
	if !s.st.Global.TotalInit {
		s.rebaseTotalLocked()
		s.st.Global.TotalInit = true
		s.dirty.Store(true)
	}
	g := &s.st.Global
	if g.BasePath == "" {
		g.BasePath = "/"
		s.dirty.Store(true)
	}
	if g.TgCpuAlert == 0 && !g.TgCpuTouched {
		g.TgCpuAlert = 80
		s.dirty.Store(true)
	}
	if g.SessionMinutes == 0 {
		g.SessionMinutes = 1440
	}
	if g.DefaultLimit < 1 {
		g.DefaultLimit = 1
	}
	if g.LimitStrategy == "" {
		g.LimitStrategy = "reject"
	}
	if g.EvictGraceSec == 0 {
		g.EvictGraceSec = 30
	}
	go s.flusher()
	return s, nil
}

func (s *Store) flusher() {
	t := time.NewTicker(3 * time.Second)
	defer t.Stop()
	defer close(s.done)
	for {
		select {
		case <-t.C:
			if s.dirty.Load() || (s.trafficDirty.Load() && time.Since(s.lastFlushed()) >= trafficFlushEvery) {
				s.Flush()
			}
		case <-s.stop:
			s.Flush()
			return
		}
	}
}

func (s *Store) lastFlushed() time.Time {
	s.flushMu.Lock()
	defer s.flushMu.Unlock()
	return s.lastFlush
}

// normalizeKeysLocked makes every account's map key lower(trimmed email). Every lookup uses
// that form; an account stored under another key would look "deleted" to the enforcer.
func (s *Store) normalizeKeysLocked() {
	for k, a := range s.st.Accounts {
		if a == nil {
			delete(s.st.Accounts, k)
			s.dirty.Store(true)
			continue
		}
		if nk := ekey(a.Email); nk != k {
			delete(s.st.Accounts, k)
			if s.st.Accounts[nk] == nil {
				s.st.Accounts[nk] = a
			}
			s.dirty.Store(true)
		}
	}
}

func (s *Store) Close() { close(s.stop); <-s.done }

// Touch marks the state dirty; callers hold s.mu.
func (s *Store) touch() { s.dirty.Store(true) }

// touchTraffic marks usage counters changed (saved once a minute); callers hold s.mu.
func (s *Store) touchTraffic() { s.trafficDirty.Store(true) }

// Flush writes the state file when anything changed. The state is serialized under the READ
// lock, so logins and accounting keep running while it is saved.
func (s *Store) Flush() error {
	s.flushMu.Lock()
	defer s.flushMu.Unlock()
	if !s.dirty.Load() && !s.trafficDirty.Load() {
		return nil
	}
	// cleared before the snapshot: a change made after it marks the state dirty again
	s.dirty.Store(false)
	s.trafficDirty.Store(false)
	s.mu.RLock()
	b, err := json.Marshal(&s.st)
	s.mu.RUnlock()
	if err == nil {
		err = s.writeFile(b)
	}
	if err != nil {
		s.dirty.Store(true)
		return err
	}
	s.lastFlush = time.Now()
	return nil
}

func (s *Store) writeFile(b []byte) error {
	tmp := s.path + ".tmp"
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	f.Sync()
	f.Close()
	// keep one previous generation
	if _, err := os.Stat(s.path); err == nil {
		os.Rename(s.path, s.path+".bak")
	}
	return os.Rename(tmp, s.path)
}

func ekey(email string) string { return strings.ToLower(strings.TrimSpace(email)) }

func (s *Store) sortedInbounds() []*Inbound {
	out := make([]*Inbound, 0, len(s.st.Inbounds))
	for _, in := range s.st.Inbounds {
		out = append(out, in)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].SortOrder != out[j].SortOrder {
			return out[i].SortOrder < out[j].SortOrder
		}
		return out[i].ID < out[j].ID
	})
	return out
}

func hasInt(a []int, v int) bool {
	for _, x := range a {
		if x == v {
			return true
		}
	}
	return false
}
func delInt(a []int, v int) []int {
	out := a[:0:0]
	for _, x := range a {
		if x != v {
			out = append(out, x)
		}
	}
	return out
}

// rebaseTotalLocked makes sure the lifetime counters are never below what the services (or,
// for an old state without per-service counters, the accounts) already carried.
func (s *Store) rebaseTotalLocked() {
	var sum, up, down int64
	for _, in := range s.st.Inbounds {
		up += in.Up
		down += in.Down
	}
	sum = up + down
	if sum == 0 {
		for _, a := range s.st.Accounts {
			sum += a.AllTime
		}
	}
	g := &s.st.Global
	if sum > g.TotalUsed {
		g.TotalUsed = sum
		s.dirty.Store(true)
	}
	if up > g.TotalUp {
		g.TotalUp = up
		s.dirty.Store(true)
	}
	if down > g.TotalDown {
		g.TotalDown = down
		s.dirty.Store(true)
	}
}

// addInboundBytes books traffic on the service that carried it and on the lifetime totals.
func (s *Store) addInboundBytes(inbound int, up, down int64) {
	if up < 0 {
		up = 0
	}
	if down < 0 {
		down = 0
	}
	s.mu.Lock()
	if in := s.st.Inbounds[inbound]; in != nil {
		in.Up += up
		in.Down += down
	}
	s.st.Global.TotalUp += up
	s.st.Global.TotalDown += down
	s.st.Global.TotalUsed += up + down
	s.st.Daily = addDay(s.st.Daily, dayNum(nowMs()), up, down)
	s.touchTraffic()
	s.mu.Unlock()
}

// initPeriod records the validity a new account starts with.
func (a *Account) initPeriod(now int64) {
	a.Period = 0
	if a.ExpiryTime > now {
		a.Period = a.ExpiryTime - now
	}
}

// backfillPeriod estimates the total for an account created before periods were tracked:
// everything from its creation to its expiry date.
func (a *Account) backfillPeriod(now int64) {
	a.Period = 0
	if a.ExpiryTime <= 0 {
		return
	}
	start := a.CreatedAt
	if start <= 0 || start > a.ExpiryTime {
		start = now
	}
	a.Period = a.ExpiryTime - start
	if rem := a.ExpiryTime - now; a.Period < rem {
		a.Period = rem
	}
	if a.Period < 0 {
		a.Period = 0
	}
}

// shiftPeriod keeps Period in step when the expiry date changes: a renewal of an expired account
// counts from now, a renewal of a running one from its old end, so 120 days with 0 left plus one
// month reads 150/30 and 120 with 30 left plus one month reads 150/60.
func (a *Account) shiftPeriod(oldExp, newExp, now int64) {
	switch {
	case newExp <= 0:
		a.Period = 0
		return
	case oldExp <= 0:
		a.initPeriod(now)
		return
	case a.Period == 0: // an account from before periods were tracked
		old := *a
		old.ExpiryTime = oldExp
		old.backfillPeriod(now)
		a.Period = old.Period
	}
	eff := oldExp
	if eff < now {
		eff = now
	}
	a.Period += newExp - eff
	if rem := newExp - now; a.Period < rem {
		a.Period = rem
	}
	if a.Period < 0 {
		a.Period = 0
	}
}
