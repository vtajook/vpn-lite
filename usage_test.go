package main

import (
	"net/http/httptest"
	"strings"
	"testing"
)

func TestUsageModeAndThrottle(t *testing.T) {
	st := testStore(t)
	defer usageBoth.Store(false)
	usageBoth.Store(false)
	a := &Account{Email: "h", Enable: true, Up: 500 * gibBytes, Down: 120 * gibBytes, TotalGB: 100 * gibBytes}
	if a.used() != 120*gibBytes || !a.overQuota() {
		t.Fatal("download only: 120 GB over a 100 GB cap")
	}
	b := &Account{Email: "l", Up: 500 * gibBytes, Down: 10 * gibBytes, TotalGB: 100 * gibBytes}
	if b.overQuota() {
		t.Fatal("upload must not count by default")
	}
	usageBoth.Store(true)
	if !b.overQuota() {
		t.Fatal("both: 510 GB is over")
	}
	usageBoth.Store(false)

	st.mu.Lock()
	st.st.Accounts["h"] = &Account{Email: "h", Enable: true, Down: 120 * gibBytes, CycDown: 120 * gibBytes}
	st.st.Accounts["l"] = &Account{Email: "l", Enable: true, Down: 10 * gibBytes, CycDown: 10 * gibBytes, SpeedDown: 100}
	st.st.Accounts["m"] = &Account{Email: "m", Enable: true, Down: 150 * gibBytes, CycDown: 150 * gibBytes, SpeedDown: 50, SpeedUp: 50}
	g := &st.st.Global
	g.ThrottleTiers = []ThrottleTier{{100, 10}}
	st.mu.Unlock()
	st.mu.RLock()
	if d, u := st.effSpeed(st.st.Accounts["h"]); d != 0 || u != 0 {
		t.Fatal("throttle is off by default")
	}
	st.mu.RUnlock()
	st.mu.Lock()
	g.ThrottleOn = true
	st.mu.Unlock()
	st.mu.RLock()
	defer st.mu.RUnlock()
	if d, u := st.effSpeed(st.st.Accounts["h"]); d != 1250 || u != 1250 {
		t.Fatalf("heavy user: %d/%d, want 1250/1250 KB/s (10 megabit)", d, u)
	}
	if d, _ := st.effSpeed(st.st.Accounts["l"]); d != 100 {
		t.Fatalf("light user keeps own limit, got %d", d)
	}
	if d, u := st.effSpeed(st.st.Accounts["m"]); d != 50 || u != 50 {
		t.Fatalf("a stricter own limit wins, got %d/%d", d, u)
	}
}

func TestRenewResetAndHistory(t *testing.T) {
	st := testStore(t)
	st.mu.Lock()
	acc := &Account{Email: "r", Enable: true, Up: 5, Down: 7, ExpiryTime: 1000}
	if !st.renewResetLocked(acc, 1000, 2000) || acc.Up != 0 || acc.Down != 0 {
		t.Fatal("renewal must zero usage")
	}
	acc.Down = 9
	if st.renewResetLocked(acc, 2000, 2000) || st.renewResetLocked(acc, 2000, 1500) || st.renewResetLocked(acc, 0, 3000) || acc.Down != 9 {
		t.Fatal("no change, shortening, or unlimited->timed is not a renewal")
	}
	st.st.Global.NoRenewReset = true
	if st.renewResetLocked(acc, 2000, 3000) || acc.Down != 9 {
		t.Fatal("setting off keeps usage")
	}
	st.st.Accounts["r"] = acc
	st.mu.Unlock()

	st.AddTraffic("r", 1, 100)
	st.AddTraffic("r", 2, 50)
	today := dayNum(nowMs())
	acc.Daily = append([]DayUse{{D: today - 1, Down: 40}, {D: today - 10, Down: 1000}}, acc.Daily...)
	acc.Daily[0], acc.Daily[1] = acc.Daily[1], acc.Daily[0] // oldest first
	p := trafficPeriods(acc.Daily, nowMs())
	if p["today"]["down"] != 150 || p["today"]["up"] != 3 || p["yesterday"]["down"] != 40 || p["d7"]["down"] != 190 || p["d30"]["down"] != 1190 {
		t.Fatalf("periods %v", p)
	}
	var l []DayUse
	for d := 0; d < 50; d++ {
		l = addDay(l, d, 1, 1)
	}
	if len(l) != dailyKeep || l[len(l)-1].D != 49 {
		t.Fatalf("history kept %d", len(l))
	}
}

func TestResetUsageEndpoint(t *testing.T) {
	st := testStore(t)
	st.mu.Lock()
	st.st.Accounts["unl"] = &Account{Email: "unl", Down: 5}
	st.st.Accounts["vol"] = &Account{Email: "vol", Down: 5, TotalGB: 10 * gibBytes}
	st.mu.Unlock()
	a := &API{st: st}
	call := func(scope string) {
		w := httptest.NewRecorder()
		a.uiResetUsage(w, httptest.NewRequest("POST", "/", strings.NewReader(`{"scope":"`+scope+`"}`)))
	}
	call("bogus")
	if st.st.Accounts["unl"].Down != 5 {
		t.Fatal("bad scope must do nothing")
	}
	call("unlimited")
	if st.st.Accounts["unl"].Down != 0 || st.st.Accounts["vol"].Down != 5 {
		t.Fatal("unlimited scope must leave volume accounts alone")
	}
	call("all")
	if st.st.Accounts["vol"].Down != 0 {
		t.Fatal("all scope zeroes everybody")
	}
}

func TestHeavyListSortsByUsage(t *testing.T) {
	st := testStore(t)
	st.mu.Lock()
	for i, d := range []int64{5, 900, 30, 0} {
		e := string(rune('a' + i))
		st.st.Accounts[e] = &Account{Email: e, Username: e, Enable: true, Down: d}
	}
	st.mu.Unlock()
	a := &API{st: st}
	w := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/?status=heavy&sort=name&size=50", nil)
	req.ParseForm()
	a.uiAccounts(w, req)
	b := w.Body.String()
	i1, i2, i3 := strings.Index(b, `"email":"b"`), strings.Index(b, `"email":"c"`), strings.Index(b, `"email":"a"`)
	if !(i1 >= 0 && i1 < i2 && i2 < i3) {
		t.Fatalf("not heaviest first: %s", b)
	}
}

func TestThrottlePerPurchasedMonth(t *testing.T) {
	st := testStore(t)
	defer usageBoth.Store(false)
	usageBoth.Store(false)
	const day = int64(86400000)
	now := nowMs()
	st.mu.Lock()
	defer st.mu.Unlock()
	st.st.Global.ThrottleOn, st.st.Global.ThrottleTiers = true, []ThrottleTier{{100, 10}}
	throttleMonthly.Store(false) // "plan" mode: steps x purchased months
	defer throttleMonthly.Store(true)
	limited := func(months int64, usedGB int64) bool {
		acc := &Account{Email: "x", Enable: true, CreatedAt: now, CycStart: now, ExpiryTime: now + months*30*day, CycDown: usedGB * gibBytes}
		_, on := st.throttledLocked(acc)
		return on
	}
	if limited(1, 99) || !limited(1, 100) {
		t.Fatal("1 month: limit at 100 GB")
	}
	if limited(3, 299) || !limited(3, 300) {
		t.Fatal("3 months: limit at 300 GB")
	}
	if limited(6, 599) || !limited(6, 600) {
		t.Fatal("6 months: limit at 600 GB")
	}
	// no expiry date: base amount per rolling 30 days
	acc := &Account{Email: "u", CycStart: now - 31*day, CycDown: 500 * gibBytes}
	if _, on := st.throttledLocked(acc); on {
		t.Fatal("expired cycle of an account without expiry counts as 0")
	}
	acc.rollCycle(now)
	if acc.CycDown != 0 {
		t.Fatal("cycle must roll")
	}
	// renewal: usage kept (setting on) but the count restarts
	acc = &Account{Email: "r", CreatedAt: now - 100*day, ExpiryTime: now + 10*day, CycStart: now - 100*day, CycDown: 150 * gibBytes, Down: 150 * gibBytes}
	st.st.Global.NoRenewReset = true
	st.renewResetLocked(acc, acc.ExpiryTime, acc.ExpiryTime+30*day)
	if acc.CycDown != 0 || acc.Down != 150*gibBytes {
		t.Fatal("renewal: fresh count, usage kept")
	}
	if m := acc.months(now); m != 1 {
		t.Fatalf("40 days left after renewal = %d months", m)
	}
}

func TestSteppedMonthlyThrottle(t *testing.T) {
	st := testStore(t)
	defer usageBoth.Store(false)
	usageBoth.Store(false)
	throttleMonthly.Store(true)
	const day = int64(86400000)
	now := nowMs()
	st.mu.Lock()
	defer st.mu.Unlock()
	g := &st.st.Global
	if len(g.ThrottleTiers) != 3 || g.ThrottleMode != "monthly" || !g.TiersInit {
		t.Fatalf("default steps not set: %+v %s", g.ThrottleTiers, g.ThrottleMode)
	}
	g.ThrottleOn = true
	speed := func(usedGB float64, months int64, started int64) int {
		acc := &Account{Email: "x", Enable: true, CreatedAt: started, CycStart: started, ExpiryTime: now + months*30*day,
			CycDown: int64(usedGB * float64(gibBytes))}
		k, on := st.throttledLocked(acc)
		if !on {
			return 0
		}
		return k
	}
	for _, c := range []struct {
		gb   float64
		want int
	}{{50, 0}, {69.9, 0}, {70, 375}, {99, 375}, {100, 250}, {129, 250}, {130, 188}, {500, 188}} {
		if got := speed(c.gb, 1, now); got != c.want {
			t.Fatalf("%v GB: %d KB/s, want %d", c.gb, got, c.want)
		}
	}
	// monthly: a 4-month account gets the same steps every month (no x4)
	if got := speed(200, 4, now); got != 188 {
		t.Fatalf("4 months, 200 GB this month: %d", got)
	}
	// a new month starts from zero
	acc := &Account{Email: "y", CreatedAt: now - 31*day, CycStart: now - 31*day, ExpiryTime: now + 60*day, CycDown: 200 * gibBytes}
	if _, on := st.throttledLocked(acc); on {
		t.Fatal("new month must count from zero")
	}
	acc.rollCycle(now)
	if acc.CycDown != 0 || now-acc.CycStart >= 30*day {
		t.Fatal("monthly roll")
	}
	vol := &Account{Email: "v", CreatedAt: now, CycStart: now, ExpiryTime: now + 30*day, CycDown: 300 * gibBytes, TotalGB: 500 * gibBytes}
	if _, on := st.throttledLocked(vol); on {
		t.Fatal("volume accounts must never be limited")
	}
	if cl := cleanTiers([]ThrottleTier{{130, 1.5}, {70, 3}, {0, 5}, {100, 0.2}, {100, 2}}); len(cl) != 3 || cl[0].GB != 70 || cl[2].Mbit != 1.5 {
		t.Fatalf("clean %+v", cl)
	}
}
