package main

import (
	"net/http"
)

const gibBytes = int64(1) << 30

// throttleKBps is the speed (KB/s) a heavy user is cut to, and whether this account is cut right now.
// The caller holds s.mu.
func (s *Store) throttledLocked(acc *Account) (kbps int, on bool) {
	g := &s.st.Global
	if !g.ThrottleOn || g.ThrottleGB <= 0 || g.ThrottleMbit <= 0 {
		return 0, false
	}
	now := nowMs()
	if acc.cycUsed(now) < int64(g.ThrottleGB)*acc.months(now)*gibBytes {
		return 0, false
	}
	return g.ThrottleMbit * 125, true // 1 megabit/s = 125 KB/s
}

// effSpeed is the speed limit the shaper installs for an account: its own limit, lowered to the
// heavy-user speed when the account has passed the threshold.
func (s *Store) effSpeed(acc *Account) (down, up int) {
	down, up = acc.SpeedDown, acc.SpeedUp
	if t, on := s.throttledLocked(acc); on {
		if down == 0 || down > t {
			down = t
		}
		if up == 0 || up > t {
			up = t
		}
	}
	return
}

// throttleSweep re-applies the limits of accounts whose throttled state changed since the last pass
// (usage crossed the threshold, a renewal zeroed it, the setting was switched).
func (s *Store) throttleSweep() {
	s.mu.Lock()
	if s.thr == nil {
		s.thr = map[string]bool{}
	}
	var emails []string
	now := nowMs()
	for k, acc := range s.st.Accounts {
		if acc.CycStart != 0 {
			acc.rollCycle(now)
		}
		_, on := s.throttledLocked(acc)
		if on == s.thr[k] {
			continue
		}
		if on {
			s.thr[k] = true
		} else {
			delete(s.thr, k)
		}
		emails = append(emails, acc.Email)
	}
	s.mu.Unlock()
	for _, e := range emails {
		Shaper.Refresh(e)
	}
}

// renewReset zeroes an account's usage after its time was extended (unless the admin switched that off).
// The caller holds s.mu.
func (s *Store) renewResetLocked(acc *Account, oldExp, newExp int64) bool {
	if oldExp <= 0 || newExp <= oldExp {
		return false
	}
	acc.CycStart, acc.CycUp, acc.CycDown = nowMs(), 0, 0 // a renewal always starts a fresh count (lifts the speed limit)
	if s.st.Global.NoRenewReset {
		return false
	}
	acc.Up, acc.Down = 0, 0
	return true
}

// uiResetUsage zeroes usage once: scope "unlimited" = accounts without a volume cap, "all" = everybody.
func (a *API) uiResetUsage(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Scope string `json:"scope"`
	}
	if readJSON(r, &req) != nil || (req.Scope != "all" && req.Scope != "unlimited") {
		fail(w, "scope must be all or unlimited")
		return
	}
	n := 0
	a.st.mu.Lock()
	for _, acc := range a.st.st.Accounts {
		if req.Scope == "unlimited" && acc.TotalGB > 0 {
			continue
		}
		if acc.Up != 0 || acc.Down != 0 {
			n++
		}
		acc.Up, acc.Down = 0, 0
		acc.CycUp, acc.CycDown = 0, 0
	}
	a.st.touch()
	a.st.mu.Unlock()
	go a.st.throttleSweep()
	ok(w, "usage reset", map[string]any{"count": n})
}

// trafficPeriods turns a daily list into today / yesterday / last 7 / last 30 days.
func trafficPeriods(list []DayUse, now int64) map[string]map[string]int64 {
	t := dayNum(now)
	out := map[string]map[string]int64{}
	add := func(k string, from, to int) {
		up, down := sumDays(list, from, to)
		out[k] = map[string]int64{"up": up, "down": down}
	}
	add("today", t, t)
	add("yesterday", t-1, t-1)
	add("d7", t-6, t)
	add("d30", t-29, t)
	return out
}
