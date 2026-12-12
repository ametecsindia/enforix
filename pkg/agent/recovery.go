package agent

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"strings"
	"time"

	"enforix.in/enforix/pkg/ipc"
)

// Emergency recovery always has an end (user, 2026-12-12): for a duration
// (HH:MM:SS or a number of days, sent as seconds) or a From-To range. At the
// end the service resumes enforcement by itself, to the second, and logs it.
// A From in the future is a schedule: recovery switches on at From.

const maxRecovery = 30 * 24 * time.Hour

// DefaultRecovery applies when a caller gives no time (enforixctl without
// -for, older scripts): enforcement comes back by itself after an hour.
const DefaultRecovery = time.Hour

type recSchedule struct {
	From   time.Time `json:"from"`
	Until  time.Time `json:"until"`
	Reason string    `json:"reason"`
	Actor  string    `json:"actor"`
}

func (a *Agent) recoverySchedule() *recSchedule {
	v, _ := a.Store.Get("recovery.scheduled")
	if v == "" {
		return nil
	}
	var s recSchedule
	if json.Unmarshal([]byte(v), &s) != nil {
		return nil
	}
	return &s
}

type recoveryArgs struct {
	Reason  string `json:"reason"`
	Seconds int64  `json:"seconds"` // duration (HH:MM:SS or days), from now
	From    string `json:"from"`    // RFC 3339; empty = now
	Until   string `json:"until"`   // RFC 3339; with or without From
}

func (a *Agent) recoveryEnter(c ipc.Caller, x recoveryArgs) (any, error) {
	if strings.TrimSpace(x.Reason) == "" {
		return nil, errors.New("reason required")
	}
	now := a.now()
	from, until := now, time.Time{}
	if x.From != "" {
		t, err := time.Parse(time.RFC3339, x.From)
		if err != nil {
			return nil, errors.New("the From date and time is not valid")
		}
		if t.After(now) {
			from = t
		}
	}
	switch {
	case x.Until != "":
		t, err := time.Parse(time.RFC3339, x.Until)
		if err != nil {
			return nil, errors.New("the To date and time is not valid")
		}
		until = t
	case x.Seconds > 0:
		until = from.Add(time.Duration(x.Seconds) * time.Second)
	default:
		until = from.Add(DefaultRecovery)
	}
	if !until.After(from) || !until.After(now) {
		return nil, errors.New("the end must be later than the start and than now")
	}
	if until.Sub(from) > maxRecovery {
		return nil, errors.New("emergency recovery can last at most 30 days")
	}
	defer a.kickRecovery()
	if from.After(now.Add(time.Second)) {
		b, _ := json.Marshal(recSchedule{From: from, Until: until, Reason: x.Reason, Actor: c.User})
		a.Store.Set("recovery.scheduled", string(b))
		a.logAdmin(c, "recovery.scheduled", "scheduled", map[string]any{"reason": x.Reason, "from": from.UTC(), "until": until.UTC()})
		return fmt.Sprintf("emergency recovery scheduled from %s to %s", from.In(ist).Format("02 Jan 2006 03:04:05 pm IST"), until.In(ist).Format("02 Jan 2006 03:04:05 pm IST")), nil
	}
	a.Store.Set("recovery.scheduled", "")
	if err := a.Engine.EnterRecovery(c.User, x.Reason, until); err != nil {
		return nil, err
	}
	return "emergency recovery on until " + until.In(ist).Format("02 Jan 2006 03:04:05 pm IST") + "; enforcement resumes automatically", nil
}

func (a *Agent) kickRecovery() {
	select {
	case a.recKick <- struct{}{}:
	default:
	}
}

// recoveryTick starts a due schedule and ends recovery whose time is up. It
// returns when it next has something to do (zero: nothing pending).
func (a *Agent) recoveryTick() time.Time {
	now := a.now()
	if s := a.recoverySchedule(); s != nil && !now.Before(s.From) {
		a.Store.Set("recovery.scheduled", "")
		if now.Before(s.Until) && !a.Engine.InRecovery() {
			if err := a.Engine.EnterRecovery(s.Actor+" (scheduled)", s.Reason, s.Until); err != nil {
				log.Printf("WARNING scheduled emergency recovery could not start: %v", err)
			}
		}
	}
	if a.Engine.InRecovery() {
		if u := a.Engine.RecoveryUntil(); !u.IsZero() {
			if !now.Before(u) {
				if err := a.Engine.ExitRecovery("ENFORIX service (recovery time ended)"); err != nil {
					log.Printf("WARNING resuming enforcement after emergency recovery: %v", err)
				}
				log.Printf("emergency recovery time ended; enforcement resumed")
			} else {
				return u
			}
		}
	}
	if s := a.recoverySchedule(); s != nil {
		return s.From
	}
	return time.Time{}
}

func optTime(t time.Time) any {
	if t.IsZero() {
		return nil
	}
	return t
}

// resumeAfterUninstall: uninstalling switches emergency recovery on (reason
// "uninstall") so no ENFORIX restriction is left behind; when the data is
// kept and ENFORIX is installed again, the service must not come back in
// that recovery. Before 0.1.14 it did, with no end (Laptop-Altaf, 12 Dec
// 2026). Runs when the service starts; an uninstall that was rolled back
// also lands here and correctly resumes enforcement.
func (a *Agent) resumeAfterUninstall() {
	if !a.Engine.InRecovery() {
		return
	}
	var reason string
	a.Store.DB().QueryRow(`SELECT coalesce(json_extract(detail,'$.reason'),'') FROM log WHERE type='recovery.entered' ORDER BY seq DESC LIMIT 1`).Scan(&reason)
	if reason != "uninstall" {
		return
	}
	if err := a.Engine.ExitRecovery("ENFORIX service (installed again after uninstall)"); err != nil {
		log.Printf("WARNING resuming enforcement after reinstall: %v", err)
	}
}
