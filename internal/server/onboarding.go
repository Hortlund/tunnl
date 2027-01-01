package server

import (
	"context"
	"strings"
	"time"
)

// Record only that a real origin responded. A request count also includes
// failed local connections, so it cannot establish a successful first share.
const firstShare = "first_share"

func (u *usage) markShared(ctx context.Context) {
	if u == nil || u.db == nil || u.shared.Load() {
		return
	}
	id, ok := strings.CutPrefix(u.owner, "account:")
	if !ok || !u.shared.CompareAndSwap(false, true) {
		return
	}
	// A busy store must not turn a successful origin response into an error.
	ctx, cancel := context.WithTimeout(ctx, 250*time.Millisecond)
	defer cancel()
	if err := u.db.MarkShared(ctx, id); err != nil {
		u.shared.Store(false)
	}
}

type firstSteps struct {
	Ready    bool
	Online   string
	Complete bool
	Count    int
}

func (p *portal) firstSteps(ctx context.Context, data AccountPage) (firstSteps, error) {
	done, err := p.s.store.Record(ctx, data.Account.ID, firstShare)
	if err != nil {
		return firstSteps{}, err
	}
	steps := firstSteps{Complete: done == "yes", Ready: data.Account.Prefix != ""}
	now := time.Now().Unix()
	for _, d := range data.Stats.Devices {
		if d.Expires == 0 || d.Expires > now {
			steps.Ready = true
			break
		}
	}
	for _, d := range data.Domains {
		if d.Online {
			steps.Online = d.URL
			break
		}
	}
	switch {
	case steps.Complete:
		steps.Count = 3
	case steps.Online != "":
		steps.Count = 2
	case steps.Ready:
		steps.Count = 1
	}
	return steps, nil
}
