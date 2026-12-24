package gate

import (
	"sync"
	"time"

	"golang.org/x/time/rate"
)

// ipLimits keeps one token bucket per source and client address. Limiting
// by address, before the signature check, means a flood of unsigned
// requests uses up only the flooder's budget, not the real sender's.
type ipLimits struct {
	mu  sync.Mutex
	m   map[string]*ipEntry
	max int // entries kept before idle ones are pruned
}

type ipEntry struct {
	lim  *rate.Limiter
	seen time.Time
}

const ipIdle = 10 * time.Minute

func newIPLimits() *ipLimits { return &ipLimits{m: map[string]*ipEntry{}, max: 100_000} }

func (l *ipLimits) allow(source, ip string, perSecond float64, burst int, now time.Time) bool {
	key := source + "\x00" + ip
	l.mu.Lock()
	defer l.mu.Unlock()
	e, ok := l.m[key]
	if !ok {
		if len(l.m) >= l.max {
			l.prune(now)
		}
		e = &ipEntry{lim: rate.NewLimiter(rate.Limit(perSecond), burst)}
		l.m[key] = e
	} else if e.lim.Limit() != rate.Limit(perSecond) || e.lim.Burst() != burst {
		// The config was reloaded. Tokens already spent stay spent.
		e.lim.SetLimitAt(now, rate.Limit(perSecond))
		e.lim.SetBurstAt(now, burst)
	}
	e.seen = now
	return e.lim.AllowN(now, 1)
}

// prune drops idle entries; if every entry is recent (a flood from many
// addresses), it starts over rather than grow without bound.
func (l *ipLimits) prune(now time.Time) {
	for k, e := range l.m {
		if now.Sub(e.seen) > ipIdle {
			delete(l.m, k)
		}
	}
	if len(l.m) >= l.max {
		l.m = map[string]*ipEntry{}
	}
}
