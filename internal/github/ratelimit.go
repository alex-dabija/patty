package github

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"time"

	"github.com/google/go-github/v93/github"
)

const (
	// unspecifiedWait is how long to hold off when GitHub limits a request
	// without saying for how long: at least a minute, its documentation asks.
	unspecifiedWait = time.Minute
	// resetSlack is added to a wait for the primary limit, whose reset
	// GitHub states in whole seconds, and is the shortest wait of all, so a
	// client never retries in a tight loop.
	resetSlack = time.Second
)

// rateLimit is a rate limit GitHub answered a request with.
type rateLimit struct {
	// secondary is GitHub's limit on bursts, as opposed to the hourly one.
	secondary bool
	// wait is how long GitHub asks the client to hold off.
	wait time.Duration
	// reset and perHour describe the primary limit, when GitHub said.
	reset   time.Time
	perHour int
}

// asRateLimit returns the rate limit err reports, if it is one. The wait for
// the primary limit is measured on GitHub's clock when the response carries
// it, so a machine whose clock is off neither retries early nor sleeps late.
func asRateLimit(err error) (rateLimit, bool) {
	if e, ok := errors.AsType[*github.RateLimitError](err); ok {
		l := rateLimit{wait: unspecifiedWait, reset: e.Rate.Reset.Time, perHour: e.Rate.Limit}
		if !l.reset.IsZero() {
			l.wait = max(l.reset.Sub(serverNow(e.Response)), 0) + resetSlack
		}
		return l, true
	}
	if e, ok := errors.AsType[*github.AbuseRateLimitError](err); ok {
		l := rateLimit{secondary: true, wait: unspecifiedWait}
		if e.RetryAfter != nil {
			l.wait = max(*e.RetryAfter, resetSlack)
		}
		return l, true
	}
	return rateLimit{}, false
}

// serverNow is the time on GitHub's clock when it answered, or the local
// time when the response does not say: go-github answers for GitHub
// without a request while a limit it has already seen lasts.
func serverNow(resp *http.Response) time.Time {
	if resp != nil {
		if t, err := http.ParseTime(resp.Header.Get("Date")); err == nil {
			return t
		}
	}
	return time.Now()
}

func (l rateLimit) name() string {
	if l.secondary {
		return "GitHub API secondary rate limit"
	}
	return "GitHub API rate limit"
}

// waiting is the line the operator reads when a wait starts.
func (l rateLimit) waiting(until time.Time) string {
	return fmt.Sprintf("%s reached; waiting until %s (%s)", l.name(), until.Format("15:04"), roughly(time.Until(until)))
}

// anonymous is the error an unauthenticated client returns instead of
// waiting for the primary limit.
func (l rateLimit) anonymous() error {
	msg := "anonymous " + l.name()
	if l.perHour > 0 {
		msg += fmt.Sprintf(" of %d requests an hour", l.perHour)
	}
	msg += " used up"
	if !l.reset.IsZero() {
		msg += " until " + l.reset.Local().Format("15:04")
	}
	return errors.New(msg + "; with a GitHub token patty waits for the reset instead")
}

// roughly renders a wait the way the operator plans around it: in seconds
// under a minute, in minutes from there.
func roughly(d time.Duration) string {
	d = d.Round(time.Second)
	if d < time.Minute {
		return fmt.Sprintf("%ds", int(d/time.Second))
	}
	return fmt.Sprintf("%dm", int(d.Round(time.Minute)/time.Minute))
}

// gate holds a client's requests while a rate limit lasts: every worker
// waits for the same moment, whether it ran into the limit itself or not.
type gate struct {
	mu    sync.Mutex
	until time.Time // no request leaves before then
	told  time.Time // the end of the wait the operator was last told about
}

// wait blocks until the gate is open, or ctx ends.
func (g *gate) wait(ctx context.Context) error {
	for {
		g.mu.Lock()
		d := time.Until(g.until)
		g.mu.Unlock()
		if d <= 0 {
			return nil
		}
		timer := time.NewTimer(d)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}

// hold keeps the gate shut until at least until, and reports whether the
// operator should hear of it: when a wait starts, or grows by a minute or
// more, but not when one more worker runs into the limit that already holds
// the others.
func (g *gate) hold(until time.Time) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if !until.After(g.until) {
		return false
	}
	tell := !time.Now().Before(g.until) || until.Sub(g.told) >= time.Minute
	g.until = until
	if tell {
		g.told = until
	}
	return tell
}

// call sends a request, and sends it again for as long as GitHub answers
// with a rate limit, after waiting as long as the limit asks: an exhausted
// limit costs time, not coverage. Without a token the hourly limit is sixty
// requests, shared with everything else on the same address; waiting for it
// would stall a run for an hour every few dozen repositories, so an
// anonymous client returns an error that says so instead. Any other error
// is returned as it is.
func call[T any](ctx context.Context, c *Client, req func() (T, *github.Response, error)) (T, *github.Response, error) {
	for {
		if err := c.limits.wait(ctx); err != nil {
			var zero T
			return zero, nil, err
		}
		v, resp, err := req()
		l, limited := asRateLimit(err)
		if !limited {
			return v, resp, err
		}
		if !l.secondary && !c.authenticated {
			return v, resp, l.anonymous()
		}
		until := time.Now().Add(l.wait)
		if c.limits.hold(until) && c.Notify != nil {
			c.Notify(l.waiting(until))
		}
	}
}
