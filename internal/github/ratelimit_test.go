package github

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/go-github/v93/github"
)

// limited answers like GitHub once the hourly limit is used up.
func limited(w http.ResponseWriter, reset time.Time, perHour int) {
	w.Header().Set("X-RateLimit-Limit", strconv.Itoa(perHour))
	w.Header().Set("X-RateLimit-Remaining", "0")
	w.Header().Set("X-RateLimit-Reset", strconv.FormatInt(reset.Unix(), 10))
	w.WriteHeader(http.StatusForbidden)
	_, _ = w.Write([]byte(`{"message":"API rate limit exceeded"}`))
}

// notes collects what a client tells the operator.
type notes struct {
	mu    sync.Mutex
	lines []string
}

func (n *notes) add(msg string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.lines = append(n.lines, msg)
}

func (n *notes) get() []string {
	n.mu.Lock()
	defer n.mu.Unlock()
	return append([]string(nil), n.lines...)
}

func testClient(url string, authenticated bool) (*Client, *notes) {
	c := NewClientWithBaseURL(url)
	c.authenticated = authenticated
	n := &notes{}
	c.Notify = n.add
	return c, n
}

func TestRateLimitIsWaitedOutOnceForAllWorkers(t *testing.T) {
	t.Parallel()
	var (
		mu     sync.Mutex
		reset  time.Time // the first request uses up the limit, which resets at the next full second
		limits atomic.Int32
	)
	resetAt := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		if reset.IsZero() {
			reset = time.Now().Truncate(time.Second).Add(time.Second)
		}
		return reset
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if at := resetAt(); time.Now().Before(at) {
			limits.Add(1)
			limited(w, at, 5000)
			return
		}
		_, _ = w.Write([]byte(`[{"login":"patty"},{"type":"Anonymous"}]`))
	}))
	defer srv.Close()
	c, told := testClient(srv.URL, true)

	const workers = 4
	errs := make([]error, workers)
	var wg sync.WaitGroup
	for i := range workers {
		wg.Go(func() {
			got, err := c.Contributors(context.Background(), "o", fmt.Sprint("r", i), 50)
			if err == nil && (len(got) != 1 || got[0] != "patty") {
				err = fmt.Errorf("contributors %v", got)
			}
			errs[i] = err
		})
	}
	wg.Wait()

	if err := errors.Join(errs...); err != nil {
		t.Fatal(err)
	}
	if at := resetAt(); time.Now().Before(at) {
		t.Fatalf("returned before the reset at %v", at)
	}
	if n := limits.Load(); n == 0 || n > workers {
		t.Fatalf("%d limited answers for %d workers; each should run into the limit at most once", n, workers)
	}
	lines := told.get()
	if len(lines) != 1 || !regexp.MustCompile(`^GitHub API rate limit reached; waiting until \d\d:\d\d \(\ds\)$`).MatchString(lines[0]) {
		t.Fatalf("want one line saying until when the client waits, got %q", lines)
	}
}

func TestRateLimitWaitEndsWithTheContext(t *testing.T) {
	t.Parallel()
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		limited(w, time.Now().Add(time.Hour), 5000)
	}))
	defer srv.Close()
	c, told := testClient(srv.URL, true)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	time.AfterFunc(100*time.Millisecond, cancel)
	start := time.Now()
	_, err := c.Rewrites(ctx, "o", "r", 10)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("want the context's error, got %v", err)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("took %v to notice the cancellation", d)
	}
	if n := calls.Load(); n != 1 {
		t.Fatalf("%d requests; none should leave while the limit lasts", n)
	}
	if lines := told.get(); len(lines) != 1 || !strings.HasSuffix(lines[0], "(60m)") {
		t.Fatalf("want one line announcing an hour's wait, got %q", lines)
	}
}

func TestSecondaryRateLimitWaitsForRetryAfter(t *testing.T) {
	t.Parallel()
	for _, authenticated := range []bool{true, false} {
		t.Run(fmt.Sprint("authenticated=", authenticated), func(t *testing.T) {
			t.Parallel()
			var calls atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if calls.Add(1) == 1 {
					w.Header().Set("Retry-After", "1")
					w.WriteHeader(http.StatusForbidden)
					_, _ = w.Write([]byte(`{"message":"You have exceeded a secondary rate limit.","documentation_url":"https://docs.github.com/rest/using-the-rest-api/rate-limits-for-the-rest-api#about-secondary-rate-limits"}`))
					return
				}
				_, _ = w.Write([]byte(`{"full_name":"o/r","size":1,"default_branch":"main"}`))
			}))
			defer srv.Close()
			c, told := testClient(srv.URL, authenticated)

			start := time.Now()
			repo, err := c.Repo(context.Background(), "o", "r")
			if err != nil || repo.FullName() != "o/r" {
				t.Fatalf("Repo = %+v, %v", repo, err)
			}
			if d := time.Since(start); d < time.Second {
				t.Fatalf("retried after %v, before Retry-After", d)
			}
			if n := calls.Load(); n != 2 {
				t.Fatalf("%d requests, want 2", n)
			}
			if lines := told.get(); len(lines) != 1 || !regexp.MustCompile(`^GitHub API secondary rate limit reached; waiting until \d\d:\d\d \(1s\)$`).MatchString(lines[0]) {
				t.Fatalf("want one line saying until when the client waits, got %q", lines)
			}
		})
	}
}

func TestAnonymousRateLimitIsReportedNotWaitedFor(t *testing.T) {
	t.Parallel()
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		limited(w, time.Now().Add(30*time.Minute), 60)
	}))
	defer srv.Close()
	c, told := testClient(srv.URL, false)

	for range 2 {
		_, err := c.Rewrites(context.Background(), "o", "r", 10)
		if err == nil || !strings.Contains(err.Error(), "anonymous GitHub API rate limit of 60 requests an hour used up until ") || !strings.HasSuffix(err.Error(), "; with a GitHub token patty waits for the reset instead") {
			t.Fatalf("want an error that explains the anonymous limit, got %v", err)
		}
	}
	if n := calls.Load(); n != 1 {
		t.Fatalf("%d requests; once the limit is known, none should be sent until it resets", n)
	}
	if lines := told.get(); len(lines) != 0 {
		t.Fatalf("an anonymous client does not wait, but announced %q", lines)
	}
}

func TestOtherErrorsAreReturnedAsTheyAre(t *testing.T) {
	t.Parallel()
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.Header().Set("X-RateLimit-Remaining", "4999")
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"message":"Resource not accessible by integration"}`))
	}))
	defer srv.Close()
	c, told := testClient(srv.URL, true)

	_, err := c.Contributors(context.Background(), "o", "r", 50)
	if e, ok := errors.AsType[*github.ErrorResponse](err); !ok || e.Response.StatusCode != http.StatusForbidden {
		t.Fatalf("want GitHub's error, got %v", err)
	}
	if n, lines := calls.Load(), told.get(); n != 1 || len(lines) != 0 {
		t.Fatalf("%d requests and %q; an error that is not a rate limit is not retried", n, lines)
	}
}

func TestRateLimitWait(t *testing.T) {
	t.Parallel()
	// GitHub's clock is an hour behind this machine's.
	gh := time.Now().Add(-time.Hour).Truncate(time.Second)
	answered := &http.Response{Header: http.Header{"Date": {gh.UTC().Format(http.TimeFormat)}}}
	retryAfter := func(d time.Duration) *time.Duration { return &d }
	for _, tc := range []struct {
		name      string
		err       error
		secondary bool
		wait      time.Duration
	}{
		{"primary, on GitHub's clock", &github.RateLimitError{Rate: github.Rate{Limit: 5000, Reset: github.Timestamp{Time: gh.Add(10 * time.Minute)}}, Response: answered}, false, 10*time.Minute + resetSlack},
		{"primary, reset passed", &github.RateLimitError{Rate: github.Rate{Reset: github.Timestamp{Time: gh.Add(-time.Minute)}}, Response: answered}, false, resetSlack},
		{"primary, no reset", &github.RateLimitError{}, false, unspecifiedWait},
		{"secondary, Retry-After", &github.AbuseRateLimitError{RetryAfter: retryAfter(30 * time.Second)}, true, 30 * time.Second},
		{"secondary, Retry-After 0", &github.AbuseRateLimitError{RetryAfter: retryAfter(0)}, true, resetSlack},
		{"secondary, no Retry-After", &github.AbuseRateLimitError{}, true, unspecifiedWait},
		{"wrapped", fmt.Errorf("reading: %w", &github.AbuseRateLimitError{}), true, unspecifiedWait},
	} {
		l, ok := asRateLimit(tc.err)
		if !ok || l.secondary != tc.secondary || l.wait != tc.wait {
			t.Errorf("%s: got %+v, %v; want secondary=%v wait=%v", tc.name, l, ok, tc.secondary, tc.wait)
		}
	}
	if _, ok := asRateLimit(errors.New("403 Resource not accessible by integration")); ok {
		t.Error("an error that is not a rate limit was taken for one")
	}
}

func TestGateTellsOncePerWait(t *testing.T) {
	t.Parallel()
	now := time.Now()
	g := gate{until: now.Add(-time.Minute), told: now.Add(-time.Minute)}
	for _, step := range []struct {
		until time.Duration
		tell  bool
	}{
		{10 * time.Second, true},                       // a wait starts
		{10*time.Second + 300*time.Millisecond, false}, // another worker runs into the same limit
		{5 * time.Second, false},                       // a shorter limit changes nothing
		{2 * time.Minute, true},                        // the wait grows by a minute or more
		{2*time.Minute + 59*time.Second, false},        // ... by less
	} {
		if got := g.hold(now.Add(step.until)); got != step.tell {
			t.Errorf("hold(+%v) = %v, want %v", step.until, got, step.tell)
		}
	}
	if g.until != now.Add(2*time.Minute+59*time.Second) {
		t.Errorf("gate holds until %v, want the latest limit", g.until.Sub(now))
	}
}

func TestRoughly(t *testing.T) {
	t.Parallel()
	for d, want := range map[time.Duration]string{
		1500 * time.Millisecond:               "2s",
		59*time.Second + 600*time.Millisecond: "1m",
		23*time.Minute + 29*time.Second:       "23m",
		time.Hour:                             "60m",
	} {
		if got := roughly(d); got != want {
			t.Errorf("roughly(%v) = %q, want %q", d, got, want)
		}
	}
}
