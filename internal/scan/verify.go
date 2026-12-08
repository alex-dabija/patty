package scan

import (
	"context"
	"sync"

	"github.com/teemow/patty/internal/detect"
)

// verify asks each finding's provider whether the credential is still
// live, and marks the ones it names as canary tokens. Within a Run, a
// credential that several targets hold is asked about once and every target
// gets the same answer.
func verify(ctx context.Context, opts Options, findings []Finding) {
	for i := range findings {
		v := opts.verdicts.verify(ctx, opts.providers(), findings[i].Detected())
		findings[i].Verification = &v
		if v.Status == detect.StatusCanary {
			findings[i].Canary = true
		}
	}
}

// verdicts remembers what the providers answered during one Run, so a
// credential found in many repositories makes one request, not one per
// repository: one CloudTrail entry for an AWS key, one alert for a canary
// token, one call against the provider's rate limit. Every answer is kept,
// an unknown one too: asking again could fire the same alert again. A nil
// *verdicts asks every time. Revoke checks a credential again after revoking
// it, through its provider directly, never through here.
//
// A question is the token Verify is handed without what says where the
// credential was found (attribution, offset, line), which is no business of
// Verify: the same key id with another secret, or a Grafana token bound to
// other instances, is another question.
type verdicts struct {
	mu   sync.Mutex
	seen map[detect.Token]*verdict
}

// verdict is one provider's answer; done is closed once v is set.
type verdict struct {
	done chan struct{}
	v    detect.Verification
}

func newVerdicts() *verdicts {
	return &verdicts{seen: map[detect.Token]*verdict{}}
}

// verify returns the answer registry gave for tok earlier in the run, or
// asks for it. A caller that finds the question already asked waits for the
// answer instead of asking again.
func (m *verdicts) verify(ctx context.Context, registry *detect.Registry, tok detect.Token) detect.Verification {
	if m == nil {
		return registry.Verify(ctx, tok)
	}
	key := tok
	key.Attribution, key.Offset, key.Line = "", 0, 0
	m.mu.Lock()
	e, asked := m.seen[key]
	if !asked {
		e = &verdict{done: make(chan struct{})}
		m.seen[key] = e
	}
	m.mu.Unlock()
	if !asked {
		defer close(e.done)
		e.v = registry.Verify(ctx, tok)
		return e.v
	}
	select {
	case <-e.done:
		return e.v
	case <-ctx.Done():
		return detect.Verification{Status: detect.StatusUnknown, Detail: ctx.Err().Error()}
	}
}
