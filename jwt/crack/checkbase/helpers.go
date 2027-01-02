package checkbase

import (
	"context"
	"fmt"
	"net/http"

	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/harnessx/probe"
)

// RequestBuilder mirrors ProbeCtx.NewRequest's signature: given the token
// under test, it returns the base request to send (before the token is
// placed on it at a TokenLocation).
type RequestBuilder func(ctx context.Context, token string) (*http.Request, error)

// NewTokenRequest builds the probe request with the token placed at loc.
// loc should already have WithDefaults() applied.
//
// newRequest is optional (pass none, or ProbeCtx.NewRequest) — a variadic
// slot rather than a plain parameter so existing callers keep compiling
// unchanged. When newRequest[0] is nil or omitted, this is the historical
// behavior: a fresh GET to target carrying only the token
// (probe.NewCredentialRequest). When set, it builds the base request via
// newRequest[0](ctx, token) and places the token on it with
// probe.ApplyCredential instead.
func NewTokenRequest(ctx context.Context, target string, token string, loc TokenLocation, newRequest ...RequestBuilder) (*http.Request, error) {
	var build RequestBuilder
	if len(newRequest) > 0 {
		build = newRequest[0]
	}
	if build == nil {
		return probe.NewCredentialRequest(ctx, target, token, loc)
	}
	req, err := build(ctx, token)
	if err != nil {
		return nil, err
	}
	return probe.ApplyCredential(req, token, loc)
}

// SendProbe sends token as the probe payload and compares the response to
// the baseline stored under CheckIDBaseline. A response differing from it is
// requested a second time, to rule out a transient one. newRequest is optional
// (see NewTokenRequest) and should be the check's ProbeCtx.NewRequest when set.
func SendProbe(ctx context.Context, p *probe.Probe, target string, token string, loc TokenLocation, store harnessx.ResultStore, newRequest ...RequestBuilder) (harnessx.Result, error) {
	current, exchange, err := Capture(ctx, p, target, token, loc, newRequest...)
	if err != nil {
		return harnessx.Result{}, err
	}
	// the exchange is kept whatever the verdict, for a check proving it elsewhere
	pr := ProbeResult{Payload: token, Status: current.StatusCode, Exchange: exchange}
	baseline, ok := harnessx.GetData[harnessx.Snapshot](store, CheckIDBaseline)
	if !ok {
		return harnessx.Result{}, fmt.Errorf("%w: check %q", harnessx.ErrNoBaseline, CheckIDBaseline)
	}
	if current.StatusCode == baseline.StatusCode {
		return harnessx.DataResult(pr), nil
	}

	lowered := probeConfidence(current, store)
	confidence, confirmed := harnessx.Confirm(lowered, func() (int, bool, error) {
		again, _, err := Capture(ctx, p, target, token, loc, newRequest...)
		if err != nil || again.StatusCode == baseline.StatusCode {
			return again.StatusCode, false, err
		}
		// a differing but different answer is only as sure as the weaker one
		if again.StatusCode != http.StatusTooManyRequests {
			lowered = Lowest(lowered, probeConfidence(again, store))
		}
		return again.StatusCode, true, nil
	})
	if !confirmed {
		return harnessx.DataResult(pr), nil
	}
	confidence = Lowest(confidence, lowered)

	pr.Vulnerable, pr.Confidence = true, confidence
	pr.Baseline, _ = baseline.Data.(*harnessx.Exchange)
	return harnessx.DataResult(pr), nil
}

// Lowest returns the less certain of a and b, empty meaning the default of the
// check, which nothing is above.
func Lowest(a, b harnessx.Confidence) harnessx.Confidence {
	switch {
	case a == "":
		return b
	case b == "" || b.AtLeast(a):
		return a
	default:
		return b
	}
}

// probeConfidence lowers a response that differs from the baseline without
// showing the token was accepted: only a success the invalid token did not get
// keeps the check's confidence.
func probeConfidence(current harnessx.Snapshot, store harnessx.ResultStore) harnessx.Confidence {
	baseline, ok := harnessx.GetData[harnessx.Snapshot](store, CheckIDBaseline)
	switch {
	case !ok || isSuccess(baseline.StatusCode):
		return harnessx.ConfidenceTentative
	case isSuccess(current.StatusCode):
		return ""
	case current.StatusCode >= http.StatusMultipleChoices && current.StatusCode < http.StatusBadRequest:
		return harnessx.ConfidenceFirm
	default:
		return harnessx.ConfidenceTentative
	}
}

func isSuccess(status int) bool {
	return status >= http.StatusOK && status < http.StatusMultipleChoices
}

func SkippedProbeResult(reason string) harnessx.Result {
	r := harnessx.DataResult(ProbeResult{Skipped: true, SkipReason: reason})
	r.Skipped = true
	r.SkipReason = reason
	return r
}
