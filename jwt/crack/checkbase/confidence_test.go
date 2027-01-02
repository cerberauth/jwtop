package checkbase_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/harnessx/probe"
	"github.com/cerberauth/jwtop/jwt/crack/checkbase"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type baselineStore struct {
	harnessx.ResultStore
	status int
}

func (s baselineStore) Get(harnessx.CheckID) (harnessx.Result, bool) {
	return harnessx.Result{Data: harnessx.Snapshot{StatusCode: s.status}}, true
}

func TestSendProbeConfidence(t *testing.T) {
	cases := []struct {
		name              string
		baseline, current int
		want              harnessx.Confidence
	}{
		{"success the invalid token did not get", http.StatusUnauthorized, http.StatusOK, ""},
		{"redirect", http.StatusUnauthorized, http.StatusFound, harnessx.ConfidenceFirm},
		{"another rejection", http.StatusUnauthorized, http.StatusBadRequest, harnessx.ConfidenceTentative},
		{"invalid token accepted", http.StatusOK, http.StatusUnauthorized, harnessx.ConfidenceTentative},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(tc.current)
			}))
			defer srv.Close()
			p := probe.New()
			p.Client().CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
			r, err := checkbase.SendProbe(context.Background(), p, srv.URL, "a.b.c", checkbase.DefaultTokenLocation(), baselineStore{status: tc.baseline})
			require.NoError(t, err)
			pr, ok := harnessx.DataAs[checkbase.ProbeResult](r)
			require.True(t, ok)
			assert.True(t, pr.Vulnerable)
			assert.Equal(t, tc.want, pr.Confidence)
		})
	}
}

func TestResolveVariantResultKeepsTheHighestConfidence(t *testing.T) {
	attempt := func(c harnessx.Confidence) harnessx.Attempt {
		return harnessx.Attempt{Variant: "v", Data: checkbase.ProbeResult{Vulnerable: true, Confidence: c}}
	}
	cases := []struct {
		attempts []harnessx.Attempt
		want     harnessx.Confidence
	}{
		{[]harnessx.Attempt{attempt(harnessx.ConfidenceTentative), attempt(harnessx.ConfidenceFirm)}, harnessx.ConfidenceFirm},
		{[]harnessx.Attempt{attempt(harnessx.ConfidenceFirm), attempt(harnessx.ConfidenceTentative)}, harnessx.ConfidenceFirm},
		{[]harnessx.Attempt{attempt(harnessx.ConfidenceTentative), attempt("")}, ""},
		{[]harnessx.Attempt{attempt(harnessx.ConfidenceTentative), {Data: checkbase.ProbeResult{}}}, harnessx.ConfidenceTentative},
	}
	for _, tc := range cases {
		pr, ok := checkbase.ResolveVariantResult(tc.attempts)
		require.True(t, ok)
		assert.Equal(t, tc.want, pr.Confidence)
	}
}
