package checkbase_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/harnessx/probe"
	"github.com/cerberauth/jwtop/jwt/crack/checkbase"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSendProbeConfirmsAndKeepsTheProof(t *testing.T) {
	tests := []struct {
		name       string
		statuses   []int
		vulnerable bool
		confidence harnessx.Confidence
	}{
		{name: "rejected", statuses: []int{401}},
		{name: "accepted twice", statuses: []int{200, 200}, vulnerable: true},
		{name: "transient success", statuses: []int{200, 401}},
		{name: "rate limited repeat", statuses: []int{200, 429}, vulnerable: true, confidence: harnessx.ConfidenceFirm},
		{name: "another answer on repeat", statuses: []int{201, 409}, vulnerable: true, confidence: harnessx.ConfidenceTentative},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var calls atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("X-Echo", r.Header.Get("X-Token"))
				w.WriteHeader(tt.statuses[min(int(calls.Add(1)), len(tt.statuses))-1])
				_, _ = w.Write([]byte("got " + r.Header.Get("X-Token")))
			}))
			defer server.Close()
			baselineExchange := &harnessx.Exchange{Method: http.MethodGet, URL: server.URL, StatusCode: 401}
			store := harnessx.NewStaticResultStore(harnessx.Result{CheckID: checkbase.CheckIDBaseline, Data: harnessx.Snapshot{StatusCode: 401, Data: baselineExchange}})
			location := checkbase.TokenLocation{In: checkbase.TokenLocationHeader, Name: "X-Token"}

			result, err := checkbase.SendProbe(context.Background(), probe.New(probe.WithMaxRetries(0)), server.URL, "forged.token.value", location, store)

			require.NoError(t, err)
			pr, ok := harnessx.DataAs[checkbase.ProbeResult](result)
			require.True(t, ok)
			assert.Equal(t, tt.vulnerable, pr.Vulnerable)
			assert.Equal(t, tt.confidence, pr.Confidence)
			if !tt.vulnerable {
				assert.NotNil(t, pr.Exchange)
				assert.Nil(t, pr.Baseline)
				return
			}
			require.NotNil(t, pr.Exchange)
			assert.Same(t, baselineExchange, pr.Baseline)
			assert.NotContains(t, pr.Exchange.RequestHeader.Get("X-Token")+pr.Exchange.ResponseHeader.Get("X-Echo")+string(pr.Exchange.ResponseBody), "forged")
		})
	}
}

func TestSendProbeWithoutBaselineFails(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer server.Close()

	_, err := checkbase.SendProbe(context.Background(), probe.New(), server.URL, "t", checkbase.DefaultTokenLocation(), harnessx.NewStaticResultStore())

	assert.ErrorIs(t, err, harnessx.ErrNoBaseline)
}
