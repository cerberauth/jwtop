package checkbase

import (
	"context"
	"net/http"
	"net/url"
	"strings"

	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/harnessx/probe"
)

const maskedToken = "***redacted***"

// Capture sends token and returns the response with the exchange proving it,
// the token masked since a forged one which is accepted is a credential.
func Capture(ctx context.Context, p *probe.Probe, target string, token string, loc TokenLocation, newRequest ...RequestBuilder) (harnessx.Snapshot, *harnessx.Exchange, error) {
	var sent *http.Request
	current, err := harnessx.CaptureSnapshot(ctx, p, func(ctx context.Context) (*http.Request, error) {
		req, err := NewTokenRequest(ctx, target, token, loc, newRequest...)
		sent = req
		return req, err
	})
	if err != nil {
		return harnessx.Snapshot{}, nil, err
	}
	exchange := harnessx.NewExchange(sent, current.StatusCode, current.Header, current.Body)
	MaskToken(exchange, token)
	return current, exchange, nil
}

// MaskToken removes token from everything exchange recorded.
func MaskToken(exchange *harnessx.Exchange, token string) {
	if exchange == nil || token == "" {
		return
	}
	mask := strings.NewReplacer(token, maskedToken, url.QueryEscape(token), maskedToken)
	exchange.URL = mask.Replace(exchange.URL)
	for _, header := range []http.Header{exchange.RequestHeader, exchange.ResponseHeader} {
		for _, values := range header {
			for i := range values {
				values[i] = mask.Replace(values[i])
			}
		}
	}
	if len(exchange.RequestBody) > 0 {
		exchange.RequestBody = []byte(mask.Replace(string(exchange.RequestBody)))
	}
	if len(exchange.ResponseBody) > 0 {
		exchange.ResponseBody = []byte(mask.Replace(string(exchange.ResponseBody)))
	}
}
