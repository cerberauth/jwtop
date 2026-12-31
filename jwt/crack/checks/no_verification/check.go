package noverification

import (
	"context"
	_ "embed"
	"net/http"

	"github.com/cerberauth/jwtop/findings"

	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/harnessx/checkdef"
	"github.com/cerberauth/jwtop/jwt/crack/checkbase"
)

//go:embed check.yaml
var checkYAML []byte

var Def = findings.Catalog.MustParseCheckDefYAML("no_verification", checkYAML)

var Check = checkdef.NewCheck(Def,
	func(ctx context.Context, target harnessx.Target, store harnessx.ResultStore) (harnessx.Result, error) {
		pctx := target.Data.(*checkbase.ProbeCtx)
		baseline, _ := harnessx.BaselineFromGlobalCheck(checkbase.CheckIDBaseline)(ctx, target, store)
		pr := checkbase.ProbeResult{
			Payload:    pctx.InvalidToken,
			Status:     baseline.StatusCode,
			Vulnerable: baseline.StatusCode < 300,
		}
		if pr.Vulnerable {
			pr.Exchange, _ = baseline.Data.(*harnessx.Exchange)
		}
		// a second request rules out a transient success
		if pctx := target.Data.(*checkbase.ProbeCtx); pr.Vulnerable && pr.Exchange != nil {
			again, _, err := checkbase.Capture(ctx, pctx.Probe, target.URL, pctx.InvalidToken, pctx.TokenLocation, pctx.NewRequest)
			switch {
			case err != nil || again.StatusCode == http.StatusTooManyRequests:
				pr.Confidence = harnessx.ConfidenceFirm
			case again.StatusCode >= 300:
				pr.Vulnerable, pr.Exchange = false, nil
			}
		}
		return harnessx.DataResult(pr), nil
	},
	checkdef.WithSkip(harnessx.SkipWhen(func(_ context.Context, target harnessx.Target, _ harnessx.ResultStore) string {
		if target.Data.(*checkbase.ProbeCtx).Offline {
			return "requires live server"
		}
		return ""
	})),
)
