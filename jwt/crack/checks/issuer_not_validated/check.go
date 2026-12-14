package issuernotvalidated

import (
	_ "embed"

	"github.com/cerberauth/jwtop/findings"

	"github.com/cerberauth/jwtop/jwt/crack/checkbase"
)

//go:embed check.yaml
var checkYAML []byte

var Def = findings.Catalog.MustParseCheckDefYAML("issuer_not_validated", checkYAML)

var Check = checkbase.NewOtherTokenCheck(Def, "iss", func(pctx *checkbase.ProbeCtx) string {
	return pctx.OtherIssuerToken
})
