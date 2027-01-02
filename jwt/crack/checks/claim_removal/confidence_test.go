package claimremoval

import (
	"testing"

	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/jwtop/jwt/crack/checkbase"
	"github.com/stretchr/testify/assert"
)

func TestClaimConfidence(t *testing.T) {
	assert.Equal(t, harnessx.ConfidenceTentative, checkbase.Lowest("", claimConfidence["iat"]))
	assert.Equal(t, harnessx.ConfidenceFirm, checkbase.Lowest(harnessx.ConfidenceFirm, claimConfidence["exp"]))
	assert.Equal(t, harnessx.ConfidenceTentative, checkbase.Lowest(harnessx.ConfidenceTentative, claimConfidence["sub"]))
	assert.Equal(t, harnessx.ConfidenceTentative, checkbase.Lowest(harnessx.ConfidenceFirm, claimConfidence["nbf"]))
}
