package crack_test

import (
	"testing"

	"github.com/cerberauth/jwtop/jwt/crack"
)

func TestEveryCheckReportingFindingsHasAConfidence(t *testing.T) {
	for _, c := range crack.Checks() {
		if !c.Internal && len(c.Findings) > 0 && c.Confidence == "" {
			t.Errorf("%s has no default confidence", c.ID)
		}
	}
}
