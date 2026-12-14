package crack_test

import (
	"testing"

	"github.com/cerberauth/harnessx"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cerberauth/jwtop/findings"
	"github.com/cerberauth/jwtop/jwt/crack"
)

func TestFindings_CatalogIsValid(t *testing.T) {
	require.NoError(t, findings.Catalog.Validate())
	for _, def := range findings.Catalog.All() {
		assert.NoError(t, def.ValidateCVSS(), def.ID)
	}
}

func TestChecks_EveryFindingIsReportedAndEveryCheckHasOne(t *testing.T) {
	reported := map[harnessx.FindingID]bool{}
	for _, c := range crack.ReportChecks() {
		if c.ID == crack.BaselineCheckID {
			assert.Empty(t, c.Findings, c.ID)
			continue
		}
		assert.NotEmpty(t, c.Findings, c.ID)
		for _, f := range c.Findings {
			reported[f.ID] = true
		}
	}
	for _, def := range findings.Catalog.All() {
		assert.True(t, reported[harnessx.FindingID(def.ID)], "finding %s is reported by no check", def.ID)
	}
}
