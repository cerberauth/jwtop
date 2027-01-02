package cmd

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/cerberauth/jwtop/jwt"
	"github.com/cerberauth/reportx"
	"github.com/spf13/pflag"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCrackReportsConfidence(t *testing.T) {
	token, err := jwt.CreateWithSecret(jwt.CreateOptions{Algorithm: "HS256", Claims: map[string]string{"sub": "a"}}, []byte("secret"))
	require.NoError(t, err)
	out := filepath.Join(t.TempDir(), "report.json")
	root := NewRootCmd("test", "", "")
	t.Cleanup(func() {
		crackCmd.Flags().Visit(func(f *pflag.Flag) {
			require.NoError(t, f.Value.Set(f.DefValue))
			f.Changed = false
		})
		root.RemoveCommand(root.Commands()...)
	})
	root.SetArgs([]string{"crack", token, "--quiet", "--output", out, "--sqa-opt-out"})
	require.NoError(t, root.Execute())

	data, err := os.ReadFile(out)
	require.NoError(t, err)
	var report struct {
		Findings []struct {
			Status     reportx.Status     `json:"status"`
			Confidence reportx.Confidence `json:"confidence"`
		} `json:"findings"`
	}
	require.NoError(t, json.Unmarshal(data, &report))
	var confidences []reportx.Confidence
	for _, f := range report.Findings {
		if f.Status == reportx.StatusActive {
			confidences = append(confidences, f.Confidence)
		}
	}
	assert.Contains(t, confidences, reportx.ConfidenceConfirmed)

	root.SetArgs([]string{"crack", token, "--sqa-opt-out", "--min-confidence", "certain"})
	assert.Error(t, root.Execute())
}
