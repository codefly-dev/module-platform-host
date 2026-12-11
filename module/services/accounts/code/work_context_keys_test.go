package main

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"accounts/pkg/business"
)

// The rotation as the `key-service` group states it. A statement that would
// refuse live capabilities refuses to start instead.
func TestWorkContextKeyRotationConfiguration(t *testing.T) {
	// The shipped default: no schedule, the reference overlap, nothing
	// withdrawn.
	got, err := parseWorkContextKeyRotation("never", "15m", "20m", "")
	require.NoError(t, err)
	require.Equal(t, workContextKeyRotation{prepublication: 15 * time.Minute, retention: 20 * time.Minute}, got)

	// Unset keys are the same statement.
	unset, err := parseWorkContextKeyRotation("", "", "", "")
	require.NoError(t, err)
	require.Equal(t, got, unset)
	require.Equal(t, business.DefaultWorkContextKeyPrepublication, unset.prepublication)
	require.Equal(t, business.DefaultWorkContextKeyRetention, unset.retention)

	scheduled, err := parseWorkContextKeyRotation("24h", "30m", "1h", " key-a, key-b ,,")
	require.NoError(t, err)
	require.Equal(t, workContextKeyRotation{period: 24 * time.Hour, prepublication: 30 * time.Minute, retention: time.Hour, withdrawn: []string{"key-a", "key-b"}}, scheduled)

	for name, refused := range map[string]struct {
		period, prepublication, retention string
		reason                            string
	}{
		"a period that is no duration":                        {"daily", "", "", "want a duration such as 15m or 24h, or never"},
		"a negative period":                                   {"-24h", "", "", "want a duration"},
		"a period no longer than the overlap":                 {"35m", "15m", "20m", "not longer than the overlap of one rotation"},
		"a retention shorter than the longest Work Context":   {"never", "", "10m", "shorter than the longest Work Context lifetime"},
		"a retention of nothing":                              {"never", "", "0s", "shorter than the longest Work Context lifetime"},
		"a prepublication that is no duration":                {"never", "soon", "", "WORK_CONTEXT_KEY_PREPUBLICATION"},
		"a retention that is no duration":                     {"never", "", "long", "WORK_CONTEXT_KEY_RETENTION"},
		"a period longer than the overlap by nothing at all":  {"1h", "30m", "30m", "not longer than the overlap of one rotation"},
		"a period shorter than the default overlap, unstated": {"30m", "", "", "not longer than the overlap of one rotation"},
	} {
		_, err := parseWorkContextKeyRotation(refused.period, refused.prepublication, refused.retention, "")
		require.ErrorContains(t, err, refused.reason, name)
	}
}
