package main

import (
	"log/slog"
	"testing"

	"github.com/stretchr/testify/require"
)

// The service contract's rule 6: a build reports a version, never the zero
// value.
func TestBuildVersionIsNeverEmpty(t *testing.T) {
	require.NotEmpty(t, buildVersion())
}

func TestLogLevel(t *testing.T) {
	require.Equal(t, slog.LevelDebug, logLevel("debug"))
	require.Equal(t, slog.LevelWarn, logLevel("WARN"))
	require.Equal(t, slog.LevelInfo, logLevel(""))
	require.Equal(t, slog.LevelInfo, logLevel("loud"))
}
