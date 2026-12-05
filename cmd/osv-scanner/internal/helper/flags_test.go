package helper

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"testing"

	"github.com/google/osv-scanner/v2/internal/cmdlogger"
	"github.com/urfave/cli/v3"
)

// findFormatFlag locates the shared --format flag among the common scan flags.
func findFormatFlag(t *testing.T) *cli.StringFlag {
	t.Helper()

	for _, flag := range BuildCommonScanFlags(nil) {
		stringFlag, ok := flag.(*cli.StringFlag)
		if ok && stringFlag.Name == "format" {
			return stringFlag
		}
	}

	t.Fatal("shared --format flag not found")

	return nil
}

func TestFormatFlag_AcceptsCSV(t *testing.T) {
	t.Parallel()

	flag := findFormatFlag(t)

	if err := flag.Action(context.Background(), &cli.Command{}, "csv"); err != nil {
		t.Errorf("csv should be an accepted format, got error: %v", err)
	}
}

func TestFormatFlag_RejectsUnknownFormat(t *testing.T) {
	t.Parallel()

	flag := findFormatFlag(t)

	err := flag.Action(context.Background(), &cli.Command{}, "not-a-real-format")
	if err == nil {
		t.Fatal("expected an error for an unknown format, got nil")
	}

	message := err.Error()
	for _, expected := range []string{"unsupported output format", "not-a-real-format"} {
		if !strings.Contains(message, expected) {
			t.Errorf("error %q does not contain %q", message, expected)
		}
	}

	// The error message doubles as the user-facing list of valid formats,
	// which must mention the newly supported csv format.
	if !strings.Contains(message, "csv") {
		t.Errorf("error message does not list csv as a valid format: %q", message)
	}
}

// TestFormatFlag_LogRouting verifies that machine-readable formats move
// runtime logs off stdout (so warning paths never pollute the exported stream)
// while the interactive formats keep logging to stdout.
//
// These cases mutate the process-wide default slog logger, so they must run
// serially rather than in parallel.
func TestFormatFlag_LogRouting(t *testing.T) {
	tests := []struct {
		name         string
		format       string
		wantOnStderr bool
		logMessage   string
	}{
		{name: "csv routes logs to stderr", format: "csv", wantOnStderr: true, logMessage: "csv machine-readable log"},
		{name: "json routes logs to stderr", format: "json", wantOnStderr: true, logMessage: "json machine-readable log"},
		{name: "sarif routes logs to stderr", format: "sarif", wantOnStderr: true, logMessage: "sarif machine-readable log"},
		{name: "table keeps logs on stdout", format: "table", wantOnStderr: false, logMessage: "table interactive log"},
		{name: "vertical keeps logs on stdout", format: "vertical", wantOnStderr: false, logMessage: "vertical interactive log"},
		{name: "markdown keeps logs on stdout", format: "markdown", wantOnStderr: false, logMessage: "markdown interactive log"},
	}

	flag := findFormatFlag(t)

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			stdout := &bytes.Buffer{}
			stderr := &bytes.Buffer{}
			logger := cmdlogger.New(stdout, stderr)
			slog.SetDefault(slog.New(logger))
			t.Cleanup(func() { slog.SetDefault(slog.New(cmdlogger.New(&bytes.Buffer{}, &bytes.Buffer{}))) })

			if err := flag.Validator(tt.format); err != nil {
				t.Fatalf("validator returned an error for %s: %v", tt.format, err)
			}

			slog.Info(tt.logMessage)

			if tt.wantOnStderr {
				if stdout.Len() != 0 {
					t.Errorf("log leaked into stdout for %s: %q", tt.format, stdout.String())
				}

				if !strings.Contains(stderr.String(), tt.logMessage) {
					t.Errorf("expected log on stderr for %s, got: %q", tt.format, stderr.String())
				}
			} else {
				if !strings.Contains(stdout.String(), tt.logMessage) {
					t.Errorf("expected log on stdout for %s, got stdout=%q stderr=%q", tt.format, stdout.String(), stderr.String())
				}
			}
		})
	}
}
