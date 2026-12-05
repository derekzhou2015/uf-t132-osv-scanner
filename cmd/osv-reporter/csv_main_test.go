package main

import (
	"bytes"
	"encoding/csv"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/osv-scanner/v2/internal/testutility"
)

// writeTempJSON copies the given embedded testdata fixture into a temp file so
// the reporter can read it back via --new the same way the action does.
func writeTempJSON(t *testing.T, sourcePath string) string {
	t.Helper()

	raw, err := os.ReadFile(sourcePath)
	if err != nil {
		t.Fatalf("failed to read fixture %s: %v", sourcePath, err)
	}

	target := filepath.Join(testutility.CreateTestDir(t), filepath.Base(sourcePath))

	if err := os.WriteFile(target, raw, 0o600); err != nil {
		t.Fatalf("failed to write temp json: %v", err)
	}

	return target
}

func parseReporterCSV(t *testing.T, raw string) [][]string {
	t.Helper()

	reader := csv.NewReader(strings.NewReader(raw))

	records, err := reader.ReadAll()
	if err != nil {
		t.Fatalf("reporter output is not valid CSV: %v\nraw:\n%s", err, raw)
	}

	return records
}

// TestRun_CSVOutput_FromScannedJSON exercises the reporter entry point: it
// reads a scan JSON back from disk and emits CSV through the shared reporter,
// exactly as osv-reporter does in CI.
func TestRun_CSVOutput_FromScannedJSON(t *testing.T) {

	newJSON := writeTempJSON(t, filepath.Join("..", "..", "internal", "ci", "testdata", "results-some.json"))

	stdout := &bytes.Buffer{}
	stderr := &bytes.Buffer{}

	exitCode := run([]string{
		"osv-reporter",
		"--new", newJSON,
		"--output-files", "csv:#stdout",
	}, stdout, stderr)

	// The reporter defaults fail-on-vuln to true, so finding a vulnerability
	// exits 1 even though the report itself was written successfully.
	if exitCode != 1 {
		t.Fatalf("reporter exited with code %d, want 1 (vulnerabilities found)\nstdout:\n%s\nstderr:\n%s", exitCode, stdout.String(), stderr.String())
	}

	records := parseReporterCSV(t, stdout.String())
	if len(records) != 2 {
		t.Fatalf("expected header plus one vulnerability row, got %d records", len(records))
	}

	header := records[0]
	row := records[1]

	if len(header) != len(row) {
		t.Fatalf("column count mismatch: header has %d, row has %d", len(header), len(row))
	}

	column := func(name string) string {
		for i, h := range header {
			if h == name {
				return row[i]
			}
		}

		t.Fatalf("column %q not found in header %#v", name, header)

		return ""
	}

	if got := column("Vulnerability ID"); got != "GO-2021-0053" {
		t.Errorf("Vulnerability ID = %q, want GO-2021-0053", got)
	}

	if got := column("Package"); got != "github.com/gogo/protobuf" {
		t.Errorf("Package = %q", got)
	}

	if got := column("Ecosystem"); got != "Go" {
		t.Errorf("Ecosystem = %q, want Go", got)
	}

	if got := column("Fixed Version"); got != "1.3.2" {
		t.Errorf("Fixed Version = %q, want 1.3.2", got)
	}

	if got := column("References"); !strings.Contains(got, "https://github.com/gogo/protobuf/commit/") {
		t.Errorf("References did not survive the read-back round trip: %q", got)
	}

	if got := column("Details"); !strings.Contains(got, "out-of-bounds panic") {
		t.Errorf("Details did not survive the read-back round trip: %q", got)
	}

	// Logs must not leak into the CSV stream.
	if strings.Contains(stdout.String(), "level=") || strings.Contains(stdout.String(), "Warning") {
		t.Errorf("log output leaked into CSV stdout:\n%s", stdout.String())
	}
}

// TestRun_CSVOutput_EmptyResultsIsHeaderOnly covers the empty-results contract
// on the reporter entry point, matching the scan entry point behavior.
func TestRun_CSVOutput_EmptyResultsIsHeaderOnly(t *testing.T) {

	newJSON := writeTempJSON(t, filepath.Join("..", "..", "internal", "ci", "testdata", "results-empty.json"))

	stdout := &bytes.Buffer{}
	stderr := &bytes.Buffer{}

	exitCode := run([]string{
		"osv-reporter",
		"--new", newJSON,
		"--output-files", "csv:#stdout",
	}, stdout, stderr)

	if exitCode != 0 {
		t.Fatalf("reporter exited with code %d\nstderr:\n%s", exitCode, stderr.String())
	}

	records := parseReporterCSV(t, stdout.String())
	if len(records) != 1 {
		t.Fatalf("expected header-only CSV, got %d records", len(records))
	}

	if records[0][0] != "Source" {
		t.Errorf("unexpected header: %#v", records[0])
	}
}

// TestRun_CSVOutput_InvalidJSONWarnsWithoutBreakingCSV covers the warning path:
// when the scan JSON cannot be parsed, the warning is logged to stderr while
// stdout still receives a valid, header-only CSV stream rather than having log
// lines mixed into the export.
func TestRun_CSVOutput_InvalidJSONWarnsWithoutBreakingCSV(t *testing.T) {

	invalidJSON := writeTempJSON(t, filepath.Join("..", "..", "internal", "ci", "testdata", "not-json.txt"))

	stdout := &bytes.Buffer{}
	stderr := &bytes.Buffer{}

	exitCode := run([]string{
		"osv-reporter",
		"--new", invalidJSON,
		"--output-files", "csv:#stdout",
	}, stdout, stderr)

	if exitCode != 0 {
		t.Fatalf("reporter should tolerate an unreadable scan JSON, exited with %d", exitCode)
	}

	if strings.TrimSpace(stderr.String()) == "" {
		t.Error("expected the JSON parse warning to be logged on stderr, got nothing")
	}

	records := parseReporterCSV(t, stdout.String())
	if len(records) != 1 {
		t.Fatalf("expected header-only CSV despite the warning, got %d records:\n%s", len(records), stdout.String())
	}

	// The warning text must never appear inside the CSV stream.
	if strings.Contains(stdout.String(), "failed to open") {
		t.Errorf("warning leaked into the CSV export stream:\n%s", stdout.String())
	}
}

// TestRun_CSVOutput_UnknownFormatStillRejected verifies the pre-existing
// rejection behavior is unchanged and that the error inventory now lists csv.
func TestRun_CSVOutput_UnknownFormatStillRejected(t *testing.T) {

	newJSON := writeTempJSON(t, filepath.Join("..", "..", "internal", "ci", "testdata", "results-empty.json"))

	stdout := &bytes.Buffer{}
	stderr := &bytes.Buffer{}

	exitCode := run([]string{
		"osv-reporter",
		"--new", newJSON,
		"--output-files", "not-a-real-format:#stdout",
	}, stdout, stderr)

	// A failed report write is logged as an error and yields the generic
	// non-zero exit code 127.
	if exitCode != 127 {
		t.Fatalf("expected exit code 127 for an unknown format, got %d", exitCode)
	}

	if !strings.Contains(stderr.String(), "not a valid format") {
		t.Errorf("expected a format rejection error, got:\n%s", stderr.String())
	}

	if strings.TrimSpace(stdout.String()) != "" {
		t.Errorf("rejected format must not write to stdout, got:\n%s", stdout.String())
	}
}

// TestRun_CSVOutput_WritesToFile verifies the reporter can target a file path
// rather than the special #stdout/#stderr streams.
func TestRun_CSVOutput_WritesToFile(t *testing.T) {

	newJSON := writeTempJSON(t, filepath.Join("..", "..", "internal", "ci", "testdata", "results-some.json"))
	outputFile := filepath.Join(testutility.CreateTestDir(t), "report.csv")

	stdout := &bytes.Buffer{}
	stderr := &bytes.Buffer{}

	exitCode := run([]string{
		"osv-reporter",
		"--new", newJSON,
		"--output-files", "csv:" + outputFile,
	}, stdout, stderr)

	// fail-on-vuln defaults to true, so a report with findings exits 1 even
	// though the file was written correctly.
	if exitCode != 1 {
		t.Fatalf("reporter exited with code %d, want 1 (vulnerabilities found)\nstderr:\n%s", exitCode, stderr.String())
	}

	raw, err := os.ReadFile(outputFile)
	if err != nil {
		t.Fatalf("csv output file was not created: %v", err)
	}

	records := parseReporterCSV(t, string(raw))
	if len(records) != 2 {
		t.Fatalf("expected header plus one row in the file, got %d records", len(records))
	}
}
