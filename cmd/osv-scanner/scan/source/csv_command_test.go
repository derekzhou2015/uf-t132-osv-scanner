package source_test

import (
	"encoding/csv"
	"os"
	"strings"
	"testing"

	"github.com/google/osv-scanner/v2/cmd/osv-scanner/internal/testcmd"
	"github.com/google/osv-scanner/v2/internal/testutility"
)

// parseTestCSV parses the command output strictly, failing the test if the
// output is not valid RFC 4180 CSV.
func parseTestCSV(t *testing.T, raw string) [][]string {
	t.Helper()

	reader := csv.NewReader(strings.NewReader(raw))

	records, err := reader.ReadAll()
	if err != nil {
		t.Fatalf("command output is not valid CSV: %v\nraw:\n%s", err, raw)
	}

	return records
}

func TestCommand_CSVOutput_EmptyResultsHasHeaderOnly(t *testing.T) {
	t.Parallel()

	// Reuses the cassette recorded for the equivalent sarif test since the
	// network requests are independent of the output format.
	tc := testcmd.Case{
		Name:         "csv_empty_results",
		CassetteName: "TestCommand_Empty_sarif_output",
		Args:         []string{"", "source", "--format", "csv", "./testdata/locks-many/composer.lock"},
		Exit:         0,
	}

	stdout, _ := testcmd.RunAndNormalize(t, tc)

	// Runtime logs are routed to stderr for machine-readable formats, so the
	// stdout stream must contain nothing but the CSV itself. The stderr
	// content is intentionally not asserted empty here; its separation is
	// covered by TestCommand_CSVOutput_LogsStayOnStderr.
	records := parseTestCSV(t, stdout)
	if len(records) != 1 {
		t.Fatalf("expected only the CSV header, got %d records", len(records))
	}

	if len(records[0]) == 0 || records[0][0] != "Source" {
		t.Errorf("unexpected CSV header: %#v", records[0])
	}
}

func TestCommand_CSVOutput_WithVulnerabilities(t *testing.T) {
	t.Parallel()

	tc := testcmd.Case{
		Name:         "csv_with_vulnerabilities",
		CassetteName: "TestCommand_Sarif_with_vulns",
		Args:         []string{"", "source", "--format", "csv", "./testdata/locks-many-with-insecure/package-lock.json"},
		Exit:         1,
	}

	stdout, _ := testcmd.RunAndNormalize(t, tc)

	records := parseTestCSV(t, stdout)
	if len(records) < 2 {
		t.Fatalf("expected header plus at least one vulnerability row, got %d records", len(records))
	}

	columnCount := len(records[0])
	for i, record := range records {
		if len(record) != columnCount {
			t.Fatalf("record %d has %d columns, header has %d", i, len(record), columnCount)
		}
	}

	header := records[0]
	idIndex := -1
	packageIndex := -1

	for i, column := range header {
		switch column {
		case "Vulnerability ID":
			idIndex = i
		case "Package":
			packageIndex = i
		}
	}

	if idIndex == -1 || packageIndex == -1 {
		t.Fatalf("required columns missing from header: %#v", header)
	}

	for _, row := range records[1:] {
		if row[idIndex] == "" {
			t.Errorf("vulnerability row has an empty id: %#v", row)
		}

		if row[packageIndex] == "" {
			t.Errorf("vulnerability row has an empty package: %#v", row)
		}
	}
}

func TestCommand_CSVOutput_LogsStayOnStderr(t *testing.T) {
	t.Parallel()

	// A scan that emits runtime output while still producing machine-readable
	// CSV on stdout. The deprecated --sbom flag emits a warning, which must be
	// routed to stderr rather than corrupting the CSV stream.
	tc := testcmd.Case{
		Name:         "csv_logs_on_stderr",
		CassetteName: "TestCommand_folder_of_supported_sbom_with_only_unimportant",
		Args:         []string{"", "source", "--sbom", "./testdata/sbom-insecure/only-unimportant.spdx.json", "--format", "csv"},
		Exit:         0,
	}

	stdout, stderr := testcmd.RunAndNormalize(t, tc)

	records := parseTestCSV(t, stdout)
	if len(records) == 0 {
		t.Fatal("expected at least the CSV header on stdout")
	}

	if records[0][0] != "Source" {
		t.Errorf("stdout does not start with the CSV header: %#v", records[0])
	}

	if !strings.Contains(stderr, "deprecated") {
		t.Errorf("expected the deprecation warning on stderr, got:\n%s", stderr)
	}

	// Nothing in stdout may look like a slog log line.
	for _, line := range strings.Split(strings.TrimSpace(stdout), "\n") {
		if strings.Contains(line, "Warning:") {
			t.Errorf("log line leaked into CSV stdout: %q", line)
		}
	}
}

func TestCommand_CSVOutput_UnknownFormatStillRejected(t *testing.T) {
	t.Parallel()

	// Format validation fails before any network scan, so no cassette is
	// needed.
	tc := testcmd.Case{
		Name:  "csv_unknown_format_rejected",
		NoVCR: true,
		Args:  []string{"", "source", "--format", "unknown-format", "./testdata/locks-many/composer.lock"},
		Exit:  127,
	}

	stdout, stderr := testcmd.RunAndNormalize(t, tc)

	if strings.TrimSpace(stdout) != "" {
		t.Errorf("rejected format must not write to stdout, got:\n%s", stdout)
	}

	if !strings.Contains(stderr, "unsupported output format") {
		t.Errorf("expected rejection error on stderr, got:\n%s", stderr)
	}

	if !strings.Contains(stderr, "csv") {
		t.Errorf("error message should list csv among the valid formats, got:\n%s", stderr)
	}
}

func TestCommand_CSVOutput_WritesToOutputFile(t *testing.T) {
	t.Parallel()

	testDir := testutility.CreateTestDir(t)
	outputFile := testDir + "/report.csv"

	tc := testcmd.Case{
		Name:         "csv_output_file",
		CassetteName: "TestCommand_Empty_sarif_output",
		Args:         []string{"", "source", "--format", "csv", "--output-file", outputFile, "./testdata/locks-many/composer.lock"},
		Exit:         0,
	}

	stdout, _ := testcmd.RunAndNormalize(t, tc)

	if strings.TrimSpace(stdout) != "" {
		t.Errorf("expected no stdout when writing to a file, got:\n%s", stdout)
	}

	raw, err := os.ReadFile(outputFile)
	if err != nil {
		t.Fatalf("failed to read output file: %v", err)
	}

	contents := string(raw)
	records := parseTestCSV(t, contents)

	if len(records) != 1 {
		t.Fatalf("expected header-only CSV file, got %d records", len(records))
	}

	if records[0][0] != "Source" {
		t.Errorf("unexpected CSV header in file: %#v", records[0])
	}
}
