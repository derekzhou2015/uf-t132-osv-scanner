package reporter_test

import (
	"bytes"
	"encoding/csv"
	"strings"
	"testing"

	"github.com/google/osv-scanner/v2/internal/reporter"
	"github.com/google/osv-scanner/v2/pkg/models"
	"github.com/ossf/osv-schema/bindings/go/osvschema"
)

func TestFormat_IncludesCSV(t *testing.T) {
	t.Parallel()

	found := false

	for _, f := range reporter.Format() {
		if f == "csv" {
			found = true
		}
	}

	if !found {
		t.Errorf("csv is not registered in reporter.Format(): %v", reporter.Format())
	}
}

func TestIsMachineReadable(t *testing.T) {
	t.Parallel()

	machineReadable := []string{"csv", "json", "sarif", "cyclonedx-1-5", "spdx-2-3", "gh-annotations", "html"}
	for _, format := range machineReadable {
		if !reporter.IsMachineReadable(format) {
			t.Errorf("IsMachineReadable(%q) = false, want true", format)
		}
	}

	humanReadable := []string{"table", "vertical", "markdown"}
	for _, format := range humanReadable {
		if reporter.IsMachineReadable(format) {
			t.Errorf("IsMachineReadable(%q) = true, want false", format)
		}
	}
}

func TestPrintResult_CSVHeaderOnlyForEmptyResults(t *testing.T) {
	t.Parallel()

	stdout := &bytes.Buffer{}

	if err := reporter.PrintResult(&models.VulnerabilityResults{}, "csv", stdout, 0, false); err != nil {
		t.Fatalf("csv reporter returned an error for empty results: %v", err)
	}

	reader := csv.NewReader(strings.NewReader(stdout.String()))
	records, err := reader.ReadAll()
	if err != nil {
		t.Fatalf("csv output is not parseable: %v", err)
	}

	if len(records) != 1 {
		t.Fatalf("expected only the header row, got %d records", len(records))
	}

	if len(records[0]) == 0 || records[0][0] != "Source" {
		t.Errorf("unexpected header: %#v", records[0])
	}
}

func TestPrintResult_CSVWritesRows(t *testing.T) {
	t.Parallel()

	vulnResult := &models.VulnerabilityResults{
		Results: []models.PackageSource{
			{
				Source: models.SourceInfo{Path: "/path/to/lockfile", Type: models.SourceTypeProjectPackage},
				Packages: []models.PackageVulns{
					{
						Package: models.PackageInfo{
							Name:      "mine1",
							Version:   "1.2.3",
							Ecosystem: "npm",
						},
						Vulnerabilities: []*osvschema.Vulnerability{
							{Id: "OSV-1", Summary: "Something scary!"},
						},
					},
				},
			},
		},
	}

	stdout := &bytes.Buffer{}

	if err := reporter.PrintResult(vulnResult, "csv", stdout, 0, false); err != nil {
		t.Fatalf("csv reporter returned an error: %v", err)
	}

	reader := csv.NewReader(strings.NewReader(stdout.String()))
	records, err := reader.ReadAll()
	if err != nil {
		t.Fatalf("csv output is not parseable: %v", err)
	}

	if len(records) != 2 {
		t.Fatalf("expected header plus one row, got %d records:\n%s", len(records), stdout.String())
	}

	header := records[0]
	idIndex := indexOf(t, header, "Vulnerability ID")

	if got := records[1][idIndex]; got != "OSV-1" {
		t.Errorf("Vulnerability ID = %q, want %q", got, "OSV-1")
	}
}

// TestPrintResult_CSVColumnSetIsStable pins the exact column set so an
// accidental change to the shared CSV schema fails both entry points at once.
func TestPrintResult_CSVColumnSetIsStable(t *testing.T) {
	t.Parallel()

	wantColumns := []string{
		"Source",
		"Ecosystem",
		"Package",
		"Version",
		"Commit",
		"Vulnerability ID",
		"Aliases",
		"Severity",
		"Fixed Version",
		"Summary",
		"Details",
		"References",
		"Package URL",
		"Source Type",
	}

	stdout := &bytes.Buffer{}

	if err := reporter.PrintResult(&models.VulnerabilityResults{}, "csv", stdout, 0, false); err != nil {
		t.Fatalf("csv reporter returned an error: %v", err)
	}

	reader := csv.NewReader(strings.NewReader(stdout.String()))
	records, err := reader.ReadAll()
	if err != nil {
		t.Fatalf("csv output is not parseable: %v", err)
	}

	if len(records[0]) != len(wantColumns) {
		t.Fatalf("got %d columns, want %d: %#v", len(records[0]), len(wantColumns), records[0])
	}

	for i, want := range wantColumns {
		if records[0][i] != want {
			t.Errorf("column %d = %q, want %q", i, records[0][i], want)
		}
	}
}

func TestPrintResult_UnknownFormatStillRejected(t *testing.T) {
	t.Parallel()

	stdout := &bytes.Buffer{}

	err := reporter.PrintResult(&models.VulnerabilityResults{}, "not-a-real-format", stdout, 0, false)
	if err == nil {
		t.Fatal("expected an error for an unknown format, got nil")
	}

	if !strings.Contains(err.Error(), "not a valid format") {
		t.Errorf("error %q does not contain the expected rejection message", err.Error())
	}

	if stdout.Len() != 0 {
		t.Errorf("rejected format must not write any output, got: %q", stdout.String())
	}
}

func TestPrintResult_CSVRejectsFormulaTriggers(t *testing.T) {
	t.Parallel()

	vulnResult := &models.VulnerabilityResults{
		Results: []models.PackageSource{
			{
				Source: models.SourceInfo{Path: "/path/to/lockfile", Type: models.SourceTypeProjectPackage},
				Packages: []models.PackageVulns{
					{
						Package: models.PackageInfo{
							Name:      "=evil-package",
							Version:   "1.2.3",
							Ecosystem: "npm",
						},
						Vulnerabilities: []*osvschema.Vulnerability{
							{Id: "OSV-1", Summary: "=cmd|' /c calc'!A1"},
						},
					},
				},
			},
		},
	}

	stdout := &bytes.Buffer{}

	if err := reporter.PrintResult(vulnResult, "csv", stdout, 0, false); err != nil {
		t.Fatalf("csv reporter returned an error: %v", err)
	}

	records, err := csv.NewReader(strings.NewReader(stdout.String())).ReadAll()
	if err != nil {
		t.Fatalf("csv output is not parseable: %v", err)
	}

	header := records[0]
	packageIndex := indexOf(t, header, "Package")
	summaryIndex := indexOf(t, header, "Summary")

	if got := records[1][packageIndex]; got != "'=evil-package" {
		t.Errorf("Package = %q, want guarded value", got)
	}

	if got := records[1][summaryIndex]; got != "'=cmd|' /c calc'!A1" {
		t.Errorf("Summary = %q, want guarded value", got)
	}
}

func indexOf(t *testing.T, header []string, name string) int {
	t.Helper()

	for i, h := range header {
		if h == name {
			return i
		}
	}

	t.Fatalf("column %q not found in header %#v", name, header)

	return -1
}
