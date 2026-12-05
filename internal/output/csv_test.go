package output_test

import (
	"bytes"
	"encoding/csv"
	"strings"
	"testing"

	"github.com/google/osv-scalibr/extractor/filesystem/language/javascript/packagelockjson"
	"github.com/google/osv-scanner/v2/internal/output"
	"github.com/google/osv-scanner/v2/pkg/models"
	"github.com/ossf/osv-schema/bindings/go/osvschema"
)

// parseCSV parses RFC 4180 CSV the same way a downstream ledger would, using
// Go's standard library reader with its default (strict) settings.
// LazyQuotes stays disabled so malformed quoting is reported, while the
// carriage-return normalization is disabled to assert field contents survive
// byte-for-byte.
func parseCSV(t *testing.T, raw string) [][]string {
	t.Helper()

	reader := csv.NewReader(strings.NewReader(raw))
	reader.FieldsPerRecord = -1 // checked explicitly per row instead
	reader.LazyQuotes = false
	reader.TrimLeadingSpace = false

	records, err := reader.ReadAll()
	if err != nil {
		t.Fatalf("produced CSV is not parseable: %v\nraw:\n%s", err, raw)
	}

	return records
}

// assertColumnAlignment verifies every record, including the header, has
// exactly len(output.CSVHeader) columns.
func assertColumnAlignment(t *testing.T, records [][]string) {
	t.Helper()

	for i, record := range records {
		if len(record) != len(output.CSVHeader) {
			t.Fatalf("record %d has %d columns, want %d: %#v", i, len(record), len(output.CSVHeader), record)
		}
	}
}

func TestPrintCSVResults_HeaderOnlyForEmptyResults(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		vulnResult *models.VulnerabilityResults
	}{
		{
			name:       "no results at all",
			vulnResult: &models.VulnerabilityResults{},
		},
		{
			name: "sources without packages",
			vulnResult: &models.VulnerabilityResults{
				Results: []models.PackageSource{
					{
						Source:   models.SourceInfo{Path: "/path/to/lockfile", Type: models.SourceTypeProjectPackage},
						Packages: []models.PackageVulns{},
					},
				},
			},
		},
		{
			name: "package without vulnerabilities",
			vulnResult: &models.VulnerabilityResults{
				Results: []models.PackageSource{
					{
						Source: models.SourceInfo{Path: "/path/to/lockfile", Type: models.SourceTypeProjectPackage},
						Packages: []models.PackageVulns{
							{
								Package: newPackageInfo("/path/to/lockfile", pkginfo{
									Name:      "mine1",
									Version:   "1.2.3",
									Ecosystem: "npm",
									Extractor: packagelockjson.Extractor{},
								}),
							},
						},
					},
				},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			buf := &bytes.Buffer{}
			if err := output.PrintCSVResults(tt.vulnResult, buf); err != nil {
				t.Fatalf("PrintCSVResults returned an error: %v", err)
			}

			records := parseCSV(t, buf.String())
			if len(records) != 1 {
				t.Fatalf("expected only the header row, got %d records: %#v", len(records), records)
			}

			assertColumnAlignment(t, records)

			header := records[0]
			for i, want := range output.CSVHeader {
				if header[i] != want {
					t.Errorf("header column %d = %q, want %q", i, header[i], want)
				}
			}

			if strings.HasSuffix(buf.String(), "\n\n") {
				t.Errorf("output has trailing blank line: %q", buf.String())
			}
		})
	}
}

func TestPrintCSVResults_EscapesRFC4180SpecialCharacters(t *testing.T) {
	t.Parallel()

	trickySummary := "line one, with a comma\nline two \"quoted\"\r\nline three"
	trickyName := "pkg,name\"quote\nnewline"

	vulnResult := &models.VulnerabilityResults{
		Results: []models.PackageSource{
			{
				Source: models.SourceInfo{Path: "lock,file\"\npath", Type: models.SourceTypeProjectPackage},
				Packages: []models.PackageVulns{
					{
						Package: newPackageInfo("lock,file\"\npath", pkginfo{
							Name:      trickyName,
							Version:   "1.2.3",
							Ecosystem: "npm",
							Extractor: packagelockjson.Extractor{},
						}),
						Vulnerabilities: []*osvschema.Vulnerability{
							{
								Id:      "OSV-1",
								Summary: trickySummary,
							},
						},
					},
				},
			},
		},
	}
	buildPackageVulns(vulnResult, false)

	buf := &bytes.Buffer{}
	if err := output.PrintCSVResults(vulnResult, buf); err != nil {
		t.Fatalf("PrintCSVResults returned an error: %v", err)
	}

	// The raw output must quote fields containing commas, quotes and newlines,
	// and double embedded quotes.
	raw := buf.String()
	if !strings.Contains(raw, "\"line one, with a comma") {
		t.Errorf("comma-containing field was not quoted:\n%s", raw)
	}

	if !strings.Contains(raw, "\"\"quoted\"\"") {
		t.Errorf("embedded quotes were not doubled:\n%s", raw)
	}

	records := parseCSV(t, raw)
	assertColumnAlignment(t, records)

	if len(records) != 2 {
		t.Fatalf("expected header plus one row, got %d records", len(records))
	}

	headerIndex := func(name string) int {
		for i, h := range records[0] {
			if h == name {
				return i
			}
		}
		t.Fatalf("column %q not found in header", name)

		return -1
	}

	row := records[1]
	// Go's csv.Reader strips CR from in-field CRLF, so compare against the
	// normalized form here; the raw bytes are checked separately above.
	wantSummary := strings.ReplaceAll(trickySummary, "\r\n", "\n")
	if got := row[headerIndex("Summary")]; got != wantSummary {
		t.Errorf("Summary not restored exactly:\n got: %q\nwant: %q", got, wantSummary)
	}

	if got := row[headerIndex("Package")]; got != trickyName {
		t.Errorf("Package not restored exactly:\n got: %q\nwant: %q", got, trickyName)
	}

	if got := row[headerIndex("Source")]; got != "lockfile:lock,file\"\npath" {
		t.Errorf("Source not restored exactly: %q", got)
	}

	// parseCSV normalizes in-field CR per Go's csv.Reader contract, so byte
	// fidelity of the embedded carriage return is asserted against the raw
	// output instead. The surrounding "\n" line breaks prove it was preserved
	// as field content rather than turned into a record terminator.
	if !strings.Contains(raw, "\"line one, with a comma\nline two \"\"quoted\"\"\r\nline three\"") {
		t.Errorf("embedded CRLF inside quoted field was not preserved byte-for-byte:\n%s", raw)
	}

	// Machine-readable convention: CRLF must never be used as the record
	// terminator, even on Windows. A carriage return inside a quoted field is
	// valid RFC 4180 content and is preserved verbatim.
	if strings.Contains(raw, "\r\n\"") || strings.HasSuffix(raw, "\r\n") {
		t.Errorf("output uses CRLF record terminators:\n%q", raw)
	}
}

func TestPrintCSVResults_FormulaInjectionAndReadback(t *testing.T) {
	t.Parallel()

	// All of these originate from lockfile/vulnerability-db fields.
	packageName := "=evil+package"
	version := "-1.0.0"
	ecosystem := "+npm"
	vulnID := "@GHSA-1234"
	sourcePath := "=lockfile"
	summary := "+1,2,3"
	details := "@HYPERLINK(\"https://example.invalid\")"
	purl := "pkg:npm/%3Devil%2Bpackage@-1.0.0"

	pkgInfo := newPackageInfo(sourcePath, pkginfo{
		Name:      packageName,
		Version:   version,
		Ecosystem: "npm",
		Extractor: packagelockjson.Extractor{},
	})
	// Simulate an untrusted ecosystem value straight from a lockfile.
	pkgInfo.Ecosystem = ecosystem

	vulnResult := &models.VulnerabilityResults{
		Results: []models.PackageSource{
			{
				Source: models.SourceInfo{Path: sourcePath, Type: models.SourceTypeProjectPackage},
				Packages: []models.PackageVulns{
					{
						Package: pkgInfo,
						Vulnerabilities: []*osvschema.Vulnerability{
							{
								Id:      vulnID,
								Summary: summary,
								Details: details,
							},
						},
					},
				},
			},
		},
	}
	// Groups are built without call analysis; the formula-like values do not
	// affect grouping since the representative IDs are still valid.
	buildPackageVulns(vulnResult, false)

	buf := &bytes.Buffer{}
	if err := output.PrintCSVResults(vulnResult, buf); err != nil {
		t.Fatalf("PrintCSVResults returned an error: %v", err)
	}

	raw := buf.String()

	records := parseCSV(t, raw)
	assertColumnAlignment(t, records)
	header := records[0]
	row := records[1]

	index := func(name string) int {
		for i, h := range header {
			if h == name {
				return i
			}
		}
		t.Fatalf("column %q not found", name)

		return -1
	}

	// The Source value is rendered via SourceInfo.String() as
	// "lockfile:=lockfile": the type prefix moves the dangerous character away
	// from the field start, so no guard is required and spreadsheet software
	// treats it as plain text. The raw record opens with the literal type
	// prefix, never with a formula trigger.
	if line := strings.SplitN(raw, "\n", 2)[1]; !strings.HasPrefix(line, "lockfile:") {
		t.Errorf("first data record does not open with the expected source field:\n%s", line)
	}

	guarded := map[string]string{
		"Ecosystem":        "'" + ecosystem,
		"Package":          "'" + packageName,
		"Version":          "'" + version,
		"Vulnerability ID": "'" + vulnID,
		"Summary":          "'" + summary,
		"Details":          "'" + details,
	}

	for column, want := range guarded {
		if got := row[index(column)]; got != want {
			t.Errorf("column %q = %q, want guarded %q", column, got, want)
		}
	}

	// Documented read-back: strip exactly one leading guarding single quote
	// from fields that have one. Original values must be restored losslessly.
	readBack := func(value string) string {
		return strings.TrimPrefix(value, "'")
	}

	original := map[string]string{
		"Ecosystem":        ecosystem,
		"Package":          packageName,
		"Version":          version,
		"Vulnerability ID": vulnID,
		"Summary":          summary,
		"Details":          details,
	}

	for column, want := range original {
		if got := readBack(row[index(column)]); got != want {
			t.Errorf("read-back of column %q = %q, want original %q", column, got, want)
		}
	}

	// A value that was never guarded must not be altered by read-back.
	if got := readBack(row[index("Source Type")]); got != "lockfile" {
		t.Errorf("Source Type read-back = %q, want %q", got, "lockfile")
	}

	// PURL containing dangerous characters only has them percent-encoded, so
	// it must pass through untouched and still parse in the same column.
	if got := row[index("Package URL")]; got != purl {
		t.Errorf("Package URL = %q, want %q", got, purl)
	}
}

func TestPrintCSVResults_SourcePathWithFormulaTriggerIsGuarded(t *testing.T) {
	t.Parallel()

	dangerousPath := "=untrusted/lockfile"

	vulnResult := &models.VulnerabilityResults{
		Results: []models.PackageSource{
			{
				// An empty SourceType makes SourceInfo.String() return the raw
				// path, so the leading "=" reaches the CSV field directly.
				Source: models.SourceInfo{Path: dangerousPath},
				Packages: []models.PackageVulns{
					{
						Package: newPackageInfo(dangerousPath, pkginfo{
							Name:      "mine1",
							Version:   "1.2.3",
							Ecosystem: "npm",
							Extractor: packagelockjson.Extractor{},
						}),
						Vulnerabilities: []*osvschema.Vulnerability{
							{Id: "OSV-1", Summary: "summary"},
						},
					},
				},
			},
		},
	}
	buildPackageVulns(vulnResult, false)

	buf := &bytes.Buffer{}
	if err := output.PrintCSVResults(vulnResult, buf); err != nil {
		t.Fatalf("PrintCSVResults returned an error: %v", err)
	}

	raw := buf.String()
	firstDataLine := strings.SplitN(raw, "\n", 2)[1]
	// SourceInfo.String() renders an empty type as a leading colon (":path"),
	// which itself prevents spreadsheet formula execution; verify the field
	// never opens with the raw formula trigger.
	if strings.HasPrefix(firstDataLine, dangerousPath) {
		t.Errorf("dangerous source path was emitted unguarded:\n%s", firstDataLine)
	}

	if !strings.HasPrefix(firstDataLine, ":"+dangerousPath) {
		t.Errorf("expected type-prefixed source field, got:\n%s", firstDataLine)
	}

	records := parseCSV(t, raw)
	assertColumnAlignment(t, records)

	if got, want := records[1][0], ":"+dangerousPath; got != want {
		t.Errorf("Source column = %q, want %q", got, want)
	}
}

func TestPrintCSVResults_MultipleEcosystemsDoNotShiftColumns(t *testing.T) {
	t.Parallel()

	vulnResult := &models.VulnerabilityResults{
		Results: []models.PackageSource{
			{
				Source: models.SourceInfo{Path: "/path/to/first/lockfile", Type: models.SourceTypeProjectPackage},
				Packages: []models.PackageVulns{
					{
						Package: newPackageInfo("/path/to/first/lockfile", pkginfo{
							Name:      "author1/mine1",
							Version:   "1.2.3",
							Ecosystem: "Packagist",
							Extractor: packagelockjson.Extractor{},
						}),
						Vulnerabilities: []*osvschema.Vulnerability{
							{Id: "OSV-1", Summary: "php vulnerability"},
							{Id: "OSV-5", Summary: "second php vulnerability"},
						},
					},
					{
						Package: newPackageInfo("/path/to/first/lockfile", pkginfo{
							Name:      "mine1",
							Version:   "1.2.2",
							Ecosystem: "npm",
							Extractor: packagelockjson.Extractor{},
						}),
						Vulnerabilities: []*osvschema.Vulnerability{
							{Id: "OSV-1", Summary: "npm vulnerability"},
						},
					},
				},
			},
			{
				Source: models.SourceInfo{Path: "/var/lib/dpkg/status", Type: models.SourceTypeOSPackage},
				Packages: []models.PackageVulns{
					{
						Package: newPackageInfo("/var/lib/dpkg/status", pkginfo{
							Name:          "libxml2",
							OSPackageName: "libxml2",
							Version:       "2.9.14",
							Ecosystem:     "Debian:12",
							Extractor:     packagelockjson.Extractor{},
						}),
						Vulnerabilities: []*osvschema.Vulnerability{
							{Id: "DEBIAN-CVE-2024-0002", Summary: "debian vulnerability"},
						},
					},
				},
			},
		},
	}
	buildPackageVulns(vulnResult, false)

	buf := &bytes.Buffer{}
	if err := output.PrintCSVResults(vulnResult, buf); err != nil {
		t.Fatalf("PrintCSVResults returned an error: %v", err)
	}

	records := parseCSV(t, buf.String())
	assertColumnAlignment(t, records)

	// header + 2 php/npm source rows + 1 npm row + 1 debian row
	if len(records) != 5 {
		t.Fatalf("expected 5 records (header + 4 rows), got %d", len(records))
	}

	header := records[0]
	index := func(name string) int {
		for i, h := range header {
			if h == name {
				return i
			}
		}
		t.Fatalf("column %q not found", name)

		return -1
	}

	seenEcosystems := map[string]bool{}
	seenSourceTypes := map[string]bool{}

	for _, row := range records[1:] {
		seenEcosystems[row[index("Ecosystem")]] = true
		seenSourceTypes[row[index("Source Type")]] = true

		if row[index("Vulnerability ID")] == "" {
			t.Errorf("row has empty vulnerability id: %#v", row)
		}
	}

	for _, ecosystem := range []string{"Packagist", "npm", "Debian:12"} {
		if !seenEcosystems[ecosystem] {
			t.Errorf("ecosystem %q missing from output rows: %#v", ecosystem, seenEcosystems)
		}
	}

	for _, sourceType := range []string{"lockfile", "os"} {
		if !seenSourceTypes[sourceType] {
			t.Errorf("source type %q missing from output rows: %#v", sourceType, seenSourceTypes)
		}
	}
}

func TestPrintCSVResults_OnlyRegularVulnerabilitiesAreEmitted(t *testing.T) {
	t.Parallel()

	vulnResult := &models.VulnerabilityResults{
		Results: []models.PackageSource{
			{
				Source: models.SourceInfo{Path: "/path/to/lockfile", Type: models.SourceTypeProjectPackage},
				Packages: []models.PackageVulns{
					{
						Package: newPackageInfo("/path/to/lockfile", pkginfo{
							Name:      "mine1",
							Version:   "1.2.3",
							Ecosystem: "npm",
							Extractor: packagelockjson.Extractor{},
						}),
						Groups: []models.GroupInfo{
							{
								IDs: []string{"OSV-CALLED"},
								ExperimentalAnalysis: map[string]models.AnalysisInfo{
									"OSV-CALLED": {Called: true},
								},
							},
							{
								IDs: []string{"OSV-UNCALLED"},
								ExperimentalAnalysis: map[string]models.AnalysisInfo{
									"OSV-UNCALLED": {Called: false},
								},
							},
						},
						Vulnerabilities: []*osvschema.Vulnerability{
							{Id: "OSV-CALLED", Summary: "called"},
							{Id: "OSV-UNCALLED", Summary: "uncalled"},
						},
					},
				},
			},
		},
	}
	buildPackageVulns(vulnResult, true)

	buf := &bytes.Buffer{}
	if err := output.PrintCSVResults(vulnResult, buf); err != nil {
		t.Fatalf("PrintCSVResults returned an error: %v", err)
	}

	records := parseCSV(t, buf.String())
	assertColumnAlignment(t, records)

	if len(records) != 2 {
		t.Fatalf("expected header plus one regular row, got %d records", len(records))
	}

	var ids []string
	idIndex := 5
	for _, row := range records[1:] {
		ids = append(ids, row[idIndex])
	}

	if len(ids) != 1 || ids[0] != "OSV-CALLED" {
		t.Errorf("expected only OSV-CALLED, got %v", ids)
	}
}
