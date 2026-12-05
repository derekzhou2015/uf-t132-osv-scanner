package output

import (
	"encoding/csv"
	"io"
	"slices"
	"strings"

	"github.com/google/osv-scanner/v2/internal/grouper"
	"github.com/google/osv-scanner/v2/internal/identifiers"
	"github.com/google/osv-scanner/v2/internal/utility/severity"
	"github.com/google/osv-scanner/v2/pkg/models"
	"github.com/ossf/osv-schema/bindings/go/osvschema"
)

// CSVHeader is the ordered set of columns written by the CSV output of both
// the osv-scanner scan entry point and the osv-reporter entry point. The two
// entry points must always emit the same columns in the same order.
var CSVHeader = []string{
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

// formulaInjectionPrefixes lists the leading characters that spreadsheet
// applications interpret as the start of a formula.
var formulaInjectionPrefixes = []string{"=", "+", "-", "@"}

// sanitizeCSVField neutralizes spreadsheet formula injection for values that
// originate from untrusted inputs (lockfiles and vulnerability databases).
//
// A value that starts with one of the formula trigger characters ("=", "+",
// "-", "@"), also after leading tabs or carriage returns, is prefixed with a
// single quote so that spreadsheet applications treat it as literal text.
//
// The transformation is reversible: consumers following the documented
// read-back procedure strip exactly one such guarding single quote to
// reconstruct the original value, and RFC 4180 quoting means the guard never
// alters the column layout.
func sanitizeCSVField(value string) string {
	trimmed := strings.TrimLeft(value, "\t\r")
	for _, prefix := range formulaInjectionPrefixes {
		if strings.HasPrefix(trimmed, prefix) {
			return "'" + value
		}
	}

	return value
}

// csvJoin joins multi-valued fields with "; ". Individual values may contain
// commas, quotes and newlines, all of which the CSV writer escapes per
// RFC 4180, so the separator never causes columns to shift.
func csvJoin(values []string) string {
	return strings.Join(values, "; ")
}

// PrintCSVResults writes the vulnerability results to the provided writer as
// RFC 4180 compliant CSV.
//
// Each regular (called and not unimportant) vulnerability produces one row.
// Results with no vulnerabilities still produce the header row, and packages
// without vulnerabilities produce no rows. Fields sourced from lockfiles and
// vulnerability databases are sanitized against spreadsheet formula injection
// before being written.
func PrintCSVResults(vulnResult *models.VulnerabilityResults, outputWriter io.Writer) error {
	writer := csv.NewWriter(outputWriter)
	// Use LF line endings explicitly so the output is identical on Windows
	// and POSIX systems and stays a clean machine-readable stream.
	writer.UseCRLF = false

	if err := writer.Write(CSVHeader); err != nil {
		return err
	}

	for _, packageSource := range vulnResult.Results {
		for _, packageVulns := range packageSource.Packages {
			for _, row := range buildCSVRows(packageSource, packageVulns) {
				if err := writer.Write(row); err != nil {
					return err
				}
			}
		}
	}

	writer.Flush()

	return writer.Error()
}

// buildCSVRows turns the regular vulnerability groups of a single package into
// CSV rows, sorted by vulnerability ID so the output is deterministic.
func buildCSVRows(packageSource models.PackageSource, packageVulns models.PackageVulns) [][]string {
	vulnsByID := make(map[string]*osvschema.Vulnerability, len(packageVulns.Vulnerabilities))
	for _, vuln := range packageVulns.Vulnerabilities {
		vulnsByID[vuln.GetId()] = vuln
	}

	groups := grouper.Build(packageVulns, false)
	grouper.CopyAnalysis(packageVulns.Groups, groups)

	rows := make([][]string, 0, len(groups))

	for _, group := range groups {
		if !group.IsCalled() || group.IsGroupUnimportant() {
			continue
		}

		rows = append(rows, buildCSVRow(packageSource, packageVulns, group, vulnsByID[group.IDs[0]]))
	}

	slices.SortFunc(rows, func(a, b []string) int {
		return identifiers.IDSortFunc(a[5], b[5])
	})

	return rows
}

func buildCSVRow(
	packageSource models.PackageSource,
	packageVulns models.PackageVulns,
	group models.GroupInfo,
	vuln *osvschema.Vulnerability,
) []string {
	pkg := packageVulns.Package

	version := pkg.Version
	if version == "" && pkg.Commit != "" {
		version = pkg.Commit
	}

	severityScore := group.MaxSeverity
	// An unparsable (including empty) severity score is treated as unknown,
	// matching the behavior of the other output formats.
	if rating, _ := severity.CalculateRating(severityScore); rating == severity.UnknownRating {
		severityScore = "N/A"
	}

	summary, details := "", ""
	var references []string

	if vuln != nil {
		summary = vuln.GetSummary()
		details = vuln.GetDetails()
		for _, ref := range vuln.GetReferences() {
			references = append(references, ref.GetUrl())
		}
	}

	return []string{
		sanitizeCSVField(packageSource.Source.String()),
		sanitizeCSVField(pkg.Ecosystem),
		sanitizeCSVField(pkg.Name),
		sanitizeCSVField(version),
		sanitizeCSVField(pkg.Commit),
		sanitizeCSVField(group.IDs[0]),
		sanitizeCSVField(csvJoin(group.Aliases)),
		sanitizeCSVField(severityScore),
		sanitizeCSVField(csvFixedVersion(packageVulns, group)),
		sanitizeCSVField(summary),
		sanitizeCSVField(details),
		sanitizeCSVField(csvJoin(references)),
		sanitizeCSVField(pkg.PURL),
		// Source Type is a fixed enum produced by the scanner, not external
		// input, so it is written without formula-injection guarding.
		string(packageSource.Source.Type),
	}
}

// csvFixedVersion reports the next fixed version for the vulnerability group
// representative, or the UnfixedDescription marker when no fix exists.
func csvFixedVersion(packageVulns models.PackageVulns, group models.GroupInfo) string {
	representID := group.IDs[0]

	for _, vuln := range packageVulns.Vulnerabilities {
		if vuln.GetId() != representID {
			continue
		}

		fixable, fixedVersion := getNextFixVersion(
			vuln.GetAffected(),
			packageVulns.Package.Version,
			packageVulns.Package.Name,
			packageVulns.Package.Ecosystem,
		)

		if fixable {
			return fixedVersion
		}

		return UnfixedDescription
	}

	return UnfixedDescription
}
