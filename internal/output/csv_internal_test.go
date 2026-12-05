package output

import "testing"

func TestSanitizeCSVField_FormulaInjection(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		input string
		want  string
	}{
		{name: "equals prefix", input: "=1+1", want: "'=1+1"},
		{name: "plus prefix", input: "+CMD()", want: "'+CMD()"},
		{name: "minus prefix", input: "-1+2", want: "'-1+2"},
		{name: "at prefix", input: "@SUM(A1)", want: "'@SUM(A1)"},
		{name: "tab before equals", input: "\t=1+1", want: "'\t=1+1"},
		{name: "carriage return before plus", input: "\r+1", want: "'\r+1"},
		{name: "plain value untouched", input: "1.2.3", want: "1.2.3"},
		{name: "dash in the middle untouched", input: "1-2", want: "1-2"},
		{name: "empty string", input: "", want: ""},
		{name: "normal sentence", input: "Buffer overflow in parser", want: "Buffer overflow in parser"},
		{name: "single quote is not a trigger", input: "'already safe", want: "'already safe"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			if got := sanitizeCSVField(tt.input); got != tt.want {
				t.Errorf("sanitizeCSVField(%q) = %q, want %q", tt.input, got, tt.want)
			}
		})
	}
}

func TestCSVHeaderIsStable(t *testing.T) {
	t.Parallel()

	want := []string{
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

	if len(CSVHeader) != len(want) {
		t.Fatalf("CSVHeader has %d columns, want %d", len(CSVHeader), len(want))
	}

	for i := range want {
		if CSVHeader[i] != want[i] {
			t.Errorf("column %d = %q, want %q", i, CSVHeader[i], want[i])
		}
	}
}
