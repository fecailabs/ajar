package output

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/fecailabs/ajar/internal/scan"
)

type Writer struct {
	target io.Writer
	color  bool
	json   bool
}

func New(target io.Writer, color, asJSON bool) *Writer {
	return &Writer{target: target, color: color, json: asJSON}
}

func (w *Writer) Report(findings []scan.Finding) error {
	if w.json {
		encoder := json.NewEncoder(w.target)
		encoder.SetIndent("", "  ")
		return encoder.Encode(findings)
	}
	for _, item := range findings {
		fmt.Fprintf(w.target, "%s %s\n", w.tag(item.Severity), item.URL)
		fmt.Fprintf(w.target, "    origin %s -> allow-origin %s (credentials %t)\n", item.Origin, item.Allowed, item.Credentials)
		if item.Methods != "" {
			fmt.Fprintf(w.target, "    allow-methods %s\n", item.Methods)
		}
		fmt.Fprintf(w.target, "    %s\n", item.Detail)
	}
	return nil
}

func (w *Writer) Summary(count, targets int) {
	fmt.Fprintf(w.target, "%d finding(s) across %d target(s)\n", count, targets)
}

func (w *Writer) tag(severity string) string {
	label := strings.ToUpper(severity)
	if !w.color {
		return "[" + label + "]"
	}
	code := "36"
	switch severity {
	case "critical", "high":
		code = "31"
	case "medium":
		code = "33"
	}
	return "\x1b[" + code + "m[" + label + "]\x1b[0m"
}
