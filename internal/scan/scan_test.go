package scan

import (
	"testing"

	"github.com/fecailabs/ajar/internal/probe"
)

func TestReflectedWithCredentialsIsCritical(t *testing.T) {
	origin := probe.Origin{Value: "https://ajar1234.example", Class: "arbitrary"}
	finding, ok := evaluate("https://t/", origin, "https://ajar1234.example", true)
	if !ok || finding.Severity != "critical" {
		t.Fatalf("want critical, got %q ok=%v", finding.Severity, ok)
	}
}

func TestReflectedNoCredentialsIsHigh(t *testing.T) {
	origin := probe.Origin{Value: "https://ajar1234.example", Class: "arbitrary"}
	finding, ok := evaluate("https://t/", origin, "https://ajar1234.example", false)
	if !ok || finding.Severity != "high" {
		t.Fatalf("want high, got %q ok=%v", finding.Severity, ok)
	}
}

func TestNullOrigin(t *testing.T) {
	origin := probe.Origin{Value: "null", Class: "null"}
	finding, ok := evaluate("https://t/", origin, "null", true)
	if !ok || finding.Severity != "critical" {
		t.Fatalf("want critical, got %q ok=%v", finding.Severity, ok)
	}
}

func TestWildcard(t *testing.T) {
	origin := probe.Origin{Value: "https://ajar1234.example", Class: "arbitrary"}
	finding, ok := evaluate("https://t/", origin, "*", false)
	if !ok || finding.Severity != "info" {
		t.Fatalf("want info, got %q ok=%v", finding.Severity, ok)
	}
}

func TestNoReflectionNoFinding(t *testing.T) {
	origin := probe.Origin{Value: "https://ajar1234.example", Class: "arbitrary"}
	if _, ok := evaluate("https://t/", origin, "https://legit.example", false); ok {
		t.Fatal("did not expect a finding when the origin is not reflected")
	}
	if _, ok := evaluate("https://t/", origin, "", false); ok {
		t.Fatal("did not expect a finding when no ACAO header is present")
	}
}

func TestSubdomainIsMedium(t *testing.T) {
	origin := probe.Origin{Value: "https://sub.t", Class: "subdomain"}
	finding, ok := evaluate("https://t/", origin, "https://sub.t", false)
	if !ok || finding.Severity != "medium" {
		t.Fatalf("want medium, got %q ok=%v", finding.Severity, ok)
	}
}
