package scan

import (
	"testing"

	"github.com/fecailabs/ajar/internal/probe"
)

func TestReflectedWithCredentialsIsCritical(t *testing.T) {
	origin := probe.Origin{Value: "https://ajar1234.example", Class: "arbitrary"}
	finding, ok := evaluate("https://t/", "t", origin, "https://ajar1234.example", true)
	if !ok || finding.Severity != "critical" {
		t.Fatalf("want critical, got %q ok=%v", finding.Severity, ok)
	}
}

func TestReflectedNoCredentialsIsHigh(t *testing.T) {
	origin := probe.Origin{Value: "https://ajar1234.example", Class: "arbitrary"}
	finding, ok := evaluate("https://t/", "t", origin, "https://ajar1234.example", false)
	if !ok || finding.Severity != "high" {
		t.Fatalf("want high, got %q ok=%v", finding.Severity, ok)
	}
}

func TestNullOrigin(t *testing.T) {
	origin := probe.Origin{Value: "null", Class: "null"}
	finding, ok := evaluate("https://t/", "t", origin, "null", true)
	if !ok || finding.Severity != "critical" {
		t.Fatalf("want critical, got %q ok=%v", finding.Severity, ok)
	}
}

func TestWildcard(t *testing.T) {
	origin := probe.Origin{Value: "https://ajar1234.example", Class: "arbitrary"}
	finding, ok := evaluate("https://t/", "t", origin, "*", false)
	if !ok || finding.Severity != "info" || finding.Class != "wildcard" {
		t.Fatalf("want info/wildcard, got %q/%q ok=%v", finding.Severity, finding.Class, ok)
	}
}

func TestDowngradeIsMediumWithoutCreds(t *testing.T) {
	origin := probe.Origin{Value: "http://t", Class: "downgrade"}
	finding, ok := evaluate("https://t/", "t", origin, "http://t", false)
	if !ok || finding.Severity != "medium" {
		t.Fatalf("want medium, got %q ok=%v", finding.Severity, ok)
	}
}

func TestSubdomainIsMedium(t *testing.T) {
	origin := probe.Origin{Value: "https://sub.t", Class: "subdomain"}
	finding, ok := evaluate("https://t/", "t", origin, "https://sub.t", false)
	if !ok || finding.Severity != "medium" {
		t.Fatalf("want medium, got %q ok=%v", finding.Severity, ok)
	}
}

func TestThirdPartyReflection(t *testing.T) {
	origin := probe.Origin{Value: "https://ajar1234.example", Class: "arbitrary"}
	finding, ok := evaluate("https://shop.example/", "shop.example", origin, "https://trusted-partner.test", false)
	if !ok || finding.Class != "third-party" || finding.Severity != "medium" {
		t.Fatalf("want third-party/medium, got %q/%q ok=%v", finding.Class, finding.Severity, ok)
	}
}

func TestNoReflectionNoFinding(t *testing.T) {
	origin := probe.Origin{Value: "https://ajar1234.example", Class: "arbitrary"}
	if _, ok := evaluate("https://t/", "t", origin, "", false); ok {
		t.Fatal("did not expect a finding when no ACAO header is present")
	}
}

func TestDotReplacement(t *testing.T) {
	origins := probe.Origins("https://api.shop.example/x")
	var sawDot bool
	for _, origin := range origins {
		if origin.Class == "regex-dot" {
			sawDot = true
		}
	}
	if !sawDot {
		t.Fatal("expected a regex-dot probe for a multi-label host")
	}
}
