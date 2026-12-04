package scan

import (
	"net/url"
	"sort"
	"strings"
	"sync"

	"github.com/fecailabs/ajar/internal/httpx"
	"github.com/fecailabs/ajar/internal/probe"
)

type Finding struct {
	URL         string `json:"url"`
	Origin      string `json:"origin"`
	Allowed     string `json:"allow_origin"`
	Credentials bool   `json:"allow_credentials"`
	Methods     string `json:"allow_methods,omitempty"`
	Class       string `json:"class"`
	Severity    string `json:"severity"`
	Detail      string `json:"detail"`
}

type Options struct {
	Concurrency int
}

func Run(client *httpx.Client, targets []string, options Options) []Finding {
	concurrency := options.Concurrency
	if concurrency < 1 {
		concurrency = 1
	}
	semaphore := make(chan struct{}, concurrency)
	var mutex sync.Mutex
	var findings []Finding
	var waitGroup sync.WaitGroup

	for _, target := range targets {
		waitGroup.Add(1)
		semaphore <- struct{}{}
		go func(address string) {
			defer waitGroup.Done()
			defer func() { <-semaphore }()
			if finding, ok := inspect(client, address); ok {
				mutex.Lock()
				findings = append(findings, finding)
				mutex.Unlock()
			}
		}(target)
	}
	waitGroup.Wait()

	sort.Slice(findings, func(a, b int) bool {
		if rank(findings[a].Severity) != rank(findings[b].Severity) {
			return rank(findings[a].Severity) > rank(findings[b].Severity)
		}
		return findings[a].URL < findings[b].URL
	})
	return findings
}

func inspect(client *httpx.Client, target string) (Finding, bool) {
	host := probe.Host(target)
	var best Finding
	found := false
	for _, origin := range probe.Origins(target) {
		response, err := client.Get(target, origin.Value)
		if err != nil {
			continue
		}
		allow := response.Header.Get("Access-Control-Allow-Origin")
		credentials := credsFromGet(response)

		candidate, ok := evaluate(target, host, origin, allow, credentials)
		if !ok {
			continue
		}
		if candidate.Class != "wildcard" && candidate.Class != "third-party" {
			if preflight, preErr := client.Preflight(target, origin.Value); preErr == nil {
				if strings.EqualFold(preflight.Header.Get("Access-Control-Allow-Credentials"), "true") {
					candidate.Credentials = true
				}
				candidate.Methods = preflight.Header.Get("Access-Control-Allow-Methods")
				candidate.Severity = severityFor(candidate.Class, candidate.Credentials)
				candidate.Detail = detailFor(candidate.Class, candidate.Credentials)
			}
		}
		if !found || rank(candidate.Severity) > rank(best.Severity) {
			best = candidate
			found = true
		}
	}
	return best, found
}

func credsFromGet(response *httpx.Response) bool {
	return strings.EqualFold(response.Header.Get("Access-Control-Allow-Credentials"), "true")
}

func evaluate(target, host string, origin probe.Origin, allow string, credentials bool) (Finding, bool) {
	if allow == "" {
		return Finding{}, false
	}
	base := Finding{
		URL: target, Origin: origin.Value, Allowed: allow, Credentials: credentials, Class: origin.Class,
	}

	if allow == "*" {
		base.Class = "wildcard"
		base.Severity = "info"
		base.Detail = "wildcard origin is allowed; credentials cannot be used with it, but unauthenticated responses are world-readable"
		return base, true
	}

	if strings.EqualFold(allow, origin.Value) {
		base.Severity = severityFor(origin.Class, credentials)
		base.Detail = detailFor(origin.Class, credentials)
		return base, true
	}

	if thirdParty(host, allow) {
		return Finding{
			URL: target, Origin: origin.Value, Allowed: allow, Credentials: credentials,
			Class: "third-party", Severity: "medium",
			Detail: "the server reflects an unrelated origin (" + allow + "); content an attacker can place there can read responses",
		}, true
	}
	return Finding{}, false
}

func thirdParty(host, allow string) bool {
	parsed, err := url.Parse(allow)
	if err != nil {
		return false
	}
	other := strings.ToLower(parsed.Hostname())
	if other == "" {
		return false
	}
	return other != host && !strings.HasSuffix(other, "."+host) && !strings.HasSuffix(host, "."+other)
}

func severityFor(class string, credentials bool) string {
	switch class {
	case "subdomain":
		return "medium"
	case "port", "trailing-dot":
		if credentials {
			return "high"
		}
		return "medium"
	case "downgrade":
		if credentials {
			return "high"
		}
		return "medium"
	default:
		if credentials {
			return "critical"
		}
		return "high"
	}
}

func detailFor(class string, credentials bool) string {
	note := creds(credentials)
	switch class {
	case "null":
		return "the null origin is reflected" + note + "; a sandboxed iframe or data: document can read the response"
	case "subdomain":
		return "any subdomain origin is reflected" + note + "; a single subdomain takeover enables cross-origin reads"
	case "downgrade":
		return "the site's own http origin is reflected" + note + "; a network attacker can read responses over cleartext"
	case "port":
		return "an origin differing only by port is reflected" + note + "; the check ignores the port"
	case "prefix", "suffix":
		return "an attacker-controllable origin built around the host is reflected" + note + "; the server's prefix or suffix check is bypassable"
	case "regex-dot":
		return "an origin matching the host with a non-dot character is reflected" + note + "; an unescaped dot in an origin regex is bypassable"
	case "trailing-dot":
		return "a trailing-dot variant of the host is reflected" + note + "; FQDN normalisation differs between the check and the browser"
	case "parser":
		return "an origin with an injected character is reflected" + note + "; a lenient origin parser is bypassable"
	default:
		return "an attacker-controlled origin is reflected" + note
	}
}

func creds(credentials bool) string {
	if credentials {
		return " with credentials enabled"
	}
	return " without credentials"
}

func rank(level string) int {
	switch level {
	case "critical":
		return 4
	case "high":
		return 3
	case "medium":
		return 2
	case "info":
		return 1
	default:
		return 0
	}
}
