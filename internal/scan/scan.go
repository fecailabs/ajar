package scan

import (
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
		go func(url string) {
			defer waitGroup.Done()
			defer func() { <-semaphore }()
			if finding, ok := inspect(client, url); ok {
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
	var best Finding
	found := false
	for _, origin := range probe.Origins(target) {
		response, err := client.Get(target, origin.Value)
		if err != nil {
			continue
		}
		allow := response.Header.Get("Access-Control-Allow-Origin")
		credentials := strings.EqualFold(response.Header.Get("Access-Control-Allow-Credentials"), "true")
		candidate, ok := evaluate(target, origin, allow, credentials)
		if ok && (!found || rank(candidate.Severity) > rank(best.Severity)) {
			best = candidate
			found = true
		}
	}
	return best, found
}

func evaluate(target string, origin probe.Origin, allow string, credentials bool) (Finding, bool) {
	if allow == "" {
		return Finding{}, false
	}
	base := Finding{
		URL: target, Origin: origin.Value, Allowed: allow,
		Credentials: credentials, Class: origin.Class,
	}

	if allow == "*" {
		base.Severity = "info"
		base.Detail = "wildcard origin is allowed; readable by any site for unauthenticated responses"
		return base, true
	}

	if !strings.EqualFold(allow, origin.Value) {
		return Finding{}, false
	}

	switch origin.Class {
	case "null":
		base.Severity = severity(credentials)
		base.Detail = "the null origin is reflected" + credsNote(credentials) + "; a sandboxed document can read the response"
	case "subdomain":
		base.Severity = "medium"
		base.Detail = "any subdomain origin is reflected" + credsNote(credentials) + "; a single subdomain takeover enables cross-origin reads"
	default:
		base.Severity = severity(credentials)
		base.Detail = "an attacker-controlled origin is reflected" + credsNote(credentials)
	}
	return base, true
}

func severity(credentials bool) string {
	if credentials {
		return "critical"
	}
	return "high"
}

func credsNote(credentials bool) string {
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
