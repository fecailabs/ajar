package probe

import (
	"crypto/rand"
	"encoding/hex"
	"net/url"
	"strings"
)

type Origin struct {
	Value string
	Class string
}

func token() string {
	buffer := make([]byte, 4)
	if _, err := rand.Read(buffer); err != nil {
		return "00000000"
	}
	return hex.EncodeToString(buffer)
}

func Origins(target string) []Origin {
	host := hostOf(target)
	mark := token()
	attacker := "ajar" + mark + ".example"

	origins := []Origin{
		{"https://" + attacker, "arbitrary"},
		{"http://" + attacker, "arbitrary-insecure"},
		{"null", "null"},
	}
	if host != "" {
		origins = append(origins,
			Origin{"https://" + host + "." + attacker, "prefix"},
			Origin{"https://" + attacker + host, "suffix"},
			Origin{"https://" + host + attacker, "startswith"},
			Origin{"https://sub." + host, "subdomain"},
		)
	}
	return origins
}

func hostOf(target string) string {
	if !strings.Contains(target, "://") {
		target = "https://" + target
	}
	parsed, err := url.Parse(target)
	if err != nil {
		return ""
	}
	return strings.ToLower(parsed.Hostname())
}
