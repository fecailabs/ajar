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
	attacker := "ajar" + token() + ".example"

	origins := []Origin{
		{"https://" + attacker, "arbitrary"},
		{"http://" + attacker, "arbitrary-insecure"},
		{"null", "null"},
	}
	if host == "" {
		return origins
	}

	origins = append(origins,
		Origin{"http://" + host, "downgrade"},
		Origin{"https://" + host + ":1337", "port"},
		Origin{"https://" + host + "." + attacker, "prefix"},
		Origin{"https://" + strings.TrimPrefix(attacker, "ajar") + host, "suffix"},
		Origin{"https://sub." + host, "subdomain"},
		Origin{"https://" + host + ".", "trailing-dot"},
		Origin{"https://" + host + "%60." + attacker, "parser"},
		Origin{"https://" + host + "_." + attacker, "parser"},
		Origin{"https://" + host + "%0b." + attacker, "parser"},
		Origin{"https://" + attacker + "%23." + host, "parser"},
	)
	for _, variant := range dotReplacements(host) {
		origins = append(origins, Origin{"https://" + variant, "regex-dot"})
	}
	return origins
}

func dotReplacements(host string) []string {
	labels := strings.Split(host, ".")
	if len(labels) < 2 {
		return nil
	}
	var out []string
	for index := 0; index < len(labels)-1; index++ {
		clone := make([]string, len(labels))
		copy(clone, labels)
		clone[index] = clone[index] + "x" + clone[index+1]
		clone = append(clone[:index+1], clone[index+2:]...)
		out = append(out, strings.Join(clone, "."))
	}
	return out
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

func Host(target string) string {
	return hostOf(target)
}
