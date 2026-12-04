package cli

import (
	"bufio"
	"flag"
	"io"
	"os"
	"strings"
)

type Config struct {
	URLs        []string
	List        string
	Headers     []string
	Cookie      string
	Concurrency int
	Timeout     int
	Insecure    bool
	Proxy       string
	Agent       string
	JSON        bool
	Output      string
	NoColor     bool
	Quiet       bool
	Version     bool
}

type headerList struct{ values *[]string }

func (h headerList) String() string { return "" }
func (h headerList) Set(v string) error {
	*h.values = append(*h.values, v)
	return nil
}

func Parse(args []string) (*Config, error) {
	set := flag.NewFlagSet("ajar", flag.ContinueOnError)
	config := &Config{}
	set.StringVar(&config.List, "l", "", "file with one URL per line")
	set.Var(headerList{&config.Headers}, "H", "custom header, repeatable")
	set.StringVar(&config.Cookie, "b", "", "cookie header")
	set.IntVar(&config.Concurrency, "c", 30, "concurrent requests")
	set.IntVar(&config.Timeout, "t", 10, "per-request timeout in seconds")
	set.BoolVar(&config.Insecure, "k", false, "skip TLS certificate verification")
	set.StringVar(&config.Proxy, "proxy", "", "HTTP or SOCKS proxy URL")
	set.StringVar(&config.Agent, "a", "ajar", "User-Agent")
	set.BoolVar(&config.JSON, "json", false, "write results as JSON")
	set.StringVar(&config.Output, "o", "", "write output to a file")
	set.BoolVar(&config.NoColor, "nc", false, "disable coloured output")
	set.BoolVar(&config.Quiet, "q", false, "suppress the banner")
	set.BoolVar(&config.Version, "version", false, "print the version and exit")

	flagArgs, positional := partition(args)
	if err := set.Parse(flagArgs); err != nil {
		return nil, err
	}
	config.URLs = append(positional, set.Args()...)
	if config.List != "" {
		config.URLs = append(config.URLs, readFile(config.List)...)
	}
	if len(config.URLs) == 0 {
		config.URLs = readStdin(os.Stdin)
	}
	return config, nil
}

func partition(args []string) ([]string, []string) {
	valueFlags := map[string]bool{
		"l": true, "H": true, "b": true, "c": true, "t": true,
		"proxy": true, "a": true, "o": true,
	}
	var flagArgs []string
	var positional []string
	for index := 0; index < len(args); index++ {
		token := args[index]
		if strings.HasPrefix(token, "-") && token != "-" {
			flagArgs = append(flagArgs, token)
			name := strings.TrimLeft(token, "-")
			if !strings.Contains(name, "=") && valueFlags[name] && index+1 < len(args) {
				index++
				flagArgs = append(flagArgs, args[index])
			}
			continue
		}
		positional = append(positional, token)
	}
	return flagArgs, positional
}

func readStdin(reader io.Reader) []string {
	info, err := os.Stdin.Stat()
	if err != nil || info.Mode()&os.ModeCharDevice != 0 {
		return nil
	}
	return scanLines(reader)
}

func readFile(path string) []string {
	file, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer file.Close()
	return scanLines(file)
}

func scanLines(reader io.Reader) []string {
	var out []string
	scanner := bufio.NewScanner(reader)
	scanner.Buffer(make([]byte, 1024*1024), 1024*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line != "" {
			out = append(out, line)
		}
	}
	return out
}
