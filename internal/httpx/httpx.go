package httpx

import (
	"crypto/tls"
	"io"
	"net/http"
	"net/url"
	"time"
)

type Options struct {
	Timeout  time.Duration
	Insecure bool
	Proxy    string
	Agent    string
	Headers  []string
	Cookie   string
}

type Client struct {
	http    *http.Client
	options Options
}

func New(options Options) *Client {
	transport := &http.Transport{
		TLSClientConfig:     &tls.Config{InsecureSkipVerify: options.Insecure},
		MaxIdleConnsPerHost: 32,
		ForceAttemptHTTP2:   true,
	}
	if options.Proxy != "" {
		if parsed, err := url.Parse(options.Proxy); err == nil {
			transport.Proxy = http.ProxyURL(parsed)
		}
	}
	return &Client{
		http: &http.Client{
			Transport: transport,
			Timeout:   options.Timeout,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		options: options,
	}
}

type Response struct {
	Status int
	Header http.Header
}

func (c *Client) Get(target, origin string) (*Response, error) {
	return c.request("GET", target, origin, nil)
}

func (c *Client) Preflight(target, origin string) (*Response, error) {
	return c.request("OPTIONS", target, origin, map[string]string{
		"Access-Control-Request-Method":  "PUT",
		"Access-Control-Request-Headers": "authorization,content-type",
	})
}

func (c *Client) request(method, target, origin string, extra map[string]string) (*Response, error) {
	request, err := http.NewRequest(method, target, nil)
	if err != nil {
		return nil, err
	}
	request.Header.Set("User-Agent", c.options.Agent)
	if origin != "" {
		request.Header.Set("Origin", origin)
	}
	for key, value := range extra {
		request.Header.Set(key, value)
	}
	for _, raw := range c.options.Headers {
		if key, value, ok := splitHeader(raw); ok {
			request.Header.Set(key, value)
		}
	}
	if c.options.Cookie != "" {
		request.Header.Set("Cookie", c.options.Cookie)
	}
	response, err := c.http.Do(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 1<<20))
	return &Response{Status: response.StatusCode, Header: response.Header}, nil
}

func splitHeader(raw string) (string, string, bool) {
	for index := 0; index < len(raw); index++ {
		if raw[index] == ':' {
			return trim(raw[:index]), trim(raw[index+1:]), true
		}
	}
	return "", "", false
}

func trim(value string) string {
	start := 0
	end := len(value)
	for start < end && (value[start] == ' ' || value[start] == '\t') {
		start++
	}
	for end > start && (value[end-1] == ' ' || value[end-1] == '\t') {
		end--
	}
	return value[start:end]
}
