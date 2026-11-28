package tsnetbridge

import (
	"net/http"
	"net/url"
	"testing"
)

func TestHTTPTarget(t *testing.T) {
	cases := []struct {
		name       string
		url        *url.URL
		hostHeader string
		wantHost   string
		wantPort   string
		wantErr    bool
	}{
		{
			name:     "absolute http with port",
			url:      &url.URL{Scheme: "http", Host: "nas.home.arpa:8080", Path: "/"},
			wantHost: "nas.home.arpa",
			wantPort: "8080",
		},
		{
			name:     "absolute http default port",
			url:      &url.URL{Scheme: "http", Host: "example.test", Path: "/"},
			wantHost: "example.test",
			wantPort: "80",
		},
		{
			name:       "origin form falls back to Host header",
			url:        &url.URL{Path: "/"},
			hostHeader: "origin.test:8081",
			wantHost:   "origin.test",
			wantPort:   "8081",
		},
		{
			name:    "https absolute form rejected",
			url:     &url.URL{Scheme: "https", Host: "secure.test", Path: "/"},
			wantErr: true,
		},
		{
			name:    "missing target",
			url:     &url.URL{Scheme: "http", Path: "/"},
			wantErr: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := &http.Request{URL: tc.url, Host: tc.hostHeader}
			host, port, err := httpTarget(req)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("host=%q port=%q, want error", host, port)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if host != tc.wantHost || port != tc.wantPort {
				t.Fatalf("host/port = %q/%q, want %q/%q", host, port, tc.wantHost, tc.wantPort)
			}
		})
	}
}

func TestSplitTarget(t *testing.T) {
	cases := []struct {
		target, defaultPort string
		host, port          string
		wantErr             bool
	}{
		{"example.test", "80", "example.test", "80", false},
		{"example.test:443", "80", "example.test", "443", false},
		{"[::1]", "80", "::1", "80", false},
		{"[::1]:8443", "80", "::1", "8443", false},
		{"", "80", "", "", true},
		{"example.test:0", "80", "", "", true},
		{"example.test:65536", "80", "", "", true},
	}
	for _, tc := range cases {
		host, port, err := splitTarget(tc.target, tc.defaultPort)
		if tc.wantErr {
			if err == nil {
				t.Fatalf("splitTarget(%q) = %q/%q, want error", tc.target, host, port)
			}
			continue
		}
		if err != nil {
			t.Fatalf("splitTarget(%q): %v", tc.target, err)
		}
		if host != tc.host || port != tc.port {
			t.Fatalf("splitTarget(%q) = %q/%q, want %q/%q", tc.target, host, port, tc.host, tc.port)
		}
	}
}
