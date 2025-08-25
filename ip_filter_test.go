package caddy_ip_filter

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"go.uber.org/zap"
)

func TestDefault(t *testing.T) {
	blockIPList := "blockIPList.txt"
	allowIPList := "allowIPList.txt"
	config := fmt.Sprintf(`ip_filter {
		interval 1h
		timeout 10s
		block_ip_list %s
		allow_ip_list %s
	}`, blockIPList, allowIPList)

	d := caddyfile.NewTestDispenser(config)

	filter := IPFilter{}
	err := filter.UnmarshalCaddyfile(d)
	if err != nil {
		t.Errorf("unmarshal error for %q: %v", config, err)
		return
	}

	if filter.BlockIPList != blockIPList {
		t.Errorf("expected block_ip_list_path to be %q, got %q", blockIPList, filter.BlockIPList)
	}

	if filter.AllowIPList != allowIPList {
		t.Errorf("expected allow_ip_list_path to be %q, got %q", allowIPList, filter.AllowIPList)
	}

	if filter.Interval != caddy.Duration(1*time.Hour) {
		t.Errorf("expected interval to be 1h, got %v", filter.Interval)
	}

	if filter.Timeout != caddy.Duration(10*time.Second) {
		t.Errorf("expected timeout to be 10s, got %v", filter.Timeout)
	}

	ctx, cancel := caddy.NewContext(caddy.Context{Context: context.Background()})
	defer cancel()

	err = filter.Provision(ctx)
	if err != nil {
		t.Errorf("error provisioning %q: %v", config, err)
	}

	if filter.blockedIPs == nil {
		t.Errorf("expected blockedIPs to be initialized")
	}

	if filter.allowedIPs == nil {
		t.Errorf("expected allowedIPs to be initialized")
	}

	ip := net.ParseIP("1.1.1.1")
	if !isIPInList(ip, filter.blockedIPs) {
		t.Errorf("expected %q to be in blockedIPs", ip)
	}
}

func TestIsIPInList(t *testing.T) {
	tests := []struct {
		name     string
		list     []string
		ip       string
		expected bool
	}{
		{
			name:     "ipv4 in list",
			list:     []string{"192.168.1.1"},
			ip:       "192.168.1.1",
			expected: true,
		},
		{
			name:     "ipv4 not in list",
			list:     []string{"192.168.1.1"},
			ip:       "192.168.1.2",
			expected: false,
		},
		{
			name:     "ipv4 in cidr",
			list:     []string{"192.168.1.0/24"},
			ip:       "192.168.1.100",
			expected: true,
		},
		{
			name:     "ipv4 not in cidr",
			list:     []string{"192.168.1.0/24"},
			ip:       "192.168.2.1",
			expected: false,
		},
		{
			name:     "ipv6 in list",
			list:     []string{"::1"},
			ip:       "::1",
			expected: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ipList := parseIPList(tt.list)
			ip := net.ParseIP(tt.ip)
			if isIPInList(ip, ipList) != tt.expected {
				t.Errorf("expected %s in list %v to be %v", tt.ip, tt.list, tt.expected)
			}
		})
	}
}

func TestGetRealIP(t *testing.T) {
	filter := &IPFilter{}
	tests := []struct {
		name   string
		header http.Header
		remote string
		want   string
	}{
		{
			name:   "no headers",
			header: http.Header{},
			remote: "1.1.1.1:1234",
			want:   "1.1.1.1",
		},
		{
			name: "x-forwarded-for",
			header: http.Header{
				"X-Forwarded-For": []string{"2.2.2.2, 3.3.3.3"},
			},
			remote: "1.1.1.1:1234",
			want:   "2.2.2.2",
		},
		{
			name: "x-real-ip",
			header: http.Header{
				"X-Real-Ip": []string{"4.4.4.4"},
			},
			remote: "1.1.1.1:1234",
			want:   "4.4.4.4",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := &http.Request{
				Header:     tt.header,
				RemoteAddr: tt.remote,
			}
			filter.TrustXForwardedFor = true
			filter.TrustXRealIP = true
			if got := filter.getRealIP(r); got != tt.want {
				t.Errorf("getRealIP() = %v, want %v", got, tt.want)
			}
		})
	}

	t.Run("don't trust xff and x-real-ip", func(t *testing.T) {
		r := &http.Request{
			Header: http.Header{
				"X-Forwarded-For": []string{"2.2.2.2, 3.3.3.3"},
				"X-Real-Ip":       []string{"4.4.4.4"},
			},
			RemoteAddr: "1.1.1.1:1234",
		}
		filter.TrustXForwardedFor = false
		filter.TrustXRealIP = false
		if got := filter.getRealIP(r); got != "1.1.1.1" {
			t.Errorf("getRealIP() = %v, want %v", got, "1.1.1.1")
		}
	})
}

func TestServeHTTP(t *testing.T) {
	filter := &IPFilter{
		blockedIPs: parseIPList([]string{"1.1.1.1", "192.168.1.0/24"}),
		allowedIPs: parseIPList([]string{"2.2.2.2"}),
		logger:     zap.NewNop(),
	}

	next := caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		w.WriteHeader(http.StatusOK)
		return nil
	})

	tests := []struct {
		name       string
		ip         string
		statusCode int
	}{
		{"blocked ip", "1.1.1.1", http.StatusForbidden},
		{"blocked cidr", "192.168.1.100", http.StatusForbidden},
		{"allowed ip", "2.2.2.2", http.StatusOK},
		{"not in any list", "3.3.3.3", http.StatusOK},
		{"xff blocked", "1.1.1.1", http.StatusForbidden},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest("GET", "/", nil)
			if tt.name == "xff blocked" {
				req.Header.Set("X-Forwarded-For", tt.ip)
				filter.TrustXForwardedFor = true
			} else {
				req.RemoteAddr = tt.ip + ":12345"
			}
			rr := httptest.NewRecorder()
			filter.ServeHTTP(rr, req, next)
			if rr.Code != tt.statusCode {
				t.Errorf("handler returned wrong status code: got %v want %v",
					rr.Code, tt.statusCode)
			}
		})
	}
}
