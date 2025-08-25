package caddy_ip_filter

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/caddyconfig/httpcaddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"go.uber.org/zap"
)

var urlRegexp = regexp.MustCompile(`^https?://`) // Regular expression to check if the string is a URL

// init Register the module
func init() {
	caddy.RegisterModule(&IPFilter{})
	httpcaddyfile.RegisterHandlerDirective("ip_filter", parseCaddyfile)
}

type IPFilter struct {
	allowedIPs         []*net.IPNet
	blockedIPs         []*net.IPNet
	Interval           caddy.Duration `json:"interval,omitempty"`
	Timeout            caddy.Duration `json:"timeout,omitempty"`
	BlockIPList        string         `json:"block_ip_list,omitempty"`
	AllowIPList        string         `json:"allow_ip_list,omitempty"`
	TrustXForwardedFor bool           `json:"trust_x_forwarded_for,omitempty"`
	TrustXRealIP       bool           `json:"trust_x_real_ip,omitempty"`

	ctx    caddy.Context
	logger *zap.Logger
}

// CaddyModule Return information of Caddy module
func (*IPFilter) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{
		ID:  "http.handlers.ip_filter",
		New: func() caddy.Module { return new(IPFilter) },
	}
}

// Provision Implemented caddy.Provisioner
func (filter *IPFilter) Provision(ctx caddy.Context) error {
	filter.ctx = ctx
	filter.logger = ctx.Logger(filter)

	if filter.Interval == 0 {
		filter.Interval = caddy.Duration(time.Hour)
	}

	if err := filter.updateLists(); err != nil {
		return fmt.Errorf("updating IP lists: %v", err)
	}

	ticker := time.NewTicker(time.Duration(filter.Interval))
	go func() {
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				filter.logger.Debug("Start updating IP lists")
				if err := filter.updateLists(); err != nil {
					filter.logger.Error("Failed to update IP lists", zap.Error(err))
				}
				filter.logger.Debug("Finish updating IP lists")
			case <-ctx.Done():
				filter.logger.Debug("IPFilter ticker exit")
				return
			}
		}
	}()

	return nil
}

// Validate Implemented caddy.Validator
func (filter *IPFilter) Validate() error {
	if filter.BlockIPList == "" && filter.AllowIPList == "" {
		return fmt.Errorf("either block_ip_list_path or allow_ip_list_path must be specified")
	}
	return nil
}

// ServeHTTP Implemented caddyhttp.MiddlewareHandler
func (filter *IPFilter) ServeHTTP(w http.ResponseWriter, r *http.Request,
	next caddyhttp.Handler) error {
	clientIPStr := filter.getRealIP(r)
	filter.logger.Debug("Client IP", zap.String("ip", clientIPStr))

	ip := net.ParseIP(clientIPStr)
	if ip == nil {
		http.Error(w, "Invalid IP address", http.StatusBadRequest)
		return nil
	}

	if isIPInList(ip, filter.blockedIPs) {
		filter.logger.Warn("Access blocked", zap.String("ip", clientIPStr))
		http.Error(w, "Access denied", http.StatusForbidden)
		return nil
	}

	if isIPInList(ip, filter.allowedIPs) {
		filter.logger.Info("Access allowed", zap.String("ip", clientIPStr))
		return next.ServeHTTP(w, r)
	}

	return next.ServeHTTP(w, r)
}

// UnmarshalCaddyfile Implemented caddyfile.Unmarshaler
func (filter *IPFilter) UnmarshalCaddyfile(d *caddyfile.Dispenser) error {
	for d.Next() {
		for d.NextBlock(0) {
			switch d.Val() {
			case "interval":
				if !d.NextArg() {
					return d.ArgErr()
				}
				val, err := caddy.ParseDuration(d.Val())
				if err != nil {
					return err
				}
				filter.Interval = caddy.Duration(val)
			case "timeout":
				if !d.NextArg() {
					return d.ArgErr()
				}
				val, err := caddy.ParseDuration(d.Val())
				if err != nil {
					return err
				}
				filter.Timeout = caddy.Duration(val)
			case "block_ip_list":
				if !d.Args(&filter.BlockIPList) {
					return d.ArgErr()
				}
			case "allow_ip_list":
				if !d.Args(&filter.AllowIPList) {
					return d.ArgErr()
				}
			case "trust_x_forwarded_for":
				filter.TrustXForwardedFor = true
			case "trust_x_real_ip":
				filter.TrustXRealIP = true
			default:
				return d.Errf("unrecognized subdirective '%s'", d.Val())
			}
		}
	}
	return nil
}

func (filter *IPFilter) updateLists() error {
	if filter.BlockIPList != "" {
		list, err := filter.loadIPList(filter.BlockIPList)
		if err != nil {
			return fmt.Errorf("loading block IP list: %w", err)
		}
		filter.blockedIPs = list
	}

	if filter.AllowIPList != "" {
		list, err := filter.loadIPList(filter.AllowIPList)
		if err != nil {
			return fmt.Errorf("loading allow IP list: %w", err)
		}
		filter.allowedIPs = list
	}

	return nil
}

func (filter *IPFilter) loadIPList(path string) ([]*net.IPNet, error) {
	var content string
	if isURL(path) {
		body, err := filter.fetch(path)
		if err != nil {
			return nil, err
		}
		content = string(body)
	} else {
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		content = string(data)
	}

	lines := strings.Split(content, "\n")
	return parseIPList(lines), nil
}

func (filter *IPFilter) fetch(url string) ([]byte, error) {
	var ctx context.Context
	var cancel context.CancelFunc
	if filter.Timeout > 0 {
		ctx, cancel = context.WithTimeout(filter.ctx, time.Duration(filter.Timeout))
	} else {
		ctx, cancel = context.WithCancel(filter.ctx)
	}
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	return io.ReadAll(resp.Body)
}

func parseIPList(lines []string) []*net.IPNet {
	seen := make(map[string]struct{})
	var list []*net.IPNet
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if _, ok := seen[line]; ok {
			continue
		}
		seen[line] = struct{}{}

		if _, network, err := net.ParseCIDR(line); err == nil {
			list = append(list, network)
			continue
		}
		if ip := net.ParseIP(line); ip != nil {
			list = append(list, &net.IPNet{IP: ip, Mask: net.CIDRMask(len(ip)*8, len(ip)*8)})
		}
	}
	return list
}

func (filter *IPFilter) getRealIP(r *http.Request) string {
	if filter.TrustXForwardedFor {
		if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			if ips := strings.Split(xff, ","); len(ips) > 0 {
				return strings.TrimSpace(ips[0])
			}
		}
	}
	if filter.TrustXRealIP {
		if xri := r.Header.Get("X-Real-IP"); xri != "" {
			return xri
		}
	}
	ip, _, _ := net.SplitHostPort(r.RemoteAddr)
	return ip
}

func isURL(str string) bool {
	return urlRegexp.MatchString(str)
}

func isIPInList(ip net.IP, list []*net.IPNet) bool {
	for _, network := range list {
		if network.Contains(ip) {
			return true
		}
	}
	return false
}

func parseCaddyfile(h httpcaddyfile.Helper) (caddyhttp.MiddlewareHandler, error) {
	var filter IPFilter
	err := filter.UnmarshalCaddyfile(h.Dispenser)
	return &filter, err
}

var (
	_ caddy.Provisioner           = (*IPFilter)(nil)
	_ caddy.Validator             = (*IPFilter)(nil)
	_ caddyhttp.MiddlewareHandler = (*IPFilter)(nil)
	_ caddyfile.Unmarshaler       = (*IPFilter)(nil)
)
