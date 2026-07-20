package outbound

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"

	C "github.com/metacubex/mihomo/constant"
	fntunnel "github.com/metacubex/mihomo/transport/fn_tunnel"
)

type FnTunnel struct {
	*Base
	client *fntunnel.Client
	option *FnTunnelOption
}

// FnTunnelOption is the YAML/JSON proxy option for type: fn-tunnel.
//
// Example:
//
//	- name: FN
//	  type: fn-tunnel
//	  server: xxx.fnos.net
//	  port: 443
//	  path: /onlyoffice/
//	  mode: wss            # wss | https
//	  cookie: mode=relay
//	  token: "shared-secret"
//	  skip-cert-verify: false
//
// Or use a full URL in server:
//
//	server: wss://xxx.fnos.net/onlyoffice/
type FnTunnelOption struct {
	BasicOption
	Name           string            `proxy:"name"`
	Server         string            `proxy:"server"`
	Port           int               `proxy:"port,omitempty"`
	Path           string            `proxy:"path,omitempty"`
	Mode           string            `proxy:"mode,omitempty"` // wss | https
	Cookie         string            `proxy:"cookie,omitempty"`
	Token          string            `proxy:"token,omitempty"`
	SNI            string            `proxy:"sni,omitempty"`
	SkipCertVerify bool              `proxy:"skip-cert-verify,omitempty"`
	Headers        map[string]string `proxy:"headers,omitempty"`
}

// DialContext implements C.ProxyAdapter
func (f *FnTunnel) DialContext(ctx context.Context, metadata *C.Metadata) (_ C.Conn, err error) {
	c, err := f.client.Dial(ctx, "tcp", metadata.RemoteAddress())
	if err != nil {
		return nil, fmt.Errorf("%s dial error: %w", f.addr, err)
	}
	return NewConn(c, f), nil
}

// ProxyInfo implements C.ProxyAdapter
func (f *FnTunnel) ProxyInfo() C.ProxyInfo {
	info := f.Base.ProxyInfo()
	info.DialerProxy = f.option.DialerProxy
	return info
}

// Close implements C.ProxyAdapter
func (f *FnTunnel) Close() error {
	return f.client.Close()
}

// NewFnTunnel creates an FN Tunnel outbound.
func NewFnTunnel(option FnTunnelOption) (*FnTunnel, error) {
	server := strings.TrimSpace(option.Server)
	if server == "" {
		return nil, fmt.Errorf("fn-tunnel: server is required")
	}

	port := option.Port
	path := option.Path
	mode := option.Mode
	host := server

	// Parse full URL if provided in server.
	if strings.Contains(server, "://") {
		u, err := url.Parse(server)
		if err != nil {
			return nil, fmt.Errorf("fn-tunnel: invalid server url: %w", err)
		}
		host = u.Hostname()
		if u.Port() != "" {
			if p, e := strconv.Atoi(u.Port()); e == nil {
				port = p
			}
		}
		if path == "" && u.Path != "" {
			path = u.Path
		}
		if mode == "" {
			switch strings.ToLower(u.Scheme) {
			case "https", "http":
				mode = "https"
			default:
				mode = "wss"
			}
		}
		// Keep original URL form in Server field for client resolve; use host for addr.
		// Client will re-parse if scheme present — store structured values instead.
		server = host
	}

	if port <= 0 {
		port = 443
	}
	if path == "" {
		path = "/onlyoffice/"
	}
	if mode == "" {
		mode = "wss"
	}
	if option.Cookie == "" {
		option.Cookie = "mode=relay"
	}

	addr := net.JoinHostPort(host, strconv.Itoa(port))
	outbound := &FnTunnel{
		Base: NewBase(BaseOption{
			Name:         option.Name,
			Addr:         addr,
			Type:         C.FnTunnel,
			ProviderName: option.ProviderName,
			UDP:          false, // server is TCP-only
			TFO:          option.TFO,
			MPTCP:        option.MPTCP,
			Interface:    option.Interface,
			RoutingMark:  option.RoutingMark,
			Prefer:       option.IPVersion,
		}),
		option: &option,
	}
	outbound.dialer = option.NewDialer(outbound.DialOptions())

	client := fntunnel.NewClient(fntunnel.Option{
		Dialer:         outbound.dialer,
		Server:         server,
		Port:           port,
		Path:           path,
		Mode:           mode,
		Cookie:         option.Cookie,
		Token:          option.Token,
		Headers:        option.Headers,
		SNI:            option.SNI,
		SkipCertVerify: option.SkipCertVerify,
	})
	outbound.client = client
	return outbound, nil
}
