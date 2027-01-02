package server

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"time"
)

type ipResolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

type OutboundPolicy struct {
	allowedCIDRs []netip.Prefix
	blockedCIDRs []netip.Prefix
	localIPs     map[netip.Addr]struct{}
	resolver     ipResolver
	dialTCPFunc  func(ctx context.Context, network, address string) (net.Conn, error)
}

var (
	specialNonPublicPrefixes = mustParsePrefixes([]string{
		// IPv4 IANA special-purpose non-public ranges.
		"0.0.0.0/8",
		"100.64.0.0/10",
		"192.0.0.0/24",
		"192.0.2.0/24",
		"198.18.0.0/15",
		"198.51.100.0/24",
		"203.0.113.0/24",
		"240.0.0.0/4",
		// IPv6 IANA special-purpose non-public ranges.
		"64:ff9b::/96",
		"64:ff9b:1::/48",
		"100::/64",
		"2001:db8::/32",
		"2001:2::/48",
		"fc00::/7",
	})

	defaultOutboundOnce   sync.Once
	defaultOutboundPolicy *OutboundPolicy
)

func mustParsePrefixes(raw []string) []netip.Prefix {
	out, err := parseCIDRs(raw)
	if err != nil {
		panic(err)
	}
	return out
}

func parseCIDRs(raw []string) ([]netip.Prefix, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	out := make([]netip.Prefix, 0, len(raw))
	for _, s := range raw {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return nil, fmt.Errorf("invalid cidr %q: %w", s, err)
		}
		out = append(out, p.Masked())
	}
	return out, nil
}

func collectLocalIPs() map[netip.Addr]struct{} {
	out := make(map[netip.Addr]struct{})
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return out
	}
	for _, a := range addrs {
		var ip net.IP
		switch v := a.(type) {
		case *net.IPNet:
			ip = v.IP
		case *net.IPAddr:
			ip = v.IP
		}
		if ip == nil {
			continue
		}
		if addr, ok := netip.AddrFromSlice(ip); ok {
			out[addr.Unmap().WithZone("")] = struct{}{}
		}
	}
	return out
}

func newOutboundPolicy(allowed, blocked []string) (*OutboundPolicy, error) {
	allowedCIDRs, err := parseCIDRs(allowed)
	if err != nil {
		return nil, fmt.Errorf("allowed_outbound_cidrs: %w", err)
	}
	blockedCIDRs, err := parseCIDRs(blocked)
	if err != nil {
		return nil, fmt.Errorf("blocked_outbound_cidrs: %w", err)
	}
	return &OutboundPolicy{
		allowedCIDRs: allowedCIDRs,
		blockedCIDRs: blockedCIDRs,
		localIPs:     collectLocalIPs(),
		resolver:     net.DefaultResolver,
	}, nil
}

func (s *Server) outboundPolicy() *OutboundPolicy {
	if s.outbound != nil {
		return s.outbound
	}
	defaultOutboundOnce.Do(func() {
		defaultOutboundPolicy = &OutboundPolicy{
			localIPs: collectLocalIPs(),
			resolver: net.DefaultResolver,
		}
	})
	return defaultOutboundPolicy
}

func addrMatchesAny(addr netip.Addr, prefixes []netip.Prefix) bool {
	for _, p := range prefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

func (p *OutboundPolicy) isAllowed(addr netip.Addr) error {
	addr = addr.Unmap().WithZone("")
	if !addr.IsValid() {
		return fmt.Errorf("invalid destination address")
	}
	if addrMatchesAny(addr, p.blockedCIDRs) {
		return fmt.Errorf("destination %s is blocked", addr)
	}
	if addrMatchesAny(addr, p.allowedCIDRs) {
		return nil
	}
	if _, isLocal := p.localIPs[addr]; isLocal {
		return fmt.Errorf("destination %s is a local interface address", addr)
	}
	if addr.IsLoopback() ||
		addr.IsPrivate() ||
		addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() ||
		addr.IsMulticast() ||
		addr.IsUnspecified() ||
		addr.IsInterfaceLocalMulticast() {
		return fmt.Errorf("destination %s is non-public", addr)
	}
	if addrMatchesAny(addr, specialNonPublicPrefixes) {
		return fmt.Errorf("destination %s is in a reserved range", addr)
	}
	return nil
}

func (p *OutboundPolicy) resolveTarget(ctx context.Context, target string) ([]netip.Addr, int, error) {
	host, portStr, err := net.SplitHostPort(target)
	if err != nil {
		return nil, 0, fmt.Errorf("invalid target %q: %w", target, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return nil, 0, fmt.Errorf("invalid target port %q", portStr)
	}
	if port == 25 {
		return nil, 0, fmt.Errorf("destination port 25 is blocked")
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		addr = addr.Unmap().WithZone("")
		if err := p.isAllowed(addr); err != nil {
			return nil, 0, err
		}
		return []netip.Addr{addr}, port, nil
	}
	res := p.resolver
	if res == nil {
		res = net.DefaultResolver
	}
	resolved, err := res.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, 0, fmt.Errorf("resolve %q: %w", host, err)
	}
	if len(resolved) == 0 {
		return nil, 0, fmt.Errorf("resolve %q: no addresses returned", host)
	}
	out := make([]netip.Addr, 0, len(resolved))
	for _, ip := range resolved {
		ip = ip.Unmap().WithZone("")
		if err := p.isAllowed(ip); err != nil {
			return nil, 0, err
		}
		out = append(out, ip)
	}
	return out, port, nil
}

func (p *OutboundPolicy) dialTCP(ctx context.Context, target string) (net.Conn, error) {
	ips, port, err := p.resolveTarget(ctx, target)
	if err != nil {
		return nil, err
	}
	dialFn := p.dialTCPFunc
	if dialFn == nil {
		dialer := &net.Dialer{Timeout: 10 * time.Second}
		dialFn = dialer.DialContext
	}
	portStr := strconv.Itoa(port)
	var lastErr error
	for _, ip := range ips {
		conn, err := dialFn(ctx, "tcp", net.JoinHostPort(ip.String(), portStr))
		if err == nil {
			return conn, nil
		}
		lastErr = err
	}
	return nil, lastErr
}

func (p *OutboundPolicy) resolveUDP(ctx context.Context, target string) (*net.UDPAddr, error) {
	rctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	ips, port, err := p.resolveTarget(rctx, target)
	if err != nil {
		return nil, err
	}
	return &net.UDPAddr{IP: ips[0].AsSlice(), Port: port}, nil
}
