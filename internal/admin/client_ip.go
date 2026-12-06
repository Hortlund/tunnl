package admin

import (
	"net/http"
	"net/netip"
	"strings"
)

func authClientIP(request *http.Request, trustedProxies []netip.Prefix) netip.Addr {
	var ip netip.Addr
	if peer, err := netip.ParseAddrPort(request.RemoteAddr); err == nil {
		ip = peer.Addr()
	} else {
		ip, _ = netip.ParseAddr(request.RemoteAddr)
	}
	ip = ip.WithZone("").Unmap()
	if isTrustedProxy(ip, trustedProxies) {
		if client := forwardedClientIP(request.Header.Values("X-Forwarded-For"), trustedProxies); client.IsValid() {
			ip = client
		}
	}
	if ip.Is6() {
		// Group IPv6 addresses by subnet so rotating privacy addresses shares the same limit.
		ip = netip.PrefixFrom(ip, 64).Masked().Addr()
	}
	return ip
}

func forwardedClientIP(headers []string, trustedProxies []netip.Prefix) netip.Addr {
	// Walk back through known proxies and stop before accepting input from an untrusted hop.
	for i := len(headers) - 1; i >= 0; i-- {
		chain := headers[i]
		for {
			separator := strings.LastIndexByte(chain, ',')
			ip, err := netip.ParseAddr(strings.TrimSpace(chain[separator+1:]))
			if err != nil || ip.Zone() != "" {
				return netip.Addr{}
			}
			ip = ip.Unmap()
			if !isTrustedProxy(ip, trustedProxies) {
				return ip
			}
			if separator < 0 {
				break
			}
			chain = chain[:separator]
		}
	}
	return netip.Addr{}
}

func isTrustedProxy(ip netip.Addr, trustedProxies []netip.Prefix) bool {
	for _, network := range trustedProxies {
		if network.Contains(ip) {
			return true
		}
	}
	return false
}
