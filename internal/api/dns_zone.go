package api

import (
	"context"
	"errors"
	"net"
	"strings"
	"time"
)

type zoneDNS interface {
	LookupNS(ctx context.Context, name string) ([]*net.NS, error)
	LookupHost(ctx context.Context, host string) ([]string, error)
}

// setHosts fills in the short name most DNS providers ask for: they add the zone,
// the domain as it is managed there, themselves. Where the zone isn't certain both
// stay empty, because a wrong short name ends up as a record nobody finds.
func setHosts(ctx context.Context, dns zoneDNS, records []dnsRecord, domain, hostname string) {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	// zoneOf walks up from name to the first one with name servers. It gives up at
	// the first lookup that fails, because that one could be the zone.
	zoneOf := func(name string) string {
		for ; strings.Contains(name, "."); _, name, _ = strings.Cut(name, ".") {
			ns, err := dns.LookupNS(ctx, name+".")
			if err == nil && len(ns) > 0 {
				return name
			}
			var dnsErr *net.DNSError
			if err != nil && !(errors.As(err, &dnsErr) && dnsErr.IsNotFound) {
				return ""
			}
		}
		return ""
	}
	serverZone := make(chan string, 1)
	go func() {
		// A name that is in the DNS belongs to somebody's zone, so the first one found
		// on the way up is that one. Otherwise it could be a registry's, like com.au.
		if addrs, err := dns.LookupHost(ctx, hostname+"."); err == nil && len(addrs) > 0 {
			serverZone <- zoneOf(hostname)
			return
		}
		serverZone <- ""
	}()
	// A new domain may not be in the DNS yet, so what is found above it counts only
	// inside the server's zone.
	domainZone := zoneOf(domain)
	server := <-serverZone
	if domainZone != domain && (server == "" || !within(domainZone, server)) {
		domainZone = ""
	}
	for i := range records {
		zone := domainZone
		if records[i].ID == "server_spf" {
			zone = server
		}
		if zone == "" || !within(records[i].Name, zone) {
			continue
		}
		records[i].Zone, records[i].Host = zone, strings.TrimSuffix(records[i].Name, "."+zone)
		if records[i].Name == zone {
			records[i].Host = "@"
		}
	}
}

func within(name, zone string) bool {
	return name == zone || strings.HasSuffix(name, "."+zone)
}
