package dns

import (
	"net/netip"
	"testing"

	C "github.com/sagernet/sing-box/constant"

	dns "github.com/miekg/dns"
)

func newAddressResponse(question dns.Question, answer dns.RR) *dns.Msg {
	return &dns.Msg{
		MsgHdr: dns.MsgHdr{
			Response: true,
			Rcode:    dns.RcodeSuccess,
		},
		Question: []dns.Question{question},
		Answer:   []dns.RR{answer},
	}
}

func TestLookupCacheRequiresBothAddressFamilies(t *testing.T) {
	client := NewClient(ClientOptions{})
	domain := "example.com"
	questionA := dns.Question{Name: dns.Fqdn(domain), Qtype: dns.TypeA, Qclass: dns.ClassINET}
	questionAAAA := dns.Question{Name: dns.Fqdn(domain), Qtype: dns.TypeAAAA, Qclass: dns.ClassINET}
	client.storeCache(nil, questionAAAA, newAddressResponse(questionAAAA, &dns.AAAA{
		Hdr:  dns.RR_Header{Name: dns.Fqdn(domain), Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: 300},
		AAAA: netip.MustParseAddr("2606:4700::1").AsSlice(),
	}), 300)
	if _, cached := client.LookupCache(domain, C.DomainStrategyPreferIPv4); cached {
		t.Fatal("partial cache (AAAA only) must not be treated as a complete answer")
	}
	if _, cached := client.LookupCache(domain, C.DomainStrategyPreferIPv6); cached {
		t.Fatal("partial cache (AAAA only) must not be treated as a complete answer")
	}
	client.storeCache(nil, questionA, newAddressResponse(questionA, &dns.A{
		Hdr: dns.RR_Header{Name: dns.Fqdn(domain), Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300},
		A:   netip.MustParseAddr("192.0.2.1").AsSlice(),
	}), 300)
	addrs, cached := client.LookupCache(domain, C.DomainStrategyPreferIPv4)
	if !cached {
		t.Fatal("complete cache should be used")
	}
	if len(addrs) != 2 {
		t.Fatalf("expected 2 addresses, got %v", addrs)
	}
	if !addrs[0].Is4() || !addrs[1].Is6() {
		t.Fatalf("expected IPv4 first for prefer_ipv4, got %v", addrs)
	}
	addrs, cached = client.LookupCache(domain, C.DomainStrategyPreferIPv6)
	if !cached {
		t.Fatal("complete cache should be used")
	}
	if !addrs[0].Is6() || !addrs[1].Is4() {
		t.Fatalf("expected IPv6 first for prefer_ipv6, got %v", addrs)
	}
}
