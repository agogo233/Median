package tsnetbridge

import (
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

func TestParseDNSAddresses(t *testing.T) {
	name := dnsmessage.MustNewName("nas.home.arpa.")
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 1, Response: true})
	if err := b.StartQuestions(); err != nil {
		t.Fatal(err)
	}
	if err := b.Question(dnsmessage.Question{
		Name:  name,
		Type:  dnsmessage.TypeA,
		Class: dnsmessage.ClassINET,
	}); err != nil {
		t.Fatal(err)
	}
	if err := b.StartAnswers(); err != nil {
		t.Fatal(err)
	}
	if err := b.AResource(dnsmessage.ResourceHeader{
		Name:  name,
		Type:  dnsmessage.TypeA,
		Class: dnsmessage.ClassINET,
		TTL:   60,
	}, dnsmessage.AResource{A: [4]byte{192, 168, 50, 10}}); err != nil {
		t.Fatal(err)
	}
	if err := b.AAAAResource(dnsmessage.ResourceHeader{
		Name:  name,
		Type:  dnsmessage.TypeAAAA,
		Class: dnsmessage.ClassINET,
		TTL:   60,
	}, dnsmessage.AAAAResource{AAAA: [16]byte{0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}}); err != nil {
		t.Fatal(err)
	}
	raw, err := b.Finish()
	if err != nil {
		t.Fatal(err)
	}
	ips, err := parseDNSAddresses(raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(ips) != 2 || ips[0] != "192.168.50.10" || ips[1] != "fd00::1" {
		t.Fatalf("ips = %#v, want [192.168.50.10 fd00::1]", ips)
	}
}
