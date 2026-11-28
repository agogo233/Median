package tsnetbridge

import (
	"encoding/json"
	"net"
	"strings"
	"testing"
)

func TestParseAndroidInterfaces(t *testing.T) {
	payload, err := json.Marshal([]androidInterfaceJSON{{
		Name: "wlan0", Index: 3, MTU: 1500,
		Up: true, Broadcast: true, Multicast: true,
		Addrs: []androidAddressJSON{
			{IP: "192.168.31.65", PrefixLen: 24},
			{IP: "fe80::1234%wlan0", PrefixLen: 128},
		},
	}})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	ifaces, err := parseAndroidInterfaces(string(payload))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if len(ifaces) != 1 {
		t.Fatalf("expected 1 interface, got %d", len(ifaces))
	}
	iface := ifaces[0]
	if iface.Interface.Name != "wlan0" || iface.Interface.MTU != 1500 {
		t.Errorf("bad base fields: %+v", iface.Interface)
	}
	if iface.Interface.Flags&net.FlagUp == 0 || iface.Interface.Flags&net.FlagBroadcast == 0 {
		t.Errorf("expected Up|Broadcast flags, got %v", iface.Interface.Flags)
	}
	if iface.Interface.Flags&net.FlagLoopback != 0 {
		t.Errorf("unexpected loopback flag")
	}
	if len(iface.AltAddrs) != 2 {
		t.Fatalf("expected 2 alt addrs, got %d", len(iface.AltAddrs))
	}
	ipnet, ok := iface.AltAddrs[0].(*net.IPNet)
	ones, bits := 0, 0
	if ok {
		ones, bits = ipnet.Mask.Size()
	}
	if !ok || ipnet.IP.String() != "192.168.31.65" || ones != 24 || bits != 32 {
		t.Errorf("bad v4 alt addr: %v", iface.AltAddrs[0])
	}
	ipa, ok := iface.AltAddrs[1].(*net.IPAddr)
	if !ok || ipa.Zone != "wlan0" {
		t.Errorf("bad v6 zone addr: %v", iface.AltAddrs[1])
	}
}

func TestParseAndroidInterfacesRejects(t *testing.T) {
	cases := map[string]string{
		"empty":   "",
		"blank":   "   ",
		"invalid": "{nope",
		"notarr":  `{"name":"wlan0"}`,
		"nolinks": `[]`,
		"noname":  `[{"mtu":1500}]`,
		"badip":   `[{"name":"wlan0","addrs":[{"ip":"nope","prefixLen":24}]}]`,
	}
	for name, in := range cases {
		if name == "badip" {
			// An unparseable address is skipped, not fatal.
			if _, err := parseAndroidInterfaces(in); err != nil {
				t.Errorf("%s: %v", name, err)
			}
			continue
		}
		if _, err := parseAndroidInterfaces(in); err == nil {
			t.Errorf("%s: expected error, got nil", name)
		}
	}
}

func TestParseAndroidInterfacesOutOfRangePrefix(t *testing.T) {
	in := `[{"name":"wlan0","addrs":[{"ip":"10.0.0.1","prefixLen":99}]}]`
	ifaces, err := parseAndroidInterfaces(in)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	a, ok := ifaces[0].AltAddrs[0].(*net.IPAddr)
	if !ok {
		t.Fatalf("expected bare IPAddr fallback, got %T", ifaces[0].AltAddrs[0])
	}
	if a.String() != "10.0.0.1" {
		t.Errorf("unexpected addr %v", a)
	}
}

func TestSetAndroidNetworkInterfacesRejectsBadPayload(t *testing.T) {
	n := &Node{state: StateIdle}
	if err := n.SetAndroidNetworkInterfaces("not-json", "wlan0"); err == nil ||
		!strings.Contains(err.Error(), "android interface snapshot") {
		t.Fatalf("expected bad-param error, got %v", err)
	}
	// No snapshot was installed, so the snapshot getter reports the gap.
	if _, err := androidSnapshotInterfaces(); err == nil {
		t.Fatalf("snapshot getter must not serve an empty snapshot")
	}
}
