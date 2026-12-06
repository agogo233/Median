package tsnetbridge

import (
	"net"
	"testing"
	"time"
)

func TestIsTailnetTargetIP(t *testing.T) {
	allowed := []string{
		"100.64.0.1", "100.127.255.254", "fd7a:115c:a1e0::1",
	}
	for _, ip := range allowed {
		if !isTailnetTargetIP(net.ParseIP(ip), nil) {
			t.Errorf("isTailnetTargetIP(%s) = false, want true", ip)
		}
	}
	rejected := []string{
		"8.8.8.8", "1.1.1.1", "100.128.0.1", "172.32.0.1", "203.0.113.7",
		"2001:4860:4860::8888", "fe80::1",
		"10.0.0.1", "172.16.0.1", "192.168.1.1", "169.254.1.1", "169.254.169.254", "fd00::1",
	}
	for _, ip := range rejected {
		if isTailnetTargetIP(net.ParseIP(ip), nil) {
			t.Errorf("isTailnetTargetIP(%s) = true, want false", ip)
		}
	}
	_, privateRoute, err := net.ParseCIDR("10.0.0.0/8")
	if err != nil {
		t.Fatal(err)
	}
	if !isTailnetTargetIP(net.ParseIP("10.1.2.3"), []*net.IPNet{privateRoute}) {
		t.Error("private range behind a shared route must be allowed")
	}
	if isTailnetTargetIP(net.ParseIP("192.168.1.1"), []*net.IPNet{privateRoute}) {
		t.Error("private range outside shared routes must stay rejected")
	}
	// A shared-subnet route may advertise any CIDR, including a public range:
	// the advertised network stays reachable even without an exit node.
	_, publicRoute, perr := net.ParseCIDR("203.0.113.0/24")
	if perr != nil {
		t.Fatal(perr)
	}
	if !isTailnetTargetIP(net.ParseIP("203.0.113.9"), []*net.IPNet{publicRoute}) {
		t.Error("public shared-subnet CIDR must be reachable through its advertised route")
	}
	if isTailnetTargetIP(net.ParseIP("203.0.114.9"), []*net.IPNet{publicRoute}) {
		t.Error("an address outside the advertised shared route must stay rejected")
	}
}

func TestCheckProxyTarget(t *testing.T) {
	// The dialOverride test harness dials a local echo port, so the target
	// filter must be exempt there.
	overrideNode := NewNodeForTest(1)
	if err := overrideNode.checkProxyTarget("8.8.8.8"); err != nil {
		t.Fatalf("dialOverride node must skip the target filter: %v", err)
	}

	n := &Node{}
	for _, ip := range []string{"100.64.0.1", "fd7a:115c:a1e0::1"} {
		if err := n.checkProxyTarget(ip); err != nil {
			t.Errorf("checkProxyTarget(%s) = %v, want nil", ip, err)
		}
	}
	for _, ip := range []string{"8.8.8.8", "10.1.2.3", "192.168.1.10", "169.254.169.254"} {
		if err := n.checkProxyTarget(ip); err == nil {
			t.Errorf("checkProxyTarget(%s) = nil, want rejection", ip)
		}
	}
	_, privateRoute, perr := net.ParseCIDR("10.0.0.0/8")
	if perr != nil {
		t.Fatal(perr)
	}
	n.subnetRoutes = []*net.IPNet{privateRoute}
	if err := n.checkProxyTarget("10.1.2.3"); err != nil {
		t.Fatalf("shared route must allow private target: %v", err)
	}
	n.subnetRoutes = nil
	err := n.checkProxyTarget("8.8.8.8")
	if err == nil || errorCode(err) != CodeAccessDenied {
		t.Fatalf("checkProxyTarget(8.8.8.8) = %v, want %s", err, CodeAccessDenied)
	}
	if err := n.checkProxyTarget("example.test"); err == nil || errorCode(err) != CodeBadParam {
		t.Fatalf("checkProxyTarget(example.test) = %v, want %s", err, CodeBadParam)
	}
	// Exit node selected: full-tunnel mode allows any target.
	n.exitNodeSet = true
	if err := n.checkProxyTarget("8.8.8.8"); err != nil {
		t.Fatalf("exit node must allow public targets: %v", err)
	}
	n.exitNodeSet = false
	// Cached shared-subnet routes extend the allowlist.
	_, ipNet, perr := net.ParseCIDR("203.0.113.0/24")
	if perr != nil {
		t.Fatal(perr)
	}
	n.subnetRoutes = []*net.IPNet{ipNet}
	if err := n.checkProxyTarget("203.0.113.9"); err != nil {
		t.Fatalf("cached subnet route must allow its CIDR: %v", err)
	}
	if err := n.checkProxyTarget("203.0.114.9"); err == nil {
		t.Fatal("outside the cached subnet route must still be rejected")
	}
}

func TestSetWatcherInterval(t *testing.T) {
	n := &Node{}
	if got := n.watcherPollInterval(); got != 5*time.Second {
		t.Fatalf("default watcher interval = %v, want 5s", got)
	}
	n.SetWatcherInterval(60_000)
	if got := n.watcherPollInterval(); got != 60*time.Second {
		t.Fatalf("watcher interval = %v, want 60s", got)
	}
	n.SetWatcherInterval(1)
	if got := n.watcherPollInterval(); got != 500*time.Millisecond {
		t.Fatalf("watcher interval clamp = %v, want 500ms", got)
	}
}

func TestSetExitNodeClearingRestoresTargetFilter(t *testing.T) {
	n := &Node{}
	if err := n.SetExitNode("exit-1"); err != nil {
		t.Fatal(err)
	}
	if !n.exitNodeSet {
		t.Fatal("exit node selection must set exitNodeSet")
	}
	if err := n.checkProxyTarget("8.8.8.8"); err != nil {
		t.Fatalf("exit node selected must allow public targets: %v", err)
	}
	if err := n.SetExitNode(""); err != nil {
		t.Fatal(err)
	}
	if n.exitNodeSet {
		t.Fatal("clearing the exit node must clear exitNodeSet")
	}
	if err := n.checkProxyTarget("8.8.8.8"); err == nil {
		t.Fatal("cleared exit node must restore the target filter")
	}
}
