package tsnetbridge

import "tailscale.com/net/netmon"

// updateAndroidDefaultRouteInterface tells tsnet which physical interface
// currently carries the default route, so magicsock binds the right egress
// interface after a Wi-Fi <-> cellular handover.
//
// This file compiles only for GOOS=android (filename suffix convention);
// see default_route_other.go for the no-op used in desktop/CI builds.

func updateAndroidDefaultRouteInterface(ifName string) {
	netmon.UpdateLastKnownDefaultRouteInterface(ifName)
}
