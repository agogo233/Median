//go:build android

package tsnetbridge

import (
	"net"

	"tailscale.com/net/netmon"
)

// Android build: register a getifaddrs-based interface getter so tsnet never
// touches netlink. Activated when built with GOOS=android (see
// netmon_iface.go for rationale, tailscale/tailscale#17311).

// registerAndroidInterfaces wires the alternate interface getter into
// netmon. It runs at package init so the hook is installed before any
// tsnet.Server starts; without this the Android netlink workaround is inert.
func registerAndroidInterfaces() {
	netmon.RegisterInterfaceGetter(androidInterfaces)
}

func init() { registerAndroidInterfaces() }

func androidInterfaces() ([]netmon.Interface, error) {
	// Prefer the plain stdlib path (works on older devices/emulators); fall
	// back to getifaddrs via cgo when netlink-backed enumeration fails.
	ifs, err := net.Interfaces()
	if err == nil {
		out := make([]netmon.Interface, 0, len(ifs))
		for i := range ifs {
			out = append(out, netmon.Interface{Interface: &ifs[i]})
		}
		return out, nil
	}
	return cgoInterfaces()
}
