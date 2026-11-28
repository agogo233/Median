//go:build !android

package tsnetbridge

import (
	"net"

	"tailscale.com/net/netmon"
)

// netmon interface getter registration.
//
// On non-Android platforms the standard library works and we register a thin
// passthrough; the android build (GOOS=android) swaps in the cgo version via
// android_iface.go + iface_cgo.go. See tailscale/tailscale#17311.

func registerAndroidInterfaces() {
	netmon.RegisterInterfaceGetter(standardInterfaces)
}

func init() { registerAndroidInterfaces() }

func standardInterfaces() ([]netmon.Interface, error) {
	ifs, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	out := make([]netmon.Interface, 0, len(ifs))
	for i := range ifs {
		out = append(out, netmon.Interface{Interface: &ifs[i]})
	}
	return out, nil
}
