//go:build android && !cgo

package tsnetbridge

import (
	"errors"

	"tailscale.com/net/netmon"
)

// cgoInterfaces is implemented in iface_cgo.go for cgo builds.
func cgoInterfaces() ([]netmon.Interface, error) {
	return nil, errors.New("tsnetbridge: cgo interface enumeration unavailable in this build")
}
