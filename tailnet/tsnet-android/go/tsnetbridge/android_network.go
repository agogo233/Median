package tsnetbridge

import (
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"

	"tailscale.com/net/netmon"
)

// Android (recent SDKs) forbids Go's netlink-backed interface enumeration,
// so the Kotlin side feeds ConnectivityManager snapshots to this package as
// JSON and refreshes them on every default-network / link-properties change.
// The snapshot getter replaces the static init-time getter only once a valid
// snapshot exists, which lets tsnet's magicsock re-bind to the new egress
// interface within seconds instead of waiting for the offline watcher to
// restart the whole node.

type androidNetworkState struct {
	mu     sync.RWMutex
	ifaces []netmon.Interface
}

var androidNetwork androidNetworkState

// registerSnapshotGetterOnce installs the snapshot getter on the first valid
// snapshot; the getter function itself is stateless (reads guarded data),
// so re-registering it on every network event would only race the pointer.
// NOTE: the Once is process-global — unit tests must never feed a VALID
// snapshot through SetAndroidNetworkInterfaces, or the package-wide netmon
// getter is permanently swapped for the snapshot getter.
var registerSnapshotGetterOnce sync.Once

type androidInterfaceJSON struct {
	Name      string               `json:"name"`
	Index     int                  `json:"index"`
	MTU       int                  `json:"mtu"`
	Up        bool                 `json:"up"`
	Broadcast bool                 `json:"broadcast"`
	Loopback  bool                 `json:"loopback"`
	PointToPt bool                 `json:"pointToPoint"`
	Multicast bool                 `json:"multicast"`
	Addrs     []androidAddressJSON `json:"addrs"`
}

type androidAddressJSON struct {
	IP        string `json:"ip"`
	PrefixLen int    `json:"prefixLen"`
}

// SetAndroidNetworkInterfaces installs an Android-provided interface snapshot
// and tells tsnet which interface currently carries the default route.
// An empty or malformed payload is rejected and the previously registered
// interface getter stays in place, so a bad snapshot can never disable
// interface enumeration.
func (n *Node) SetAndroidNetworkInterfaces(payload, defaultIfName string) error {
	ifaces, err := parseAndroidInterfaces(payload)
	if err != nil {
		return bridgeErr(CodeBadParam, "android interface snapshot", err)
	}
	androidNetwork.mu.Lock()
	androidNetwork.ifaces = ifaces
	androidNetwork.mu.Unlock()
	// Register the snapshot getter exactly once: repeated registration of a
	// package-level hook is a data race on the getter pointer itself. The
	// snapshot data it serves is guarded by androidNetwork.mu.
	registerSnapshotGetterOnce.Do(func() {
		netmon.RegisterInterfaceGetter(androidSnapshotInterfaces)
	})
	if name := strings.TrimSpace(defaultIfName); name != "" {
		updateAndroidDefaultRouteInterface(name)
	}
	return nil
}

// androidSnapshotInterfaces serves the latest Android-provided snapshot. It
// is installed as the netmon getter once a valid snapshot has arrived.
func androidSnapshotInterfaces() ([]netmon.Interface, error) {
	androidNetwork.mu.RLock()
	defer androidNetwork.mu.RUnlock()
	if len(androidNetwork.ifaces) == 0 {
		return nil, errors.New("tsnetbridge: no Android interface snapshot installed yet")
	}
	return cloneInterfaces(androidNetwork.ifaces), nil
}

func parseAndroidInterfaces(payload string) ([]netmon.Interface, error) {
	if strings.TrimSpace(payload) == "" {
		return nil, errors.New("android interface snapshot is empty")
	}
	var input []androidInterfaceJSON
	if err := json.Unmarshal([]byte(payload), &input); err != nil {
		return nil, err
	}
	output := make([]netmon.Interface, 0, len(input))
	for _, item := range input {
		if strings.TrimSpace(item.Name) == "" {
			continue
		}
		iface := netmon.Interface{
			Interface: &net.Interface{Name: item.Name, Index: item.Index, MTU: item.MTU},
			AltAddrs:  []net.Addr{},
		}
		if item.Up {
			iface.Flags |= net.FlagUp
		}
		if item.Broadcast {
			iface.Flags |= net.FlagBroadcast
		}
		if item.Loopback {
			iface.Flags |= net.FlagLoopback
		}
		if item.PointToPt {
			iface.Flags |= net.FlagPointToPoint
		}
		if item.Multicast {
			iface.Flags |= net.FlagMulticast
		}
		for _, address := range item.Addrs {
			addr, err := androidNetAddr(address)
			if err == nil {
				iface.AltAddrs = append(iface.AltAddrs, addr)
			}
		}
		output = append(output, iface)
	}
	if len(output) == 0 {
		return nil, errors.New("android interface snapshot contains no usable interfaces")
	}
	return output, nil
}

func androidNetAddr(address androidAddressJSON) (net.Addr, error) {
	parsed, err := netip.ParseAddr(address.IP)
	if err != nil {
		return nil, err
	}
	zone := parsed.Zone()
	ip := net.IP(slices.Clone(parsed.AsSlice()))
	if zone != "" {
		return &net.IPAddr{IP: ip, Zone: zone}, nil
	}
	bits := 128
	if parsed.Is4() {
		bits = 32
	}
	if address.PrefixLen < 0 || address.PrefixLen > bits {
		return &net.IPAddr{IP: ip}, nil
	}
	return &net.IPNet{IP: ip, Mask: net.CIDRMask(address.PrefixLen, bits)}, nil
}

func cloneInterfaces(input []netmon.Interface) []netmon.Interface {
	output := make([]netmon.Interface, len(input))
	for i, iface := range input {
		output[i] = iface
		if iface.Interface != nil {
			cp := *iface.Interface
			output[i].Interface = &cp
		}
		output[i].AltAddrs = append([]net.Addr(nil), iface.AltAddrs...)
	}
	return output
}
