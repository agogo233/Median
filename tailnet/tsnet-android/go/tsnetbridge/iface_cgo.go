//go:build android && cgo

package tsnetbridge

/*
#include <errno.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <string.h>
#include <stdlib.h>

// collectInterfaces fills preallocated arrays. Returns count or -errno.
static int collectInterfaces(char **names, int *flags, int *mtu, int max) {
	struct ifaddrs *ifa = NULL;
	if (getifaddrs(&ifa) != 0) {
		return -errno;
	}
	int n = 0;
	for (struct ifaddrs *p = ifa; p != NULL && n < max; p = p->ifa_next) {
		if (p->ifa_name == NULL) continue;
		int dup = 0;
		for (int i = 0; i < n; i++) {
			if (strcmp(names[i], p->ifa_name) == 0) { dup = 1; break; }
		}
		if (dup) continue;
		names[n] = strdup(p->ifa_name);
		flags[n] = (int)p->ifa_flags;
		mtu[n] = 0;
		n++;
	}
	freeifaddrs(ifa);
	return n;
}
*/
import "C"

import (
	"fmt"
	"net"
	"unsafe"

	"tailscale.com/net/netmon"
)

// cgoInterfaces enumerates interfaces via getifaddrs(3), avoiding netlink.
func cgoInterfaces() ([]netmon.Interface, error) {
	const max = 64
	names := make([]*C.char, max)
	flags := make([]C.int, max)
	mtu := make([]C.int, max)
	n := C.collectInterfaces(&names[0], &flags[0], &mtu[0], max)
	if n < 0 {
		return nil, fmt.Errorf("tsnetbridge: getifaddrs failed: errno %d", -int(n))
	}
	defer func() {
		for i := 0; i < int(n); i++ {
			C.free(unsafe.Pointer(names[i]))
		}
	}()
	out := make([]netmon.Interface, 0, int(n))
	for i := 0; i < int(n); i++ {
		name := C.GoString(names[i])
		iface, err := net.InterfaceByName(name)
		if err != nil {
			// InterfaceByName may rely on netlink; construct a minimal entry.
			iface = &net.Interface{
				Name:  name,
				Flags: net.Flags(uint32(flags[i])),
				MTU:   int(mtu[i]),
			}
		}
		out = append(out, netmon.Interface{Interface: iface})
	}
	return out, nil
}
