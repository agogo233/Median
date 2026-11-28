//go:build !android

package tsnetbridge

// No-op on non-Android platforms: desktop/CI builds keep the standard netmon
// default-route discovery, and SetAndroidNetworkInterfaces simply does not
// feed this path.

func updateAndroidDefaultRouteInterface(string) {}
