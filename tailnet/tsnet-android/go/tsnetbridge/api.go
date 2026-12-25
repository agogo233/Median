package tsnetbridge

import "encoding/json"

// Convenience wrappers on the process-wide singleton for gomobile binding.
// gomobile cannot bind methods on non-exported types, so top-level functions
// operating on Default() keep the Java API flat.

func Configure(dataDir, hostname, authKey, controlURL string) error {
	return Default().Configure(dataDir, hostname, authKey, controlURL)
}

func SetCallbacks(cb StatusCallback, logcb LogCallback) { Default().SetCallbacks(cb, logcb) }
func Start() error                                      { return Default().Start() }
func Stop()                                             { Default().Stop() }
func Status() string                                    { return Default().Status() }

// Resolve returns the addresses of host as a JSON array. x/mobile cannot
// bind []string, so the slice is JSON-encoded for the Android/Kotlin surface.
func Resolve(host string) (string, error) {
	ips, err := Default().Resolve(host)
	if err != nil {
		return "", err
	}
	if ips == nil {
		ips = []string{}
	}
	b, jerr := json.Marshal(ips)
	if jerr != nil {
		return "", jerr
	}
	return string(b), nil
}
func Dial(host string, port, timeoutMs int) (*Conn, error) {
	return Default().Dial(host, port, timeoutMs)
}
func StartSocks5(listenPort int, username, password string) (int, error) {
	return Default().StartSocks5(listenPort, username, password)
}
func StopSocks5() { Default().StopSocks5() }
func StartHTTPProxy(listenPort int) (int, error) {
	return Default().StartHTTPProxy(listenPort)
}
func StartHTTPProxyOn(listenHost string, listenPort int) (int, error) {
	return Default().StartHTTPProxyOn(listenHost, listenPort)
}
func StopHTTPProxy()           { Default().StopHTTPProxy() }
func IsHTTPProxyRunning() bool { return Default().httpRunning() }
func OpenLocalForward(listenPort int, host string, targetPort int) (int, error) {
	return Default().OpenLocalForward(listenPort, host, targetPort)
}
func CloseLocalForward(listenPort int)           { Default().CloseLocalForward(listenPort) }
func OpenUDP(listenPort int) (*UDPSocket, error) { return Default().OpenUDP(listenPort) }
func SetAndroidNetworkInterfaces(payload, defaultIfName string) error {
	return Default().SetAndroidNetworkInterfaces(payload, defaultIfName)
}
func GetLoginURL() string { return Default().GetLoginURL() }
func SetEphemeral(enabled bool) {
	Default().SetEphemeral(enabled)
}
func SetAcceptRoutes(enabled bool) error { return Default().SetAcceptRoutes(enabled) }
func AcceptRoutes() bool                 { return Default().AcceptRoutes() }
func SetExitNode(stableID string) error  { return Default().SetExitNode(stableID) }
func SetWatcherInterval(ms int)          { Default().SetWatcherInterval(ms) }
func SetProxyOriginToken(token string)   { Default().SetProxyOriginToken(token) }
func GetDNSConfig() (string, error)      { return Default().GetDNSConfig() }
func ListExitNodes() (string, error)     { return Default().ListExitNodes() }
func QueryDNS(name, queryType string) (string, error) {
	return Default().QueryDNS(name, queryType)
}
func ListRoutes() (string, error) { return Default().ListRoutes() }
func GetProxyDiagnostics() (string, error) {
	return Default().GetProxyDiagnostics()
}
func DataPlaneLastError() string { return Default().DataPlaneLastError() }
func BridgeVersion() string      { return Version }
