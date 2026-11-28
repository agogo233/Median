// Command rawudp verifies tsnet UDP round trip in isolation.
package main

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"time"

	"tailscale.com/tsnet"
)

func main() {
	key := os.Args[1]
	peerIP := os.Args[2]
	dir, _ := os.MkdirTemp("", "rawudp")
	defer os.RemoveAll(dir)
	s := &tsnet.Server{Dir: filepath.Join(dir, "ts"), Hostname: "rawudp", AuthKey: key, Ephemeral: false, ControlURL: "http://127.0.0.1:8080"}
	if err := s.Start(); err != nil {
		fmt.Println("start:", err)
		os.Exit(1)
	}
	deadline := time.Now().Add(60 * time.Second)
	for time.Now().Before(deadline) {
		lc, _ := s.LocalClient()
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		st, err := lc.Status(ctx)
		cancel()
		if err == nil && st != nil && st.Self != nil && st.Self.Online && len(st.Peer) > 0 {
			break
		}
		time.Sleep(500 * time.Millisecond)
	}
	selfIP := ""
	lc, _ := s.LocalClient()
	ctx2, cancel2 := context.WithTimeout(context.Background(), 5*time.Second)
	st, _ := lc.Status(ctx2)
	cancel2()
	if st != nil && st.Self != nil {
		for _, ip := range st.Self.TailscaleIPs {
			if ip.Is4() {
				selfIP = ip.String()
			}
		}
	}
	fmt.Println("self IP:", selfIP)
	// Warm up the path with a TCP round trip first (disco/DERP session),
	// then try UDP on the same node pair.
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if c, err := s.Dial(ctx, "tcp", peerIP+":8443"); err == nil {
		c.Write([]byte("warmup"))
		buf := make([]byte, 8)
		c.SetReadDeadline(time.Now().Add(3 * time.Second))
		c.Read(buf)
		c.Close()
		fmt.Println("tcp warmup done")
	} else {
		fmt.Println("tcp warmup failed:", err)
	}
	pc, err := s.ListenPacket("udp4", selfIP+":0")
	if err != nil {
		fmt.Println("listenpacket err:", err)
		os.Exit(1)
	}
	fmt.Println("bound:", pc.LocalAddr())
	dst := &net.UDPAddr{IP: net.ParseIP(peerIP), Port: 8443}
	if _, err := pc.WriteTo([]byte("udp-raw-probe"), dst); err != nil {
		fmt.Println("write err:", err)
		os.Exit(1)
	}
	fmt.Println("sent to", dst)
	buf := make([]byte, 64)
	pc.SetReadDeadline(time.Now().Add(10 * time.Second))
	n, src, err := pc.ReadFrom(buf)
	if err != nil {
		fmt.Println("recv err:", err)
		os.Exit(1)
	}
	fmt.Printf("RECV n=%d src=%s data=%q\n", n, src, string(buf[:n]))
}
