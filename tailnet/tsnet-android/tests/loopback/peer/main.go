// Command peer is a tailnet echo server: TCP echo on :8443 (via tsnet Listen)
// and UDP echo on the node's tailnet address. Run inside the loopback test
// tailnet with its own auth key.
package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"tailscale.com/ipn/ipnstate"

	"tailscale.com/tsnet"
)

func main() {
	dir, _ := os.MkdirTemp("", "tsnet-peer")
	defer os.RemoveAll(dir)
	s := &tsnet.Server{
		Dir:       filepath.Join(dir, "ts"),
		Hostname:  "peer-echo",
		AuthKey:   os.Args[1],
		Ephemeral: false,
	}
	if len(os.Args) > 2 {
		s.ControlURL = os.Args[2]
	}
	if err := s.Start(); err != nil {
		fmt.Println("start:", err)
		os.Exit(1)
	}
	lc, _ := s.LocalClient()
	ctx := context.Background()
	var st *ipnstate.Status
	for i := 0; i < 60; i++ {
		st, _ = lc.Status(ctx)
		if st != nil && st.Self != nil && st.Self.Online {
			break
		}
		time.Sleep(500 * time.Millisecond)
	}
	if st != nil && st.Self != nil {
		for _, ip := range st.Self.TailscaleIPs {
			fmt.Println("PEER_IP:", ip.String())
		}
	}
	ln, err := s.Listen("tcp", ":8443")
	if err != nil {
		fmt.Println("listen:", err)
		os.Exit(1)
	}
	fmt.Println("peer listening tcp :8443")
	go func() {
		pc, err := s.ListenPacket("udp4", st.Self.TailscaleIPs[0].String()+":8443")
		if err != nil {
			fmt.Println("udp listen:", err)
			return
		}
		fmt.Println("peer listening udp :8443")
		buf := make([]byte, 2048)
		for {
			pc.SetReadDeadline(time.Now().Add(10 * time.Second))
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				fmt.Println("udp wait tick (10s no packet):", err)
				continue
			}
			fmt.Printf("udp got %d from %s\n", n, addr)
			if wn, werr := pc.WriteTo(buf[:n], addr); werr != nil {
				fmt.Println("udp write err:", werr)
			} else {
				fmt.Println("udp echoed", wn)
			}
		}
	}()
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		fmt.Println("tcp accepted from", c.RemoteAddr())
		go func() { io.Copy(c, c); c.Close() }()
	}
}
