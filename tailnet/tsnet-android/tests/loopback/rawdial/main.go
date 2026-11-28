package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"tailscale.com/tsnet"
)

func main() {
	key := os.Args[1]
	peerTarget := "100.64.0.19:8443"
	if len(os.Args) > 2 {
		peerTarget = os.Args[2]
	}
	dir, _ := os.MkdirTemp("", "rawdial")
	defer os.RemoveAll(dir)
	s := &tsnet.Server{Dir: filepath.Join(dir, "ts"), Hostname: "rawdial", AuthKey: key, Ephemeral: false, ControlURL: "http://127.0.0.1:8080"}
	if err := s.Start(); err != nil {
		fmt.Println("start:", err)
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	c, err := s.Dial(ctx, "tcp", peerTarget)
	if err != nil {
		fmt.Println("dial err:", err)
		return
	}
	c.Write([]byte("raw-probe"))
	buf := make([]byte, 16)
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	n, err := c.Read(buf)
	fmt.Printf("read n=%d data=%q err=%v\n", n, string(buf[:n]), err)
	c.Close()
}
