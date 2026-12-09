package main

import (
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
)

// LocalBridge forwards loopback-only 127.0.0.1:<port> TCP connections to a local
// Rex Unix socket (macOS/Linux) or named pipe (Windows).
type LocalBridge struct {
	Port            int
	TargetTransport string
	TargetAddr      string

	ln   net.Listener
	wg   sync.WaitGroup
	once sync.Once
}

func (b *LocalBridge) Start() error {
	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", b.Port))
	if err != nil {
		return err
	}
	b.ln = ln
	b.wg.Add(1)
	go b.acceptLoop()
	return nil
}

func (b *LocalBridge) Stop() {
	b.once.Do(func() {
		if b.ln != nil {
			_ = b.ln.Close()
		}
	})
	b.wg.Wait()
}

func (b *LocalBridge) acceptLoop() {
	defer b.wg.Done()
	for {
		conn, err := b.ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			return
		}
		go b.handleConn(conn)
	}
}

func (b *LocalBridge) handleConn(client net.Conn) {
	defer client.Close()

	switch b.TargetTransport {
	case "unix":
		upstream, err := net.Dial("unix", b.TargetAddr)
		if err != nil {
			return
		}
		defer upstream.Close()
		pipeStreams(client, upstream)
	case "pipe":
		// On Windows, named pipes (\\.\pipe\...) open via os.OpenFile(O_RDWR).
		f, err := os.OpenFile(b.TargetAddr, os.O_RDWR, 0)
		if err != nil {
			return
		}
		defer f.Close()
		pipeStreams(client, f)
	default:
		return
	}
}

func pipeStreams(a io.ReadWriteCloser, b io.ReadWriteCloser) {
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(b, a)
		if cw, ok := b.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(a, b)
		if cw, ok := a.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	}()
	wg.Wait()
}
