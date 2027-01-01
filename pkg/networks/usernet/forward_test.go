// SPDX-FileCopyrightText: Copyright The Lima Authors
// SPDX-License-Identifier: Apache-2.0

package usernet

import (
	"context"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"gotest.tools/v3/assert"
)

// startForwardServer serves ForwardTCPHandler on a unix socket, with an echo server instead of the VM.
func startForwardServer(t *testing.T) *Client {
	var lc net.ListenConfig
	echo, err := lc.Listen(t.Context(), "tcp4", "127.0.0.1:0")
	assert.NilError(t, err)
	t.Cleanup(func() { echo.Close() })
	go func() {
		for {
			conn, err := echo.Accept()
			if err != nil {
				return
			}
			go func() {
				_, _ = io.Copy(conn, conn)
				conn.Close()
			}()
		}
	}()

	// t.TempDir is too long for a unix socket on macOS.
	dir, err := os.MkdirTemp("", "lima")
	assert.NilError(t, err)
	t.Cleanup(func() { os.RemoveAll(dir) })
	sock := filepath.Join(dir, "ep.sock")
	ln, err := lc.Listen(t.Context(), "unix", sock)
	assert.NilError(t, err)
	mux := http.NewServeMux()
	mux.HandleFunc(forwardTCPPath, ForwardTCPHandler(func(ctx context.Context, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp4", echo.Addr().String())
	}))
	s := &http.Server{Handler: mux, ReadHeaderTimeout: time.Second}
	go func() { _ = s.Serve(ln) }()
	t.Cleanup(func() { s.Close() })
	return NewClient(sock, net.IPv4(192, 168, 5, 0))
}

func freeAddr(t *testing.T, host string) string {
	var lc net.ListenConfig
	ln, err := lc.Listen(t.Context(), "tcp4", net.JoinHostPort(host, "0"))
	assert.NilError(t, err)
	defer ln.Close()
	return ln.Addr().String()
}

func dial(t *testing.T, network, addr string) (net.Conn, error) {
	d := net.Dialer{Timeout: 5 * time.Second}
	conn, err := d.DialContext(t.Context(), network, addr)
	if err == nil {
		t.Cleanup(func() { conn.Close() })
		assert.NilError(t, conn.SetDeadline(time.Now().Add(5*time.Second)))
	}
	return conn, err
}

func assertEcho(t *testing.T, conn net.Conn) {
	_, err := conn.Write([]byte("ping"))
	assert.NilError(t, err)
	buf := make([]byte, 4)
	_, err = io.ReadFull(conn, buf)
	assert.NilError(t, err)
	assert.Equal(t, string(buf), "ping")
}

func TestForwardTCPStopKeepsConnections(t *testing.T) {
	c := startForwardServer(t)
	local := freeAddr(t, "127.0.0.1")
	f, err := c.ForwardTCP(t.Context(), local, "192.168.5.1:80")
	assert.NilError(t, err)
	conn, err := dial(t, "tcp4", local)
	assert.NilError(t, err)
	assertEcho(t, conn)

	assert.NilError(t, f.Stop())
	assertEcho(t, conn)
	// The port must be free as soon as Stop returns, since a restarted container takes it again at once.
	f, err = c.ForwardTCP(t.Context(), local, "192.168.5.1:80")
	assert.NilError(t, err)
	assert.NilError(t, f.Stop())
}

func TestForwardTCPOwnerLost(t *testing.T) {
	c := startForwardServer(t)
	local := freeAddr(t, "127.0.0.1")
	f, err := c.ForwardTCP(t.Context(), local, "192.168.5.1:80")
	assert.NilError(t, err)
	conn, err := dial(t, "tcp4", local)
	assert.NilError(t, err)
	assertEcho(t, conn)

	// The kernel does the same for a host agent that is killed.
	assert.NilError(t, f.Close())
	_, err = conn.Read(make([]byte, 1))
	assert.ErrorIs(t, err, io.EOF)
	_, err = dial(t, "tcp4", local)
	assert.Assert(t, err != nil)
}

func TestForwardTCPPortInUse(t *testing.T) {
	c := startForwardServer(t)
	var lc net.ListenConfig
	ln, err := lc.Listen(t.Context(), "tcp4", "127.0.0.1:0")
	assert.NilError(t, err)
	defer ln.Close()
	_, err = c.ForwardTCP(t.Context(), ln.Addr().String(), "192.168.5.1:80")
	assert.ErrorContains(t, err, "500")
}

func TestForwardTCPUnspecifiedAddressIsIPv4Only(t *testing.T) {
	c := startForwardServer(t)
	local := freeAddr(t, "0.0.0.0")
	f, err := c.ForwardTCP(t.Context(), local, "192.168.5.1:80")
	assert.NilError(t, err)
	defer f.Close()
	_, port, err := net.SplitHostPort(local)
	assert.NilError(t, err)
	conn, err := dial(t, "tcp4", net.JoinHostPort("127.0.0.1", port))
	assert.NilError(t, err)
	assertEcho(t, conn)
	_, err = dial(t, "tcp6", net.JoinHostPort("::1", port))
	assert.Assert(t, err != nil)
}

func TestForwardTCPOldUsernet(t *testing.T) {
	c := startForwardServer(t)
	c.base += "/old"
	_, err := c.ForwardTCP(t.Context(), freeAddr(t, "127.0.0.1"), "192.168.5.1:80")
	assert.ErrorContains(t, err, "404")
}
