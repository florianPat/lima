// SPDX-FileCopyrightText: Copyright The Lima Authors
// SPDX-License-Identifier: Apache-2.0

package usernet

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/sirupsen/logrus"

	"github.com/lima-vm/lima/v2/pkg/acceptloop"
	"github.com/lima-vm/lima/v2/pkg/bicopy"
)

const (
	forwardTCPPath     = "/extension/forward_tcp"
	forwardDialTimeout = 10 * time.Second
	forwardStopTimeout = 2 * time.Second
)

// ForwardTCPHandler listens on the host for as long as the client keeps its connection open.
//
// /services/forwarder/expose does not fit here: its listeners outlive a killed host agent, and for 0.0.0.0 they
// accept IPv6 connections too, which the SSH forwarder does not.
func ForwardTCPHandler(dial func(ctx context.Context, addr string) (net.Conn, error)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		local, remote := r.URL.Query().Get("local"), r.URL.Query().Get("remote")
		var lc net.ListenConfig
		ln, err := lc.Listen(r.Context(), "tcp4", local)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		defer ln.Close()
		owner, buf, err := http.NewResponseController(w).Hijack()
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		defer owner.Close()
		if _, err := io.WriteString(owner, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: lima-forward-tcp\r\n\r\n"); err != nil {
			return
		}

		ownerLost := make(chan struct{})
		go func() {
			err := acceptloop.Serve(context.Background(), ln, func(conn net.Conn) {
				ctx, cancel := context.WithTimeout(context.Background(), forwardDialTimeout)
				defer cancel()
				guestConn, err := dial(ctx, remote)
				if err != nil {
					logrus.WithError(err).Debugf("Failed to connect to %s for %s", remote, local)
					conn.Close()
					return
				}
				bicopy.Bicopy(conn, guestConn, ownerLost)
			})
			if err != nil {
				logrus.WithError(err).Errorf("Stopped forwarding %s to %s", local, remote)
				// Tells the host agent to use SSH instead.
				owner.Close()
			}
		}()

		// A byte stops only the listener, as `ssh -O cancel` does. EOF means that the host agent is gone.
		if _, err := buf.ReadByte(); err != nil {
			close(ownerLost)
		}
		// The client waits for the end of its connection before it uses the port again.
		ln.Close()
	}
}

// TCPForward is a TCP port of the host that usernet forwards to a VM.
type TCPForward struct {
	conn io.ReadWriteCloser
	done chan struct{}
}

// ForwardTCP forwards the IPv4 address local of the host to the address remote in the virtual network.
// usernet stops when this process exits. A usernet of an older version returns an error.
func (c *Client) ForwardTCP(ctx context.Context, local, remote string) (*TCPForward, error) {
	u := c.base + forwardTCPPath + "?" + url.Values{"local": {local}, "remote": {remote}}.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, http.NoBody)
	if err != nil {
		return nil, err
	}
	res, err := c.client.Do(req)
	if err != nil {
		return nil, err
	}
	conn, ok := res.Body.(io.ReadWriteCloser)
	if res.StatusCode != http.StatusSwitchingProtocols || !ok {
		defer res.Body.Close()
		msg, _ := io.ReadAll(io.LimitReader(res.Body, 1024))
		return nil, fmt.Errorf("usernet: %s: %s", res.Status, strings.TrimSpace(string(msg)))
	}
	f := &TCPForward{conn: conn, done: make(chan struct{})}
	go func() {
		_, _ = io.Copy(io.Discard, conn)
		close(f.done)
	}()
	return f, nil
}

// Done is closed when usernet no longer forwards the port.
func (f *TCPForward) Done() <-chan struct{} {
	return f.done
}

// Stop releases the port of the host and keeps the established connections.
func (f *TCPForward) Stop() error {
	defer f.conn.Close()
	if _, err := f.conn.Write([]byte{0}); err != nil {
		return err
	}
	select {
	case <-f.done:
		return nil
	case <-time.After(forwardStopTimeout):
		return errors.New("usernet did not release the port in time")
	}
}

// Close releases the port of the host and closes the established connections.
func (f *TCPForward) Close() error {
	return f.conn.Close()
}
