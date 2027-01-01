// SPDX-FileCopyrightText: Copyright The Lima Authors
// SPDX-License-Identifier: Apache-2.0

package hostagent

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/lima-vm/sshocker/pkg/ssh"
	"gotest.tools/v3/assert"
	"gotest.tools/v3/poll"

	"github.com/lima-vm/lima/v2/pkg/guestagent/api"
	"github.com/lima-vm/lima/v2/pkg/limatype"
	"github.com/lima-vm/lima/v2/pkg/networks/usernet"
)

func TestUsernetCandidate(t *testing.T) {
	tests := []struct {
		local, guestIP string
		want           bool
	}{
		{"0.0.0.0:8080", "0.0.0.0", true},
		{"0.0.0.0:80", "0.0.0.0", true},
		{"127.0.0.1:8080", "0.0.0.0", true},
		{"127.0.0.1:8080", "192.168.5.1", true},
		{"127.0.0.1:80", "0.0.0.0", false},
		{"127.0.0.1:8080", "127.0.0.1", false},
		{"0.0.0.0:8080", "127.0.0.53", false},
		{"0.0.0.0:8080", "::", false},
		{"127.0.0.1:8080", "::1", false},
		{"[::]:8080", "0.0.0.0", false},
		{"/tmp/a.sock", "0.0.0.0", false},
	}
	for _, tt := range tests {
		got := usernetCandidate(tt.local, &api.IPPort{Ip: tt.guestIP, Port: 8080})
		assert.Equal(t, got, tt.want, "%s to %s", tt.guestIP, tt.local)
	}
}

func TestNewUsernetForwarderDisabled(t *testing.T) {
	t.Setenv("LIMA_HOME", shortTempDir(t))
	inst := &limatype.Instance{Config: &limatype.LimaYAML{}}
	assert.Assert(t, newUsernetForwarder(inst) == nil)
	inst.Config.Networks = []limatype.Network{{Lima: "user-v2"}}
	assert.Assert(t, newUsernetForwarder(inst) != nil)
	t.Setenv("LIMA_USERNET_PORT_FORWARDER", "false")
	assert.Assert(t, newUsernetForwarder(inst) == nil)
}

// shortTempDir is for unix sockets, as the path of t.TempDir is too long for them on macOS.
func shortTempDir(t *testing.T) string {
	dir, err := os.MkdirTemp("", "l")
	assert.NilError(t, err)
	t.Cleanup(func() { os.RemoveAll(dir) })
	return dir
}

type sshCalls struct {
	mu    sync.Mutex
	calls []string
}

func (s *sshCalls) take() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	calls := s.calls
	s.calls = nil
	return calls
}

// usernetTestForwarder runs the API of a usernet without a VM and records the calls of ssh.
func usernetTestForwarder(t *testing.T) (*portForwarder, *sshCalls) {
	const vmIP, vmMAC = "192.168.5.1", "52:55:55:00:00:01"
	sock := filepath.Join(shortTempDir(t), "ep.sock")
	var lc net.ListenConfig
	ln, err := lc.Listen(t.Context(), "unix", sock)
	assert.NilError(t, err)
	mux := http.NewServeMux()
	mux.HandleFunc("/services/dhcp/leases", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprintf(w, "{%q: %q}", vmIP, vmMAC)
	})
	mux.HandleFunc("/extension/", usernet.ForwardTCPHandler(func(context.Context, string) (net.Conn, error) {
		return nil, errors.New("no VM")
	}))
	s := &http.Server{Handler: mux, ReadHeaderTimeout: time.Second}
	go func() { _ = s.Serve(ln) }()
	t.Cleanup(func() { s.Close() })

	calls := &sshCalls{}
	orig := forwardSSH
	t.Cleanup(func() { forwardSSH = orig })
	forwardSSH = func(_ context.Context, _ *ssh.SSHConfig, _ string, _ int, local, remote, verb string, _ bool) error {
		calls.mu.Lock()
		defer calls.mu.Unlock()
		calls.calls = append(calls.calls, fmt.Sprintf("%s %s %s", verb, local, remote))
		return nil
	}

	pf := testPortForwarder(60022)
	pf.sshAddressPort = func() (string, int) { return "127.0.0.1", 60022 }
	pf.usernet = &usernetForwarder{
		client:     usernet.NewClient(sock, net.IPv4(192, 168, 5, 0)),
		macAddress: vmMAC,
		forwards:   make(map[string]usernetForward),
	}
	t.Cleanup(func() { assert.NilError(t, pf.Close()) })
	return pf, calls
}

func freeTCPPort(t *testing.T) int32 {
	var lc net.ListenConfig
	ln, err := lc.Listen(t.Context(), "tcp4", "127.0.0.1:0")
	assert.NilError(t, err)
	defer ln.Close()
	return int32(ln.Addr().(*net.TCPAddr).Port)
}

func listening(t *testing.T, port int32) bool {
	var d net.Dialer
	conn, err := d.DialContext(t.Context(), "tcp4", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		return false
	}
	conn.Close()
	return true
}

func TestPortForwarderUsernet(t *testing.T) {
	pf, calls := usernetTestForwarder(t)
	port := freeTCPPort(t)
	// Docker reports both addresses of a published port.
	v4 := &api.IPPort{Ip: "0.0.0.0", Port: port, Protocol: "tcp"}
	v6 := &api.IPPort{Ip: "::", Port: port, Protocol: "tcp"}
	sshV6 := fmt.Sprintf("127.0.0.1:%d [::]:%d", port, port)

	pf.OnEvent(t.Context(), &api.Event{AddedLocalPorts: []*api.IPPort{v4, v6}})
	assert.DeepEqual(t, calls.take(), []string{"forward " + sshV6})
	assert.Assert(t, listening(t, port))

	// The container restarts.
	pf.OnEvent(t.Context(), &api.Event{RemovedLocalPorts: []*api.IPPort{v6, v4}, AddedLocalPorts: []*api.IPPort{v4, v6}})
	assert.DeepEqual(t, calls.take(), []string{"cancel " + sshV6, "forward " + sshV6})
	assert.Assert(t, listening(t, port))

	pf.OnEvent(t.Context(), &api.Event{RemovedLocalPorts: []*api.IPPort{v4, v6}})
	assert.DeepEqual(t, calls.take(), []string{"cancel " + sshV6})
	assert.Assert(t, !listening(t, port))
}

func TestPortForwarderUsernetLoopbackUsesSSH(t *testing.T) {
	pf, calls := usernetTestForwarder(t)
	port := freeTCPPort(t)
	guest := []*api.IPPort{{Ip: "127.0.0.1", Port: port, Protocol: "tcp"}}
	addrs := fmt.Sprintf("127.0.0.1:%d 127.0.0.1:%d", port, port)
	pf.OnEvent(t.Context(), &api.Event{AddedLocalPorts: guest})
	pf.OnEvent(t.Context(), &api.Event{RemovedLocalPorts: guest})
	assert.DeepEqual(t, calls.take(), []string{"forward " + addrs, "cancel " + addrs})
}

func TestPortForwarderUsernetFallsBackToSSH(t *testing.T) {
	pf, calls := usernetTestForwarder(t)
	port := freeTCPPort(t)
	guest := []*api.IPPort{{Ip: "0.0.0.0", Port: port, Protocol: "tcp"}}
	local := fmt.Sprintf("127.0.0.1:%d", port)
	addrs := fmt.Sprintf("%s 0.0.0.0:%d", local, port)

	// The port is in use on the host.
	var lc net.ListenConfig
	ln, err := lc.Listen(t.Context(), "tcp4", local)
	assert.NilError(t, err)
	pf.OnEvent(t.Context(), &api.Event{AddedLocalPorts: guest})
	pf.OnEvent(t.Context(), &api.Event{RemovedLocalPorts: guest})
	assert.DeepEqual(t, calls.take(), []string{"forward " + addrs, "cancel " + addrs})
	assert.NilError(t, ln.Close())

	// usernet goes away while the port is forwarded.
	pf.OnEvent(t.Context(), &api.Event{AddedLocalPorts: guest})
	assert.Equal(t, len(calls.take()), 0)
	pf.usernet.mu.Lock()
	f := pf.usernet.forwards[local]
	pf.usernet.mu.Unlock()
	assert.NilError(t, f.TCPForward.Close())
	poll.WaitOn(t, func(poll.LogT) poll.Result {
		if slices.Equal(calls.take(), []string{"forward " + addrs}) {
			return poll.Success()
		}
		return poll.Continue("ssh was not used")
	}, poll.WithTimeout(5*time.Second))
	pf.OnEvent(t.Context(), &api.Event{RemovedLocalPorts: guest})
	assert.DeepEqual(t, calls.take(), []string{"cancel " + addrs})
}

func TestPortForwarderClose(t *testing.T) {
	pf, calls := usernetTestForwarder(t)
	port := freeTCPPort(t)
	pf.OnEvent(t.Context(), &api.Event{AddedLocalPorts: []*api.IPPort{{Ip: "0.0.0.0", Port: port, Protocol: "tcp"}}})
	assert.Assert(t, listening(t, port))
	assert.NilError(t, pf.Close())
	poll.WaitOn(t, func(poll.LogT) poll.Result {
		if !listening(t, port) {
			return poll.Success()
		}
		return poll.Continue("still listening")
	}, poll.WithTimeout(5*time.Second))
	assert.Equal(t, len(calls.take()), 0)
}
