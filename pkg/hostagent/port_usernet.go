// SPDX-FileCopyrightText: Copyright The Lima Authors
// SPDX-License-Identifier: Apache-2.0

package hostagent

import (
	"context"
	"net/netip"
	"os"
	"strconv"
	"sync"
	"time"

	"github.com/sirupsen/logrus"

	"github.com/lima-vm/lima/v2/pkg/guestagent/api"
	"github.com/lima-vm/lima/v2/pkg/limatype"
	"github.com/lima-vm/lima/v2/pkg/limayaml"
	"github.com/lima-vm/lima/v2/pkg/networks/usernet"
)

const usernetForwardTimeout = 2 * time.Second

// usernetForwarder forwards TCP ports through the user-v2 network, which is faster than SSH.
type usernetForwarder struct {
	client     *usernet.Client
	macAddress string

	mu       sync.Mutex
	forwards map[string]usernetForward // by host address
}

type usernetForward struct {
	*usernet.TCPForward
	guestAddr string
}

// newUsernetForwarder returns nil when the instance has no user-v2 network or the user disabled the forwarder.
func newUsernetForwarder(inst *limatype.Instance) *usernetForwarder {
	if envVar := os.Getenv("LIMA_USERNET_PORT_FORWARDER"); envVar != "" {
		b, err := strconv.ParseBool(envVar)
		if err != nil {
			logrus.WithError(err).Warnf("invalid LIMA_USERNET_PORT_FORWARDER value %#q", envVar)
		} else if !b {
			return nil
		}
	}
	i := limayaml.FirstUsernetIndex(inst.Config)
	if i == -1 {
		return nil
	}
	client := usernet.NewClientByName(inst.Config.Networks[i].Lima)
	if client == nil {
		return nil
	}
	return &usernetForwarder{
		client:     client,
		macAddress: limayaml.MACAddress(inst.Dir),
		forwards:   make(map[string]usernetForward),
	}
}

// usernetCandidate tells whether usernet may be able to forward the host address local to guest.
func usernetCandidate(local string, guest *api.IPPort) bool {
	host, err := netip.ParseAddrPort(local)
	if err != nil || !host.Addr().Is4() {
		return false
	}
	// Only forwardTCP can listen there without root on macOS.
	if host.Addr() == netip.AddrFrom4([4]byte{127, 0, 0, 1}) && host.Port() < 1024 {
		return false
	}
	// "::" may be an IPv6-only socket, and the virtual network has only IPv4.
	ip, err := netip.ParseAddr(guest.Ip)
	return err == nil && ip.Is4() && !ip.IsLoopback()
}

func (u *usernetForwarder) start(ctx context.Context, local string, guest *api.IPPort) (usernetForward, bool) {
	ctx, cancel := context.WithTimeout(ctx, usernetForwardTimeout)
	defer cancel()
	vmIP, err := u.client.ResolveIPAddress(ctx, u.macAddress)
	if err != nil {
		logrus.WithError(err).Debugf("usernet cannot forward %s, using SSH", local)
		return usernetForward{}, false
	}
	if guest.Ip != "0.0.0.0" && guest.Ip != vmIP {
		return usernetForward{}, false
	}
	f, err := u.client.ForwardTCP(ctx, local, (&api.IPPort{Ip: vmIP, Port: guest.Port}).HostString())
	if err != nil {
		logrus.WithError(err).Debugf("usernet cannot forward %s, using SSH", local)
		return usernetForward{}, false
	}
	logrus.Debugf("using usernet port forwarder for %#q", local)
	return usernetForward{TCPForward: f, guestAddr: guest.HostString()}, true
}

// forward forwards guest through usernet when possible, else over SSH.
func (pf *portForwarder) forward(ctx context.Context, sshAddress string, sshPort int, local string, guest *api.IPPort, verb string) error {
	remote := guest.HostString()
	u := pf.usernet
	if u == nil || !usernetCandidate(local, guest) {
		return forwardTCP(ctx, pf.sshConfig, sshAddress, sshPort, local, remote, verb)
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	current, exists := u.forwards[local]
	exists = exists && current.guestAddr == remote
	if verb == verbCancel {
		if exists {
			delete(u.forwards, local)
			return current.Stop()
		}
	} else {
		if exists {
			return nil
		}
		if f, ok := u.start(ctx, local, guest); ok {
			u.forwards[local] = f
			go pf.useSSHWhenUsernetStops(ctx, sshAddress, sshPort, local, f)
			return nil
		}
	}
	return forwardTCP(ctx, pf.sshConfig, sshAddress, sshPort, local, remote, verb)
}

func (pf *portForwarder) useSSHWhenUsernetStops(ctx context.Context, sshAddress string, sshPort int, local string, f usernetForward) {
	<-f.Done()
	pf.usernet.mu.Lock()
	defer pf.usernet.mu.Unlock()
	if pf.usernet.forwards[local] != f {
		return
	}
	delete(pf.usernet.forwards, local)
	logrus.Warnf("usernet stopped forwarding %s, using SSH", local)
	if err := forwardTCP(ctx, pf.sshConfig, sshAddress, sshPort, local, f.guestAddr, verbForward); err != nil {
		logrus.WithError(err).Warnf("failed to set up forwarding %s to %s", f.guestAddr, local)
	}
}

// Close stops the forwards through usernet; those over SSH end with the SSH master.
func (pf *portForwarder) Close() error {
	if pf.usernet == nil {
		return nil
	}
	pf.usernet.mu.Lock()
	defer pf.usernet.mu.Unlock()
	for local, f := range pf.usernet.forwards {
		delete(pf.usernet.forwards, local)
		f.Close()
	}
	return nil
}
