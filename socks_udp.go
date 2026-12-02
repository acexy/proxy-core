package main

import (
	"bytes"
	"context"
	"net"
	"net/netip"
	"sync"
	"time"
)

const (
	maxUDPFlows      = 128
	maxUDPPacket     = 65535
	maxSOCKSIPHeader = 3 + 1 + net.IPv6len + 2
	udpIdlePeriod    = time.Minute
)

func (p *proxy) associateSOCKS(ctx context.Context, conn *bufferedConn, address socksAddress) {
	local := conn.LocalAddr().(*net.TCPAddr).AddrPort().Addr().Unmap()
	socket, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.AddrPortFrom(local, 0)))
	if err != nil {
		writeSOCKSReply(conn, socksDialFailure(err), netip.AddrPort{})
		return
	}
	defer socket.Close()
	if err := writeSOCKSReply(conn, socksSuccess, socket.LocalAddr().(*net.UDPAddr).AddrPort()); err != nil {
		return
	}
	if err := conn.SetDeadline(time.Time{}); err != nil {
		return
	}

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { socket.Close() })
	defer stop()
	go func() {
		// Close the relay and its outbound flows when the TCP control connection ends.
		var unused [1]byte
		conn.Read(unused[:])
		cancel()
	}()

	peerIP := conn.RemoteAddr().(*net.TCPAddr).AddrPort().Addr().Unmap()
	clientPort := address.port
	flows := udpFlows{connections: make(map[socksAddress]*net.UDPConn)}
	defer func() {
		socket.Close()
		flows.close()
	}()

	buffer := make([]byte, maxUDPPacket)
	for {
		n, peer, err := socket.ReadFromUDPAddrPort(buffer)
		if err != nil {
			return
		}
		if peer.Addr().Unmap() != peerIP || (clientPort != 0 && clientPort != peer.Port()) {
			continue
		}
		// RFC 1928 allows dropping fragmented datagrams. Forward only FRAG 0.
		if n < 4 || buffer[0] != 0 || buffer[1] != 0 || buffer[2] != 0 {
			continue
		}
		packet := bytes.NewReader(buffer[3:n])
		target, err := readSOCKSAddress(packet)
		if err != nil || target.port == 0 {
			continue
		}
		if clientPort == 0 {
			clientPort = peer.Port()
		}
		flow := flows.connection(ctx, &p.dialer, target, socket, peer)
		if flow != nil {
			flow.SetReadDeadline(time.Now().Add(udpIdlePeriod))
			flow.Write(buffer[n-packet.Len() : n])
		}
	}
}

type udpFlows struct {
	mu          sync.Mutex
	readers     sync.WaitGroup
	connections map[socksAddress]*net.UDPConn
}

func (f *udpFlows) connection(ctx context.Context, dialer *net.Dialer, address socksAddress, socket *net.UDPConn, peer netip.AddrPort) *net.UDPConn {
	f.mu.Lock()
	existing := f.connections[address]
	full := len(f.connections) >= maxUDPFlows
	f.mu.Unlock()
	if existing != nil || full {
		return existing
	}

	// Only the receive loop adds flows. Reply readers can remove expired flows.
	conn, err := dialer.DialContext(ctx, "udp", address.String())
	if err != nil {
		return nil
	}
	flow := conn.(*net.UDPConn)
	f.mu.Lock()
	f.connections[address] = flow
	f.mu.Unlock()
	f.readers.Go(func() {
		defer func() {
			flow.Close()
			f.mu.Lock()
			delete(f.connections, address)
			f.mu.Unlock()
		}()
		origin := flow.RemoteAddr().(*net.UDPAddr).AddrPort()
		buffer := make([]byte, maxUDPPacket+maxSOCKSIPHeader)
		prefix := appendSOCKSAddress(buffer[:3], origin)
		for {
			if err := flow.SetReadDeadline(time.Now().Add(udpIdlePeriod)); err != nil {
				return
			}
			n, err := flow.Read(buffer[len(prefix):])
			if err != nil {
				return
			}
			socket.WriteToUDPAddrPort(buffer[:len(prefix)+n], peer)
		}
	})
	return flow
}

func (f *udpFlows) close() {
	f.mu.Lock()
	for _, flow := range f.connections {
		flow.Close()
	}
	f.mu.Unlock()
	f.readers.Wait()
}
