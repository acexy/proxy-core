package main

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"strconv"
	"syscall"
	"time"
)

const (
	socksVersion  = 5
	socksConnect  = 1
	socksBind     = 2
	socksUDP      = 3
	socksIPv4     = 1
	socksDomain   = 3
	socksIPv6     = 4
	socksNoAuth   = 0
	socksNoMethod = 0xff

	socksSuccess            = 0
	socksFailure            = 1
	socksDenied             = 2
	socksNetworkUnreachable = 3
	socksHostUnreachable    = 4
	socksConnectionRefused  = 5
	socksTTLExpired         = 6
	socksCommandUnsupported = 7
	socksAddressUnsupported = 8
)

type socksAddress struct {
	host string
	port uint16
}

func (a socksAddress) String() string {
	return net.JoinHostPort(a.host, strconv.Itoa(int(a.port)))
}

var errSOCKSAddress = errors.New("unsupported SOCKS5 address")

func readSOCKSAddress(reader io.Reader) (socksAddress, error) {
	var raw [255]byte
	if _, err := io.ReadFull(reader, raw[:1]); err != nil {
		return socksAddress{}, err
	}
	kind := raw[0]
	var size int
	switch kind {
	case socksIPv4:
		size = net.IPv4len
	case socksIPv6:
		size = net.IPv6len
	case socksDomain:
		if _, err := io.ReadFull(reader, raw[:1]); err != nil {
			return socksAddress{}, err
		}
		size = int(raw[0])
		if size == 0 {
			return socksAddress{}, errSOCKSAddress
		}
	default:
		return socksAddress{}, errSOCKSAddress
	}
	if _, err := io.ReadFull(reader, raw[:size]); err != nil {
		return socksAddress{}, err
	}
	host := string(raw[:size])
	if kind != socksDomain {
		ip, _ := netip.AddrFromSlice(raw[:size])
		host = ip.String()
	}
	if _, err := io.ReadFull(reader, raw[:2]); err != nil {
		return socksAddress{}, err
	}
	return socksAddress{host: host, port: binary.BigEndian.Uint16(raw[:2])}, nil
}

func appendSOCKSAddress(packet []byte, address netip.AddrPort) []byte {
	ip := address.Addr().Unmap()
	if ip.Is6() {
		packet = append(packet, socksIPv6)
	} else {
		packet = append(packet, socksIPv4)
		if !ip.IsValid() {
			ip = netip.IPv4Unspecified()
		}
	}
	packet = append(packet, ip.AsSlice()...)
	return binary.BigEndian.AppendUint16(packet, address.Port())
}

func writeSOCKSReply(conn net.Conn, status byte, address netip.AddrPort) error {
	if err := conn.SetWriteDeadline(time.Now().Add(handshakeTimeout)); err != nil {
		return err
	}
	_, err := conn.Write(appendSOCKSAddress([]byte{socksVersion, status, 0}, address))
	return err
}

func (p *proxy) serveSOCKS(ctx context.Context, conn *bufferedConn) {
	if err := conn.SetWriteDeadline(time.Now().Add(handshakeTimeout)); err != nil {
		return
	}
	if !p.negotiateSOCKS(conn) {
		return
	}

	var request [3]byte
	if _, err := io.ReadFull(conn, request[:]); err != nil || request[0] != socksVersion || request[2] != 0 {
		return
	}
	command := request[1]
	if command != socksConnect && (p.upstream != nil || (command != socksBind && command != socksUDP)) {
		writeSOCKSReply(conn, socksCommandUnsupported, netip.AddrPort{})
		return
	}
	address, err := readSOCKSAddress(conn)
	if errors.Is(err, errSOCKSAddress) {
		writeSOCKSReply(conn, socksAddressUnsupported, netip.AddrPort{})
	}
	if err != nil {
		return
	}

	switch command {
	case socksConnect:
		p.connectSOCKS(ctx, conn, address)
	case socksBind:
		p.bindSOCKS(ctx, conn, address)
	case socksUDP:
		p.associateSOCKS(ctx, conn, address)
	}
}

func (p *proxy) connectSOCKS(ctx context.Context, conn *bufferedConn, address socksAddress) {
	target, err := p.dialTCP(ctx, "tcp", address.String())
	if err != nil {
		writeSOCKSReply(conn, socksDialFailure(err), netip.AddrPort{})
		return
	}
	defer target.Close()
	if err := writeSOCKSReply(conn, socksSuccess, target.LocalAddr().(*net.TCPAddr).AddrPort()); err != nil {
		return
	}
	if err := conn.SetDeadline(time.Time{}); err != nil {
		return
	}
	relay(conn, target.(tunnelConn), conn)
}

func (p *proxy) bindSOCKS(ctx context.Context, conn *bufferedConn, address socksAddress) {
	resolveCtx, cancel := context.WithTimeout(ctx, handshakeTimeout)
	ips, err := net.DefaultResolver.LookupNetIP(resolveCtx, "ip", address.host)
	defer cancel()
	if err != nil {
		writeSOCKSReply(conn, socksDialFailure(err), netip.AddrPort{})
		return
	}
	local := conn.LocalAddr().(*net.TCPAddr).AddrPort().Addr().Unmap()
	// Use the route to the expected peer to select the BIND interface.
	for _, ip := range ips {
		if ip.IsUnspecified() {
			break
		}
		route, err := p.dialer.DialContext(resolveCtx, "udp", netip.AddrPortFrom(ip, 9).String())
		if err == nil {
			local = route.LocalAddr().(*net.UDPAddr).AddrPort().Addr().Unmap()
			route.Close()
			break
		}
	}
	listener, err := net.ListenTCP("tcp", net.TCPAddrFromAddrPort(netip.AddrPortFrom(local, 0)))
	if err != nil {
		writeSOCKSReply(conn, socksDialFailure(err), netip.AddrPort{})
		return
	}
	defer listener.Close()
	stop := context.AfterFunc(ctx, func() { listener.Close() })
	defer stop()
	if err := listener.SetDeadline(time.Now().Add(30 * time.Second)); err != nil {
		return
	}
	if err := writeSOCKSReply(conn, socksSuccess, listener.Addr().(*net.TCPAddr).AddrPort()); err != nil {
		return
	}
	if err := conn.SetReadDeadline(time.Time{}); err != nil {
		return
	}

	// Watch for control connection closure while preserving early application data.
	watchDone := make(chan struct{})
	go func() {
		defer close(watchDone)
		if _, err := conn.reader.Peek(1); err != nil {
			listener.Close()
		}
	}()
	target, err := listener.AcceptTCP()
	listener.Close()
	conn.SetReadDeadline(time.Now())
	<-watchDone
	if err != nil {
		status := byte(socksDialFailure(err))
		if errors.Is(err, os.ErrDeadlineExceeded) {
			status = socksTTLExpired
		}
		writeSOCKSReply(conn, status, netip.AddrPort{})
		return
	}
	defer target.Close()

	peer := target.RemoteAddr().(*net.TCPAddr).AddrPort()
	if !socksPeerAllowed(ips, address.port, peer) {
		writeSOCKSReply(conn, socksDenied, netip.AddrPort{})
		return
	}
	if err := writeSOCKSReply(conn, socksSuccess, peer); err != nil {
		return
	}
	if err := conn.SetDeadline(time.Time{}); err != nil {
		return
	}
	relay(conn, target, conn)
}

func socksPeerAllowed(ips []netip.Addr, port uint16, peer netip.AddrPort) bool {
	if port != 0 && port != peer.Port() {
		return false
	}
	for _, ip := range ips {
		ip = ip.Unmap()
		if ip.WithZone("") == peer.Addr().Unmap().WithZone("") ||
			(ip.IsUnspecified() && ip.Is4() == peer.Addr().Unmap().Is4()) {
			return true
		}
	}
	return false
}

func (p *proxy) negotiateSOCKS(conn net.Conn) bool {
	var greeting [2]byte
	if _, err := io.ReadFull(conn, greeting[:]); err != nil || greeting[0] != socksVersion {
		return false
	}
	var methods [255]byte
	if _, err := io.ReadFull(conn, methods[:greeting[1]]); err != nil {
		return false
	}
	wanted := byte(socksNoAuth)
	if p.auth.user != "" {
		wanted = socksPassword
	}
	for _, method := range methods[:greeting[1]] {
		if method != wanted {
			continue
		}
		_, err := conn.Write([]byte{socksVersion, wanted})
		if err == nil && wanted == socksPassword {
			return p.auth.authenticateSOCKS(conn)
		}
		return err == nil
	}
	conn.Write([]byte{socksVersion, socksNoMethod})
	return false
}

func socksDialFailure(err error) byte {
	var dnsErr *net.DNSError
	switch {
	case errors.Is(err, syscall.EACCES), errors.Is(err, syscall.EPERM):
		return socksDenied
	case errors.Is(err, syscall.ENETUNREACH):
		return socksNetworkUnreachable
	case errors.Is(err, syscall.EHOSTUNREACH), errors.As(err, &dnsErr):
		return socksHostUnreachable
	case errors.Is(err, syscall.ECONNREFUSED):
		return socksConnectionRefused
	default:
		return socksFailure
	}
}
