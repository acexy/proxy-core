package main

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
)

func (p *proxy) setUpstream(value string) error {
	u, err := url.Parse(value)
	if err != nil || (u.Scheme != "http" && u.Scheme != "socks5") || u.Hostname() == "" || (u.Path != "" && u.Path != "/") || strings.ContainsAny(value, "?#") {
		return errors.New("expected http://[user:password@]host:port or socks5://[user:password@]host:port")
	}
	port, err := strconv.ParseUint(u.Port(), 10, 16)
	if err != nil || port == 0 {
		return errors.New("upstream requires a port from 1 to 65535")
	}
	if u.User != nil {
		user := u.User.Username()
		password, _ := u.User.Password()
		if user == "" || password == "" || (u.Scheme == "http" && strings.Contains(user, ":")) || (u.Scheme == "socks5" && (len(user) > 255 || len(password) > 255)) {
			return errors.New("invalid upstream username or password")
		}
	}
	p.upstream = u
	return nil
}

func (p *proxy) dialTCP(ctx context.Context, network, address string) (net.Conn, error) {
	if p.upstream == nil {
		return p.dialer.DialContext(ctx, network, address)
	}
	ctx, cancel := context.WithTimeout(ctx, handshakeTimeout)
	defer cancel()
	raw, err := p.dialer.DialContext(ctx, "tcp", p.upstream.Host)
	if err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { raw.Close() })
	deadline, _ := ctx.Deadline()
	var conn net.Conn = raw
	if err = raw.SetDeadline(deadline); err == nil {
		if p.upstream.Scheme == "http" {
			conn, err = p.httpTunnel(raw, address)
		} else {
			err = p.socksTunnel(raw, address)
		}
	}
	if !stop() {
		err = ctx.Err()
	}
	if err == nil {
		err = raw.SetDeadline(time.Time{})
	}
	if err != nil {
		raw.Close()
		return nil, err
	}
	return conn, nil
}

func (p *proxy) httpTunnel(conn net.Conn, address string) (net.Conn, error) {
	req := &http.Request{Method: http.MethodConnect, URL: &url.URL{Host: address}, Header: make(http.Header)}
	if user := p.upstream.User; user != nil {
		password, _ := user.Password()
		req.Header.Set("Proxy-Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(user.Username()+":"+password)))
	}
	if err := req.Write(conn); err != nil {
		return nil, err
	}
	// Keep any tunnel data read ahead with the CONNECT response.
	reader := bufio.NewReader(conn)
	res, err := http.ReadResponse(reader, req)
	if err != nil {
		return nil, err
	}
	if res.StatusCode/100 != 2 {
		return nil, errors.New("upstream CONNECT failed")
	}
	return &upgradeConn{tunnelConn: conn.(tunnelConn), reader: reader}, nil
}

func (p *proxy) socksTunnel(conn net.Conn, address string) error {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return err
	}
	number, err := strconv.ParseUint(port, 10, 16)
	if err != nil || number == 0 {
		return errSOCKSAddress
	}
	request := []byte{socksVersion, socksConnect, 0}
	if ip, err := netip.ParseAddr(host); err == nil {
		request = appendSOCKSAddress(request, netip.AddrPortFrom(ip, uint16(number)))
	} else {
		if len(host) == 0 || len(host) > 255 {
			return errSOCKSAddress
		}
		request = append(request, socksDomain, byte(len(host)))
		request = append(request, host...)
		request = binary.BigEndian.AppendUint16(request, uint16(number))
	}
	method := byte(socksNoAuth)
	user := p.upstream.User
	if user != nil {
		method = socksPassword
	}
	if _, err := conn.Write([]byte{socksVersion, 1, method}); err != nil {
		return err
	}
	var reply [3]byte
	if _, err := io.ReadFull(conn, reply[:2]); err != nil || reply[0] != socksVersion || reply[1] != method {
		return errors.New("upstream SOCKS5 negotiation failed")
	}
	if user != nil {
		name := user.Username()
		password, _ := user.Password()
		data := append([]byte{1, byte(len(name))}, name...)
		data = append(data, byte(len(password)))
		data = append(data, password...)
		if _, err := conn.Write(data); err != nil {
			return err
		}
		if _, err := io.ReadFull(conn, reply[:2]); err != nil || reply[0] != 1 || reply[1] != 0 {
			return errors.New("upstream SOCKS5 authentication failed")
		}
	}
	if _, err := conn.Write(request); err != nil {
		return err
	}
	if _, err := io.ReadFull(conn, reply[:]); err != nil || reply != [3]byte{socksVersion, socksSuccess, 0} {
		return errors.New("upstream SOCKS5 CONNECT failed")
	}
	_, err = readSOCKSAddress(conn)
	return err
}
