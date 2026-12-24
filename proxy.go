package main

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"sync"
	"time"
)

const handshakeTimeout = 10 * time.Second

type proxy struct {
	auth        credentials
	upstream    *url.URL
	dialer      net.Dialer
	forwardHTTP http.Handler
}

func (p *proxy) serve(ctx context.Context, listener net.Listener) error {
	ctx, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(ctx, func() { listener.Close() })
	p.dialer.Timeout = handshakeTimeout
	transport := &http.Transport{
		DialContext:           p.dialer.DialContext,
		DisableCompression:    true,
		MaxIdleConns:          100,
		IdleConnTimeout:       90 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
	}
	defer transport.CloseIdleConnections()
	if p.upstream != nil {
		if p.upstream.Scheme == "http" {
			transport.Proxy = http.ProxyURL(p.upstream)
		} else {
			transport.DialContext = p.dialTCP
		}
	}
	p.forwardHTTP = newHTTPForwarder(transport)

	inbound := &httpListener{Listener: listener, connections: make(chan net.Conn), done: make(chan struct{})}
	server := &http.Server{
		Handler:                      http.HandlerFunc(p.serveHTTP),
		DisableGeneralOptionsHandler: true,
		BaseContext:                  func(net.Listener) context.Context { return ctx },
		ReadHeaderTimeout:            handshakeTimeout,
		IdleTimeout:                  90 * time.Second,
	}
	httpDone := make(chan error, 1)
	go func() {
		httpDone <- server.Serve(inbound)
		listener.Close()
	}()

	var dispatches sync.WaitGroup
	defer func() {
		cancel()
		stop()
		listener.Close()
		server.Close()
		dispatches.Wait()
	}()

	for {
		conn, err := listener.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			select {
			case httpErr := <-httpDone:
				if !errors.Is(httpErr, http.ErrServerClosed) {
					return httpErr
				}
			default:
			}
			return err
		}
		dispatches.Go(func() { p.dispatch(ctx, inbound, conn) })
	}
}

type httpListener struct {
	net.Listener
	connections chan net.Conn
	done        chan struct{}
	closeOnce   sync.Once
}

func (l *httpListener) Accept() (net.Conn, error) {
	select {
	case conn := <-l.connections:
		return conn, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *httpListener) Close() error {
	l.closeOnce.Do(func() { close(l.done) })
	return nil
}

type bufferedConn struct {
	net.Conn
	reader    *bufio.Reader
	stopClose func() bool
}

func (c *bufferedConn) Read(b []byte) (int, error) {
	return c.reader.Read(b)
}

func (c *bufferedConn) Close() error {
	c.stopClose()
	return c.Conn.Close()
}

func (c *bufferedConn) CloseWrite() error {
	return c.Conn.(*net.TCPConn).CloseWrite()
}

func (p *proxy) dispatch(ctx context.Context, inbound *httpListener, raw net.Conn) {
	conn := &bufferedConn{
		Conn:      raw,
		reader:    bufio.NewReader(raw),
		stopClose: context.AfterFunc(ctx, func() { raw.Close() }),
	}
	if err := conn.SetReadDeadline(time.Now().Add(handshakeTimeout)); err != nil {
		conn.Close()
		return
	}
	version, err := conn.reader.Peek(1)
	if err != nil {
		conn.Close()
		return
	}
	// Peek leaves the first byte available to the selected handler.
	if version[0] == socksVersion {
		defer conn.Close()
		p.serveSOCKS(ctx, conn)
		return
	}
	select {
	case inbound.connections <- conn:
	case <-inbound.done:
		conn.Close()
	case <-ctx.Done():
		conn.Close()
	}
}

type tunnelConn interface {
	net.Conn
	CloseWrite() error
}

func relay(client, target tunnelConn, clientReader io.Reader) {
	copyDone := make(chan struct{})
	go func() {
		defer close(copyDone)
		tunnelCopy(target, client, clientReader)
	}()
	tunnelCopy(client, target, target)
	<-copyDone
}

func tunnelCopy(dst, src tunnelConn, reader io.Reader) {
	// A half-close lets the opposite direction finish forwarding outstanding data.
	if _, err := io.Copy(dst, reader); err == nil {
		dst.CloseWrite()
		return
	}
	dst.Close()
	src.Close()
}
