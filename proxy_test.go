package main

import (
	"bufio"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestMixedProxy(t *testing.T) {
	address := startTestProxy(t)
	t.Run("HTTP-forward", func(t *testing.T) {
		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Proxy-Authorization") != "" || r.Header.Get("X-Request-Hop") != "" {
				t.Error("upstream received hop-by-hop headers")
			}
			w.Header().Set("Connection", "X-Response-Hop")
			w.Header().Set("X-Response-Hop", "drop")
			fmt.Fprint(w, r.URL.RequestURI())
		}))
		defer upstream.Close()
		proxyURL := &url.URL{Scheme: "http", Host: address}
		client := testHTTPClient(t, proxyURL)
		request, err := http.NewRequest(http.MethodGet, upstream.URL+"/path?q=1", nil)
		if err != nil {
			t.Fatal(err)
		}
		request.Header.Set("Proxy-Authorization", "test-header")
		request.Header.Set("Connection", "X-Request-Hop")
		request.Header.Set("X-Request-Hop", "drop")
		response, err := client.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		body, err := io.ReadAll(response.Body)
		if response.StatusCode != http.StatusOK || err != nil || string(body) != "/path?q=1" ||
			response.Header.Get("X-Response-Hop") != "" {
			t.Fatalf("response %s, body %q, err %v, headers %v", response.Status, body, err, response.Header)
		}
	})
	t.Run("HTTP-CONNECT", func(t *testing.T) {
		target := startHalfCloseTarget(t)
		conn := dialTestProxy(t, address)
		// Send tunnel bytes with the request to exercise buffered forwarding.
		writeTestData(t, conn, []byte("CONNECT "+target.String()+" HTTP/1.1\r\nHost: "+target.String()+"\r\n\r\nhello"))
		reader := bufio.NewReader(conn)
		response, err := http.ReadResponse(reader, &http.Request{Method: http.MethodConnect})
		if err != nil || response.StatusCode != http.StatusOK {
			t.Fatalf("CONNECT response %v, err %v", response, err)
		}
		checkTunnelResponse(t, conn, reader)
	})
	t.Run("SOCKS5-CONNECT", func(t *testing.T) {
		target := startHalfCloseTarget(t)
		conn := dialTestProxy(t, address)
		writeTestData(t, conn, []byte{5, 2, 0, 2})
		readTestBytes(t, conn, []byte{5, 0})
		request := append([]byte{5, 1, 0, 1}, target.IP.To4()...)
		request = binary.BigEndian.AppendUint16(request, uint16(target.Port))
		writeTestData(t, conn, append(request, "hello"...))
		var reply [10]byte
		if _, err := io.ReadFull(conn, reply[:]); err != nil || reply[0] != 5 || reply[1] != 0 || reply[3] != 1 {
			t.Fatalf("SOCKS reply %v, err %v", reply, err)
		}
		checkTunnelResponse(t, conn, conn)
	})
	t.Run("SOCKS5-missing-no-auth-method", func(t *testing.T) {
		conn := dialTestProxy(t, address)
		writeTestData(t, conn, []byte{5, 1, 2})
		readTestBytes(t, conn, []byte{5, 0xff})
	})
}

func startTestProxy(t *testing.T) string { return new(proxy).startTestProxy(t) }
func (p *proxy) startTestProxy(t *testing.T) string {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- p.serve(ctx, listener) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(5 * time.Second):
			t.Error("proxy did not stop")
		}
	})
	return listener.Addr().String()
}

func startHalfCloseTarget(t *testing.T) *net.TCPAddr {
	t.Helper()
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	go func() {
		conn, err := listener.AcceptTCP()
		if err != nil {
			return
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(5 * time.Second))
		body, err := io.ReadAll(conn)
		if err == nil {
			fmt.Fprint(conn, strings.ToUpper(string(body)))
		}
	}()
	return listener.Addr().(*net.TCPAddr)
}

func testHTTPClient(t *testing.T, proxyURL *url.URL) *http.Client {
	t.Helper()
	transport := &http.Transport{Proxy: http.ProxyURL(proxyURL)}
	t.Cleanup(transport.CloseIdleConnections)
	return &http.Client{Transport: transport, Timeout: 5 * time.Second}
}

func dialTestProxy(t *testing.T, address string) *net.TCPConn {
	t.Helper()
	conn, err := net.DialTimeout("tcp4", address, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	return conn.(*net.TCPConn)
}

func writeTestData(t *testing.T, conn net.Conn, data []byte) {
	t.Helper()
	if _, err := conn.Write(data); err != nil {
		t.Fatal(err)
	}
}

func readTestBytes(t *testing.T, reader io.Reader, want []byte) {
	t.Helper()
	got := make([]byte, len(want))
	if _, err := io.ReadFull(reader, got); err != nil || string(got) != string(want) {
		t.Fatalf("got %v, want %v, err %v", got, want, err)
	}
}

func checkTunnelResponse(t *testing.T, conn *net.TCPConn, reader io.Reader) {
	t.Helper()
	if err := conn.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(reader)
	if err != nil || string(body) != "HELLO" {
		t.Fatalf("tunnel response %q, err %v", body, err)
	}
}
