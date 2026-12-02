package main

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestSOCKSBind(t *testing.T) {
	address := startTestProxy(t)
	control := dialTestProxy(t, address)
	writeTestData(t, control, []byte{5, 1, 0})
	readTestBytes(t, control, []byte{5, 0})
	request := appendSOCKSAddress([]byte{5, socksBind, 0}, netip.MustParseAddrPort("127.0.0.1:0"))
	writeTestData(t, control, request)
	bound := readBoundAddress(t, control)
	target := dialTestProxy(t, bound)
	if peer := readBoundAddress(t, control); peer != target.LocalAddr().String() {
		t.Fatalf("peer %s, want %s", peer, target.LocalAddr())
	}
	writeTestData(t, control, []byte("client"))
	readTestBytes(t, target, []byte("client"))
	writeTestData(t, target, []byte("server"))
	readTestBytes(t, control, []byte("server"))
}

func TestSOCKSUDP(t *testing.T) {
	address := startTestProxy(t)
	localhost := net.UDPAddrFromAddrPort(netip.MustParseAddrPort("127.0.0.1:0"))
	target, err := net.ListenUDP("udp4", localhost)
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	echoed := make(chan error, 1)
	go func() {
		var buffer [64]byte
		target.SetDeadline(time.Now().Add(5 * time.Second))
		n, peer, err := target.ReadFromUDP(buffer[:])
		if err == nil {
			_, err = target.WriteToUDP(buffer[:n], peer)
		}
		echoed <- err
	}()

	client, err := net.ListenUDP("udp4", localhost)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	control := dialTestProxy(t, address)
	writeTestData(t, control, []byte{5, 1, 0})
	readTestBytes(t, control, []byte{5, 0})
	writeTestData(t, control, appendSOCKSAddress([]byte{5, socksUDP, 0}, client.LocalAddr().(*net.UDPAddr).AddrPort()))
	bound := netip.MustParseAddrPort(readBoundAddress(t, control))

	targetAddr := target.LocalAddr().(*net.UDPAddr).AddrPort()
	header := appendSOCKSAddress([]byte{0, 0, 0}, targetAddr)
	want := append(header, "payload"...)
	if _, err := client.WriteToUDPAddrPort(want, bound); err != nil {
		t.Fatal(err)
	}
	client.SetReadDeadline(time.Now().Add(5 * time.Second))
	var packet [128]byte
	n, peer, err := client.ReadFromUDPAddrPort(packet[:])
	if err != nil || peer != bound || string(packet[:n]) != string(want) {
		t.Fatalf("UDP reply %v from %v, err %v, want %v", packet[:n], peer, err, want)
	}
	if err := <-echoed; err != nil {
		t.Fatal(err)
	}
}

func readBoundAddress(t *testing.T, conn io.Reader) string {
	t.Helper()
	readTestBytes(t, conn, []byte{5, 0, 0})
	bound, err := readSOCKSAddress(conn)
	if err != nil || bound.port == 0 {
		t.Fatalf("bound address %v, err %v", bound, err)
	}
	return bound.String()
}

func TestHTTPForwardTrailers(t *testing.T) {
	address := startTestProxy(t)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil || string(body) != "request" || r.Trailer.Get("X-Request-Trailer") != "end" ||
			r.Trailer.Get("Proxy-Authorization") != "" || r.URL.RawQuery != "q=a;b" {
			t.Errorf("upstream body %q, query %q, trailers %v, err %v", body, r.URL.RawQuery, r.Trailer, err)
		}
		w.Header().Set("Trailer", "X-Response-Trailer, Proxy-Authenticate")
		fmt.Fprint(w, "response")
		w.Header().Set("X-Response-Trailer", "end")
		w.Header().Set("Proxy-Authenticate", "secret")
	}))
	defer upstream.Close()
	client := testHTTPClient(t, &url.URL{Scheme: "http", Host: address})
	request, err := http.NewRequest(http.MethodPost, upstream.URL+"/?q=a;b", io.NopCloser(strings.NewReader("request")))
	if err != nil {
		t.Fatal(err)
	}
	request.Trailer = http.Header{"X-Request-Trailer": {"end"}, "Proxy-Authorization": {"secret"}}
	response, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil || string(body) != "response" || response.Trailer.Get("X-Response-Trailer") != "end" ||
		response.Trailer.Get("Proxy-Authenticate") != "" {
		t.Fatalf("body %q, trailers %v, err %v", body, response.Trailer, err)
	}
}

func TestHTTPUpgrade(t *testing.T) {
	address := startTestProxy(t)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Upgrade") != "websocket" {
			t.Error("upgrade header did not reach upstream")
		}
		conn, ioPair, err := http.NewResponseController(w).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(5 * time.Second))
		fmt.Fprint(ioPair, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
		if err := ioPair.Flush(); err != nil {
			t.Error(err)
			return
		}
		var payload [5]byte
		if _, err := io.ReadFull(ioPair, payload[:]); err != nil {
			t.Error(err)
			return
		}
		fmt.Fprint(conn, strings.ToUpper(string(payload[:])))
	}))
	defer upstream.Close()
	conn := dialTestProxy(t, address)
	writeTestData(t, conn, []byte("GET "+upstream.URL+"/ HTTP/1.1\r\nHost: "+upstream.Listener.Addr().String()+
		"\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\nhello"))
	reader := bufio.NewReader(conn)
	response, err := http.ReadResponse(reader, nil)
	if err != nil || response.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("upgrade response %v, err %v", response, err)
	}
	readTestBytes(t, reader, []byte("HELLO"))
}

func TestHTTPOptions(t *testing.T) {
	address := startTestProxy(t)
	calls := make(chan string, 1)
	upstream := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls <- r.RequestURI + " " + r.Header.Get("Max-Forwards")
		w.WriteHeader(http.StatusNoContent)
	}))
	upstream.Config.DisableGeneralOptionsHandler = true
	upstream.Start()
	defer upstream.Close()
	for _, hops := range []string{"0", "2"} {
		conn := dialTestProxy(t, address)
		request := "OPTIONS " + upstream.URL + " HTTP/1.1\r\nHost: " +
			upstream.Listener.Addr().String() + "\r\nMax-Forwards: " + hops + "\r\n\r\n"
		writeTestData(t, conn, []byte(request))
		res, err := http.ReadResponse(bufio.NewReader(conn), nil)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode != http.StatusNoContent {
			t.Fatalf("OPTIONS response %s", res.Status)
		}
		select {
		case got := <-calls:
			if hops == "0" || got != "* 1" {
				t.Fatalf("unexpected upstream request %q with Max-Forwards %s", got, hops)
			}
		default:
			if hops != "0" {
				t.Fatal("proxy did not forward OPTIONS")
			}
		}
	}
}
