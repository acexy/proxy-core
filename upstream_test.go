package main

import (
	"bufio"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestProxyChain(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Proxy-Authorization") != "" {
			t.Error("proxy credentials reached origin")
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer origin.Close()
	upstream := (&proxy{auth: credentials{"outer", "pass"}}).startTestProxy(t)
	for _, scheme := range []string{"http", "socks5"} {
		t.Run(scheme, func(t *testing.T) {
			p := &proxy{auth: credentials{"local", "key"}}
			if err := p.setUpstream(scheme + "://outer:pass@" + upstream); err != nil {
				t.Fatal(err)
			}
			address := p.startTestProxy(t)
			check := func(endpoint string, user *url.Userinfo, want int) {
				t.Helper()
				client := testHTTPClient(t, &url.URL{Scheme: "http", Host: endpoint, User: user})
				res, err := client.Get(origin.URL)
				if err != nil {
					t.Fatal(err)
				}
				defer res.Body.Close()
				if res.StatusCode != want {
					t.Fatalf("got %d, want %d", res.StatusCode, want)
				}
				if want == 407 && res.Header.Get("Proxy-Authenticate") == "" {
					t.Error("missing challenge")
				}
			}
			check(address, nil, 407)
			check(address, url.UserPassword("outer", "pass"), 407)
			check(address, url.UserPassword("local", "key"), 204)
			bad := new(proxy)
			if err := bad.setUpstream(scheme + "://outer:wrong@" + upstream); err != nil {
				t.Fatal(err)
			}
			check(bad.startTestProxy(t), nil, 502)

			target := startHalfCloseTarget(t)
			conn := dialTestProxy(t, address)
			token := base64.StdEncoding.EncodeToString([]byte("local:key"))
			writeTestData(t, conn, []byte("CONNECT "+target.String()+" HTTP/1.1\r\nHost: "+target.String()+"\r\nProxy-Authorization: Basic "+token+"\r\n\r\nhello"))
			reader := bufio.NewReader(conn)
			res, err := http.ReadResponse(reader, &http.Request{Method: http.MethodConnect})
			if err != nil || res.StatusCode != 200 {
				t.Fatalf("CONNECT %v, %v", res, err)
			}
			checkTunnelResponse(t, conn, reader)

			socks := dialTestProxy(t, address)
			writeTestData(t, socks, []byte{5, 1, 0})
			readTestBytes(t, socks, []byte{5, 255})
			for _, cmd := range []byte{0, 1, 2, 3} {
				c := dialTestProxy(t, address)
				writeTestData(t, c, []byte{5, 2, 0, 2})
				readTestBytes(t, c, []byte{5, 2})
				if cmd == 0 {
					writeTestData(t, c, []byte("\x01\x05local\x03bad"))
					readTestBytes(t, c, []byte{1, 1})
					continue
				}
				writeTestData(t, c, []byte("\x01\x05local\x03key"))
				readTestBytes(t, c, []byte{1, 0})
				if cmd != 1 {
					writeTestData(t, c, []byte{5, cmd, 0, 1, 0, 0, 0, 0, 0, 0})
					readTestBytes(t, c, []byte{5, 7})
					continue
				}
				dst := startHalfCloseTarget(t)
				writeTestData(t, c, append(appendSOCKSAddress([]byte{5, 1, 0}, dst.AddrPort()), "hello"...))
				readBoundAddress(t, c)
				checkTunnelResponse(t, c, c)
			}
		})
	}
}

func TestInvalidProxyFlags(t *testing.T) {
	for _, args := range [][]string{{"-auth", "secret"}, {"-upstream", "http://user:secret@host:0"}, {"-upstream", "http://localhost:80", "-upstream", "socks5://localhost:1080"}} {
		var output strings.Builder
		err := run(t.Context(), args, &output)
		if err == nil || strings.Contains(err.Error()+output.String(), "secret") || strings.Contains(err.Error(), "-listen") {
			t.Errorf("unexpected validation result for %s", args[0])
		}
	}
}
