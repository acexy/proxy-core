package main

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"strconv"
	"strings"
	"time"
)

func newHTTPForwarder(transport *http.Transport) *httputil.ReverseProxy {
	return &httputil.ReverseProxy{
		Transport: httpForwardTransport{transport},
		Rewrite: func(r *httputil.ProxyRequest) {
			r.Out.RequestURI = ""
			r.Out.Host = r.Out.URL.Host
			// Preserve the original query string when forwarding.
			r.Out.URL.RawQuery = r.In.URL.RawQuery
			r.Out.Header.Add("Via", strings.TrimPrefix(r.In.Proto, "HTTP/")+" proxy-core")
			if r.Out.Method == http.MethodOptions && r.Out.URL.Path == "" && r.Out.URL.RawQuery == "" && !r.Out.URL.ForceQuery {
				r.Out.URL.Opaque = "*"
			}
			if r.Out.Body != nil {
				filterProxyHeaders(r.Out.Trailer, r.In.Header.Values("Connection"))
				if len(r.Out.Trailer) > 0 {
					r.Out.Body = &trailerBody{
						ReadCloser: r.Out.Body,
						populate: func() {
							for name := range r.Out.Trailer {
								r.Out.Trailer[name] = r.In.Trailer[name]
							}
						},
					}
				}
			}
		},
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, _ error) {
			http.Error(w, "Could not reach upstream", http.StatusBadGateway)
		},
	}
}

type httpForwardTransport struct {
	*http.Transport
}

func (t httpForwardTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	response, err := t.Transport.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	if t.Proxy != nil && response.StatusCode == http.StatusProxyAuthRequired {
		response.Body.Close()
		return nil, fmt.Errorf("upstream authentication failed")
	}
	connection := response.Header.Values("Connection")
	if response.StatusCode == http.StatusSwitchingProtocols {
		upgrade := response.Header.Get("Upgrade")
		filterProxyHeaders(response.Header, connection)
		response.Header.Set("Connection", "Upgrade")
		response.Header.Set("Upgrade", upgrade)
	} else {
		filterProxyHeaders(response.Trailer, connection)
		response.Body = &trailerBody{
			ReadCloser: response.Body,
			populate:   func() { filterProxyHeaders(response.Trailer, connection) },
		}
	}
	response.Header.Add("Via", strings.TrimPrefix(response.Proto, "HTTP/")+" proxy-core")
	return response, nil
}

func (p *proxy) serveHTTP(w http.ResponseWriter, r *http.Request) {
	if p.auth.user != "" && !p.auth.acceptsHTTP(r) {
		w.Header().Set("Proxy-Authenticate", `Basic realm="proxy-core"`)
		http.Error(w, "Proxy authentication required", http.StatusProxyAuthRequired)
		return
	}
	r.Header.Del("Proxy-Authorization")
	if r.Method == http.MethodConnect {
		p.connectHTTP(w, r)
		return
	}
	if r.Method == http.MethodOptions || r.Method == http.MethodTrace {
		if value := r.Header.Get("Max-Forwards"); value != "" {
			hops, err := strconv.ParseUint(value, 10, 64)
			if err != nil {
				http.Error(w, "Invalid Max-Forwards", http.StatusBadRequest)
				return
			}
			if hops == 0 {
				if r.Method == http.MethodOptions {
					w.Header().Set("Allow", "OPTIONS, TRACE")
					w.WriteHeader(http.StatusNoContent)
				} else {
					respondToTrace(w, r)
				}
				return
			}
			r = r.WithContext(r.Context())
			r.Header = r.Header.Clone()
			r.Header.Set("Max-Forwards", strconv.FormatUint(hops-1, 10))
		}
		if r.Method == http.MethodOptions && r.RequestURI == "*" {
			w.Header().Set("Allow", "OPTIONS, TRACE")
			w.WriteHeader(http.StatusNoContent)
			return
		}
	}
	if r.URL.Scheme != "http" || r.URL.Hostname() == "" || r.URL.User != nil {
		http.Error(w, "Expected an absolute http URL", http.StatusBadRequest)
		return
	}
	p.forwardHTTP.ServeHTTP(proxyResponseWriter{w}, r)
}

func respondToTrace(w http.ResponseWriter, r *http.Request) {
	if r.ContentLength != 0 || len(r.TransferEncoding) != 0 {
		http.Error(w, "TRACE does not accept a request body", http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "message/http")
	// Reflect only routing information. Query strings and client headers may contain credentials.
	path := r.URL.EscapedPath()
	if path == "" {
		path = "/"
	}
	fmt.Fprintf(w, "TRACE %s %s\r\n", path, r.Proto)
	for _, via := range r.Header.Values("Via") {
		fmt.Fprintf(w, "Via: %s\r\n", via)
	}
	fmt.Fprint(w, "Max-Forwards: 0\r\n\r\n")
}

type trailerBody struct {
	io.ReadCloser
	populate func()
}

func (b *trailerBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if err == io.EOF {
		b.populate()
	}
	return n, err
}

type proxyResponseWriter struct {
	http.ResponseWriter
}

func (w proxyResponseWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

func (w proxyResponseWriter) WriteHeader(code int) {
	if code < 200 {
		filterProxyHeaders(w.Header(), w.Header().Values("Connection"))
		w.Header().Add("Via", "1.1 proxy-core")
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w proxyResponseWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	conn, buffered, err := http.NewResponseController(w.ResponseWriter).Hijack()
	if err != nil {
		return nil, nil, err
	}
	// Drain bytes buffered by the HTTP parser before reading the upgraded connection.
	return &upgradeConn{tunnelConn: conn.(tunnelConn), reader: buffered.Reader}, buffered, nil
}

type upgradeConn struct {
	tunnelConn
	reader io.Reader
}

func (c *upgradeConn) Read(p []byte) (int, error) {
	return c.reader.Read(p)
}

func filterProxyHeaders(header http.Header, connection []string) {
	for _, value := range connection {
		for name := range strings.SplitSeq(value, ",") {
			header.Del(strings.TrimSpace(name))
		}
	}
	for _, name := range [...]string{
		"Connection", "Proxy-Connection", "Keep-Alive", "Proxy-Authenticate",
		"Proxy-Authorization", "Te", "Trailer", "Transfer-Encoding", "Upgrade",
	} {
		header.Del(name)
	}
}

func (p *proxy) connectHTTP(w http.ResponseWriter, r *http.Request) {
	if r.ContentLength != 0 || len(r.TransferEncoding) != 0 {
		http.Error(w, "CONNECT does not accept a request body", http.StatusBadRequest)
		return
	}
	address := r.URL.Host
	host, port, err := net.SplitHostPort(address)
	number, portErr := strconv.ParseUint(port, 10, 16)
	if err != nil || host == "" || portErr != nil || number == 0 {
		http.Error(w, "CONNECT requires a host and port", http.StatusBadRequest)
		return
	}

	target, err := p.dialTCP(r.Context(), "tcp", address)
	if err != nil {
		http.Error(w, "Could not reach upstream", http.StatusBadGateway)
		return
	}
	defer target.Close()
	client, buffered, err := http.NewResponseController(w).Hijack()
	if err != nil {
		return
	}
	defer client.Close()
	client.SetDeadline(time.Time{})
	if _, err := buffered.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}
	if err := buffered.Flush(); err != nil {
		return
	}
	relay(client.(tunnelConn), target.(tunnelConn), buffered.Reader)
}
