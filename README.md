# proxy-core

`proxy-core` is a command-line HTTP/1.1 and SOCKS5 forward proxy. It detects the protocol on each connection, so HTTP and SOCKS5 clients can use the same TCP port. It can forward directly or through one HTTP or SOCKS5 proxy.

## Download

Download the archive for your platform from [GitHub Releases](https://github.com/acexy/proxy-core/releases).

| Platform | Archive |
| --- | --- |
| Linux x86-64 | `proxy-core-linux-amd64.tar.gz` |
| Linux ARM64 | `proxy-core-linux-arm64.tar.gz` |
| macOS Intel | `proxy-core-darwin-amd64.tar.gz` |
| macOS Apple Silicon | `proxy-core-darwin-arm64.tar.gz` |

Each release includes `SHA256SUMS` for verifying its archives. Extract the archive for your platform, for example on Apple Silicon.

```sh
tar -xzf proxy-core-darwin-arm64.tar.gz
```

## Build from source

Use Go 1.27 or later. The build uses only the Go standard library. From the repository root, run:

```sh
go build -o proxy-core .
```

## Run

```sh
./proxy-core -listen 127.0.0.1:7890
```

The `-listen` flag requires an explicit host and a numeric port from 1 to 65535. Put IPv6 addresses in brackets, for example `-listen '[::1]:7890'`. The proxy runs in the foreground. Stop it with Ctrl+C or SIGTERM.

## Authentication and upstream routing

Authentication and upstream routing are optional and independent. By default, clients need no credentials and connections go directly to the destination. Bind to loopback to restrict access to the local machine.

```sh
./proxy-core -listen 127.0.0.1:7890 -auth 'CLIENT_USER:CLIENT_PASSWORD' \
  -upstream 'socks5://UPSTREAM_USER:UPSTREAM_PASSWORD@127.0.0.1:1080'
```

- `-auth user:password` requires HTTP Basic proxy authentication on each request (including CONNECT) or SOCKS5 username/password authentication. Each field must contain 1–255 bytes. The first colon separates the fields.
- `-upstream` accepts one `http://host:port` or `socks5://host:port` URL. Optional credentials in the URL apply only to that hop. Percent-encode reserved characters in URL credentials.
- With an upstream, ordinary HTTP requests use HTTP forwarding or SOCKS5 CONNECT. TCP tunnels use the upstream's CONNECT method. BIND and UDP ASSOCIATE return command unsupported. Upstream failures never trigger a direct connection.

Command-line credentials may appear in shell history and process listings. Neither authentication protocol encrypts credentials. Use trusted or separately protected connections.

## Client examples

With the proxy running at `127.0.0.1:7890`:

```sh
curl --proxy http://127.0.0.1:7890 https://example.com/
curl --proxy socks5h://127.0.0.1:7890 https://example.com/
```

The HTTP example uses a CONNECT tunnel for HTTPS. The `socks5h` scheme asks the proxy to resolve the destination hostname.

## Protocol support

- **HTTP/1.1:** Forward requests, HTTPS via CONNECT, informational responses, message trailers, and protocol upgrades such as WebSocket.
- **SOCKS5:** CONNECT, BIND, and UDP ASSOCIATE. Destination addresses can be IPv4, IPv6, or a domain name. BIND and UDP ASSOCIATE return a temporary endpoint on the corresponding transport. The UDP relay forwards unfragmented datagrams for the lifetime of the TCP control connection.

## License

[Apache License 2.0](LICENSE)
