# proxy-core

`proxy-core` is a command-line HTTP/1.1 and SOCKS5 forward proxy. It detects the protocol on each connection, so HTTP and SOCKS5 clients can use the same TCP port. It forwards traffic directly to the requested destination.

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

HTTP and SOCKS5 connections are unauthenticated. Use a loopback address to restrict access to the local machine.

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
