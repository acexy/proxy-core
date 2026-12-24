package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/signal"
	"strconv"
	"syscall"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:], os.Stderr); err != nil {
		log.Print(err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string, output io.Writer) error {
	flags := flag.NewFlagSet("proxy-core", flag.ContinueOnError)
	flags.SetOutput(output)
	var p proxy
	// Validate after parsing so flag errors do not echo credentials.
	var auth, upstream []string
	flags.Func("auth", "require client user:password for HTTP and SOCKS5", func(v string) error { auth = append(auth, v); return nil })
	flags.Func("upstream", "one http:// or socks5:// proxy with optional credentials and required port", func(v string) error { upstream = append(upstream, v); return nil })
	listen := flags.String("listen", "", "required TCP listen address in host:port form")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if len(auth) > 1 || len(upstream) > 1 {
		return errors.New("-auth and -upstream may each be specified once")
	}
	if len(auth) == 1 {
		if err := p.auth.set(auth[0]); err != nil {
			return fmt.Errorf("-auth: %w", err)
		}
	}
	if len(upstream) == 1 {
		if err := p.setUpstream(upstream[0]); err != nil {
			return fmt.Errorf("-upstream: %w", err)
		}
	}
	if flags.NArg() != 0 {
		return errors.New("unexpected positional arguments")
	}
	if *listen == "" {
		return errors.New("-listen is required (for example, -listen 127.0.0.1:7890)")
	}
	host, port, err := net.SplitHostPort(*listen)
	portNumber, portErr := strconv.ParseUint(port, 10, 16)
	if err != nil || host == "" || portErr != nil || portNumber == 0 {
		return errors.New("-listen requires an explicit host and numeric port from 1 to 65535")
	}

	listener, err := (&net.ListenConfig{}).Listen(ctx, "tcp", *listen)
	if err != nil {
		return err
	}
	fmt.Fprintln(output, "Listening on", listener.Addr())
	return p.serve(ctx, listener)
}
