// Test-only TLS 1.3 server for the CONTRACT.md §6.2 handshake tests
// (test/node/pqKex.test.ts). Used only where Node's own OpenSSL cannot serve
// X25519MLKEM768 (OpenSSL < 3.5), so the "hybrid-only server" test can still
// prove that a runtime whose capability query says `false` fails the
// handshake. Needs Go >= 1.24 (crypto/tls X25519MLKEM768); stdlib only.
//
// Usage: go run pq-tls-server.go <hybrid|x25519> <cert.pem> <key.pem>
// Prints "port <n>" once listening, then "handshake" per completed TLS
// handshake and "request" per HTTP request (HTTP/1.1 or h2). A request with
// content-type application/grpc is answered with grpc-status 12.
package main

import (
	"bufio"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
)

var (
	outMu sync.Mutex
	out   = bufio.NewWriter(os.Stdout)
)

func emit(line string) {
	outMu.Lock()
	defer outMu.Unlock()
	fmt.Fprintln(out, line)
	out.Flush()
}

type handshakeListener struct {
	net.Listener
	config *tls.Config
}

func (l handshakeListener) Accept() (net.Conn, error) {
	for {
		raw, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		conn := tls.Server(raw, l.config)
		if err := conn.Handshake(); err != nil {
			raw.Close()
			continue
		}
		emit("handshake")
		return conn, nil
	}
}

func main() {
	if len(os.Args) != 4 {
		fmt.Fprintln(os.Stderr, "usage: pq-tls-server <hybrid|x25519> <cert.pem> <key.pem>")
		os.Exit(2)
	}
	group := tls.X25519
	if os.Args[1] == "hybrid" {
		group = tls.X25519MLKEM768
	}
	cert, err := tls.LoadX509KeyPair(os.Args[2], os.Args[3])
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	config := &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{group},
		Certificates:     []tls.Certificate{cert},
		NextProtos:       []string{"h2", "http/1.1"},
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	emit(fmt.Sprintf("port %d", ln.Addr().(*net.TCPAddr).Port))
	server := &http.Server{
		TLSConfig: config,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			emit("request")
			if strings.HasPrefix(r.Header.Get("Content-Type"), "application/grpc") {
				w.Header().Set("Content-Type", "application/grpc")
				w.Header().Set("Trailer", "Grpc-Status, Grpc-Message")
				w.WriteHeader(http.StatusOK)
				w.Header().Set("Grpc-Status", "12")
				w.Header().Set("Grpc-Message", "unimplemented")
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.Write([]byte(`{"ok":true}`))
		}),
	}
	// The handshake already happened in Accept; ServeTLS-style h2 needs the
	// TLS listener and the h2 config, both of which Serve sets up from TLSConfig.
	_ = server.Serve(handshakeListener{Listener: ln, config: config})
}
