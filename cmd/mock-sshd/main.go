// Command mock-sshd is a minimal SSH target for the SSH demo: it authorizes a
// single public key, runs each exec command by echoing a marker, and prints its
// own host public key (in known_hosts form) so the demo can pin it for the
// broker. It is a demonstration target, not a general SSH server.
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"io"
	"net"
	"os"

	xssh "golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

func main() {
	addr := os.Getenv("SSHD_ADDR")
	if addr == "" {
		addr = "127.0.0.1:2222"
	}
	authPath := os.Getenv("SSHD_AUTHORIZED_KEY") // path to an OpenSSH public key
	if authPath == "" {
		fmt.Fprintln(os.Stderr, "error: SSHD_AUTHORIZED_KEY (path to authorized public key) is required")
		os.Exit(1)
	}
	authBytes, err := os.ReadFile(authPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error reading authorized key:", err)
		os.Exit(1)
	}
	authorized, _, _, _, err := xssh.ParseAuthorizedKey(authBytes)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error parsing authorized key:", err)
		os.Exit(1)
	}

	_, hostPriv, _ := ed25519.GenerateKey(rand.Reader)
	hostSigner, _ := xssh.NewSignerFromKey(hostPriv)

	cfg := &xssh.ServerConfig{
		PublicKeyCallback: func(c xssh.ConnMetadata, pub xssh.PublicKey) (*xssh.Permissions, error) {
			if string(pub.Marshal()) == string(authorized.Marshal()) {
				return &xssh.Permissions{}, nil
			}
			return nil, fmt.Errorf("unauthorized key")
		},
	}
	cfg.AddHostKey(hostSigner)

	ln, err := net.Listen("tcp", addr)
	if err != nil {
		fmt.Fprintln(os.Stderr, "listen:", err)
		os.Exit(1)
	}
	host, port, _ := net.SplitHostPort(ln.Addr().String())
	// Emit a known_hosts line so the demo can pin this host for the broker.
	line := knownhosts.Line([]string{fmt.Sprintf("[%s]:%s", host, port)}, hostSigner.PublicKey())
	if khOut := os.Getenv("SSHD_KNOWN_HOSTS_OUT"); khOut != "" {
		_ = os.WriteFile(khOut, []byte(line+"\n"), 0o600)
	}
	fmt.Fprintf(os.Stderr, "mock-sshd listening on %s\n", ln.Addr().String())

	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		go serve(conn, cfg)
	}
}

func serve(nConn net.Conn, cfg *xssh.ServerConfig) {
	defer nConn.Close()
	sc, chans, reqs, err := xssh.NewServerConn(nConn, cfg)
	if err != nil {
		return
	}
	defer sc.Close()
	go xssh.DiscardRequests(reqs)
	for nc := range chans {
		if nc.ChannelType() != "session" {
			nc.Reject(xssh.UnknownChannelType, "only session")
			continue
		}
		ch, creqs, err := nc.Accept()
		if err != nil {
			return
		}
		go func() {
			for r := range creqs {
				if r.Type == "exec" {
					cmd := string(r.Payload[4:])
					io.WriteString(ch, "ran on mock-sshd: "+cmd+"\n")
					r.Reply(true, nil)
					ch.SendRequest("exit-status", false, []byte{0, 0, 0, 0})
					ch.Close()
				} else {
					r.Reply(false, nil)
				}
			}
		}()
	}
}
