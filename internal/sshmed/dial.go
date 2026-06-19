package sshmed

import (
	"fmt"
	"io"
	"net"

	"github.com/derekwingard/secret-agent/internal/store"
	xssh "golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

// dialAndRun is the operation behind the trust boundary: it parses the held
// private key into a signer, dials host with that signer while pinning the host
// key against knownHostsPath, runs command, streams stdio, and returns the
// remote exit code. The private key is parsed only here, in broker memory; no
// copyable key material ever leaves this process.
//
// host is the dial target, which is also the name the host key is pinned under;
// a bare name is dialed on port 22. Host-key pinning is mandatory: a missing or
// non-matching known_hosts entry fails the dial closed. ssh.InsecureIgnoreHostKey
// is never used.
func dialAndRun(sec store.Secret, host, command, knownHostsPath string,
	stdin io.Reader, stdout, stderr io.Writer) (exitCode int, err error) {

	signer, err := xssh.ParsePrivateKey(sec.Value)
	if err != nil {
		// Do not include the key bytes in the error.
		return -1, fmt.Errorf("sshmed: cannot parse held private key")
	}

	hostKeyCallback, err := knownhosts.New(knownHostsPath)
	if err != nil {
		return -1, fmt.Errorf("sshmed: known_hosts unavailable: %w", err)
	}

	cfg := &xssh.ClientConfig{
		User:            sec.SSHUser,
		Auth:            []xssh.AuthMethod{xssh.PublicKeys(signer)},
		HostKeyCallback: hostKeyCallback,
	}

	client, err := xssh.Dial("tcp", dialAddr(host), cfg)
	if err != nil {
		// The knownhosts callback returns an error on an unpinned/mismatched
		// host key, so a MITM or missing pin lands here and fails closed.
		return -1, fmt.Errorf("sshmed: dial/auth failed for host %q", host)
	}
	defer client.Close()

	session, err := client.NewSession()
	if err != nil {
		return -1, fmt.Errorf("sshmed: session failed")
	}
	defer session.Close()

	session.Stdin = stdin
	session.Stdout = stdout
	session.Stderr = stderr

	runErr := session.Run(command)
	if runErr == nil {
		return 0, nil
	}
	if exitErr, ok := runErr.(*xssh.ExitError); ok {
		return exitErr.ExitStatus(), nil
	}
	return -1, fmt.Errorf("sshmed: command transport error")
}

// dialAddr returns host unchanged if it already carries a port, otherwise it
// appends the default SSH port.
func dialAddr(host string) string {
	if _, _, err := net.SplitHostPort(host); err == nil {
		return host
	}
	return net.JoinHostPort(host, "22")
}
