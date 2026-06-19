package sshmed

import (
	"errors"
	"fmt"
	"io"
	"net"
)

// RunClient is the agent-side thin wrapper (invoked as `secret-agent ssh`). It
// connects to the broker's SSH control socket, sends a handshake bearing only
// the agent and proxy tokens plus the host and command, then streams stdio. It
// returns the remote command's exit code. No key material is ever exchanged.
func RunClient(socketPath, agentToken, proxyToken, host, command string,
	stdin io.Reader, stdout, stderr io.Writer) (exitCode int, err error) {

	conn, err := net.Dial("unix", socketPath)
	if err != nil {
		return -1, fmt.Errorf("sshmed: cannot reach broker control socket: %w", err)
	}
	defer conn.Close()

	if err := writeJSONFrame(conn, frameHandshake, handshake{
		AgentToken: agentToken, ProxyToken: proxyToken, Host: host, Command: command,
	}); err != nil {
		return -1, err
	}

	// Read the broker's allow/deny decision.
	typ, payload, err := readFrame(conn)
	if err != nil {
		return -1, fmt.Errorf("sshmed: no decision from broker: %w", err)
	}
	if typ != frameDecision {
		return -1, errors.New("sshmed: unexpected frame before decision")
	}
	var dec decision
	if err := unmarshalJSON(payload, &dec); err != nil {
		return -1, err
	}
	if !dec.Allowed {
		fmt.Fprintf(stderr, "denied: %s\n", dec.Reason)
		return -1, nil // a denial is a clean, expected outcome, not a client error
	}

	// Forward stdin in a separate goroutine; receive stdout/stderr/exit inline.
	go forwardStdin(conn, stdin)

	for {
		typ, payload, err := readFrame(conn)
		if err != nil {
			return -1, fmt.Errorf("sshmed: broken stream from broker: %w", err)
		}
		switch typ {
		case frameStdout:
			if _, err := stdout.Write(payload); err != nil {
				return -1, err
			}
		case frameStderr:
			if _, err := stderr.Write(payload); err != nil {
				return -1, err
			}
		case frameExit:
			var res exitResult
			if err := unmarshalJSON(payload, &res); err != nil {
				return -1, err
			}
			if res.Err != "" {
				fmt.Fprintf(stderr, "%s\n", res.Err)
			}
			return res.Code, nil
		default:
			// Ignore unknown frames.
		}
	}
}

func forwardStdin(conn net.Conn, stdin io.Reader) {
	if stdin == nil {
		_ = writeFrame(conn, frameStdinClose, nil)
		return
	}
	buf := make([]byte, 32*1024)
	for {
		n, err := stdin.Read(buf)
		if n > 0 {
			if werr := writeFrame(conn, frameStdin, buf[:n]); werr != nil {
				return
			}
		}
		if err != nil {
			_ = writeFrame(conn, frameStdinClose, nil)
			return
		}
	}
}
