package sshmed

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
)

// The mediated-SSH wire protocol is a stream of typed, length-prefixed frames:
//
//	[1-byte type][4-byte big-endian length][payload]
//
// Flow: the client sends one handshake frame; the server replies with one
// decision frame. If allowed, the client streams stdin frames (ending with a
// stdin-close frame) while the server streams stdout/stderr frames, finishing
// with a single exit frame.
const (
	frameHandshake  byte = 1
	frameDecision   byte = 2
	frameStdin      byte = 3
	frameStdout     byte = 4
	frameStderr     byte = 5
	frameExit       byte = 6
	frameStdinClose byte = 7
)

// maxFrameLen bounds a single frame's payload to defend against a malformed or
// hostile length prefix.
const maxFrameLen = 16 << 20 // 16 MiB

// handshake is the agent's request to perform an SSH operation. The proxy token
// is the only credential it carries; there is never key material here.
type handshake struct {
	AgentToken string `json:"agent_token"`
	ProxyToken string `json:"proxy_token"`
	Host       string `json:"host"`
	Command    string `json:"command"`
}

// decision is the broker's allow/deny reply to a handshake.
type decision struct {
	Allowed bool   `json:"allowed"`
	Reason  string `json:"reason"`
}

// exitResult is the terminal frame carrying the command's exit code (and any
// transport error, which never contains secret material).
type exitResult struct {
	Code int    `json:"code"`
	Err  string `json:"err"`
}

func writeFrame(w io.Writer, typ byte, payload []byte) error {
	if len(payload) > maxFrameLen {
		return fmt.Errorf("sshmed: frame too large (%d bytes)", len(payload))
	}
	hdr := make([]byte, 5)
	hdr[0] = typ
	binary.BigEndian.PutUint32(hdr[1:], uint32(len(payload)))
	if _, err := w.Write(hdr); err != nil {
		return err
	}
	if len(payload) > 0 {
		if _, err := w.Write(payload); err != nil {
			return err
		}
	}
	return nil
}

func readFrame(r io.Reader) (byte, []byte, error) {
	hdr := make([]byte, 5)
	if _, err := io.ReadFull(r, hdr); err != nil {
		return 0, nil, err
	}
	n := binary.BigEndian.Uint32(hdr[1:])
	if n > maxFrameLen {
		return 0, nil, fmt.Errorf("sshmed: incoming frame too large (%d bytes)", n)
	}
	payload := make([]byte, n)
	if n > 0 {
		if _, err := io.ReadFull(r, payload); err != nil {
			return 0, nil, err
		}
	}
	return hdr[0], payload, nil
}

func writeJSONFrame(w io.Writer, typ byte, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return writeFrame(w, typ, b)
}

func unmarshalJSON(b []byte, v any) error {
	return json.Unmarshal(b, v)
}
