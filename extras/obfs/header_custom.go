package obfs

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"strings"
)

const maxCustomHeaderLen = 1024

var (
	_ obfuscator = (*headerCustomObfuscator)(nil)

	ErrEmptyCustomHeader   = errors.New("at least one of client or server header must be non-empty")
	ErrCustomHeaderTooLong = fmt.Errorf("custom header must be at most %d bytes", maxCustomHeaderLen)
)

// headerCustomObfuscator prepends a fixed byte header to every outbound UDP
// packet and validates/strips an expected fixed byte header from every inbound
// UDP packet. Wire-compatible with Xray-core finalmask UDP header-custom (hex).
type headerCustomObfuscator struct {
	sendHeader []byte
	recvHeader []byte
}

// ParseHexHeader decodes a hex-encoded custom header string (with optional
// surrounding whitespace and optional 0x/0X prefix). An empty string returns
// (nil, nil) so one-way headers can be configured if desired.
func ParseHexHeader(s string) ([]byte, error) {
	cleaned := strings.TrimSpace(s)
	cleaned = strings.TrimPrefix(cleaned, "0x")
	cleaned = strings.TrimPrefix(cleaned, "0X")
	if cleaned == "" {
		return nil, nil
	}
	b, err := hex.DecodeString(cleaned)
	if err != nil {
		return nil, err
	}
	if len(b) > maxCustomHeaderLen {
		return nil, ErrCustomHeaderTooLong
	}
	return b, nil
}

func newHeaderCustomObfuscator(sendHeader, recvHeader []byte) (*headerCustomObfuscator, error) {
	if len(sendHeader) == 0 && len(recvHeader) == 0 {
		return nil, ErrEmptyCustomHeader
	}
	if len(sendHeader) > maxCustomHeaderLen || len(recvHeader) > maxCustomHeaderLen {
		return nil, ErrCustomHeaderTooLong
	}
	return &headerCustomObfuscator{
		sendHeader: append([]byte(nil), sendHeader...),
		recvHeader: append([]byte(nil), recvHeader...),
	}, nil
}

// WrapPacketConnHeaderCustom wraps conn with fixed asymmetric custom headers:
// sendHeader is prepended to outbound packets and recvHeader is verified and
// stripped from inbound packets.
func WrapPacketConnHeaderCustom(conn net.PacketConn, sendHeader, recvHeader []byte) (net.PacketConn, error) {
	ob, err := newHeaderCustomObfuscator(sendHeader, recvHeader)
	if err != nil {
		return nil, err
	}
	return wrapPacketConn(conn, ob), nil
}

// WrapPacketConnHeaderCustomHex parses hex-encoded send/recv headers and wraps
// conn with WrapPacketConnHeaderCustom.
func WrapPacketConnHeaderCustomHex(conn net.PacketConn, sendHex, recvHex string) (net.PacketConn, error) {
	sendBytes, err := ParseHexHeader(sendHex)
	if err != nil {
		return nil, fmt.Errorf("invalid send hex: %w", err)
	}
	recvBytes, err := ParseHexHeader(recvHex)
	if err != nil {
		return nil, fmt.Errorf("invalid recv hex: %w", err)
	}
	return WrapPacketConnHeaderCustom(conn, sendBytes, recvBytes)
}

func (o *headerCustomObfuscator) Obfuscate(in, out []byte) int {
	if len(in) == 0 {
		return 0
	}
	outLen := len(o.sendHeader) + len(in)
	if len(out) < outLen {
		return 0
	}
	copy(out, o.sendHeader)
	copy(out[len(o.sendHeader):], in)
	return outLen
}

func (o *headerCustomObfuscator) Deobfuscate(in, out []byte) int {
	outLen := len(in) - len(o.recvHeader)
	if outLen <= 0 || len(out) < outLen {
		return 0
	}
	if !bytes.HasPrefix(in, o.recvHeader) {
		return 0
	}
	copy(out, in[len(o.recvHeader):])
	return outLen
}
