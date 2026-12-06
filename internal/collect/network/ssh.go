package network

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
)

// SSHResult is what an SSH probe learned from the server's banner and
// SSH_MSG_KEXINIT. No key exchange is performed.
type SSHResult struct {
	Endpoint string
	Banner   string
	KexInit  KexInit
}

// KexInit holds the name-lists of an SSH_MSG_KEXINIT packet (RFC 4253 7.1).
type KexInit struct {
	Kex         []string
	HostKey     []string
	CiphersC2S  []string
	CiphersS2C  []string
	MACsC2S     []string
	MACsS2C     []string
	Compression []string
}

const (
	msgKexInit    = 20
	maxPacket     = 35000 // RFC 4253 6.1 minimum maximum
	maxBannerLine = 255
)

var errNotSSH = errors.New("not an SSH server")

// ProbeSSH reads the server banner and KEXINIT from target (host:port).
func ProbeSSH(ctx context.Context, target, clientVersion string, opt Options) (*SSHResult, error) {
	opt.defaults()
	if _, _, err := SplitTarget(target); err != nil {
		return nil, err
	}
	cctx, cancel := context.WithTimeout(ctx, opt.Timeout)
	defer cancel()
	conn, err := opt.Dialer.DialContext(cctx, "tcp", target)
	if err != nil {
		return nil, fmt.Errorf("ssh connect %s: %w", target, err)
	}
	defer conn.Close()
	if dl, ok := cctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	} else {
		_ = conn.SetDeadline(time.Now().Add(opt.Timeout))
	}
	if _, err := io.WriteString(conn, "SSH-2.0-"+clientVersion+"\r\n"); err != nil {
		return nil, fmt.Errorf("ssh write banner: %w", err)
	}
	r := bufio.NewReaderSize(conn, 4096)
	banner, err := ReadBanner(r)
	if err != nil {
		return nil, fmt.Errorf("ssh %s: %w", target, err)
	}
	payload, err := ReadPacket(r)
	if err != nil {
		return nil, fmt.Errorf("ssh %s: read KEXINIT: %w", target, err)
	}
	ki, err := ParseKexInit(payload)
	if err != nil {
		return nil, fmt.Errorf("ssh %s: %w", target, err)
	}
	return &SSHResult{Endpoint: target, Banner: banner, KexInit: ki}, nil
}

// ReadBanner reads lines until the "SSH-" identification string
// (servers may send other lines first, RFC 4253 4.2).
func ReadBanner(r *bufio.Reader) (string, error) {
	for i := 0; i < 20; i++ {
		var line []byte
		for {
			b, err := r.ReadByte()
			if err != nil {
				return "", err
			}
			if b == '\n' {
				break
			}
			if len(line) >= maxBannerLine {
				return "", errNotSSH
			}
			line = append(line, b)
		}
		s := strings.TrimRight(string(line), "\r")
		if strings.HasPrefix(s, "SSH-") {
			if !strings.HasPrefix(s, "SSH-2.0-") && !strings.HasPrefix(s, "SSH-1.99-") {
				return s, fmt.Errorf("unsupported SSH protocol version in %q", s)
			}
			return s, nil
		}
	}
	return "", errNotSSH
}

// ReadPacket reads one unencrypted binary packet and returns its payload.
func ReadPacket(r io.Reader) ([]byte, error) {
	var hdr [5]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	length := binary.BigEndian.Uint32(hdr[:4])
	padding := uint32(hdr[4])
	if length < 1 || length > maxPacket || padding+1 > length {
		return nil, fmt.Errorf("invalid packet length %d (padding %d)", length, padding)
	}
	rest := make([]byte, length-1)
	if _, err := io.ReadFull(r, rest); err != nil {
		return nil, err
	}
	return rest[:length-1-padding], nil
}

// ParseKexInit parses an SSH_MSG_KEXINIT payload.
func ParseKexInit(p []byte) (KexInit, error) {
	var k KexInit
	if len(p) < 1+16 || p[0] != msgKexInit {
		return k, fmt.Errorf("expected SSH_MSG_KEXINIT")
	}
	p = p[17:]
	lists := make([][]string, 10)
	for i := range lists {
		if len(p) < 4 {
			return k, fmt.Errorf("truncated KEXINIT")
		}
		n := binary.BigEndian.Uint32(p)
		if uint64(n) > uint64(len(p)-4) { //nolint:gosec // len(p) >= 4 is checked above
			return k, fmt.Errorf("truncated KEXINIT name-list")
		}
		s := string(p[4 : 4+n])
		p = p[4+n:]
		if s != "" {
			lists[i] = strings.Split(s, ",")
		}
	}
	k.Kex, k.HostKey = lists[0], lists[1]
	k.CiphersC2S, k.CiphersS2C = lists[2], lists[3]
	k.MACsC2S, k.MACsS2C = lists[4], lists[5]
	k.Compression = lists[6]
	return k, nil
}

// BuildKexInit encodes a KEXINIT payload (used by tests and fuzzing).
func BuildKexInit(k KexInit) []byte {
	out := []byte{msgKexInit}
	out = append(out, make([]byte, 16)...)
	for _, l := range [][]string{k.Kex, k.HostKey, k.CiphersC2S, k.CiphersS2C, k.MACsC2S, k.MACsS2C, k.Compression, k.Compression, nil, nil} {
		s := strings.Join(l, ",")
		var n [4]byte
		binary.BigEndian.PutUint32(n[:], uint32(len(s))) //nolint:gosec // name-lists are short, test-only builder
		out = append(out, n[:]...)
		out = append(out, s...)
	}
	out = append(out, 0, 0, 0, 0, 0) // first_kex_packet_follows, reserved
	return out
}

// BuildPacket wraps a payload in an unencrypted binary packet.
func BuildPacket(payload []byte) []byte {
	pad := 8 - (len(payload)+5)%8
	if pad < 4 {
		pad += 8
	}
	length := uint32(len(payload) + pad + 1) //nolint:gosec // payloads are small KEXINIT messages
	out := make([]byte, 5, 5+len(payload)+pad)
	binary.BigEndian.PutUint32(out, length)
	out[4] = byte(pad)
	out = append(out, payload...)
	return append(out, make([]byte, pad)...)
}

// modernClientKex is roughly OpenSSH 10's client preference order; the
// first entry the server also supports is what a current client uses.
var modernClientKex = []string{
	"mlkem768x25519-sha256", "sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com",
	"curve25519-sha256", "curve25519-sha256@libssh.org",
	"ecdh-sha2-nistp256", "ecdh-sha2-nistp384", "ecdh-sha2-nistp521",
	"diffie-hellman-group-exchange-sha256", "diffie-hellman-group16-sha512",
	"diffie-hellman-group18-sha512", "diffie-hellman-group14-sha256",
}

// LikelyKex returns the key exchange a modern client would negotiate.
func (k KexInit) LikelyKex() string {
	for _, c := range modernClientKex {
		for _, s := range k.Kex {
			if s == c {
				return s
			}
		}
	}
	for _, s := range k.Kex {
		if !strings.HasPrefix(s, "ext-info-") && !strings.HasPrefix(s, "kex-strict-") {
			return s
		}
	}
	return ""
}
