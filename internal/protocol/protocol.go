package protocol

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"math"
	"net"
	"path"
	"path/filepath"
	"strings"
)

var (
	Magic = [4]byte{'L', 'S', 'N', 'D'}
)

const (
	Version = 2

	DefaultTCPPort       = 9876
	DefaultDiscoveryPort = 9877
	DefaultBootstrapPort = 8989

	RoleControl byte = 0
	RoleData    byte = 1

	StatusOK       byte = 0
	StatusErrPin   byte = 1
	StatusErrBusy  byte = 2
	StatusErrGen   byte = 3
	StatusErrLimit byte = 4

	FrameChunk       byte = 1
	FrameStreamDone  byte = 2
	FrameSessionDone byte = 3

	FlagWholeFile byte = 1 << 0
	FlagVerifyCRC byte = 1 << 1

	// ChunkSize is the threshold and chunk size for splitting large files across parallel streams.
	ChunkSize = 16 * 1024 * 1024 // 16 MiB
	// IOBufSize is the buffer size used for TCP and file I/O.
	IOBufSize = 1024 * 1024 // 1 MiB
	// SocketBufSize is the requested TCP send/receive buffer size.
	SocketBufSize = 4 * 1024 * 1024 // 4 MiB

	// Security caps to prevent OOM DoS from untrusted manifests.
	MaxStringLen = 4096
	MaxDirs      = 500_000
	MaxSymlinks  = 500_000
	MaxFiles     = 1_000_000
	MinPinLen    = 4
)

// CRC32CTable uses Castagnoli polynomial which is hardware-accelerated on ARM64 and x86_64.
var CRC32CTable = crc32.MakeTable(crc32.Castagnoli)

// TuneTCPConn configures socket buffers and TCP_NODELAY for maximum LAN throughput.
func TuneTCPConn(conn net.Conn) {
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
		_ = tc.SetReadBuffer(SocketBufSize)
		_ = tc.SetWriteBuffer(SocketBufSize)
	}
}

// GeneratePin creates a random 6-digit numeric PIN using crypto/rand.
func GeneratePin() (string, error) {
	var b [4]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	n := binary.BigEndian.Uint32(b[:]) % 1_000_000
	return fmt.Sprintf("%06d", n), nil
}

func computeAuthMAC(pin, label string, role byte, sessionID uint64, serverNonce, clientNonce, channelBinding []byte) []byte {
	mac := hmac.New(sha256.New, []byte(pin))
	mac.Write([]byte(label))
	var meta [9]byte
	meta[0] = role
	binary.BigEndian.PutUint64(meta[1:9], sessionID)
	mac.Write(meta[:])
	mac.Write(serverNonce)
	mac.Write(clientNonce)
	mac.Write(channelBinding)
	return mac.Sum(nil)
}

type AuthResult struct {
	Role      byte
	SessionID uint64
}

// ClientAuthHandshake performs mutual HMAC-SHA256 challenge-response authentication
// bound to the TLS channel (if TLS is active).
func ClientAuthHandshake(conn net.Conn, role byte, sessionID uint64, pin string) error {
	if len(pin) < MinPinLen {
		return fmt.Errorf("PIN must be at least %d characters", MinPinLen)
	}
	cb, err := ChannelBinding(conn)
	if err != nil {
		return err
	}

	// 1. Read server hello: Magic(4) + Version(1) + ServerNonce(32)
	var srvHello [37]byte
	if _, err := io.ReadFull(conn, srvHello[:]); err != nil {
		return fmt.Errorf("read server hello: %w", err)
	}
	if srvHello[0] != Magic[0] || srvHello[1] != Magic[1] || srvHello[2] != Magic[2] || srvHello[3] != Magic[3] {
		return errors.New("invalid protocol magic (check if receiver uses --encrypt)")
	}
	if srvHello[4] != Version {
		return fmt.Errorf("unsupported protocol version: %d", srvHello[4])
	}
	serverNonce := srvHello[5:37]

	// 2. Send client auth: Role(1) + SessionID(8) + ClientNonce(32) + ClientMAC(32)
	var cliAuth [73]byte
	cliAuth[0] = role
	binary.BigEndian.PutUint64(cliAuth[1:9], sessionID)
	if _, err := rand.Read(cliAuth[9:41]); err != nil {
		return err
	}
	clientNonce := cliAuth[9:41]
	clientMAC := computeAuthMAC(pin, "lansend-client-v2", role, sessionID, serverNonce, clientNonce, cb)
	copy(cliAuth[41:73], clientMAC)
	if _, err := conn.Write(cliAuth[:]); err != nil {
		return fmt.Errorf("write client auth: %w", err)
	}

	// 3. Read server status(1)
	var status [1]byte
	if _, err := io.ReadFull(conn, status[:]); err != nil {
		return fmt.Errorf("read auth status: %w", err)
	}
	switch status[0] {
	case StatusOK:
	case StatusErrPin:
		return errors.New("authentication failed: invalid PIN")
	case StatusErrLimit:
		return errors.New("authentication temporarily rate-limited by receiver")
	case StatusErrBusy:
		return errors.New("receiver is busy (too many active sessions)")
	default:
		return fmt.Errorf("receiver rejected connection (status %d)", status[0])
	}

	// 4. Read and verify ServerMAC(32)
	var srvMAC [32]byte
	if _, err := io.ReadFull(conn, srvMAC[:]); err != nil {
		return fmt.Errorf("read server auth proof: %w", err)
	}
	expectedSrvMAC := computeAuthMAC(pin, "lansend-server-v2", role, sessionID, serverNonce, clientNonce, cb)
	if !hmac.Equal(srvMAC[:], expectedSrvMAC) {
		return errors.New("server authentication failed (possible MITM or spoofed receiver)")
	}
	return nil
}

// ServerAuthChallenge sends the server challenge and verifies the client's HMAC proof.
// On success, the caller must call finishOK() once session acceptance checks pass,
// or reject(status) if the session is rejected.
func ServerAuthChallenge(conn net.Conn, pin string) (res AuthResult, finishOK func() error, reject func(byte), err error) {
	cb, err := ChannelBinding(conn)
	if err != nil {
		return AuthResult{}, nil, nil, err
	}

	// 1. Send server hello: Magic(4) + Version(1) + ServerNonce(32)
	var srvHello [37]byte
	copy(srvHello[0:4], Magic[:])
	srvHello[4] = Version
	if _, err := rand.Read(srvHello[5:37]); err != nil {
		return AuthResult{}, nil, nil, err
	}
	serverNonce := make([]byte, 32)
	copy(serverNonce, srvHello[5:37])
	if _, err := conn.Write(srvHello[:]); err != nil {
		return AuthResult{}, nil, nil, err
	}

	// 2. Read client auth: Role(1) + SessionID(8) + ClientNonce(32) + ClientMAC(32)
	var cliAuth [73]byte
	if _, err := io.ReadFull(conn, cliAuth[:]); err != nil {
		return AuthResult{}, nil, nil, err
	}
	role := cliAuth[0]
	sessionID := binary.BigEndian.Uint64(cliAuth[1:9])
	clientNonce := make([]byte, 32)
	copy(clientNonce, cliAuth[9:41])
	clientMAC := cliAuth[41:73]

	expectedClientMAC := computeAuthMAC(pin, "lansend-client-v2", role, sessionID, serverNonce, clientNonce, cb)
	if !hmac.Equal(clientMAC, expectedClientMAC) {
		_, _ = conn.Write([]byte{StatusErrPin})
		return AuthResult{}, nil, nil, errors.New("invalid PIN")
	}

	finishOK = func() error {
		var resp [33]byte
		resp[0] = StatusOK
		srvMAC := computeAuthMAC(pin, "lansend-server-v2", role, sessionID, serverNonce, clientNonce, cb)
		copy(resp[1:33], srvMAC)
		_, err := conn.Write(resp[:])
		return err
	}
	reject = func(status byte) {
		_, _ = conn.Write([]byte{status})
	}
	return AuthResult{Role: role, SessionID: sessionID}, finishOK, reject, nil
}

type DirEntry struct {
	RelPath string
	Mode    uint32
}

type SymlinkEntry struct {
	RelPath string
	Target  string
}

type FileEntry struct {
	ID              uint32
	RelPath         string
	Size            uint64
	Mode            uint32
	ModTimeUnixNano int64
}

type Manifest struct {
	RootName     string
	NumStreams   uint16
	SkipExisting bool
	VerifyCRC    bool
	TotalBytes   uint64
	Dirs         []DirEntry
	Symlinks     []SymlinkEntry
	Files        []FileEntry
}

func writeString(w io.Writer, s string) error {
	if len(s) > MaxStringLen {
		return fmt.Errorf("string too long: %d", len(s))
	}
	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(s)))
	if _, err := w.Write(lenBuf[:]); err != nil {
		return err
	}
	if len(s) > 0 {
		_, err := io.WriteString(w, s)
		return err
	}
	return nil
}

func readString(r io.Reader) (string, error) {
	var lenBuf [4]byte
	if _, err := io.ReadFull(r, lenBuf[:]); err != nil {
		return "", err
	}
	n := binary.BigEndian.Uint32(lenBuf[:])
	if n > MaxStringLen {
		return "", fmt.Errorf("string exceeds max length: %d", n)
	}
	if n == 0 {
		return "", nil
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(r, b); err != nil {
		return "", err
	}
	return string(b), nil
}

func WriteManifest(w io.Writer, m *Manifest) error {
	if err := writeString(w, m.RootName); err != nil {
		return err
	}
	var hdr [12]byte
	binary.BigEndian.PutUint16(hdr[0:2], m.NumStreams)
	if m.SkipExisting {
		hdr[2] = 1
	}
	if m.VerifyCRC {
		hdr[3] = 1
	}
	binary.BigEndian.PutUint64(hdr[4:12], m.TotalBytes)
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}

	var countBuf [4]byte
	// Dirs
	binary.BigEndian.PutUint32(countBuf[:], uint32(len(m.Dirs)))
	if _, err := w.Write(countBuf[:]); err != nil {
		return err
	}
	var u32Buf [4]byte
	for _, d := range m.Dirs {
		if err := writeString(w, d.RelPath); err != nil {
			return err
		}
		binary.BigEndian.PutUint32(u32Buf[:], d.Mode&0o777)
		if _, err := w.Write(u32Buf[:]); err != nil {
			return err
		}
	}

	// Symlinks
	binary.BigEndian.PutUint32(countBuf[:], uint32(len(m.Symlinks)))
	if _, err := w.Write(countBuf[:]); err != nil {
		return err
	}
	for _, s := range m.Symlinks {
		if err := writeString(w, s.RelPath); err != nil {
			return err
		}
		if err := writeString(w, s.Target); err != nil {
			return err
		}
	}

	// Files
	binary.BigEndian.PutUint32(countBuf[:], uint32(len(m.Files)))
	if _, err := w.Write(countBuf[:]); err != nil {
		return err
	}
	var fBuf [24]byte
	for _, f := range m.Files {
		binary.BigEndian.PutUint32(fBuf[0:4], f.ID)
		binary.BigEndian.PutUint64(fBuf[4:12], f.Size)
		binary.BigEndian.PutUint32(fBuf[12:16], f.Mode&0o777)
		binary.BigEndian.PutUint64(fBuf[16:24], uint64(f.ModTimeUnixNano))
		if _, err := w.Write(fBuf[:]); err != nil {
			return err
		}
		if err := writeString(w, f.RelPath); err != nil {
			return err
		}
	}
	return nil
}

func boundedCap(n uint32) int {
	if n > 4096 {
		return 4096
	}
	return int(n)
}

func ReadManifest(r io.Reader) (*Manifest, error) {
	m := &Manifest{}
	var err error
	m.RootName, err = readString(r)
	if err != nil {
		return nil, err
	}
	var hdr [12]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	m.NumStreams = binary.BigEndian.Uint16(hdr[0:2])
	if m.NumStreams == 0 || m.NumStreams > 32 {
		return nil, fmt.Errorf("invalid stream count: %d", m.NumStreams)
	}
	m.SkipExisting = hdr[2] != 0
	m.VerifyCRC = hdr[3] != 0
	m.TotalBytes = binary.BigEndian.Uint64(hdr[4:12])

	var countBuf [4]byte
	// Dirs (capped & lazily grown to prevent OOM DoS)
	if _, err := io.ReadFull(r, countBuf[:]); err != nil {
		return nil, err
	}
	numDirs := binary.BigEndian.Uint32(countBuf[:])
	if numDirs > MaxDirs {
		return nil, fmt.Errorf("too many directories: %d (max %d)", numDirs, MaxDirs)
	}
	m.Dirs = make([]DirEntry, 0, boundedCap(numDirs))
	var u32Buf [4]byte
	for i := uint32(0); i < numDirs; i++ {
		p, err := readString(r)
		if err != nil {
			return nil, err
		}
		if _, err := io.ReadFull(r, u32Buf[:]); err != nil {
			return nil, err
		}
		m.Dirs = append(m.Dirs, DirEntry{RelPath: p, Mode: binary.BigEndian.Uint32(u32Buf[:]) & 0o777})
	}

	// Symlinks
	if _, err := io.ReadFull(r, countBuf[:]); err != nil {
		return nil, err
	}
	numSymlinks := binary.BigEndian.Uint32(countBuf[:])
	if numSymlinks > MaxSymlinks {
		return nil, fmt.Errorf("too many symlinks: %d (max %d)", numSymlinks, MaxSymlinks)
	}
	m.Symlinks = make([]SymlinkEntry, 0, boundedCap(numSymlinks))
	for i := uint32(0); i < numSymlinks; i++ {
		p, err := readString(r)
		if err != nil {
			return nil, err
		}
		t, err := readString(r)
		if err != nil {
			return nil, err
		}
		m.Symlinks = append(m.Symlinks, SymlinkEntry{RelPath: p, Target: t})
	}

	// Files
	if _, err := io.ReadFull(r, countBuf[:]); err != nil {
		return nil, err
	}
	numFiles := binary.BigEndian.Uint32(countBuf[:])
	if numFiles > MaxFiles {
		return nil, fmt.Errorf("too many files: %d (max %d)", numFiles, MaxFiles)
	}
	m.Files = make([]FileEntry, 0, boundedCap(numFiles))
	var fBuf [24]byte
	for i := uint32(0); i < numFiles; i++ {
		if _, err := io.ReadFull(r, fBuf[:]); err != nil {
			return nil, err
		}
		p, err := readString(r)
		if err != nil {
			return nil, err
		}
		size := binary.BigEndian.Uint64(fBuf[4:12])
		if size > math.MaxInt64 {
			return nil, fmt.Errorf("file size exceeds int64 max: %d", size)
		}
		m.Files = append(m.Files, FileEntry{
			ID:              binary.BigEndian.Uint32(fBuf[0:4]),
			Size:            size,
			Mode:            binary.BigEndian.Uint32(fBuf[12:16]) & 0o777,
			ModTimeUnixNano: int64(binary.BigEndian.Uint64(fBuf[16:24])),
			RelPath:         p,
		})
	}
	return m, nil
}

type ManifestAck struct {
	Status     byte
	ErrMsg     string
	SkippedIDs []uint32
}

func WriteManifestAck(w io.Writer, ack ManifestAck) error {
	if _, err := w.Write([]byte{ack.Status}); err != nil {
		return err
	}
	if ack.Status != StatusOK {
		return writeString(w, ack.ErrMsg)
	}
	var countBuf [4]byte
	binary.BigEndian.PutUint32(countBuf[:], uint32(len(ack.SkippedIDs)))
	if _, err := w.Write(countBuf[:]); err != nil {
		return err
	}
	var idBuf [4]byte
	for _, id := range ack.SkippedIDs {
		binary.BigEndian.PutUint32(idBuf[:], id)
		if _, err := w.Write(idBuf[:]); err != nil {
			return err
		}
	}
	return nil
}

func ReadManifestAck(r io.Reader) (ManifestAck, error) {
	var status [1]byte
	if _, err := io.ReadFull(r, status[:]); err != nil {
		return ManifestAck{}, err
	}
	ack := ManifestAck{Status: status[0]}
	if ack.Status != StatusOK {
		msg, err := readString(r)
		if err != nil {
			return ack, err
		}
		ack.ErrMsg = msg
		return ack, nil
	}
	var countBuf [4]byte
	if _, err := io.ReadFull(r, countBuf[:]); err != nil {
		return ack, err
	}
	n := binary.BigEndian.Uint32(countBuf[:])
	if n > MaxFiles {
		return ack, fmt.Errorf("too many skipped IDs: %d", n)
	}
	ack.SkippedIDs = make([]uint32, 0, boundedCap(n))
	var idBuf [4]byte
	for i := uint32(0); i < n; i++ {
		if _, err := io.ReadFull(r, idBuf[:]); err != nil {
			return ack, err
		}
		ack.SkippedIDs = append(ack.SkippedIDs, binary.BigEndian.Uint32(idBuf[:]))
	}
	return ack, nil
}

type ChunkHeader struct {
	FileID uint32
	Offset uint64
	Length uint64
	Flags  byte
}

func WriteChunkHeader(w io.Writer, h ChunkHeader) error {
	var buf [22]byte
	buf[0] = FrameChunk
	binary.BigEndian.PutUint32(buf[1:5], h.FileID)
	binary.BigEndian.PutUint64(buf[5:13], h.Offset)
	binary.BigEndian.PutUint64(buf[13:21], h.Length)
	buf[21] = h.Flags
	_, err := w.Write(buf[:])
	return err
}

func ReadChunkHeaderBody(r io.Reader) (ChunkHeader, error) {
	var buf [21]byte
	if _, err := io.ReadFull(r, buf[:]); err != nil {
		return ChunkHeader{}, err
	}
	return ChunkHeader{
		FileID: binary.BigEndian.Uint32(buf[0:4]),
		Offset: binary.BigEndian.Uint64(buf[4:12]),
		Length: binary.BigEndian.Uint64(buf[12:20]),
		Flags:  buf[20],
	}, nil
}

// ValidateRelPath validates a slash-separated relative path for use with os.Root.
// It rejects empty paths, absolute paths, NUL bytes, backslashes, and ".." traversal.
func ValidateRelPath(relSlashPath string) (string, error) {
	if relSlashPath == "" {
		return "", errors.New("empty relative path")
	}
	if strings.ContainsRune(relSlashPath, 0) || strings.ContainsRune(relSlashPath, '\\') {
		return "", fmt.Errorf("invalid characters in path: %q", relSlashPath)
	}
	if strings.HasPrefix(relSlashPath, "/") {
		return "", fmt.Errorf("absolute path not allowed: %q", relSlashPath)
	}
	cleaned := path.Clean(relSlashPath)
	if cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") {
		return "", fmt.Errorf("path escapes destination: %q", relSlashPath)
	}
	return filepath.FromSlash(cleaned), nil
}

// ValidateSymlinkTarget ensures a symlink target is relative and resolves strictly inside the root.
func ValidateSymlinkTarget(linkRelSlash, target string) error {
	if target == "" {
		return errors.New("empty symlink target")
	}
	if strings.ContainsRune(target, 0) {
		return fmt.Errorf("invalid symlink target: %q", target)
	}
	if strings.HasPrefix(target, "/") || strings.HasPrefix(target, "\\") || filepath.IsAbs(target) {
		return fmt.Errorf("absolute symlink target not allowed: %q -> %q", linkRelSlash, target)
	}
	linkDir := path.Dir(path.Clean(linkRelSlash))
	resolved := path.Clean(path.Join(linkDir, filepath.ToSlash(target)))
	if resolved == ".." || strings.HasPrefix(resolved, "../") {
		return fmt.Errorf("symlink target escapes destination: %q -> %q", linkRelSlash, target)
	}
	return nil
}
