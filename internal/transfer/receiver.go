package transfer

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"lansend/internal/protocol"
)

const (
	maxConcurrentConns    = 64
	maxConcurrentSessions = 4
	maxAuthFailures       = 5
	authLockoutDuration   = 30 * time.Second
	handshakeTimeout      = 15 * time.Second
	dataIdleTimeout       = 60 * time.Second
)

type ReceiveOptions struct {
	ListenAddr  string
	DestDir     string
	Pin         string
	Encrypt     bool
	Overwrite   bool
	Once        bool
	ProgressOut io.Writer
	OnReady     func(tcpPort int)
	OnComplete  func(summary ReceiveSummary)
}

type ReceiveSummary struct {
	RootName       string
	TotalFiles     int
	SkippedFiles   int
	ReceivedBytes  int64
	Elapsed        time.Duration
	AvgBytesPerSec float64
}

type recvFileMeta struct {
	entry     protocol.FileEntry
	relPath   string
	wholeDone *atomic.Bool
}

type sharedFile struct {
	f          *os.File
	doneBytes  uint64
	seenChunks map[uint64]struct{}
	meta       recvFileMeta
}

type openFilePool struct {
	root  *os.Root
	mu    sync.Mutex
	files map[uint32]*sharedFile
}

func newOpenFilePool(root *os.Root) *openFilePool {
	return &openFilePool{
		root:  root,
		files: make(map[uint32]*sharedFile),
	}
}

func (p *openFilePool) AcquireAndReserveChunk(meta recvFileMeta, offset, length uint64) (*os.File, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	sf, ok := p.files[meta.entry.ID]
	if !ok {
		parent := filepath.Dir(meta.relPath)
		if parent != "." && parent != "" {
			if err := p.root.MkdirAll(parent, 0o755); err != nil {
				return nil, err
			}
		}
		// Remove pre-existing symlink if present so we never write through it
		if st, err := p.root.Lstat(meta.relPath); err == nil && st.Mode()&os.ModeSymlink != 0 {
			_ = p.root.Remove(meta.relPath)
		}
		f, err := p.root.OpenFile(meta.relPath, os.O_CREATE|os.O_WRONLY, 0o644)
		if err != nil {
			return nil, err
		}
		if err := f.Truncate(int64(meta.entry.Size)); err != nil {
			_ = f.Close()
			return nil, err
		}
		sf = &sharedFile{
			f:          f,
			seenChunks: make(map[uint64]struct{}),
			meta:       meta,
		}
		p.files[meta.entry.ID] = sf
	}

	if _, dup := sf.seenChunks[offset]; dup {
		return nil, fmt.Errorf("duplicate chunk for file %d at offset %d", meta.entry.ID, offset)
	}
	sf.seenChunks[offset] = struct{}{}
	return sf.f, nil
}

// CompleteChunk records bytes written and closes/finalizes the file once all bytes arrive.
func (p *openFilePool) CompleteChunk(fileID uint32, written uint64) (fileFinished bool, err error) {
	p.mu.Lock()
	sf, ok := p.files[fileID]
	if !ok {
		p.mu.Unlock()
		return false, nil
	}
	sf.doneBytes += written
	if sf.doneBytes < sf.meta.entry.Size {
		p.mu.Unlock()
		return false, nil
	}
	delete(p.files, fileID)
	p.mu.Unlock()

	closeErr := sf.f.Close()
	applyFileMeta(p.root, sf.meta.relPath, sf.meta.entry)
	return true, closeErr
}

func (p *openFilePool) CloseAll() {
	p.mu.Lock()
	defer p.mu.Unlock()
	for id, sf := range p.files {
		_ = sf.f.Close()
		delete(p.files, id)
	}
}

type authFailRecord struct {
	count      int
	lockedTill time.Time
}

type authRateLimiter struct {
	mu      sync.Mutex
	records map[string]*authFailRecord
}

func newAuthRateLimiter() *authRateLimiter {
	return &authRateLimiter{records: make(map[string]*authFailRecord)}
}

func (l *authRateLimiter) isBlocked(ip string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	rec, ok := l.records[ip]
	if !ok {
		return false
	}
	if time.Now().Before(rec.lockedTill) {
		return true
	}
	if !rec.lockedTill.IsZero() {
		delete(l.records, ip)
	}
	return false
}

func (l *authRateLimiter) recordFailure(ip string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	rec, ok := l.records[ip]
	if !ok {
		rec = &authFailRecord{}
		l.records[ip] = rec
	}
	rec.count++
	if rec.count >= maxAuthFailures {
		rec.lockedTill = time.Now().Add(authLockoutDuration)
	}
}

func (l *authRateLimiter) recordSuccess(ip string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.records, ip)
}

type recvSession struct {
	manifest  *protocol.Manifest
	filesByID map[uint32]recvFileMeta
	pool      *openFilePool
	progress  *Progress

	wg       sync.WaitGroup
	errMu    sync.Mutex
	firstErr error
}

func (s *recvSession) setErr(err error) {
	if err == nil {
		return
	}
	s.errMu.Lock()
	if s.firstErr == nil {
		s.firstErr = err
	}
	s.errMu.Unlock()
}

func (s *recvSession) getErr() error {
	s.errMu.Lock()
	defer s.errMu.Unlock()
	return s.firstErr
}

type Receiver struct {
	opts     ReceiveOptions
	root     *os.Root
	tlsCfg   *tls.Config
	limiter  *authRateLimiter
	mu       sync.Mutex
	sessions map[uint64]*recvSession
}

func ListenAndReceive(ctx context.Context, opts ReceiveOptions) error {
	if len(opts.Pin) < protocol.MinPinLen {
		return fmt.Errorf("PIN is required (at least %d characters); unauthenticated mode is disabled", protocol.MinPinLen)
	}
	if err := os.MkdirAll(opts.DestDir, 0o755); err != nil {
		return fmt.Errorf("create destination dir: %w", err)
	}
	root, err := os.OpenRoot(opts.DestDir)
	if err != nil {
		return fmt.Errorf("open destination root: %w", err)
	}
	defer root.Close()

	var tlsCfg *tls.Config
	if opts.Encrypt {
		tlsCfg, err = protocol.NewEphemeralServerTLSConfig()
		if err != nil {
			return fmt.Errorf("init TLS: %w", err)
		}
	}

	ln, err := net.Listen("tcp4", opts.ListenAddr)
	if err != nil {
		ln, err = net.Listen("tcp4", ":0")
		if err != nil {
			return fmt.Errorf("listen tcp: %w", err)
		}
	}
	defer ln.Close()

	tcpPort := ln.Addr().(*net.TCPAddr).Port
	if opts.OnReady != nil {
		opts.OnReady(tcpPort)
	}

	r := &Receiver{
		opts:     opts,
		root:     root,
		tlsCfg:   tlsCfg,
		limiter:  newAuthRateLimiter(),
		sessions: make(map[uint64]*recvSession),
	}

	sessionCtx, cancelServer := context.WithCancel(ctx)
	defer cancelServer()

	go func() {
		<-sessionCtx.Done()
		_ = ln.Close()
	}()

	connSem := make(chan struct{}, maxConcurrentConns)
	var connWG sync.WaitGroup
	for {
		rawConn, err := ln.Accept()
		if err != nil {
			if sessionCtx.Err() != nil {
				connWG.Wait()
				return nil
			}
			continue
		}
		select {
		case connSem <- struct{}{}:
		default:
			_ = rawConn.Close()
			continue
		}

		connWG.Add(1)
		go func(c net.Conn) {
			defer connWG.Done()
			defer func() { <-connSem }()
			doneOnce := r.handleConn(sessionCtx, c)
			if doneOnce && opts.Once {
				cancelServer()
			}
		}(rawConn)
	}
}

func remoteIP(conn net.Conn) string {
	host, _, err := net.SplitHostPort(conn.RemoteAddr().String())
	if err != nil {
		return conn.RemoteAddr().String()
	}
	return host
}

func (r *Receiver) handleConn(ctx context.Context, rawConn net.Conn) (completedSession bool) {
	protocol.TuneTCPConn(rawConn)
	ip := remoteIP(rawConn)

	conn := rawConn
	if r.tlsCfg != nil {
		tlsConn := tls.Server(rawConn, r.tlsCfg)
		hsCtx, cancel := context.WithTimeout(ctx, handshakeTimeout)
		err := tlsConn.HandshakeContext(hsCtx)
		cancel()
		if err != nil {
			_ = rawConn.Close()
			return false
		}
		conn = tlsConn
	}
	defer conn.Close()

	if r.limiter.isBlocked(ip) {
		// Send hello then rate-limit rejection? Simpler: reject after closing or send status byte directly.
		// Follow protocol framing: send hello then read auth then send StatusErrLimit, or just close immediately.
		// To give sender a clear message without doing HMAC, do a quick challenge-less reject only if blocked.
		_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
		var srvHello [37]byte
		copy(srvHello[0:4], protocol.Magic[:])
		srvHello[4] = protocol.Version
		_, _ = conn.Write(srvHello[:])
		var cliAuth [73]byte
		_, _ = io.ReadFull(conn, cliAuth[:])
		_, _ = conn.Write([]byte{protocol.StatusErrLimit})
		return false
	}

	_ = conn.SetDeadline(time.Now().Add(handshakeTimeout))
	authRes, finishOK, reject, err := protocol.ServerAuthChallenge(conn, r.opts.Pin)
	if err != nil {
		r.limiter.recordFailure(ip)
		return false
	}
	r.limiter.recordSuccess(ip)

	switch authRes.Role {
	case protocol.RoleControl:
		return r.handleControl(conn, authRes.SessionID, finishOK, reject)
	case protocol.RoleData:
		r.handleData(conn, authRes.SessionID, finishOK, reject)
		return false
	default:
		reject(protocol.StatusErrGen)
		return false
	}
}

func (r *Receiver) handleControl(conn net.Conn, sessionID uint64, finishOK func() error, reject func(byte)) bool {
	r.mu.Lock()
	if len(r.sessions) >= maxConcurrentSessions {
		r.mu.Unlock()
		reject(protocol.StatusErrBusy)
		return false
	}
	if _, exists := r.sessions[sessionID]; exists {
		r.mu.Unlock()
		reject(protocol.StatusErrGen)
		return false
	}
	// Reserve session slot immediately
	r.sessions[sessionID] = nil
	r.mu.Unlock()

	cleanupSlot := func() {
		r.mu.Lock()
		delete(r.sessions, sessionID)
		r.mu.Unlock()
	}

	if err := finishOK(); err != nil {
		cleanupSlot()
		return false
	}

	_ = conn.SetDeadline(time.Now().Add(60 * time.Second))
	br := bufio.NewReaderSize(conn, 256*1024)
	manifest, err := protocol.ReadManifest(br)
	if err != nil {
		cleanupSlot()
		return false
	}

	// 1. Validate all directories, symlinks, and files BEFORE touching the filesystem
	type dirItem struct {
		relPath string
		mode    uint32
	}
	dirItems := make([]dirItem, 0, len(manifest.Dirs))
	for _, d := range manifest.Dirs {
		rel, err := protocol.ValidateRelPath(d.RelPath)
		if err != nil {
			cleanupSlot()
			_ = protocol.WriteManifestAck(conn, protocol.ManifestAck{Status: protocol.StatusErrGen, ErrMsg: err.Error()})
			return false
		}
		dirItems = append(dirItems, dirItem{relPath: rel, mode: d.Mode & 0o777})
	}

	type symlinkItem struct {
		relPath string
		target  string
	}
	symlinkItems := make([]symlinkItem, 0, len(manifest.Symlinks))
	for _, s := range manifest.Symlinks {
		rel, err := protocol.ValidateRelPath(s.RelPath)
		if err != nil {
			cleanupSlot()
			_ = protocol.WriteManifestAck(conn, protocol.ManifestAck{Status: protocol.StatusErrGen, ErrMsg: err.Error()})
			return false
		}
		if err := protocol.ValidateSymlinkTarget(s.RelPath, s.Target); err != nil {
			cleanupSlot()
			_ = protocol.WriteManifestAck(conn, protocol.ManifestAck{Status: protocol.StatusErrGen, ErrMsg: err.Error()})
			return false
		}
		symlinkItems = append(symlinkItems, symlinkItem{relPath: rel, target: s.Target})
	}

	filesByID := make(map[uint32]recvFileMeta, len(manifest.Files))
	var skippedIDs []uint32
	var expectedBytes int64
	var expectedFiles int64

	for _, f := range manifest.Files {
		if _, dup := filesByID[f.ID]; dup {
			cleanupSlot()
			_ = protocol.WriteManifestAck(conn, protocol.ManifestAck{Status: protocol.StatusErrGen, ErrMsg: fmt.Sprintf("duplicate file ID: %d", f.ID)})
			return false
		}
		rel, err := protocol.ValidateRelPath(f.RelPath)
		if err != nil {
			cleanupSlot()
			_ = protocol.WriteManifestAck(conn, protocol.ManifestAck{Status: protocol.StatusErrGen, ErrMsg: err.Error()})
			return false
		}

		// Check existing file for --skip-existing and overwrite protection
		if st, err := r.root.Lstat(rel); err == nil {
			if manifest.SkipExisting && st.Mode().IsRegular() && uint64(st.Size()) == f.Size {
				diff := st.ModTime().UnixNano() - f.ModTimeUnixNano
				if diff < 0 {
					diff = -diff
				}
				if diff <= int64(time.Second) {
					skippedIDs = append(skippedIDs, f.ID)
					continue
				}
			}
			if !r.opts.Overwrite {
				cleanupSlot()
				_ = protocol.WriteManifestAck(conn, protocol.ManifestAck{
					Status: protocol.StatusErrGen,
					ErrMsg: fmt.Sprintf("destination file already exists: %s (start receiver with --overwrite or use --skip-existing)", f.RelPath),
				})
				return false
			}
		}

		filesByID[f.ID] = recvFileMeta{
			entry:     f,
			relPath:   rel,
			wholeDone: &atomic.Bool{},
		}
		expectedBytes += int64(f.Size)
		expectedFiles++
	}

	// 2. Create directories inside os.Root (symlinks are deferred until AFTER all files are written!)
	for _, d := range dirItems {
		if err := r.root.MkdirAll(d.relPath, (os.FileMode(d.mode)&0o777)|0o700); err != nil {
			cleanupSlot()
			_ = protocol.WriteManifestAck(conn, protocol.ManifestAck{Status: protocol.StatusErrGen, ErrMsg: err.Error()})
			return false
		}
	}

	label := "Receiving"
	if manifest.RootName != "" {
		label = fmt.Sprintf("Recv %s", manifest.RootName)
	}
	progress := NewProgress(label, expectedBytes, expectedFiles, r.opts.ProgressOut)

	sess := &recvSession{
		manifest:  manifest,
		filesByID: filesByID,
		pool:      newOpenFilePool(r.root),
		progress:  progress,
	}

	r.mu.Lock()
	r.sessions[sessionID] = sess
	r.mu.Unlock()

	defer func() {
		cleanupSlot()
		sess.pool.CloseAll()
	}()

	if err := protocol.WriteManifestAck(conn, protocol.ManifestAck{
		Status:     protocol.StatusOK,
		SkippedIDs: skippedIDs,
	}); err != nil {
		progress.Finish()
		return false
	}

	// Clear deadline while data streams transfer bulk data
	_ = conn.SetDeadline(time.Time{})

	// Wait for FrameSessionDone on control stream
	frameType, err := br.ReadByte()
	if err != nil || frameType != protocol.FrameSessionDone {
		sess.wg.Wait()
		progress.Finish()
		return false
	}

	sess.wg.Wait()
	elapsed, avgBps := progress.Finish()

	if err := sess.getErr(); err != nil {
		_, _ = conn.Write([]byte{protocol.StatusErrGen})
		return false
	}

	// 3. Create validated symlinks AFTER all regular files have been written
	for _, s := range symlinkItems {
		parent := filepath.Dir(s.relPath)
		if parent != "." && parent != "" {
			_ = r.root.MkdirAll(parent, 0o755)
		}
		if st, err := r.root.Lstat(s.relPath); err == nil {
			if manifest.SkipExisting && st.Mode()&os.ModeSymlink != 0 {
				if existingTarget, rlErr := r.root.Readlink(s.relPath); rlErr == nil && existingTarget == s.target {
					continue
				}
			}
			if !r.opts.Overwrite {
				_, _ = conn.Write([]byte{protocol.StatusErrGen})
				return false
			}
			_ = r.root.Remove(s.relPath)
		}
		if err := r.root.Symlink(s.target, s.relPath); err != nil {
			_, _ = conn.Write([]byte{protocol.StatusErrGen})
			return false
		}
	}

	// 4. Restore directory permissions in reverse order (deepest first), masked to 0777
	for i := len(dirItems) - 1; i >= 0; i-- {
		if dirItems[i].mode != 0 {
			_ = r.root.Chmod(dirItems[i].relPath, os.FileMode(dirItems[i].mode)&0o777)
		}
	}

	_, _ = conn.Write([]byte{protocol.StatusOK})

	if r.opts.OnComplete != nil {
		r.opts.OnComplete(ReceiveSummary{
			RootName:       manifest.RootName,
			TotalFiles:     len(manifest.Files),
			SkippedFiles:   len(skippedIDs),
			ReceivedBytes:  expectedBytes,
			Elapsed:        elapsed,
			AvgBytesPerSec: avgBps,
		})
	}
	return true
}

func (r *Receiver) handleData(conn net.Conn, sessionID uint64, finishOK func() error, reject func(byte)) {
	r.mu.Lock()
	sess, ok := r.sessions[sessionID]
	if ok && sess != nil {
		sess.wg.Add(1)
	}
	r.mu.Unlock()

	if !ok || sess == nil {
		reject(protocol.StatusErrGen)
		return
	}
	defer sess.wg.Done()

	if err := finishOK(); err != nil {
		sess.setErr(err)
		return
	}

	br := bufio.NewReaderSize(conn, protocol.IOBufSize)
	bufPtr := ioBufPool.Get().(*[]byte)
	defer ioBufPool.Put(bufPtr)
	buf := *bufPtr

	var crcBuf [4]byte

	for {
		_ = conn.SetReadDeadline(time.Now().Add(dataIdleTimeout))
		frameType, err := br.ReadByte()
		if err != nil {
			sess.setErr(fmt.Errorf("read frame type: %w", err))
			return
		}
		if frameType == protocol.FrameStreamDone {
			_ = conn.SetWriteDeadline(time.Now().Add(15 * time.Second))
			_, _ = conn.Write([]byte{protocol.StatusOK})
			return
		}
		if frameType != protocol.FrameChunk {
			sess.setErr(fmt.Errorf("unexpected frame type: %d", frameType))
			return
		}

		hdr, err := protocol.ReadChunkHeaderBody(br)
		if err != nil {
			sess.setErr(fmt.Errorf("read chunk header: %w", err))
			return
		}
		meta, ok := sess.filesByID[hdr.FileID]
		if !ok {
			sess.setErr(fmt.Errorf("unknown file ID: %d", hdr.FileID))
			return
		}

		wholeFile := hdr.Flags&protocol.FlagWholeFile != 0
		verifyCRC := hdr.Flags&protocol.FlagVerifyCRC != 0
		var crcVal uint32

		if wholeFile {
			// Strict bounds & duplicate check
			if hdr.Offset != 0 || hdr.Length != meta.entry.Size {
				sess.setErr(fmt.Errorf("whole-file chunk bounds mismatch for %s", meta.entry.RelPath))
				return
			}
			if !meta.wholeDone.CompareAndSwap(false, true) {
				sess.setErr(fmt.Errorf("duplicate whole-file transfer for %s", meta.entry.RelPath))
				return
			}

			parent := filepath.Dir(meta.relPath)
			if parent != "." && parent != "" {
				if err := r.root.MkdirAll(parent, 0o755); err != nil {
					sess.setErr(err)
					return
				}
			}
			// Remove pre-existing symlink if present
			if st, err := r.root.Lstat(meta.relPath); err == nil && st.Mode()&os.ModeSymlink != 0 {
				_ = r.root.Remove(meta.relPath)
			}
			f, err := r.root.OpenFile(meta.relPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
			if err != nil {
				sess.setErr(err)
				return
			}
			rem := hdr.Length
			for rem > 0 {
				_ = conn.SetReadDeadline(time.Now().Add(dataIdleTimeout))
				toRead := uint64(len(buf))
				if rem < toRead {
					toRead = rem
				}
				n, rErr := io.ReadFull(br, buf[:toRead])
				if rErr != nil {
					_ = f.Close()
					sess.setErr(fmt.Errorf("read file payload: %w", rErr))
					return
				}
				if verifyCRC {
					crcVal = crc32.Update(crcVal, protocol.CRC32CTable, buf[:n])
				}
				if _, wErr := f.Write(buf[:n]); wErr != nil {
					_ = f.Close()
					sess.setErr(fmt.Errorf("write %s: %w", meta.relPath, wErr))
					return
				}
				rem -= uint64(n)
				sess.progress.AddBytes(int64(n))
			}
			if err := f.Close(); err != nil {
				sess.setErr(err)
				return
			}
			if verifyCRC {
				if _, err := io.ReadFull(br, crcBuf[:]); err != nil {
					sess.setErr(fmt.Errorf("read crc: %w", err))
					return
				}
				if binary.BigEndian.Uint32(crcBuf[:]) != crcVal {
					sess.setErr(fmt.Errorf("CRC mismatch for %s", meta.entry.RelPath))
					return
				}
			}
			applyFileMeta(r.root, meta.relPath, meta.entry)
			sess.progress.AddFiles(1)
		} else {
			// Strict chunk bounds & alignment check
			if hdr.Length == 0 || hdr.Offset >= meta.entry.Size || hdr.Length > meta.entry.Size-hdr.Offset {
				sess.setErr(fmt.Errorf("chunk out of bounds for %s (off=%d len=%d size=%d)", meta.entry.RelPath, hdr.Offset, hdr.Length, meta.entry.Size))
				return
			}
			expectedLen := uint64(protocol.ChunkSize)
			if meta.entry.Size-hdr.Offset < expectedLen {
				expectedLen = meta.entry.Size - hdr.Offset
			}
			if hdr.Offset%protocol.ChunkSize != 0 || hdr.Length != expectedLen {
				sess.setErr(fmt.Errorf("unaligned chunk for %s (off=%d len=%d)", meta.entry.RelPath, hdr.Offset, hdr.Length))
				return
			}

			f, err := sess.pool.AcquireAndReserveChunk(meta, hdr.Offset, hdr.Length)
			if err != nil {
				sess.setErr(err)
				return
			}
			rem := hdr.Length
			curOff := int64(hdr.Offset)
			for rem > 0 {
				_ = conn.SetReadDeadline(time.Now().Add(dataIdleTimeout))
				toRead := uint64(len(buf))
				if rem < toRead {
					toRead = rem
				}
				n, rErr := io.ReadFull(br, buf[:toRead])
				if rErr != nil {
					sess.setErr(fmt.Errorf("read chunk payload: %w", rErr))
					return
				}
				if verifyCRC {
					crcVal = crc32.Update(crcVal, protocol.CRC32CTable, buf[:n])
				}
				if _, wErr := f.WriteAt(buf[:n], curOff); wErr != nil {
					sess.setErr(fmt.Errorf("writeAt %s: %w", meta.relPath, wErr))
					return
				}
				curOff += int64(n)
				rem -= uint64(n)
				sess.progress.AddBytes(int64(n))
			}
			if verifyCRC {
				if _, err := io.ReadFull(br, crcBuf[:]); err != nil {
					sess.setErr(fmt.Errorf("read crc: %w", err))
					return
				}
				if binary.BigEndian.Uint32(crcBuf[:]) != crcVal {
					sess.setErr(fmt.Errorf("CRC mismatch for %s at offset %d", meta.entry.RelPath, hdr.Offset))
					return
				}
			}
			finished, err := sess.pool.CompleteChunk(meta.entry.ID, hdr.Length)
			if err != nil {
				sess.setErr(err)
				return
			}
			if finished {
				sess.progress.AddFiles(1)
			}
		}
	}
}

func applyFileMeta(root *os.Root, relPath string, entry protocol.FileEntry) {
	if perm := os.FileMode(entry.Mode) & 0o777; perm != 0 {
		_ = root.Chmod(relPath, perm)
	}
	if entry.ModTimeUnixNano != 0 {
		mt := time.Unix(0, entry.ModTimeUnixNano)
		_ = root.Chtimes(relPath, mt, mt)
	}
}
