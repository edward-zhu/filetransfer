package transfer

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"

	"lansend/internal/protocol"
)

var ioBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, protocol.IOBufSize)
		return &b
	},
}

type SendOptions struct {
	Addr         string
	SourcePath   string
	Streams      int
	Pin          string
	Encrypt      bool
	SkipExisting bool
	VerifyCRC    bool
	ProgressOut  io.Writer
}

type SendResult struct {
	TotalFiles     int
	SkippedFiles   int
	TransferredB   int64
	Elapsed        time.Duration
	AvgBytesPerSec float64
}

type chunkJob struct {
	fileID    uint32
	fullPath  string
	offset    int64
	length    int64
	wholeFile bool
	lastChunk bool
}

func dialEndpoint(ctx context.Context, addr string, encrypt bool) (net.Conn, error) {
	dialer := net.Dialer{Timeout: 10 * time.Second}
	rawConn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	protocol.TuneTCPConn(rawConn)
	if !encrypt {
		return rawConn, nil
	}
	tlsConn := tls.Client(rawConn, protocol.NewClientTLSConfig())
	hsCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := tlsConn.HandshakeContext(hsCtx); err != nil {
		_ = rawConn.Close()
		return nil, fmt.Errorf("TLS handshake failed: %w", err)
	}
	return tlsConn, nil
}

func Send(ctx context.Context, opts SendOptions) (*SendResult, error) {
	if len(opts.Pin) < protocol.MinPinLen {
		return nil, fmt.Errorf("PIN is required (at least %d characters)", protocol.MinPinLen)
	}
	if opts.Streams <= 0 {
		opts.Streams = 4
	}
	if opts.Streams > 32 {
		opts.Streams = 32
	}

	absSrc, err := filepath.Abs(opts.SourcePath)
	if err != nil {
		return nil, fmt.Errorf("resolve source path: %w", err)
	}
	srcInfo, err := os.Lstat(absSrc)
	if err != nil {
		return nil, fmt.Errorf("stat source: %w", err)
	}

	manifest, fullPaths, err := buildManifest(absSrc, srcInfo, opts)
	if err != nil {
		return nil, fmt.Errorf("scan source: %w", err)
	}

	sessionID, err := randomSessionID()
	if err != nil {
		return nil, err
	}

	ctrlConn, err := dialEndpoint(ctx, opts.Addr, opts.Encrypt)
	if err != nil {
		return nil, fmt.Errorf("connect to %s: %w", opts.Addr, err)
	}
	defer ctrlConn.Close()

	// Mutual challenge-response handshake (bound to TLS if enabled)
	_ = ctrlConn.SetDeadline(time.Now().Add(15 * time.Second))
	if err := protocol.ClientAuthHandshake(ctrlConn, protocol.RoleControl, sessionID, opts.Pin); err != nil {
		return nil, err
	}

	// Send manifest
	ctrlBW := bufio.NewWriterSize(ctrlConn, 256*1024)
	if err := protocol.WriteManifest(ctrlBW, manifest); err != nil {
		return nil, fmt.Errorf("write manifest: %w", err)
	}
	if err := ctrlBW.Flush(); err != nil {
		return nil, fmt.Errorf("flush manifest: %w", err)
	}

	// Read manifest ack (allow generous time for large directory trees)
	_ = ctrlConn.SetDeadline(time.Now().Add(60 * time.Second))
	ack, err := protocol.ReadManifestAck(ctrlConn)
	if err != nil {
		return nil, fmt.Errorf("read manifest ack: %w", err)
	}
	if ack.Status != protocol.StatusOK {
		return nil, fmt.Errorf("receiver rejected manifest: %s", ack.ErrMsg)
	}
	// Clear control deadline during bulk transfer
	_ = ctrlConn.SetDeadline(time.Time{})

	skipped := make(map[uint32]struct{}, len(ack.SkippedIDs))
	for _, id := range ack.SkippedIDs {
		skipped[id] = struct{}{}
	}

	// Build work queue
	var (
		jobs          []chunkJob
		transferBytes int64
		transferFiles int64
	)
	for _, f := range manifest.Files {
		if _, isSkipped := skipped[f.ID]; isSkipped {
			continue
		}
		transferFiles++
		transferBytes += int64(f.Size)
		fp := fullPaths[f.ID]
		if f.Size <= protocol.ChunkSize {
			jobs = append(jobs, chunkJob{
				fileID:    f.ID,
				fullPath:  fp,
				offset:    0,
				length:    int64(f.Size),
				wholeFile: true,
				lastChunk: true,
			})
		} else {
			var off int64
			total := int64(f.Size)
			for off < total {
				n := int64(protocol.ChunkSize)
				if off+n > total {
					n = total - off
				}
				jobs = append(jobs, chunkJob{
					fileID:    f.ID,
					fullPath:  fp,
					offset:    off,
					length:    n,
					wholeFile: false,
					lastChunk: off+n >= total,
				})
				off += n
			}
		}
	}

	progress := NewProgress("Sending", transferBytes, transferFiles, opts.ProgressOut)

	jobCh := make(chan chunkJob, opts.Streams*4)
	errCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	var (
		wg       sync.WaitGroup
		errOnce  sync.Once
		firstErr error
	)
	recordErr := func(e error) {
		if e != nil {
			errOnce.Do(func() {
				firstErr = e
				cancel()
			})
		}
	}

	// Launch parallel data streams
	for i := 0; i < int(manifest.NumStreams); i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := runSenderStream(errCtx, opts.Addr, opts.Encrypt, sessionID, opts.Pin, opts.VerifyCRC, jobCh, progress); err != nil {
				recordErr(err)
			}
		}()
	}

	// Feed jobs
FeedLoop:
	for _, j := range jobs {
		select {
		case <-errCtx.Done():
			break FeedLoop
		case jobCh <- j:
		}
	}
	close(jobCh)
	wg.Wait()

	elapsed, avgBps := progress.Finish()

	if firstErr != nil {
		return nil, firstErr
	}

	// Signal session done on control stream
	_ = ctrlConn.SetDeadline(time.Now().Add(30 * time.Second))
	if _, err := ctrlConn.Write([]byte{protocol.FrameSessionDone}); err != nil {
		return nil, fmt.Errorf("send session done: %w", err)
	}
	var status [1]byte
	if _, err := io.ReadFull(ctrlConn, status[:]); err != nil {
		return nil, fmt.Errorf("read final ack: %w", err)
	}
	if status[0] != protocol.StatusOK {
		return nil, fmt.Errorf("receiver reported finalization error (status %d)", status[0])
	}

	return &SendResult{
		TotalFiles:     len(manifest.Files),
		SkippedFiles:   len(skipped),
		TransferredB:   transferBytes,
		Elapsed:        elapsed,
		AvgBytesPerSec: avgBps,
	}, nil
}

func runSenderStream(
	ctx context.Context,
	addr string,
	encrypt bool,
	sessionID uint64,
	pin string,
	verifyCRC bool,
	jobCh <-chan chunkJob,
	progress *Progress,
) error {
	conn, err := dialEndpoint(ctx, addr, encrypt)
	if err != nil {
		return fmt.Errorf("dial data stream: %w", err)
	}
	defer conn.Close()

	// Cancel watcher
	doneWatch := make(chan struct{})
	defer close(doneWatch)
	go func() {
		select {
		case <-ctx.Done():
			_ = conn.Close()
		case <-doneWatch:
		}
	}()

	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
	if err := protocol.ClientAuthHandshake(conn, protocol.RoleData, sessionID, pin); err != nil {
		return fmt.Errorf("data stream auth: %w", err)
	}
	_ = conn.SetDeadline(time.Time{})

	bw := bufio.NewWriterSize(conn, protocol.IOBufSize)
	bufPtr := ioBufPool.Get().(*[]byte)
	defer ioBufPool.Put(bufPtr)
	buf := *bufPtr

	var crcBuf [4]byte

	for job := range jobCh {
		var flags byte
		if job.wholeFile {
			flags |= protocol.FlagWholeFile
		}
		if verifyCRC {
			flags |= protocol.FlagVerifyCRC
		}
		if err := protocol.WriteChunkHeader(bw, protocol.ChunkHeader{
			FileID: job.fileID,
			Offset: uint64(job.offset),
			Length: uint64(job.length),
			Flags:  flags,
		}); err != nil {
			return fmt.Errorf("write chunk header: %w", err)
		}

		var crcVal uint32
		if job.length > 0 {
			f, err := os.Open(job.fullPath)
			if err != nil {
				return fmt.Errorf("open %s: %w", job.fullPath, err)
			}
			if job.offset > 0 {
				if _, err := f.Seek(job.offset, io.SeekStart); err != nil {
					_ = f.Close()
					return fmt.Errorf("seek %s: %w", job.fullPath, err)
				}
			}
			rem := job.length
			for rem > 0 {
				toRead := int64(len(buf))
				if rem < toRead {
					toRead = rem
				}
				n, readErr := f.Read(buf[:toRead])
				if n > 0 {
					if verifyCRC {
						crcVal = crc32.Update(crcVal, protocol.CRC32CTable, buf[:n])
					}
					if _, wErr := bw.Write(buf[:n]); wErr != nil {
						_ = f.Close()
						return fmt.Errorf("write stream data: %w", wErr)
					}
					rem -= int64(n)
					progress.AddBytes(int64(n))
				}
				if readErr != nil {
					_ = f.Close()
					if errors.Is(readErr, io.EOF) && rem == 0 {
						break
					}
					return fmt.Errorf("read %s: %w", job.fullPath, readErr)
				}
			}
			_ = f.Close()
		}

		if verifyCRC {
			binary.BigEndian.PutUint32(crcBuf[:], crcVal)
			if _, err := bw.Write(crcBuf[:]); err != nil {
				return fmt.Errorf("write crc: %w", err)
			}
		}

		if job.lastChunk {
			progress.AddFiles(1)
		}
	}

	if err := bw.WriteByte(protocol.FrameStreamDone); err != nil {
		return fmt.Errorf("write stream done: %w", err)
	}
	if err := bw.Flush(); err != nil {
		return fmt.Errorf("flush stream: %w", err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(30 * time.Second))
	var status [1]byte
	if _, err := io.ReadFull(conn, status[:]); err != nil {
		return fmt.Errorf("read stream done ack: %w", err)
	}
	if status[0] != protocol.StatusOK {
		return fmt.Errorf("receiver stream error (status %d)", status[0])
	}
	return nil
}

func buildManifest(absSrc string, srcInfo os.FileInfo, opts SendOptions) (*protocol.Manifest, map[uint32]string, error) {
	m := &protocol.Manifest{
		NumStreams:   uint16(opts.Streams),
		SkipExisting: opts.SkipExisting,
		VerifyCRC:    opts.VerifyCRC,
	}
	fullPaths := make(map[uint32]string)
	baseParent := filepath.Dir(absSrc)

	if srcInfo.IsDir() {
		m.RootName = filepath.Base(absSrc)
	}

	var nextID uint32 = 1
	err := filepath.WalkDir(absSrc, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(baseParent, path)
		if err != nil {
			return err
		}
		relSlash := filepath.ToSlash(rel)
		info, err := d.Info()
		if err != nil {
			return err
		}

		mode := info.Mode()
		switch {
		case mode&os.ModeSymlink != 0:
			target, err := os.Readlink(path)
			if err != nil {
				return err
			}
			m.Symlinks = append(m.Symlinks, protocol.SymlinkEntry{
				RelPath: relSlash,
				Target:  target,
			})
		case mode.IsDir():
			m.Dirs = append(m.Dirs, protocol.DirEntry{
				RelPath: relSlash,
				Mode:    uint32(mode.Perm()) & 0o777,
			})
		case mode.IsRegular():
			id := nextID
			nextID++
			size := uint64(info.Size())
			m.TotalBytes += size
			m.Files = append(m.Files, protocol.FileEntry{
				ID:              id,
				RelPath:         relSlash,
				Size:            size,
				Mode:            uint32(mode.Perm()) & 0o777,
				ModTimeUnixNano: info.ModTime().UnixNano(),
			})
			fullPaths[id] = path
		}
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	return m, fullPaths, nil
}

func randomSessionID() (uint64, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return 0, err
	}
	id := binary.BigEndian.Uint64(b[:])
	if id == 0 {
		id = 1
	}
	return id, nil
}
