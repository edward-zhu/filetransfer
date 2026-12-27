package transfer

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"lansend/internal/protocol"
)

func createSampleFolder(t *testing.T, root string) (folder string, largeData []byte) {
	t.Helper()
	folder = filepath.Join(root, "GameAssets")
	if err := os.MkdirAll(filepath.Join(folder, "sub", "deep"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(folder, "empty_dir"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(folder, "empty.txt"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 100; i++ {
		p := filepath.Join(folder, "sub", fmt.Sprintf("small_%03d.dat", i))
		data := bytes.Repeat([]byte{byte(i)}, 4096+i*13)
		if err := os.WriteFile(p, data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	largeData = make([]byte, 40*1024*1024+12345)
	if _, err := rand.Read(largeData); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(folder, "sub", "deep", "big.pak"), largeData, 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("sub/deep/big.pak", filepath.Join(folder, "latest.pak")); err != nil {
		t.Fatal(err)
	}
	return folder, largeData
}

func TestFolderTransferPlaintextAndOverwriteProtection(t *testing.T) {
	srcRoot := t.TempDir()
	dstRoot := t.TempDir()
	folder, largeData := createSampleFolder(t, srcRoot)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Empty PIN must be rejected
	if err := ListenAndReceive(ctx, ReceiveOptions{ListenAddr: "127.0.0.1:0", DestDir: dstRoot, Pin: ""}); err == nil {
		t.Fatal("expected error when starting receiver with empty PIN")
	}

	portCh := make(chan int, 1)
	recvErrCh := make(chan error, 1)
	go func() {
		recvErrCh <- ListenAndReceive(ctx, ReceiveOptions{
			ListenAddr: "127.0.0.1:0",
			DestDir:    dstRoot,
			Pin:        "482913",
			Encrypt:    false,
			Overwrite:  false,
			OnReady:    func(tcpPort int) { portCh <- tcpPort },
		})
	}()

	port := <-portCh
	addr := fmt.Sprintf("127.0.0.1:%d", port)

	// Wrong PIN must fail
	if _, err := Send(ctx, SendOptions{Addr: addr, SourcePath: folder, Streams: 4, Pin: "000000", VerifyCRC: true}); err == nil {
		t.Fatal("expected error with wrong PIN")
	}

	// Valid transfer
	res, err := Send(ctx, SendOptions{
		Addr:       addr,
		SourcePath: folder,
		Streams:    4,
		Pin:        "482913",
		VerifyCRC:  true,
	})
	if err != nil {
		t.Fatalf("Send failed: %v", err)
	}
	t.Logf("[Plaintext] Transferred %s (%d files) in %s -> %.1f MB/s",
		FormatBytes(res.TransferredB), res.TotalFiles, res.Elapsed.Round(time.Millisecond), res.AvgBytesPerSec/(1024*1024))

	// Verify content & symlink
	gotLarge, err := os.ReadFile(filepath.Join(dstRoot, "GameAssets", "sub", "deep", "big.pak"))
	if err != nil || !bytes.Equal(gotLarge, largeData) {
		t.Fatalf("large file mismatch: err=%v", err)
	}
	target, err := os.Readlink(filepath.Join(dstRoot, "GameAssets", "latest.pak"))
	if err != nil || target != "sub/deep/big.pak" {
		t.Fatalf("symlink mismatch: target=%q err=%v", target, err)
	}

	// Re-sending without --skip-existing when receiver has Overwrite=false must be rejected
	if _, err := Send(ctx, SendOptions{
		Addr:       addr,
		SourcePath: folder,
		Streams:    4,
		Pin:        "482913",
		VerifyCRC:  true,
	}); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("expected overwrite protection error, got: %v", err)
	}

	// Re-sending with --skip-existing must succeed and skip all files
	res2, err := Send(ctx, SendOptions{
		Addr:         addr,
		SourcePath:   folder,
		Streams:      4,
		Pin:          "482913",
		SkipExisting: true,
		VerifyCRC:    true,
	})
	if err != nil {
		t.Fatalf("SkipExisting transfer failed: %v", err)
	}
	if res2.SkippedFiles != res2.TotalFiles || res2.TransferredB != 0 {
		t.Fatalf("expected all %d files skipped, got skipped=%d bytes=%d", res2.TotalFiles, res2.SkippedFiles, res2.TransferredB)
	}

	cancel()
	if err := <-recvErrCh; err != nil {
		t.Fatalf("receiver error: %v", err)
	}
}

func TestFolderTransferTLS13Encrypted(t *testing.T) {
	srcRoot := t.TempDir()
	dstRoot := t.TempDir()
	folder, largeData := createSampleFolder(t, srcRoot)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	portCh := make(chan int, 1)
	recvErrCh := make(chan error, 1)
	go func() {
		recvErrCh <- ListenAndReceive(ctx, ReceiveOptions{
			ListenAddr: "127.0.0.1:0",
			DestDir:    dstRoot,
			Pin:        "918273",
			Encrypt:    true,
			Overwrite:  true,
			OnReady:    func(tcpPort int) { portCh <- tcpPort },
		})
	}()

	port := <-portCh
	addr := fmt.Sprintf("127.0.0.1:%d", port)

	res, err := Send(ctx, SendOptions{
		Addr:       addr,
		SourcePath: folder,
		Streams:    4,
		Pin:        "918273",
		Encrypt:    true,
		VerifyCRC:  true,
	})
	if err != nil {
		t.Fatalf("TLS 1.3 Send failed: %v", err)
	}
	t.Logf("[TLS 1.3]   Transferred %s (%d files) in %s -> %.1f MB/s",
		FormatBytes(res.TransferredB), res.TotalFiles, res.Elapsed.Round(time.Millisecond), res.AvgBytesPerSec/(1024*1024))

	gotLarge, err := os.ReadFile(filepath.Join(dstRoot, "GameAssets", "sub", "deep", "big.pak"))
	if err != nil || !bytes.Equal(gotLarge, largeData) {
		t.Fatalf("TLS large file mismatch: err=%v", err)
	}

	cancel()
	if err := <-recvErrCh; err != nil {
		t.Fatalf("receiver error: %v", err)
	}
}

func TestSecuritySymlinkEscapeAndRateLimit(t *testing.T) {
	// 1. ValidateSymlinkTarget blocks absolute and relative escape
	if err := protocol.ValidateSymlinkTarget("GameAssets/evil", "/etc/passwd"); err == nil {
		t.Fatal("expected absolute symlink target to be rejected")
	}
	if err := protocol.ValidateSymlinkTarget("GameAssets/sub/evil", "../../../.ssh"); err == nil {
		t.Fatal("expected relative escaping symlink target to be rejected")
	}
	if err := protocol.ValidateSymlinkTarget("GameAssets/sub/ok", "../empty.txt"); err != nil {
		t.Fatalf("expected valid internal relative symlink to be allowed, got: %v", err)
	}

	// 2. Receiver rejects folder containing escaping symlink
	srcRoot := t.TempDir()
	dstRoot := t.TempDir()
	evilFolder := filepath.Join(srcRoot, "Evil")
	if err := os.MkdirAll(evilFolder, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/etc/passwd", filepath.Join(evilFolder, "pwn")); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	portCh := make(chan int, 1)
	go func() {
		_ = ListenAndReceive(ctx, ReceiveOptions{
			ListenAddr: "127.0.0.1:0",
			DestDir:    dstRoot,
			Pin:        "555666",
			OnReady:    func(tcpPort int) { portCh <- tcpPort },
		})
	}()
	addr := fmt.Sprintf("127.0.0.1:%d", <-portCh)

	if _, err := Send(ctx, SendOptions{Addr: addr, SourcePath: evilFolder, Pin: "555666"}); err == nil {
		t.Fatal("expected receiver to reject folder with escaping symlink")
	}

	// 3. Rate-limiting after 5 failed PIN attempts
	var lastErr error
	for i := 0; i < 6; i++ {
		_, lastErr = Send(ctx, SendOptions{Addr: addr, SourcePath: evilFolder, Pin: "999999"})
	}
	if lastErr == nil || !strings.Contains(lastErr.Error(), "rate-limited") {
		t.Fatalf("expected rate-limited error after 5 failed PINs, got: %v", lastErr)
	}

	// 4. Manifest OOM DoS cap
	var malicious bytes.Buffer
	// RootName="" (4 bytes 0), NumStreams=4, Skip=0, CRC=1, TotalBytes=0 (12 bytes), NumDirs=0xFFFFFFFF
	malicious.Write([]byte{0, 0, 0, 0})
	var hdr [12]byte
	binary.BigEndian.PutUint16(hdr[0:2], 4)
	malicious.Write(hdr[:])
	var huge [4]byte
	binary.BigEndian.PutUint32(huge[:], 0xFFFFFFFF)
	malicious.Write(huge[:])
	if _, err := protocol.ReadManifest(&malicious); err == nil {
		t.Fatal("expected ReadManifest to reject huge directory count")
	}
}
