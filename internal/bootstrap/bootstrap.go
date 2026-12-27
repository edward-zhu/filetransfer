package bootstrap

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"

	"lansend/internal/discovery"
)

// FindLinuxBinary locates the prebuilt lansend-linux-amd64 binary.
func FindLinuxBinary(explicitPath string) (string, error) {
	if explicitPath != "" {
		if _, err := os.Stat(explicitPath); err != nil {
			return "", err
		}
		return explicitPath, nil
	}

	candidates := []string{
		"dist/lansend-linux-amd64",
		"lansend-linux-amd64",
	}
	if exe, err := os.Executable(); err == nil {
		dir := filepath.Dir(exe)
		candidates = append(candidates,
			filepath.Join(dir, "lansend-linux-amd64"),
			filepath.Join(dir, "dist", "lansend-linux-amd64"),
		)
	}
	for _, c := range candidates {
		if st, err := os.Stat(c); err == nil && !st.IsDir() {
			return c, nil
		}
	}
	return "", errors.New("could not find lansend-linux-amd64 (run 'make build' first or pass --bin)")
}

func fileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func randomToken() (string, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

// Serve hosts the Linux binary and a SHA-256-verified install script over HTTP using a one-time URL token.
// Unless keepAlive is true, the server automatically exits after one successful binary download.
func Serve(ctx context.Context, port int, binPath string, hostOverride string, keepAlive bool) error {
	absBin, err := filepath.Abs(binPath)
	if err != nil {
		return err
	}
	checksum, err := fileSHA256(absBin)
	if err != nil {
		return fmt.Errorf("compute sha256: %w", err)
	}
	token, err := randomToken()
	if err != nil {
		return err
	}

	ips := discovery.LocalIPv4s()
	advertiseHost := hostOverride
	if advertiseHost == "" {
		if len(ips) > 0 {
			advertiseHost = ips[0]
		} else {
			advertiseHost = "127.0.0.1"
		}
	}

	ln, err := net.Listen("tcp4", fmt.Sprintf(":%d", port))
	if err != nil {
		return err
	}
	actualPort := ln.Addr().(*net.TCPAddr).Port

	serveCtx, cancelServe := context.WithCancel(ctx)
	defer cancelServe()

	var onceShutdown sync.Once
	installPath := "/install/" + token
	binURLPath := "/bin/" + token

	mux := http.NewServeMux()
	mux.HandleFunc(binURLPath, func(w http.ResponseWriter, r *http.Request) {
		fmt.Printf("[bootstrap] Serving verified binary to %s\n", r.RemoteAddr)
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Disposition", `attachment; filename="lansend"`)
		http.ServeFile(w, r, absBin)
		if !keepAlive {
			onceShutdown.Do(func() {
				go func() {
					time.Sleep(500 * time.Millisecond)
					fmt.Println("[bootstrap] Binary delivered; shutting down one-time server.")
					cancelServe()
				}()
			})
		}
	})
	mux.HandleFunc(installPath, func(w http.ResponseWriter, r *http.Request) {
		// Never trust r.Host in generated shell scripts; use validated server IP.
		safeHost := net.JoinHostPort(advertiseHost, fmt.Sprintf("%d", actualPort))
		script := fmt.Sprintf(`#!/bin/sh
set -e
TMP_BIN="$HOME/.lansend.tmp.$$"
EXPECTED_SHA256="%s"
echo "Downloading lansend from http://%s%s ..."
curl -fsSL "http://%s%s" -o "$TMP_BIN"
echo "Verifying SHA-256 checksum..."
if command -v sha256sum >/dev/null 2>&1; then
  ACTUAL_SHA256=$(sha256sum "$TMP_BIN" | awk '{print $1}')
elif command -v shasum >/dev/null 2>&1; then
  ACTUAL_SHA256=$(shasum -a 256 "$TMP_BIN" | awk '{print $1}')
else
  echo "Error: sha256sum not found, refusing unverified binary." >&2
  rm -f "$TMP_BIN"
  exit 1
fi
if [ "$ACTUAL_SHA256" != "$EXPECTED_SHA256" ]; then
  echo "Error: SHA-256 mismatch! Expected $EXPECTED_SHA256, got $ACTUAL_SHA256" >&2
  rm -f "$TMP_BIN"
  exit 1
fi
chmod +x "$TMP_BIN"
mv "$TMP_BIN" "$HOME/lansend"
echo ""
echo "Verified & installed to $HOME/lansend"
echo "Start receiving with:  ~/lansend recv ~/Downloads"
`, checksum, safeHost, binURLPath, safeHost, binURLPath)
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte(script))
	})

	srv := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
	}

	go func() {
		<-serveCtx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
	}()

	fmt.Printf("Serving Linux binary: %s\n", absBin)
	fmt.Printf("SHA-256:              %s\n\n", checksum)
	fmt.Println("On your Steam Machine (Linux terminal), run:")
	fmt.Printf("  curl -fsSL http://%s:%d%s | sh\n", advertiseHost, actualPort, installPath)
	if len(ips) > 1 && hostOverride == "" {
		fmt.Printf("\n(Detected multiple IPs: %v; pass --host <ip> to pick another interface)\n", ips)
	}
	if !keepAlive {
		fmt.Println("\nServer will automatically stop after one download (or press Ctrl+C).")
	} else {
		fmt.Println("\nPress Ctrl+C to stop.")
	}

	err = srv.Serve(ln)
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}
