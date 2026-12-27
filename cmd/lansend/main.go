package main

import (
	"bufio"
	"context"
	"flag"
	"fmt"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"lansend/internal/bootstrap"
	"lansend/internal/discovery"
	"lansend/internal/protocol"
	"lansend/internal/transfer"
)

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(1)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	cmd := os.Args[1]
	args := os.Args[2:]

	var err error
	switch cmd {
	case "send", "s":
		err = runSend(ctx, args)
	case "recv", "receive", "r":
		err = runRecv(ctx, args)
	case "bootstrap", "serve-bin":
		err = runBootstrap(ctx, args)
	case "-h", "--help", "help":
		printUsage()
		return
	default:
		if _, statErr := os.Stat(cmd); statErr == nil {
			err = runSend(ctx, os.Args[1:])
		} else {
			fmt.Fprintf(os.Stderr, "Unknown command: %s\n\n", cmd)
			printUsage()
			os.Exit(1)
		}
	}

	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}
}

func printUsage() {
	fmt.Println(`lansend - Authenticated, wire-speed LAN folder transfer

Usage:
  lansend recv [target-dir] [flags]     Receive folders on Linux / Steam Machine (auto-generates PIN)
  lansend send <folder|file> [flags]    Send a folder or file from macOS (auto-discovers receiver)
  lansend bootstrap [flags]             Host the Linux binary over HTTP with SHA-256 verification

Examples:
  # On Steam Machine (Linux) - auto-generates a 6-digit PIN:
  ./lansend recv ~/Downloads

  # On Steam Machine with TLS 1.3 encryption enabled:
  ./lansend recv ~/Downloads --encrypt

  # On macOS (auto-discovers Steam Machine, displays save dir for confirmation):
  ./lansend send ~/Games/MyFolder

  # Direct IP with TLS 1.3 encryption and 8 parallel streams:
  ./lansend send ~/Games/MyFolder --to 192.168.1.50 --encrypt -c 8 --pin 123456`)
}

func runRecv(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("recv", flag.ExitOnError)
	port := fs.Int("port", protocol.DefaultTCPPort, "TCP port to listen on")
	fs.IntVar(port, "p", protocol.DefaultTCPPort, "TCP port to listen on (shorthand)")
	pin := fs.String("pin", "", "Custom PIN (min 4 chars); if omitted, a random 6-digit PIN is generated")
	encrypt := fs.Bool("encrypt", false, "Enable TLS 1.3 encryption for data streams")
	fs.BoolVar(encrypt, "e", false, "Enable TLS 1.3 encryption (shorthand)")
	overwrite := fs.Bool("overwrite", false, "Allow overwriting existing files in destination directory")
	once := fs.Bool("once", false, "Exit after receiving one transfer")

	destDir := "."
	var flagArgs []string
	for i := 0; i < len(args); i++ {
		if !strings.HasPrefix(args[i], "-") && destDir == "." && (i == 0 || !isFlagWithValue(args[i-1])) {
			destDir = args[i]
		} else {
			flagArgs = append(flagArgs, args[i])
		}
	}
	if err := fs.Parse(flagArgs); err != nil {
		return err
	}
	if fs.NArg() > 0 && destDir == "." {
		destDir = fs.Arg(0)
	}

	activePin := strings.TrimSpace(*pin)
	if activePin == "" {
		generated, err := protocol.GeneratePin()
		if err != nil {
			return fmt.Errorf("generate PIN: %w", err)
		}
		activePin = generated
	} else if len(activePin) < protocol.MinPinLen {
		return fmt.Errorf("PIN must be at least %d characters", protocol.MinPinLen)
	}

	absDest, err := filepath.Abs(destDir)
	if err != nil {
		return err
	}

	hostname, _ := os.Hostname()
	platform := runtime.GOOS + "/" + runtime.GOARCH

	var discCancel context.CancelFunc
	defer func() {
		if discCancel != nil {
			discCancel()
		}
	}()

	return transfer.ListenAndReceive(ctx, transfer.ReceiveOptions{
		ListenAddr:  fmt.Sprintf(":%d", *port),
		DestDir:     absDest,
		Pin:         activePin,
		Encrypt:     *encrypt,
		Overwrite:   *overwrite,
		Once:        *once,
		ProgressOut: os.Stdout,
		OnReady: func(tcpPort int) {
			discCtx, cancel := context.WithCancel(ctx)
			discCancel = cancel
			go func() {
				if err := discovery.ListenAndRespond(discCtx, protocol.DefaultDiscoveryPort, tcpPort, absDest, *encrypt, platform); err != nil {
					fmt.Fprintf(os.Stderr, "Warning: LAN auto-discovery unavailable (%v); use --to <ip>:%d on sender\n", err, tcpPort)
				}
			}()

			ips := discovery.LocalIPv4s()
			ipStr := strings.Join(ips, ", ")
			if ipStr == "" {
				ipStr = "0.0.0.0"
			}
			modeStr := "Plaintext LAN (CRC32C verified)"
			if *encrypt {
				modeStr = "TLS 1.3 Encrypted (PIN-bound)"
			}
			overwriteStr := "Protected (use --overwrite to allow)"
			if *overwrite {
				overwriteStr = "Allowed"
			}
			fmt.Printf("lansend receiver ready\n")
			fmt.Printf("  Host:      %s (%s)\n", hostname, platform)
			fmt.Printf("  Addr:      %s (port %d)\n", ipStr, tcpPort)
			fmt.Printf("  Save dir:  %s\n", absDest)
			fmt.Printf("  PIN:       %s\n", activePin)
			fmt.Printf("  Security:  %s\n", modeStr)
			fmt.Printf("  Overwrite: %s\n", overwriteStr)
			fmt.Printf("\nWaiting for incoming transfer on LAN... (Ctrl+C to quit)\n")
		},
		OnComplete: func(s transfer.ReceiveSummary) {
			mbps := (s.AvgBytesPerSec * 8) / 1_000_000
			mbs := s.AvgBytesPerSec / (1024 * 1024)
			fmt.Printf("Done! Received %s (%d files, %d skipped) in %s (avg %.1f MB/s / %.0f Mbps)\n\n",
				transfer.FormatBytes(s.ReceivedBytes),
				s.TotalFiles-s.SkippedFiles,
				s.SkippedFiles,
				s.Elapsed.Round(10*time.Millisecond),
				mbs,
				mbps,
			)
			if !*once {
				fmt.Println("Waiting for next transfer...")
			}
		},
	})
}

func runSend(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("send", flag.ExitOnError)
	to := fs.String("to", "", "Receiver address (ip or ip:port); omit for LAN auto-discovery")
	streams := fs.Int("streams", 4, "Number of parallel TCP streams (4-8 recommended)")
	fs.IntVar(streams, "c", 4, "Number of parallel TCP streams (shorthand)")
	pin := fs.String("pin", "", "Receiver PIN (prompts interactively if omitted)")
	encrypt := fs.Bool("encrypt", false, "Enable TLS 1.3 encryption (auto-enabled if discovered receiver uses it)")
	fs.BoolVar(encrypt, "e", false, "Enable TLS 1.3 encryption (shorthand)")
	skipExisting := fs.Bool("skip-existing", false, "Skip files already on receiver with matching size and mtime")
	noCRC := fs.Bool("no-crc", false, "Disable CRC32C integrity verification")
	yes := fs.Bool("yes", false, "Skip confirmation prompt after LAN discovery")
	fs.BoolVar(yes, "y", false, "Skip confirmation prompt (shorthand)")

	srcPath := ""
	var flagArgs []string
	for i := 0; i < len(args); i++ {
		if !strings.HasPrefix(args[i], "-") && srcPath == "" && (i == 0 || !isFlagWithValue(args[i-1])) {
			srcPath = args[i]
		} else {
			flagArgs = append(flagArgs, args[i])
		}
	}
	if err := fs.Parse(flagArgs); err != nil {
		return err
	}
	if srcPath == "" && fs.NArg() > 0 {
		srcPath = fs.Arg(0)
	}
	if srcPath == "" {
		return fmt.Errorf("missing source folder or file path\nUsage: lansend send <folder|file>")
	}

	stdinReader := bufio.NewReader(os.Stdin)
	useEncrypt := *encrypt
	targetAddr := *to

	if targetAddr == "" {
		fmt.Println("Searching for lansend receiver on LAN...")
		peers, err := discovery.Discover(ctx, protocol.DefaultDiscoveryPort, 5*time.Second)
		if err != nil {
			return err
		}
		if len(peers) == 0 {
			return fmt.Errorf("no receiver found on LAN. Make sure './lansend recv' is running on your Steam Machine, or pass --to <ip>")
		}

		var chosen discovery.Peer
		if len(peers) == 1 {
			chosen = peers[0]
		} else {
			fmt.Println("Found multiple receivers:")
			for i, p := range peers {
				encLabel := "plaintext"
				if p.Encrypt {
					encLabel = "TLS 1.3"
				}
				fmt.Printf("  [%d] %s (%s:%d, %s) -> %s\n", i+1, p.Host, p.IP, p.TCPPort, encLabel, p.DestDir)
			}
			fmt.Print("Select receiver [1]: ")
			line, _ := stdinReader.ReadString('\n')
			line = strings.TrimSpace(line)
			idx := 1
			if line != "" {
				n, convErr := strconv.Atoi(line)
				if convErr != nil || n < 1 || n > len(peers) {
					return fmt.Errorf("invalid selection: %q", line)
				}
				idx = n
			}
			chosen = peers[idx-1]
		}

		if chosen.Encrypt {
			useEncrypt = true
		}

		modeLabel := "Plaintext LAN"
		if useEncrypt {
			modeLabel = "TLS 1.3 Encrypted"
		}
		fmt.Println("\nDiscovered receiver:")
		fmt.Printf("  Host:     %s (%s)\n", chosen.Host, chosen.Platform)
		fmt.Printf("  Address:  %s:%d\n", chosen.IP, chosen.TCPPort)
		fmt.Printf("  Save dir: %s\n", chosen.DestDir)
		fmt.Printf("  Mode:     %s\n", modeLabel)

		if !*yes {
			fmt.Print("\nConfirm transfer to this receiver? [Y/n]: ")
			ans, _ := stdinReader.ReadString('\n')
			ans = strings.ToLower(strings.TrimSpace(ans))
			if ans != "" && ans != "y" && ans != "yes" {
				return fmt.Errorf("transfer cancelled by user")
			}
		}

		targetAddr = net.JoinHostPort(chosen.IP, strconv.Itoa(chosen.TCPPort))
	} else {
		if _, _, err := net.SplitHostPort(targetAddr); err != nil {
			targetAddr = net.JoinHostPort(targetAddr, strconv.Itoa(protocol.DefaultTCPPort))
		}
	}

	activePin := strings.TrimSpace(*pin)
	if activePin == "" {
		fmt.Print("Enter receiver PIN: ")
		line, err := stdinReader.ReadString('\n')
		if err != nil {
			return fmt.Errorf("read PIN: %w", err)
		}
		activePin = strings.TrimSpace(line)
	}
	if len(activePin) < protocol.MinPinLen {
		return fmt.Errorf("PIN must be at least %d characters", protocol.MinPinLen)
	}

	modeStr := "plaintext"
	if useEncrypt {
		modeStr = "TLS 1.3"
	}
	fmt.Printf("Transferring %s -> %s (%d streams, %s)...\n", srcPath, targetAddr, *streams, modeStr)
	res, err := transfer.Send(ctx, transfer.SendOptions{
		Addr:         targetAddr,
		SourcePath:   srcPath,
		Streams:      *streams,
		Pin:          activePin,
		Encrypt:      useEncrypt,
		SkipExisting: *skipExisting,
		VerifyCRC:    !*noCRC,
		ProgressOut:  os.Stdout,
	})
	if err != nil {
		return err
	}

	mbps := (res.AvgBytesPerSec * 8) / 1_000_000
	mbs := res.AvgBytesPerSec / (1024 * 1024)
	fmt.Printf("Complete! Sent %s (%d files, %d skipped) in %s | Avg: %.1f MB/s (%.0f Mbps)\n",
		transfer.FormatBytes(res.TransferredB),
		res.TotalFiles-res.SkippedFiles,
		res.SkippedFiles,
		res.Elapsed.Round(10*time.Millisecond),
		mbs,
		mbps,
	)
	return nil
}

func runBootstrap(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("bootstrap", flag.ExitOnError)
	port := fs.Int("port", protocol.DefaultBootstrapPort, "HTTP port to serve on")
	binPath := fs.String("bin", "", "Path to lansend-linux-amd64 binary")
	host := fs.String("host", "", "Override advertised local LAN IP")
	keepAlive := fs.Bool("keep-alive", false, "Keep HTTP server running after first download")
	if err := fs.Parse(args); err != nil {
		return err
	}
	found, err := bootstrap.FindLinuxBinary(*binPath)
	if err != nil {
		return err
	}
	return bootstrap.Serve(ctx, *port, found, *host, *keepAlive)
}

func isFlagWithValue(arg string) bool {
	switch arg {
	case "-p", "--port", "--pin", "--to", "-c", "--streams", "--bin", "--host":
		return true
	}
	return false
}
