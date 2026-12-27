package transfer

import (
	"fmt"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type Progress struct {
	label      string
	totalBytes int64
	totalFiles int64
	doneBytes  atomic.Int64
	doneFiles  atomic.Int64
	startTime  time.Time
	out        io.Writer

	stopOnce sync.Once
	stopCh   chan struct{}
	doneCh   chan struct{}
}

func NewProgress(label string, totalBytes, totalFiles int64, out io.Writer) *Progress {
	p := &Progress{
		label:      label,
		totalBytes: totalBytes,
		totalFiles: totalFiles,
		startTime:  time.Now(),
		out:        out,
		stopCh:     make(chan struct{}),
		doneCh:     make(chan struct{}),
	}
	if out != nil {
		go p.loop()
	} else {
		close(p.doneCh)
	}
	return p
}

func (p *Progress) AddBytes(n int64) {
	p.doneBytes.Add(n)
}

func (p *Progress) AddFiles(n int64) {
	p.doneFiles.Add(n)
}

func (p *Progress) Finish() (elapsed time.Duration, avgBytesPerSec float64) {
	p.stopOnce.Do(func() {
		close(p.stopCh)
	})
	<-p.doneCh
	elapsed = time.Since(p.startTime)
	if elapsed <= 0 {
		elapsed = time.Nanosecond
	}
	done := p.doneBytes.Load()
	avgBytesPerSec = float64(done) / elapsed.Seconds()
	if p.out != nil {
		p.render(true)
		fmt.Fprintln(p.out)
	}
	return elapsed, avgBytesPerSec
}

func (p *Progress) loop() {
	defer close(p.doneCh)
	ticker := time.NewTicker(150 * time.Millisecond)
	defer ticker.Stop()

	for {
		select {
		case <-p.stopCh:
			return
		case <-ticker.C:
			p.render(false)
		}
	}
}

func (p *Progress) render(final bool) {
	done := p.doneBytes.Load()
	files := p.doneFiles.Load()
	elapsed := time.Since(p.startTime).Seconds()
	if elapsed < 0.001 {
		elapsed = 0.001
	}

	pct := 100.0
	if p.totalBytes > 0 {
		pct = float64(done) * 100.0 / float64(p.totalBytes)
		if pct > 100 {
			pct = 100
		}
	} else if !final {
		pct = 0
	}

	speedBps := float64(done) / elapsed
	speedMBs := speedBps / (1024 * 1024)
	speedMbps := (speedBps * 8) / 1_000_000

	etaStr := "--"
	if final {
		etaStr = fmt.Sprintf("%.1fs", elapsed)
	} else if speedBps > 0 && p.totalBytes > done {
		rem := time.Duration(float64(p.totalBytes-done)/speedBps) * time.Second
		etaStr = formatDuration(rem)
	}

	const barWidth = 24
	filled := int(pct / 100.0 * barWidth)
	if filled > barWidth {
		filled = barWidth
	}
	bar := strings.Repeat("=", filled)
	if filled < barWidth {
		bar += ">" + strings.Repeat(" ", barWidth-filled-1)
	}

	timeLabel := "ETA"
	if final {
		timeLabel = "Time"
	}

	fmt.Fprintf(p.out, "\r%s [%s] %5.1f%% | %s / %s | %.1f MB/s (%.0f Mbps) | %s %s | %d/%d files   ",
		p.label,
		bar,
		pct,
		FormatBytes(done),
		FormatBytes(p.totalBytes),
		speedMBs,
		speedMbps,
		timeLabel,
		etaStr,
		files,
		p.totalFiles,
	)
}

func FormatBytes(b int64) string {
	const (
		KB = 1024
		MB = 1024 * KB
		GB = 1024 * MB
		TB = 1024 * GB
	)
	switch {
	case b >= TB:
		return fmt.Sprintf("%.2f TB", float64(b)/TB)
	case b >= GB:
		return fmt.Sprintf("%.2f GB", float64(b)/GB)
	case b >= MB:
		return fmt.Sprintf("%.1f MB", float64(b)/MB)
	case b >= KB:
		return fmt.Sprintf("%.1f KB", float64(b)/KB)
	default:
		return fmt.Sprintf("%d B", b)
	}
}

func formatDuration(d time.Duration) string {
	if d < 0 {
		d = 0
	}
	secs := int(d.Seconds())
	if secs < 60 {
		return fmt.Sprintf("%ds", secs)
	}
	mins := secs / 60
	secs %= 60
	if mins < 60 {
		return fmt.Sprintf("%dm%02ds", mins, secs)
	}
	hrs := mins / 60
	mins %= 60
	return fmt.Sprintf("%dh%02dm", hrs, mins)
}
