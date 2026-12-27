package discovery

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"sort"
	"sync"
	"time"
)

const (
	probeMagic = "LANSEND_DISCOVER_V2"
)

type Peer struct {
	Host     string `json:"host"`
	IP       string `json:"ip"`
	TCPPort  int    `json:"tcp_port"`
	DestDir  string `json:"dest_dir"`
	Encrypt  bool   `json:"encrypt"`
	Platform string `json:"platform"`
}

// ListenAndRespond listens on udpPort for discovery probes and replies with receiver info.
func ListenAndRespond(ctx context.Context, udpPort int, tcpPort int, destDir string, encrypt bool, platform string) error {
	addr := &net.UDPAddr{Port: udpPort}
	conn, err := net.ListenUDP("udp4", addr)
	if err != nil {
		return err
	}
	defer conn.Close()

	go func() {
		<-ctx.Done()
		_ = conn.Close()
	}()

	hostname, _ := os.Hostname()
	if hostname == "" {
		hostname = "unknown"
	}

	reply := Peer{
		Host:     hostname,
		TCPPort:  tcpPort,
		DestDir:  destDir,
		Encrypt:  encrypt,
		Platform: platform,
	}
	payload, err := json.Marshal(reply)
	if err != nil {
		return err
	}

	buf := make([]byte, 512)
	for {
		n, remoteAddr, err := conn.ReadFromUDP(buf)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			continue
		}
		if string(buf[:n]) == probeMagic {
			_, _ = conn.WriteToUDP(payload, remoteAddr)
		}
	}
}

// Discover broadcasts UDP probes on all active IPv4 interfaces and collects responding peers.
// It waits a short grace window (400ms) after the first reply so multiple receivers (or spoofers)
// are surfaced to the user for explicit confirmation.
func Discover(ctx context.Context, udpPort int, timeout time.Duration) ([]Peer, error) {
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{Port: 0})
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	bcastAddrs := broadcastAddresses(udpPort)
	probe := []byte(probeMagic)

	var (
		mu       sync.Mutex
		peersMap = make(map[string]Peer)
		firstHit = make(chan struct{}, 1)
	)

	readDone := make(chan struct{})
	go func() {
		defer close(readDone)
		buf := make([]byte, 2048)
		for {
			n, remoteAddr, err := conn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			var p Peer
			if err := json.Unmarshal(buf[:n], &p); err != nil {
				continue
			}
			p.IP = remoteAddr.IP.String()
			key := fmt.Sprintf("%s:%d", p.IP, p.TCPPort)
			mu.Lock()
			if _, exists := peersMap[key]; !exists {
				peersMap[key] = p
				select {
				case firstHit <- struct{}{}:
				default:
				}
			}
			mu.Unlock()
		}
	}()

	sendProbes := func() {
		for _, a := range bcastAddrs {
			_, _ = conn.WriteToUDP(probe, a)
		}
	}

	sendProbes()
	ticker := time.NewTicker(300 * time.Millisecond)
	defer ticker.Stop()
	timer := time.NewTimer(timeout)
	defer timer.Stop()

	var grace <-chan time.Time
	for {
		select {
		case <-ctx.Done():
			_ = conn.Close()
			<-readDone
			return sortedPeers(peersMap), ctx.Err()
		case <-firstHit:
			grace = time.After(400 * time.Millisecond)
		case <-grace:
			_ = conn.Close()
			<-readDone
			return sortedPeers(peersMap), nil
		case <-timer.C:
			_ = conn.Close()
			<-readDone
			return sortedPeers(peersMap), nil
		case <-ticker.C:
			sendProbes()
		}
	}
}

func sortedPeers(m map[string]Peer) []Peer {
	res := make([]Peer, 0, len(m))
	for _, p := range m {
		res = append(res, p)
	}
	sort.Slice(res, func(i, j int) bool {
		if res[i].Host != res[j].Host {
			return res[i].Host < res[j].Host
		}
		return res[i].IP < res[j].IP
	})
	return res
}

func broadcastAddresses(port int) []*net.UDPAddr {
	seen := make(map[string]struct{})
	var addrs []*net.UDPAddr

	add := func(ip net.IP) {
		ip4 := ip.To4()
		if ip4 == nil {
			return
		}
		s := ip4.String()
		if _, ok := seen[s]; ok {
			return
		}
		seen[s] = struct{}{}
		addrs = append(addrs, &net.UDPAddr{IP: ip4, Port: port})
	}

	add(net.IPv4bcast)

	ifaces, err := net.Interfaces()
	if err != nil {
		return addrs
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		if iface.Flags&net.FlagBroadcast == 0 {
			continue
		}
		ifAddrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range ifAddrs {
			ipNet, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			ip4 := ipNet.IP.To4()
			if ip4 == nil || len(ipNet.Mask) != 4 {
				continue
			}
			bcast := make(net.IP, 4)
			for i := 0; i < 4; i++ {
				bcast[i] = ip4[i] | ^ipNet.Mask[i]
			}
			add(bcast)
		}
	}
	return addrs
}

// LocalIPv4s returns non-loopback IPv4 addresses of this machine for display.
func LocalIPv4s() []string {
	var ips []string
	ifaces, err := net.Interfaces()
	if err != nil {
		return ips
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		ifAddrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range ifAddrs {
			ipNet, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			ip4 := ipNet.IP.To4()
			if ip4 == nil || ip4.IsLinkLocalUnicast() {
				continue
			}
			ips = append(ips, ip4.String())
		}
	}
	return ips
}
