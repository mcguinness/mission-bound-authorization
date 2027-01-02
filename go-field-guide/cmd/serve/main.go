// Command serve exposes only the generated field guide, on one interface.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"time"
)

func lanIP(selected string) (netip.Addr, error) {
	if selected != "" {
		ip, e := netip.ParseAddr(selected)
		if e != nil || !ip.Is4() || !ip.IsPrivate() {
			return netip.Addr{}, fmt.Errorf("LAN_IP must be a private LAN IPv4 address")
		}
		return ip, nil
	}
	interfaces, e := net.Interfaces()
	if e != nil {
		return netip.Addr{}, e
	}
	var choices []netip.Addr
	for _, iface := range interfaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&(net.FlagLoopback|net.FlagPointToPoint) != 0 {
			continue
		}
		// Avoid automatically choosing bridges, containers and VPNs.
		if !strings.HasPrefix(iface.Name, "en") && !strings.HasPrefix(iface.Name, "eth") && !strings.HasPrefix(iface.Name, "wl") {
			continue
		}
		addresses, e := iface.Addrs()
		if e != nil {
			return netip.Addr{}, e
		}
		for _, a := range addresses {
			p, e := netip.ParsePrefix(a.String())
			if e == nil && p.Addr().Is4() && p.Addr().IsPrivate() {
				choices = append(choices, p.Addr())
			}
		}
	}
	if len(choices) != 1 {
		return netip.Addr{}, fmt.Errorf("select one private address with LAN_IP (detected %v)", choices)
	}
	return choices[0], nil
}

func tailIP(data []byte) (netip.Addr, error) {
	var s struct {
		BackendState string
		TailscaleIPs []netip.Addr
	}
	if e := json.Unmarshal(data, &s); e != nil {
		return netip.Addr{}, e
	}
	if s.BackendState == "Running" {
		for _, ip := range s.TailscaleIPs {
			if netip.MustParsePrefix("100.64.0.0/10").Contains(ip) {
				return ip, nil
			}
		}
	}
	return netip.Addr{}, fmt.Errorf("connect Tailscale on this computer and check tailscale status")
}

func address(via, selected string) (netip.Addr, error) {
	switch via {
	case "local":
		return netip.MustParseAddr("127.0.0.1"), nil
	case "lan":
		return lanIP(selected)
	case "tailscale":
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		data, e := exec.CommandContext(ctx, "tailscale", "status", "--json").Output()
		if e != nil {
			return netip.Addr{}, fmt.Errorf("check the Tailscale CLI and connection: %w", e)
		}
		return tailIP(data)
	default:
		return netip.Addr{}, fmt.Errorf("choose VIA=lan or VIA=tailscale")
	}
}

func page(path string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" && r.URL.Path != "/index.html" {
			http.NotFound(w, r)
			return
		}
		if r.Method != "GET" && r.Method != "HEAD" {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "Method not allowed", 405)
			return
		}
		// A refresh replaces the file atomically. Open the current version per request.
		info, e := os.Lstat(path)
		if e != nil || !info.Mode().IsRegular() {
			http.NotFound(w, r)
			return
		}
		f, e := os.Open(path)
		if e != nil {
			http.NotFound(w, r)
			return
		}
		defer f.Close()
		if actual, e := f.Stat(); e != nil || !os.SameFile(info, actual) {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		http.ServeContent(w, r, "index.html", time.Time{}, f)
	}
}

func main() {
	port := flag.Int("port", 8080, "TCP port")
	via := flag.String("via", "local", "local, lan or tailscale")
	selected := flag.String("lan-ip", "", "private LAN IPv4 address")
	flag.Parse()
	if *port < 1 || *port > 65535 {
		log.Fatal("PORT must be between 1 and 65535")
	}
	ip, e := address(*via, *selected)
	if e != nil {
		log.Fatal(e)
	}
	listener, e := net.Listen("tcp4", netip.AddrPortFrom(ip, uint16(*port)).String())
	if e != nil {
		log.Fatal(e)
	}
	fmt.Printf("Go Field Guide (%s)  http://%s/\n", *via, listener.Addr())
	if *via != "local" {
		fmt.Println("Anyone who can reach this address can read the guide without signing in.")
	}
	fmt.Println("Press Ctrl+C to stop.")
	server := http.Server{Handler: page("index.html"), ReadHeaderTimeout: 5 * time.Second, WriteTimeout: 2 * time.Minute, IdleTimeout: 30 * time.Second}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	go func() { <-ctx.Done(); server.Close() }()
	if e := server.Serve(listener); e != http.ErrServerClosed {
		log.Fatal(e)
	}
}
