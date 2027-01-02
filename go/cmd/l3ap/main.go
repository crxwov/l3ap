package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"

	"l3ap/internal/auth"
	"l3ap/internal/bench"
	"l3ap/internal/client"
	"l3ap/internal/server"
	"l3ap/internal/socks5"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	switch os.Args[1] {
	case "gen-psk":
		b := make([]byte, auth.PSKLen)
		if _, err := rand.Read(b); err != nil {
			log.Fatal(err)
		}
		fmt.Println(hex.EncodeToString(b))
	case "server":
		runServer(os.Args[2:])
	case "client":
		runClient(os.Args[2:])
	case "bench":
		runBench(os.Args[2:])
	default:
		usage()
		os.Exit(2)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: l3ap <gen-psk|server|client|bench> [flags]")
}

func resolvePSK(pskFlag string) string {
	if pskFlag != "" {
		return pskFlag
	}
	return os.Getenv("L3AP_PSK")
}

func runServer(args []string) {
	fs := flag.NewFlagSet("server", flag.ExitOnError)
	cfgPath := fs.String("config", "/etc/l3ap/config.json", "path to server config JSON")
	_ = fs.Parse(args)

	cfg, err := server.LoadConfig(*cfgPath)
	if err != nil {
		log.Fatalf("load config: %v", err)
	}
	srv, err := server.NewFromFiles(cfg)
	if err != nil {
		log.Fatalf("init server: %v", err)
	}
	if err := srv.Start(); err != nil {
		log.Fatalf("start server: %v", err)
	}
	log.Printf("l3ap/2 v1 server listening on %s (h3/udp + h2/tcp, path=%s, shape=%v)", srv.Addr(), cfg.TunnelPath, cfg.ShapeStreams)

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	reloadCh := notifyReload()
	for {
		select {
		case <-sig:
			_ = srv.Close()
			return
		case <-reloadCh:
			nextCfg, err := server.LoadConfig(*cfgPath)
			if err != nil {
				log.Printf("SIGHUP config reload failed: %v", err)
				continue
			}
			added, revoked, err := srv.ReloadCredentials(nextCfg.Credentials)
			if err != nil {
				log.Printf("SIGHUP credential reload failed: %v", err)
				continue
			}
			log.Printf("SIGHUP reloaded credentials: added=%d revoked=%d", added, revoked)
		}
	}
}

func parseHopPorts(raw string) []int {
	if raw == "" {
		return nil
	}
	var out []int
	for _, part := range strings.Split(raw, ",") {
		p, err := strconv.Atoi(strings.TrimSpace(part))
		if err == nil && p > 0 && p < 65536 {
			out = append(out, p)
		}
	}
	return out
}

func runClient(args []string) {
	fs := flag.NewFlagSet("client", flag.ExitOnError)
	addr := fs.String("server", "", "server host:port")
	sni := fs.String("sni", "", "TLS SNI hostname")
	path := fs.String("path", "/api/v1/sync", "tunnel path")
	psk := fs.String("psk", "", "64-char hex PSK (or L3AP_PSK env)")
	socks := fs.String("socks", "127.0.0.1:10808", "local SOCKS5 listen addr")
	socksUser := fs.String("socks-user", "", "SOCKS5 username (or L3AP_SOCKS_USER env)")
	socksPass := fs.String("socks-pass", "", "SOCKS5 password (or L3AP_SOCKS_PASS env)")
	lane := fs.String("lane", "adaptive", "lane mode: adaptive|auto|h3|h2|split")
	hopPorts := fs.String("hop-ports", "", "comma-separated UDP port pool for h3 hopping")
	cascade := fs.String("cascade", "", "optional Tier 2 cascade server host:port")
	cascadeSNI := fs.String("cascade-sni", "", "optional TLS SNI for cascade server")
	whitelist := fs.String("whitelist", "", "optional Tier 3 whitelist/CDN split server host:port")
	whitelistSNI := fs.String("whitelist-sni", "", "optional TLS SNI for whitelist server")
	fragOn := fs.Bool("frag", true, "enable TLS ClientHello + stream shaping fragmentation")
	insecure := fs.Bool("insecure", false, "skip TLS certificate verification")
	_ = fs.Parse(args)

	if *addr == "" {
		log.Fatal("--server is required")
	}
	laneMode := *lane
	if laneMode == "" || laneMode == "auto" {
		laneMode = "adaptive"
	}
	var tuning client.Tuning
	if rawTuning := os.Getenv("L3AP_TUNING_JSON"); rawTuning != "" {
		parsed, err := client.ParseTuningJSON(rawTuning)
		if err != nil {
			log.Printf("warning: invalid L3AP_TUNING_JSON, using defaults: %v", err)
		} else {
			tuning = parsed
		}
	}
	cli, err := client.New(client.Config{
		ServerAddr:    *addr,
		ServerName:    *sni,
		TunnelPath:    *path,
		PSKHex:        resolvePSK(*psk),
		InsecureTLS:   *insecure,
		LaneMode:      laneMode,
		FragEnabled:   *fragOn,
		HopPorts:      parseHopPorts(*hopPorts),
		CascadeAddr:   *cascade,
		CascadeSNI:    *cascadeSNI,
		WhitelistAddr: *whitelist,
		WhitelistSNI:  *whitelistSNI,
		Tuning:        tuning,
	})
	if err != nil {
		log.Fatalf("init client: %v", err)
	}
	defer cli.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if laneMode == "adaptive" {
		cli.StartAdaptiveTuner(ctx)
	} else if laneMode == "auto" {
		chosen, h3Ms, h2Ms, h3Err, h2Err := cli.ProbeAndSelectLane(ctx)
		log.Printf("auto-lane 512KB probe: chosen=lane%d (h3=%.1fms err=%v, h2=%.1fms err=%v)", chosen, h3Ms, h3Err, h2Ms, h2Err)
		cli.StartMonitor(ctx, 0)
	}

	user := *socksUser
	if user == "" {
		user = os.Getenv("L3AP_SOCKS_USER")
	}
	pass := *socksPass
	if pass == "" {
		pass = os.Getenv("L3AP_SOCKS_PASS")
	}
	px := socks5.New(*socks, cli)
	if user != "" || pass != "" {
		px.SetAuth(user, pass)
	}
	if err := px.Start(); err != nil {
		log.Fatalf("start socks5: %v", err)
	}
	defer px.Close()
	log.Printf("l3ap/2 v1 socks5 listening on %s -> %s (lane=%s, frag=%v)", px.Addr(), *addr, laneMode, *fragOn)

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	<-sig
}

func runBench(args []string) {
	fs := flag.NewFlagSet("bench", flag.ExitOnError)
	addr := fs.String("server", "", "server host:port")
	sni := fs.String("sni", "", "TLS SNI hostname")
	path := fs.String("path", "/api/v1/sync", "tunnel path")
	psk := fs.String("psk", "", "64-char hex PSK (or L3AP_PSK env)")
	fragOn := fs.Bool("frag", true, "enable TLS ClientHello + stream shaping fragmentation")
	hopPorts := fs.String("hop-ports", "", "comma-separated UDP port pool for h3 hopping")
	cascade := fs.String("cascade", "", "optional Tier 2 cascade server host:port")
	cascadeSNI := fs.String("cascade-sni", "", "optional TLS SNI for cascade server")
	whitelist := fs.String("whitelist", "", "optional Tier 3 whitelist/CDN split server host:port")
	whitelistSNI := fs.String("whitelist-sni", "", "optional TLS SNI for whitelist server")
	insecure := fs.Bool("insecure", false, "skip TLS certificate verification")
	echoCount := fs.Int("echo", 50, "echo packets per lane")
	downMB := fs.Int("down-mb", 16, "download size in MiB per lane")
	upMB := fs.Int("up-mb", 8, "upload size in MiB per lane")
	streams := fs.Int("streams", 4, "concurrent download streams per lane")
	udpTarget := fs.String("udp-target", "", "optional UDP echo target host:port to verify the UDP relay")
	jsonOut := fs.Bool("json", false, "print JSON output")
	_ = fs.Parse(args)

	if *addr == "" {
		log.Fatal("--server is required")
	}
	cli, err := client.New(client.Config{
		ServerAddr:    *addr,
		ServerName:    *sni,
		TunnelPath:    *path,
		PSKHex:        resolvePSK(*psk),
		InsecureTLS:   *insecure,
		LaneMode:      "auto",
		FragEnabled:   *fragOn,
		HopPorts:      parseHopPorts(*hopPorts),
		CascadeAddr:   *cascade,
		CascadeSNI:    *cascadeSNI,
		WhitelistAddr: *whitelist,
		WhitelistSNI:  *whitelistSNI,
	})
	if err != nil {
		log.Fatalf("init client: %v", err)
	}
	defer cli.Close()

	opts := bench.Options{
		EchoCount:     *echoCount,
		DownloadBytes: uint64(*downMB) * 1024 * 1024,
		UploadBytes:   uint64(*upMB) * 1024 * 1024,
		Streams:       *streams,
		UDPTarget:     *udpTarget,
	}
	rep := bench.Run(context.Background(), cli, *path, opts)
	if *jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(rep)
		return
	}
	fmt.Print(bench.FormatSummary(rep))
}
