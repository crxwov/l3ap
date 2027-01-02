package l3aplib

import (
	"context"
	"encoding/json"
	"fmt"
	"sync/atomic"
	"time"

	"l3ap/internal/client"
	"l3ap/internal/socks5"
)

// Options configures an embedded l3ap/2 client + local SOCKS5 proxy for
// integration into desktop (Windows/Linux Wintun) or mobile (gomobile/JNI VpnService) apps.
type Options struct {
	ServerAddr         string `json:"server_addr"`
	ServerName         string `json:"server_name"`
	TunnelPath         string `json:"tunnel_path"`
	PSKHex             string `json:"psk_hex"`
	SocksAddr          string `json:"socks_addr"`
	Username           string `json:"username"`
	Password           string `json:"password"`
	LaneMode           string `json:"lane_mode"`
	FragEnabled        bool   `json:"frag_enabled"`
	HopPorts           []int  `json:"hop_ports"`
	CascadeAddr        string `json:"cascade_addr"`
	CascadeSNI         string `json:"cascade_sni"`
	WhitelistAddr      string        `json:"whitelist_addr"`
	WhitelistSNI       string        `json:"whitelist_sni"`
	InsecureTLS        bool          `json:"insecure_tls"`
	AutoProbe          bool          `json:"auto_probe"`
	MonitorIntervalSec int           `json:"monitor_interval_sec"`
	Tuning             client.Tuning `json:"tuning,omitempty"`
}

type Instance struct {
	cli       *client.Client
	px        *socks5.Server
	cancel    context.CancelFunc
	connected atomic.Bool
}

func Start(configJSON string) (*Instance, error) {
	return StartWithProtector(configJSON, nil)
}

// StartWithProtector parses configJSON, wires protectFn into all outbound TCP/UDP
// sockets for Android VpnService exclusion, starts the authenticated SOCKS5 proxy,
// and optionally runs the background EWMA lane monitor.
func StartWithProtector(configJSON string, protectFn func(fd int) bool) (*Instance, error) {
	var opts Options
	if err := json.Unmarshal([]byte(configJSON), &opts); err != nil {
		return nil, fmt.Errorf("parse options: %w", err)
	}
	if opts.SocksAddr == "" {
		opts.SocksAddr = "127.0.0.1:0"
	}
	if opts.LaneMode == "" {
		opts.LaneMode = "auto"
	}
	cli, err := client.New(client.Config{
		ServerAddr:  opts.ServerAddr,
		ServerName:  opts.ServerName,
		TunnelPath:  opts.TunnelPath,
		PSKHex:      opts.PSKHex,
		InsecureTLS: opts.InsecureTLS,
		LaneMode:    opts.LaneMode,
		FragEnabled: opts.FragEnabled,
		HopPorts:      opts.HopPorts,
		CascadeAddr:   opts.CascadeAddr,
		CascadeSNI:    opts.CascadeSNI,
		WhitelistAddr: opts.WhitelistAddr,
		WhitelistSNI:  opts.WhitelistSNI,
		ProtectFD:     protectFn,
		Tuning:        opts.Tuning,
	})
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	if opts.LaneMode == "adaptive" {
		cli.StartAdaptiveTuner(ctx)
	} else if opts.AutoProbe && opts.LaneMode == "auto" {
		_, _, _, _, _ = cli.ProbeAndSelectLane(ctx)
		interval := time.Duration(opts.MonitorIntervalSec) * time.Second
		cli.StartMonitor(ctx, interval)
	}
	px := socks5.New(opts.SocksAddr, cli)
	if opts.Username != "" || opts.Password != "" {
		px.SetAuth(opts.Username, opts.Password)
	}
	if err := px.Start(); err != nil {
		cancel()
		cli.Close()
		return nil, err
	}
	inst := &Instance{cli: cli, px: px, cancel: cancel}
	inst.connected.Store(true)
	return inst, nil
}

func (i *Instance) SocksAddr() string    { return i.px.Addr() }
func (i *Instance) Port() int            { return i.px.Port() }
func (i *Instance) IsConnected() bool    { return i != nil && i.connected.Load() }
func (i *Instance) BytesSent() int64     { return i.px.BytesSent() }
func (i *Instance) BytesReceived() int64 { return i.px.BytesReceived() }
func (i *Instance) TriggerReprobe()      { i.cli.TriggerReprobe() }

func (i *Instance) StatsJSON() string {
	h3F, h3S, h2F, h2S := i.cli.LaneStats()
	h3M, h2M := i.cli.LaneMbps()
	b, _ := json.Marshal(map[string]any{
		"active_lane":  i.cli.PickLane(),
		"active_tier":  i.cli.ActiveTier(),
		"h3_fails":     h3F,
		"h3_stalls":    h3S,
		"h3_ewma_mbps": h3M,
		"h2_fails":     h2F,
		"h2_stalls":    h2S,
		"h2_ewma_mbps": h2M,
		"bytes_sent":   i.px.BytesSent(),
		"bytes_recv":   i.px.BytesReceived(),
		"last_err":     i.cli.LastError(),
		"adaptive":     i.cli.AdaptiveStats(),
	})
	return string(b)
}

func (i *Instance) Close() error {
	if i == nil {
		return nil
	}
	i.connected.Store(false)
	if i.cancel != nil {
		i.cancel()
	}
	err := i.px.Close()
	i.cli.Close()
	return err
}
