package bench

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"l3ap/internal/client"
	"l3ap/internal/server"
)

type Options struct {
	EchoCount     int
	DownloadBytes uint64
	UploadBytes   uint64
	Streams       int
	UDPTarget     string
}

func DefaultOptions() Options {
	return Options{
		EchoCount:     50,
		DownloadBytes: 16 * 1024 * 1024,
		UploadBytes:   8 * 1024 * 1024,
		Streams:       4,
	}
}

type ProbeResult struct {
	Label      string `json:"label"`
	Status     int    `json:"status"`
	Len        int    `json:"len"`
	OK         bool   `json:"ok"`
	ErrorClass string `json:"error_class,omitempty"`
	TimedOut   bool   `json:"timed_out"`
	Canceled   bool   `json:"canceled"`
}

type LaneReport struct {
	Lane        string  `json:"lane"`
	HandshakeMs float64 `json:"handshake_ms"`
	RTTMinMs    float64 `json:"rtt_min_ms"`
	RTTAvgMs    float64 `json:"rtt_avg_ms"`
	RTTP50Ms    float64 `json:"rtt_p50_ms"`
	RTTP95Ms    float64 `json:"rtt_p95_ms"`
	RTTMaxMs    float64 `json:"rtt_max_ms"`
	JitterMs    float64 `json:"jitter_ms"`
	EchoSent    int     `json:"echo_sent"`
	EchoLost    int     `json:"echo_lost"`
	Freeze64KOk bool    `json:"freeze_64k_ok"`
	Freeze64KMs float64 `json:"freeze_64k_ms"`
	DownMbps    float64 `json:"down_mbps"`
	DownMs      float64 `json:"down_ms"`
	UpMbps      float64 `json:"up_mbps"`
	UpMs        float64 `json:"up_ms"`
	MultiMbps   float64 `json:"multi_mbps"`
	MultiMs     float64 `json:"multi_ms"`
	Error       string  `json:"error,omitempty"`
}

type Report struct {
	ServerAddr string         `json:"server_addr"`
	ServerName string         `json:"server_name"`
	Frag       bool           `json:"frag"`
	Probes     []ProbeResult  `json:"probes"`
	UDPEcho    *UDPEchoResult `json:"udp_echo,omitempty"`
	H3         LaneReport     `json:"h3"`
	H2         LaneReport     `json:"h2"`
	Split      LaneReport     `json:"split"`
}

type UDPEchoResult struct {
	Target       string  `json:"target"`
	Lane         string  `json:"lane,omitempty"`
	RTTMs        float64 `json:"rtt_ms,omitempty"`
	PayloadBytes int     `json:"payload_bytes,omitempty"`
	OK           bool    `json:"ok"`
	Error        string  `json:"error,omitempty"`
}

func Run(ctx context.Context, cli *client.Client, tunnelPath string, opts Options) Report {
	rep := Report{
		ServerAddr: cli.ServerURL(),
		ServerName: cli.ServerName(),
		Frag:       cli.FragConfig().Enabled,
	}
	rep.Probes = runProbes(ctx, cli, tunnelPath)
	if opts.UDPTarget != "" {
		rep.UDPEcho = runUDPEcho(ctx, cli, opts.UDPTarget)
	}
	rep.H3 = runLane(ctx, cli, client.LaneH3, "h3", opts)
	rep.H2 = runLane(ctx, cli, client.LaneH2, "h2", opts)
	rep.Split = runLane(ctx, cli, client.LaneSplit, "split", opts)
	return rep
}

type udpDialer interface {
	DialUDP(context.Context) (*client.TunnelStream, error)
}

func runUDPEcho(ctx context.Context, cli udpDialer, target string) *UDPEchoResult {
	result := &UDPEchoResult{Target: target}
	payload := []byte(fmt.Sprintf("l3ap-udp-echo-%d", time.Now().UnixNano()))
	request, err := encodeUDPFrame(target, payload)
	if err != nil {
		result.Error = err.Error()
		return result
	}

	probeCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	tunnel, err := cli.DialUDP(probeCtx)
	if err != nil {
		result.Error = fmt.Sprintf("open UDP relay: %v", err)
		return result
	}
	stopOnCancel := context.AfterFunc(probeCtx, func() {
		_ = tunnel.Writer.Close()
		_ = tunnel.Reader.Close()
	})
	defer stopOnCancel()
	defer tunnel.Reader.Close()
	defer tunnel.Writer.Close()

	started := time.Now()
	if err := writeFull(tunnel.Writer, request); err != nil {
		result.Error = fmt.Sprintf("send UDP probe: %v", err)
		return result
	}
	_, echoed, err := readUDPFrame(tunnel.Reader)
	if err != nil {
		result.Error = fmt.Sprintf("read UDP echo: %v", err)
		return result
	}
	result.RTTMs = round2(float64(time.Since(started).Microseconds()) / 1000.0)
	result.PayloadBytes = len(payload)
	result.Lane = laneName(tunnel.Lane)
	if !bytes.Equal(echoed, payload) {
		result.Error = fmt.Sprintf("UDP target did not echo probe payload (received %d bytes)", len(echoed))
		return result
	}
	result.OK = true
	return result
}

func encodeUDPFrame(target string, payload []byte) ([]byte, error) {
	if len(payload) > 65535 {
		return nil, fmt.Errorf("UDP payload exceeds 65535 bytes")
	}
	addr, err := client.EncodeTargetAddr(target)
	if err != nil {
		return nil, err
	}
	frame := make([]byte, 0, len(addr)+2+len(payload))
	frame = append(frame, addr...)
	var size [2]byte
	binary.BigEndian.PutUint16(size[:], uint16(len(payload)))
	frame = append(frame, size[:]...)
	frame = append(frame, payload...)
	return frame, nil
}

func readUDPFrame(r io.Reader) (string, []byte, error) {
	var atyp [1]byte
	if _, err := io.ReadFull(r, atyp[:]); err != nil {
		return "", nil, err
	}

	var host string
	switch atyp[0] {
	case server.AddrIPv4:
		var ip [4]byte
		if _, err := io.ReadFull(r, ip[:]); err != nil {
			return "", nil, err
		}
		host = net.IP(ip[:]).String()
	case server.AddrIPv6:
		var ip [16]byte
		if _, err := io.ReadFull(r, ip[:]); err != nil {
			return "", nil, err
		}
		host = net.IP(ip[:]).String()
	case server.AddrDomain:
		var n [1]byte
		if _, err := io.ReadFull(r, n[:]); err != nil {
			return "", nil, err
		}
		name := make([]byte, int(n[0]))
		if _, err := io.ReadFull(r, name); err != nil {
			return "", nil, err
		}
		host = string(name)
	default:
		return "", nil, fmt.Errorf("invalid UDP address type 0x%02x", atyp[0])
	}

	var tail [4]byte
	if _, err := io.ReadFull(r, tail[:]); err != nil {
		return "", nil, err
	}
	port := binary.BigEndian.Uint16(tail[:2])
	length := int(binary.BigEndian.Uint16(tail[2:]))
	payload := make([]byte, length)
	if _, err := io.ReadFull(r, payload); err != nil {
		return "", nil, err
	}
	return net.JoinHostPort(host, fmt.Sprint(port)), payload, nil
}

func writeFull(w io.Writer, p []byte) error {
	for len(p) > 0 {
		n, err := w.Write(p)
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		p = p[n:]
	}
	return nil
}

func laneName(lane uint8) string {
	switch lane {
	case client.LaneH3:
		return "h3"
	case client.LaneH2:
		return "h2"
	case client.LaneSplit:
		return "split"
	default:
		return fmt.Sprintf("lane%d", lane)
	}
}

func runProbes(ctx context.Context, cli *client.Client, tunnelPath string) []ProbeResult {
	var out []ProbeResult
	for _, lane := range []struct {
		id   uint8
		name string
	}{{client.LaneH3, "h3"}, {client.LaneH2, "h2"}} {
		pctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		stRoot, bodyRoot, err := cli.DoRawRequest(pctx, lane.id, "GET", "/", nil, nil)
		cancel()
		out = append(out, newProbeResult(lane.name+":GET /", stRoot, bodyRoot, err == nil && stRoot == 200 && len(bodyRoot) > 0, err))

		pctx, cancel = context.WithTimeout(ctx, 10*time.Second)
		stNoCookie, bodyNoCookie, err := cli.DoRawRequest(pctx, lane.id, "POST", tunnelPath, nil, bytes.NewReader([]byte{server.ModeEcho}))
		cancel()
		validDecoyStatus := stNoCookie == 200 || stNoCookie == 404 || stNoCookie == 405 || stNoCookie == 301 || stNoCookie == 302
		out = append(out, newProbeResult(lane.name+":POST no-cookie", stNoCookie, bodyNoCookie, err == nil && validDecoyStatus, err))

		pctx, cancel = context.WithTimeout(ctx, 10*time.Second)
		stBad, bodyBad, err := cli.DoRawRequest(pctx, lane.id, "POST", tunnelPath, map[string]string{"Cookie": "__Host-sid=invalid"}, bytes.NewReader([]byte{server.ModeEcho}))
		cancel()
		out = append(out, newProbeResult(lane.name+":POST bad-cookie", stBad, bodyBad, err == nil && stBad == stNoCookie && len(bodyBad) == len(bodyNoCookie), err))

		// Replay test: use valid cookie twice; second must hit decoy with identical status & length.
		if cookie, cerr := cli.IssueCookie(lane.id); cerr == nil {
			pctx, cancel = context.WithTimeout(ctx, 10*time.Second)
			st1, _, err1 := cli.DoRawRequest(pctx, lane.id, "POST", tunnelPath, map[string]string{"Cookie": cookie}, bytes.NewReader([]byte{0xFF}))
			cancel()
			pctx, cancel = context.WithTimeout(ctx, 10*time.Second)
			st2, body2, err2 := cli.DoRawRequest(pctx, lane.id, "POST", tunnelPath, map[string]string{"Cookie": cookie}, bytes.NewReader([]byte{server.ModeEcho}))
			cancel()
			probeErr := err2
			if probeErr == nil {
				probeErr = err1
			}
			out = append(out, newProbeResult(lane.name+":POST replay", st2, body2, err2 == nil && err1 == nil && st1 == stNoCookie && st2 == stNoCookie && len(body2) == len(bodyNoCookie), probeErr))
		} else {
			out = append(out, ProbeResult{Label: lane.name + ":POST replay", ErrorClass: "cookie"})
		}
	}
	return out
}

func newProbeResult(label string, status int, body []byte, ok bool, err error) ProbeResult {
	result := ProbeResult{Label: label, Status: status, Len: len(body), OK: ok}
	if err != nil {
		result.ErrorClass, result.TimedOut, result.Canceled = classifyProbeError(err)
	} else if !ok {
		result.ErrorClass = "unexpected_response"
	}
	return result
}

func classifyProbeError(err error) (class string, timedOut, canceled bool) {
	switch {
	case err == nil:
		return "", false, false
	case errors.Is(err, context.Canceled):
		return "canceled", false, true
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout", true, false
	}
	var urlErr *url.Error
	if errors.As(err, &urlErr) && urlErr.Err != nil {
		err = urlErr.Err
	}

	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return "dns", dnsErr.IsTimeout, false
	}
	var netErr net.Error
	if errors.As(err, &netErr) {
		return "network", netErr.Timeout(), false
	}
	return "transport", false, false
}

func runLane(ctx context.Context, cli *client.Client, lane uint8, name string, opts Options) LaneReport {
	lr := LaneReport{Lane: name, EchoSent: opts.EchoCount}

	// 1. Handshake + 1st echo stream open.
	t0 := time.Now()
	ectx, ecancel := context.WithTimeout(ctx, 30*time.Second)
	defer ecancel()
	var echoR io.ReadCloser
	var echoW io.WriteCloser
	var err error
	if lane == client.LaneSplit {
		echoR, echoW, err = cli.OpenSplit(ectx, []byte{server.ModeEcho})
	} else {
		var resp *http.Response
		resp, echoW, err = cli.OpenBidirectional(ectx, lane, []byte{server.ModeEcho})
		if resp != nil {
			echoR = resp.Body
		}
	}
	if err != nil {
		lr.Error = fmt.Sprintf("open echo: %v", err)
		return lr
	}
	lr.HandshakeMs = round2(float64(time.Since(t0).Microseconds()) / 1000.0)

	// 2. Echo RTT & RFC 3550 jitter.
	payload := bytes.Repeat([]byte{0x5A}, 64)
	var hdr [2]byte
	binary.BigEndian.PutUint16(hdr[:], uint16(len(payload)))
	pkt := append(hdr[:], payload...)
	recv := make([]byte, len(pkt))

	var rtts []float64
	var jitter float64
	for i := 0; i < opts.EchoCount; i++ {
		ts := time.Now()
		if _, err := echoW.Write(pkt); err != nil {
			lr.EchoLost = opts.EchoCount - i
			break
		}
		if _, err := io.ReadFull(echoR, recv); err != nil {
			lr.EchoLost = opts.EchoCount - i
			break
		}
		rtt := float64(time.Since(ts).Microseconds()) / 1000.0
		if len(rtts) > 0 {
			d := math.Abs(rtt - rtts[len(rtts)-1])
			jitter += (d - jitter) / 16.0
		}
		rtts = append(rtts, rtt)
	}
	_ = echoW.Close()
	_ = echoR.Close()

	if len(rtts) > 0 {
		sort.Float64s(rtts)
		var sum float64
		for _, v := range rtts {
			sum += v
		}
		lr.RTTMinMs = round2(rtts[0])
		lr.RTTAvgMs = round2(sum / float64(len(rtts)))
		lr.RTTP50Ms = round2(rtts[len(rtts)/2])
		p95Idx := int(float64(len(rtts)-1) * 0.95)
		lr.RTTP95Ms = round2(rtts[p95Idx])
		lr.RTTMaxMs = round2(rtts[len(rtts)-1])
		lr.JitterMs = round2(jitter)
	}

	// 3. 64 KB freeze-zone check (>16 KB DPI cutoff).
	fctx, fcancel := context.WithTimeout(ctx, 15*time.Second)
	ft0 := time.Now()
	if n, err := downloadBytes(fctx, cli, lane, 64*1024); err == nil && n == 64*1024 {
		lr.Freeze64KOk = true
		lr.Freeze64KMs = round2(float64(time.Since(ft0).Microseconds()) / 1000.0)
	}
	fcancel()

	// 4. Bulk download throughput.
	if opts.DownloadBytes > 0 {
		dctx, dcancel := context.WithTimeout(ctx, 60*time.Second)
		dt0 := time.Now()
		n, err := downloadBytes(dctx, cli, lane, opts.DownloadBytes)
		dur := time.Since(dt0)
		dcancel()
		if err != nil {
			lr.Error = fmt.Sprintf("download: %v", err)
		} else {
			lr.DownMs = round2(float64(dur.Microseconds()) / 1000.0)
			lr.DownMbps = round2((float64(n) * 8.0) / (dur.Seconds() * 1e6))
		}
	}

	// 5. Bulk upload throughput.
	if opts.UploadBytes > 0 {
		uctx, ucancel := context.WithTimeout(ctx, 60*time.Second)
		ut0 := time.Now()
		n, err := uploadBytes(uctx, cli, lane, opts.UploadBytes)
		dur := time.Since(ut0)
		ucancel()
		if err != nil {
			if lr.Error == "" {
				lr.Error = fmt.Sprintf("upload: %v", err)
			}
		} else {
			lr.UpMs = round2(float64(dur.Microseconds()) / 1000.0)
			lr.UpMbps = round2((float64(n) * 8.0) / (dur.Seconds() * 1e6))
		}
	}

	// 6. Multi-stream concurrent download throughput.
	if opts.DownloadBytes > 0 && opts.Streams > 1 {
		perStream := opts.DownloadBytes / uint64(opts.Streams)
		mctx, mcancel := context.WithTimeout(ctx, 60*time.Second)
		mt0 := time.Now()
		var total atomic.Int64
		var firstErr atomic.Value
		var wg sync.WaitGroup
		for i := 0; i < opts.Streams; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				n, err := downloadBytes(mctx, cli, lane, perStream)
				if err != nil {
					firstErr.CompareAndSwap(nil, err.Error())
					return
				}
				total.Add(n)
			}()
		}
		wg.Wait()
		dur := time.Since(mt0)
		mcancel()
		if ev, ok := firstErr.Load().(string); ok {
			if lr.Error == "" {
				lr.Error = fmt.Sprintf("multi: %s", ev)
			}
		} else {
			lr.MultiMs = round2(float64(dur.Microseconds()) / 1000.0)
			lr.MultiMbps = round2((float64(total.Load()) * 8.0) / (dur.Seconds() * 1e6))
		}
	}

	return lr
}

func downloadBytes(ctx context.Context, cli *client.Client, lane uint8, total uint64) (int64, error) {
	var hdr [9]byte
	hdr[0] = server.ModeDownload
	binary.BigEndian.PutUint64(hdr[1:9], total)
	if lane == client.LaneSplit {
		r, w, err := cli.OpenSplit(ctx, hdr[:])
		if err != nil {
			return 0, err
		}
		defer r.Close()
		_ = w.Close()
		return io.Copy(io.Discard, r)
	}
	resp, err := cli.OpenStream(ctx, lane, bytes.NewReader(hdr[:]))
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	return io.Copy(io.Discard, resp.Body)
}

func uploadBytes(ctx context.Context, cli *client.Client, lane uint8, total uint64) (int64, error) {
	if lane == client.LaneSplit {
		r, w, err := cli.OpenSplit(ctx, []byte{server.ModeUpload})
		if err != nil {
			return 0, err
		}
		defer r.Close()
		go func() {
			_, _ = io.Copy(w, io.LimitReader(zeroReader{}, int64(total)))
			_ = w.Close()
		}()
		var buf [16]byte
		if _, err := io.ReadFull(r, buf[:]); err != nil {
			return 0, err
		}
		return int64(binary.BigEndian.Uint64(buf[0:8])), nil
	}
	reader := io.MultiReader(
		bytes.NewReader([]byte{server.ModeUpload}),
		io.LimitReader(zeroReader{}, int64(total)),
	)
	resp, err := cli.OpenStream(ctx, lane, reader)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	var buf [16]byte
	if _, err := io.ReadFull(resp.Body, buf[:]); err != nil {
		return 0, err
	}
	return int64(binary.BigEndian.Uint64(buf[0:8])), nil
}

type zeroReader struct{}

func (zeroReader) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = 0x33
	}
	return len(p), nil
}

func round2(v float64) float64 {
	return math.Round(v*100) / 100
}

func FormatSummary(r Report) string {
	var b strings.Builder
	fmt.Fprintf(&b, "l3ap/2 v1 bench (%s, frag=%v)\n", r.ServerName, r.Frag)
	allProbes := true
	for _, p := range r.Probes {
		if !p.OK {
			allProbes = false
			fmt.Fprintf(&b, "  FAIL probe %s status=%d len=%d", p.Label, p.Status, p.Len)
			if p.ErrorClass != "" {
				fmt.Fprintf(&b, " error=%s", p.ErrorClass)
			}
			if p.TimedOut {
				b.WriteString(" timed_out=true")
			}
			if p.Canceled {
				b.WriteString(" canceled=true")
			}
			b.WriteByte('\n')
		}
	}
	if allProbes {
		fmt.Fprintf(&b, "  probes: %d/%d ok (decoy parity + replay rejected)\n", len(r.Probes), len(r.Probes))
	}
	if r.UDPEcho != nil {
		if r.UDPEcho.OK {
			fmt.Fprintf(&b, "  udp relay echo: ok lane=%s rtt=%.2fms target=%s payload=%dB\n", r.UDPEcho.Lane, r.UDPEcho.RTTMs, r.UDPEcho.Target, r.UDPEcho.PayloadBytes)
		} else {
			fmt.Fprintf(&b, "  udp relay echo: FAIL target=%s err=%s\n", r.UDPEcho.Target, r.UDPEcho.Error)
		}
	}
	for _, lr := range []LaneReport{r.H3, r.H2, r.Split} {
		if lr.Error != "" && lr.DownMbps == 0 && lr.RTTAvgMs == 0 {
			fmt.Fprintf(&b, "  %s: ERROR %s\n", lr.Lane, lr.Error)
			continue
		}
		fmt.Fprintf(&b, "  %s: hs=%.1fms rtt=%.1f/%.1f/%.1f/%.1fms (min/p50/p95/max) jitter=%.2fms loss=%d/%d 64k=%v(%.1fms) down=%.2fMbps up=%.2fMbps multi=%.2fMbps",
			lr.Lane, lr.HandshakeMs, lr.RTTMinMs, lr.RTTP50Ms, lr.RTTP95Ms, lr.RTTMaxMs,
			lr.JitterMs, lr.EchoLost, lr.EchoSent, lr.Freeze64KOk, lr.Freeze64KMs,
			lr.DownMbps, lr.UpMbps, lr.MultiMbps)
		if lr.Error != "" {
			fmt.Fprintf(&b, " [err: %s]", lr.Error)
		}
		b.WriteByte('\n')
	}
	return b.String()
}
