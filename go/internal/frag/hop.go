package frag

import (
	"crypto/rand"
	"math/big"
	"sync"
)

// PortHopper rotates UDP destination ports across a configured pool when
// establishing or recovering h3 connections to evade per-port UDP throttling.
type PortHopper struct {
	mu    sync.Mutex
	ports []int
	idx   int
}

func NewPortHopper(ports []int) *PortHopper {
	if len(ports) == 0 {
		return &PortHopper{}
	}
	cp := make([]int, len(ports))
	copy(cp, ports)
	start := 0
	if n, err := rand.Int(rand.Reader, big.NewInt(int64(len(cp)))); err == nil {
		start = int(n.Int64())
	}
	return &PortHopper{ports: cp, idx: start}
}

func (h *PortHopper) Enabled() bool {
	return h != nil && len(h.ports) > 0
}

func (h *PortHopper) Current() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.ports) == 0 {
		return 0
	}
	return h.ports[h.idx%len(h.ports)]
}

func (h *PortHopper) Next() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.ports) == 0 {
		return 0
	}
	h.idx = (h.idx + 1) % len(h.ports)
	return h.ports[h.idx]
}
