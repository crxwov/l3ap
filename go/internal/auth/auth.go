package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/hkdf"
)

const (
	PSKLen        = 32
	SessionIDLen  = 16
	TokenNonceLen = 8
	TokenPlainLen = SessionIDLen + 1 + 4 + 4
	TokenTagLen   = 16
	TokenBinLen   = TokenNonceLen + TokenPlainLen + TokenTagLen
	TokenB64Len   = 66
	AuthSkewSec   = 30
	// ReplayCap retains up to 262144 requests for at least 60 seconds.
	// When full, all authenticated requests are rejected until entries expire.
	ReplayCap   = 1 << 18
	SessionIdle = 600
	// SessionCap limits retained sessions; new sessions are rejected while all slots are live.
	SessionCap = 4096
	CookieName = "__Host-sid"
	infoToken  = "l3ap/2/token-mac"
	infoMask   = "l3ap/2/token-mask"
)

var (
	ErrBadPSK    = errors.New("psk must be 32 bytes")
	ErrBadCookie = errors.New("invalid auth cookie")
)

type BindToken struct {
	Nonce     [TokenNonceLen]byte
	SessionID [SessionIDLen]byte
	Lane      uint8
	Epoch     uint32
	TsSec     uint32
}

type KeyRing struct {
	tokenKey [32]byte
	maskKey  [32]byte
}

func NewKeyRing(psk []byte) (*KeyRing, error) {
	if len(psk) != PSKLen {
		return nil, ErrBadPSK
	}
	kr := &KeyRing{}
	if err := deriveKey(psk, infoToken, kr.tokenKey[:]); err != nil {
		return nil, err
	}
	if err := deriveKey(psk, infoMask, kr.maskKey[:]); err != nil {
		return nil, err
	}
	return kr, nil
}

func deriveKey(psk []byte, info string, dst []byte) error {
	r := hkdf.New(sha256.New, psk, nil, []byte(info))
	_, err := io.ReadFull(r, dst)
	return err
}

func (k *KeyRing) IssueCookieValue(tok BindToken) string {
	var plain [TokenPlainLen]byte
	copy(plain[:SessionIDLen], tok.SessionID[:])
	plain[SessionIDLen] = tok.Lane
	binary.BigEndian.PutUint32(plain[SessionIDLen+1:SessionIDLen+5], tok.Epoch)
	binary.BigEndian.PutUint32(plain[SessionIDLen+5:SessionIDLen+9], tok.TsSec)

	stream := hmacSum(k.maskKey[:], tok.Nonce[:])

	var bin [TokenBinLen]byte
	copy(bin[:TokenNonceLen], tok.Nonce[:])
	for i := 0; i < TokenPlainLen; i++ {
		bin[TokenNonceLen+i] = plain[i] ^ stream[i]
	}
	mac := hmacSum(k.tokenKey[:], bin[:TokenNonceLen+TokenPlainLen])
	copy(bin[TokenNonceLen+TokenPlainLen:], mac[:TokenTagLen])
	return base64.RawURLEncoding.EncodeToString(bin[:])
}

func (k *KeyRing) IssueCookieHeader(sessionID [SessionIDLen]byte, lane uint8, epoch uint32, nowSec uint32) (string, error) {
	var nonce [TokenNonceLen]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return "", err
	}
	val := k.IssueCookieValue(BindToken{
		Nonce:     nonce,
		SessionID: sessionID,
		Lane:      lane,
		Epoch:     epoch,
		TsSec:     nowSec,
	})
	return CookieName + "=" + val, nil
}

func (k *KeyRing) OpenCookieValue(b64 string) (BindToken, [TokenTagLen]byte, bool) {
	var bin [TokenBinLen]byte
	var tag [TokenTagLen]byte
	decoded := false
	if len(b64) == TokenB64Len {
		raw, err := base64.RawURLEncoding.Strict().DecodeString(b64)
		if err == nil && len(raw) == TokenBinLen {
			copy(bin[:], raw)
			decoded = true
		}
	}
	// Always evaluate HMAC over a fixed-size buffer to keep rejection timing uniform.
	mac := hmacSum(k.tokenKey[:], bin[:TokenNonceLen+TokenPlainLen])
	macOK := hmac.Equal(mac[:TokenTagLen], bin[TokenNonceLen+TokenPlainLen:])
	if !decoded || !macOK {
		return BindToken{}, tag, false
	}

	stream := hmacSum(k.maskKey[:], bin[:TokenNonceLen])
	var plain [TokenPlainLen]byte
	for i := 0; i < TokenPlainLen; i++ {
		plain[i] = bin[TokenNonceLen+i] ^ stream[i]
	}
	var out BindToken
	copy(out.Nonce[:], bin[:TokenNonceLen])
	copy(out.SessionID[:], plain[:SessionIDLen])
	out.Lane = plain[SessionIDLen]
	out.Epoch = binary.BigEndian.Uint32(plain[SessionIDLen+1 : SessionIDLen+5])
	out.TsSec = binary.BigEndian.Uint32(plain[SessionIDLen+5 : SessionIDLen+9])
	copy(tag[:], bin[TokenNonceLen+TokenPlainLen:])
	return out, tag, true
}

func hmacSum(key, data []byte) [32]byte {
	h := hmac.New(sha256.New, key)
	h.Write(data)
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

func extractCookieSID(header string) (string, bool) {
	prefix := CookieName + "="
	for {
		part, rest, more := strings.Cut(header, ";")
		s := strings.TrimSpace(part)
		if strings.HasPrefix(s, prefix) {
			return strings.TrimSpace(strings.TrimPrefix(s, prefix)), true
		}
		if !more {
			return "", false
		}
		header = rest
	}
}

func withinSkew(nowSec, tsSec uint32) bool {
	if nowSec >= tsSec {
		return nowSec-tsSec <= AuthSkewSec
	}
	return tsSec-nowSec <= AuthSkewSec
}

type replayKey struct {
	nonce [TokenNonceLen]byte
	tag   [TokenTagLen]byte
}

type replayEntry struct {
	key        replayKey
	expiresSec uint64
}

type sessionEntry struct {
	id          [SessionIDLen]byte
	lastSeenSec uint32
	laneEpoch   [4]uint32
	laneMask    [4]uint64
	laneSeen    [4]bool
	used        bool
}

type Gate struct {
	mu           sync.Mutex
	keys         *KeyRing
	tunnelPath   string
	allowAnyLane bool
	replay       [ReplayCap]replayEntry
	replayHead   int
	replayCount  int
	replayIndex  map[replayKey]struct{}
	sessions     map[[SessionIDLen]byte]*sessionEntry
	lastPruneSec uint32
	rejected     uint64
}

func NewGate(psk []byte, tunnelPath string, allowAnyLane bool) (*Gate, error) {
	kr, err := NewKeyRing(psk)
	if err != nil {
		return nil, err
	}
	if tunnelPath == "" || tunnelPath[0] != '/' {
		tunnelPath = "/api/v1/sync"
	}
	return &Gate{
		keys:         kr,
		tunnelPath:   tunnelPath,
		allowAnyLane: allowAnyLane,
		replayIndex:  make(map[replayKey]struct{}),
		sessions:     make(map[[SessionIDLen]byte]*sessionEntry),
	}, nil
}

func (g *Gate) TunnelPath() string { return g.tunnelPath }

func (g *Gate) Rejected() uint64 {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.rejected
}

func (g *Gate) Inspect(method, path, cookieHeader string, nowSec uint32) (BindToken, bool) {
	if nowSec == 0 {
		nowSec = uint32(time.Now().Unix())
	}
	val, hasCookie := extractCookieSID(cookieHeader)
	tok, tag, tokOK := g.keys.OpenCookieValue(val)

	methodOK := strings.EqualFold(method, "POST") || strings.EqualFold(method, "CONNECT") || strings.EqualFold(method, "GET")
	pathOK := path == g.tunnelPath
	if !methodOK || !pathOK || !hasCookie || !tokOK || tok.Lane >= 4 || !withinSkew(nowSec, tok.TsSec) {
		g.mu.Lock()
		g.rejected++
		g.mu.Unlock()
		return BindToken{}, false
	}

	g.mu.Lock()
	defer g.mu.Unlock()

	if !g.checkAndRecordReplay(tok.Nonce, tag, nowSec) {
		g.rejected++
		return BindToken{}, false
	}

	// Prune expired sessions lazily.
	if s, ok := g.sessions[tok.SessionID]; ok {
		if nowSec > s.lastSeenSec && nowSec-s.lastSeenSec > SessionIdle {
			delete(g.sessions, tok.SessionID)
		}
	}

	sess, exists := g.sessions[tok.SessionID]
	if !exists {
		if !g.allowAnyLane && tok.Lane != 0 {
			g.rejected++
			return BindToken{}, false
		}
		if len(g.sessions) >= SessionCap {
			// Expiration has one-second resolution, so scan at most once per second.
			if g.lastPruneSec != nowSec {
				for id, s := range g.sessions {
					if nowSec > s.lastSeenSec && nowSec-s.lastSeenSec > SessionIdle {
						delete(g.sessions, id)
					}
				}
				g.lastPruneSec = nowSec
			}
			if len(g.sessions) >= SessionCap {
				g.rejected++
				return BindToken{}, false
			}
		}
		sess = &sessionEntry{
			id:          tok.SessionID,
			lastSeenSec: nowSec,
			used:        true,
		}
		sess.laneEpoch[tok.Lane] = tok.Epoch
		sess.laneMask[tok.Lane] = 1
		sess.laneSeen[tok.Lane] = true
		g.sessions[tok.SessionID] = sess
		return tok, true
	}

	if !checkAndMarkEpoch(&sess.laneSeen[tok.Lane], &sess.laneEpoch[tok.Lane], &sess.laneMask[tok.Lane], tok.Epoch) {
		g.rejected++
		return BindToken{}, false
	}
	sess.lastSeenSec = nowSec
	return tok, true
}

// checkAndMarkEpoch implements a 64-epoch sliding window so concurrent streams
// arriving out of order succeed while duplicate or ancient epochs are rejected.
func checkAndMarkEpoch(seen *bool, maxEpoch *uint32, mask *uint64, epoch uint32) bool {
	if !*seen {
		*seen = true
		*maxEpoch = epoch
		*mask = 1
		return true
	}
	if epoch > *maxEpoch {
		shift := epoch - *maxEpoch
		if shift >= 64 {
			*mask = 1
		} else {
			*mask = (*mask << shift) | 1
		}
		*maxEpoch = epoch
		return true
	}
	diff := *maxEpoch - epoch
	if diff >= 64 {
		return false
	}
	bit := uint64(1) << diff
	if *mask&bit != 0 {
		return false
	}
	*mask |= bit
	return true
}

func (g *Gate) checkAndRecordReplay(nonce [TokenNonceLen]byte, tag [TokenTagLen]byte, nowSec uint32) bool {
	now := uint64(nowSec)
	for g.replayCount > 0 && g.replay[g.replayHead].expiresSec < now {
		delete(g.replayIndex, g.replay[g.replayHead].key)
		g.replayHead = (g.replayHead + 1) % ReplayCap
		g.replayCount--
	}
	key := replayKey{nonce: nonce, tag: tag}
	if _, exists := g.replayIndex[key]; exists || g.replayCount == ReplayCap {
		return false
	}
	expires := now + AuthSkewSec*2
	if g.replayCount > 0 {
		last := (g.replayHead + g.replayCount - 1) % ReplayCap
		// Keep the expiration queue ordered if the wall clock moves backwards.
		if g.replay[last].expiresSec > expires {
			expires = g.replay[last].expiresSec
		}
	}
	tail := (g.replayHead + g.replayCount) % ReplayCap
	g.replay[tail] = replayEntry{key: key, expiresSec: expires}
	g.replayIndex[key] = struct{}{}
	g.replayCount++
	return true
}

func NewSessionID() ([SessionIDLen]byte, error) {
	var id [SessionIDLen]byte
	_, err := rand.Read(id[:])
	return id, err
}
