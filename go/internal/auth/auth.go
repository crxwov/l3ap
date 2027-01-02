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
	AuthSkewSec   = 120
	// ReplayCap retains up to 262144 requests for at least 60 seconds.
	// When full, all authenticated requests are rejected until entries expire.
	ReplayCap        = 1 << 18
	MaxReplayPerCred = 16384
	SessionIdle      = 600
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
	// Evaluate both HMACs over fixed-size inputs before rejecting a cookie.
	mac := hmacSum(k.tokenKey[:], bin[:TokenNonceLen+TokenPlainLen])
	macOK := hmac.Equal(mac[:TokenTagLen], bin[TokenNonceLen+TokenPlainLen:])
	stream := hmacSum(k.maskKey[:], bin[:TokenNonceLen])
	if !decoded || !macOK {
		return BindToken{}, tag, false
	}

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
	credID     string
	expiresSec uint64
}

type Credential struct {
	ID        string
	AccountID string
	PSK       []byte
}

type CredentialSnapshot struct {
	ID        string
	AccountID string
	PSKHash   [32]byte
}

type credEntry struct {
	id        string
	accountID string
	pskHash   [32]byte
	keys      *KeyRing
}

type sessionEntry struct {
	id          [SessionIDLen]byte
	credID      string
	lastSeenSec uint32
	laneEpoch   [4]uint32
	laneMask    [4]uint64
	laneSeen    [4]bool
	used        bool
}

type Gate struct {
	mu           sync.Mutex
	creds        []credEntry
	tunnelPath   string
	allowAnyLane bool
	replay       [ReplayCap]replayEntry
	replayHead   int
	replayCount  int
	replayIndex  map[replayKey]struct{}
	replayByCred map[string]int
	sessions     map[[SessionIDLen]byte]*sessionEntry
	lastPruneSec uint32
	rejected     uint64
}

func NewGate(psk []byte, tunnelPath string, allowAnyLane bool) (*Gate, error) {
	return NewMultiKeyGate([]Credential{{ID: "default", AccountID: "default", PSK: psk}}, tunnelPath, allowAnyLane)
}

func NewMultiKeyGate(creds []Credential, tunnelPath string, allowAnyLane bool) (*Gate, error) {
	if len(creds) == 0 {
		return nil, errors.New("at least one credential is required")
	}
	entries := make([]credEntry, 0, len(creds))
	seen := make(map[string]struct{}, len(creds))
	for _, c := range creds {
		if c.ID == "" {
			return nil, errors.New("credential id must not be empty")
		}
		if _, dup := seen[c.ID]; dup {
			return nil, errors.New("duplicate credential id")
		}
		kr, err := NewKeyRing(c.PSK)
		if err != nil {
			return nil, err
		}
		accountID := c.AccountID
		if accountID == "" {
			accountID = c.ID
		}
		seen[c.ID] = struct{}{}
		entries = append(entries, credEntry{id: c.ID, accountID: accountID, pskHash: sha256.Sum256(c.PSK), keys: kr})
	}
	if tunnelPath == "" || tunnelPath[0] != '/' {
		tunnelPath = "/api/v1/sync"
	}
	return &Gate{
		creds:        entries,
		tunnelPath:   tunnelPath,
		allowAnyLane: allowAnyLane,
		replayIndex:  make(map[replayKey]struct{}),
		replayByCred: make(map[string]int),
		sessions:     make(map[[SessionIDLen]byte]*sessionEntry),
	}, nil
}

func (g *Gate) AddCredential(c Credential) error {
	if c.ID == "" {
		return errors.New("credential id must not be empty")
	}
	kr, err := NewKeyRing(c.PSK)
	if err != nil {
		return err
	}
	accountID := c.AccountID
	if accountID == "" {
		accountID = c.ID
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	for _, existing := range g.creds {
		if existing.id == c.ID {
			return errors.New("duplicate credential id")
		}
	}
	next := make([]credEntry, len(g.creds)+1)
	copy(next, g.creds)
	next[len(g.creds)] = credEntry{id: c.ID, accountID: accountID, pskHash: sha256.Sum256(c.PSK), keys: kr}
	g.creds = next
	return nil
}

func (g *Gate) RevokeCredential(id string) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	idx := -1
	for i, c := range g.creds {
		if c.id == id {
			idx = i
			break
		}
	}
	if idx < 0 {
		return false
	}
	next := make([]credEntry, 0, len(g.creds)-1)
	next = append(next, g.creds[:idx]...)
	next = append(next, g.creds[idx+1:]...)
	g.creds = next
	for sid, sess := range g.sessions {
		if sess.credID == id {
			delete(g.sessions, sid)
		}
	}
	return true
}

func (g *Gate) CredentialSnapshots() []CredentialSnapshot {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := make([]CredentialSnapshot, len(g.creds))
	for i, c := range g.creds {
		out[i] = CredentialSnapshot{ID: c.id, AccountID: c.accountID, PSKHash: c.pskHash}
	}
	return out
}

func (g *Gate) CredentialIDs() []string {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := make([]string, len(g.creds))
	for i, c := range g.creds {
		out[i] = c.id
	}
	return out
}

func (g *Gate) TunnelPath() string { return g.tunnelPath }

func (g *Gate) Rejected() uint64 {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.rejected
}

func (g *Gate) Inspect(method, path, cookieHeader string, nowSec uint32) (BindToken, bool) {
	tok, _, _, ok := g.InspectWithSubject(method, path, cookieHeader, nowSec)
	return tok, ok
}

func (g *Gate) InspectWithSubject(method, path, cookieHeader string, nowSec uint32) (BindToken, string, string, bool) {
	if nowSec == 0 {
		nowSec = uint32(time.Now().Unix())
	}
	val, hasCookie := extractCookieSID(cookieHeader)

	methodOK := strings.EqualFold(method, "POST") || strings.EqualFold(method, "CONNECT") || strings.EqualFold(method, "GET")
	pathOK := path == g.tunnelPath
	if !methodOK || !pathOK || !hasCookie || len(val) != TokenB64Len {
		g.mu.Lock()
		g.rejected++
		g.mu.Unlock()
		return BindToken{}, "", "", false
	}

	g.mu.Lock()
	creds := g.creds
	g.mu.Unlock()

	var (
		tok              BindToken
		tag              [TokenTagLen]byte
		tokOK            bool
		matchedCredID    string
		matchedAccountID string
	)
	// Evaluate all active key rings to avoid leaking the matching key index via timing.
	for _, c := range creds {
		t, tg, ok := c.keys.OpenCookieValue(val)
		if ok && !tokOK {
			tok = t
			tag = tg
			tokOK = true
			matchedCredID = c.id
			matchedAccountID = c.accountID
		}
	}

	if !tokOK || tok.Lane >= 4 || !withinSkew(nowSec, tok.TsSec) {
		g.mu.Lock()
		g.rejected++
		g.mu.Unlock()
		return BindToken{}, "", "", false
	}

	g.mu.Lock()
	defer g.mu.Unlock()

	// Recheck credential presence in case RevokeCredential raced with cookie verification.
	stillActive := false
	for _, c := range g.creds {
		if c.id == matchedCredID {
			stillActive = true
			break
		}
	}
	if !stillActive {
		g.rejected++
		return BindToken{}, "", "", false
	}

	if !g.checkAndRecordReplayForCred(tok.Nonce, tag, matchedCredID, nowSec) {
		g.rejected++
		return BindToken{}, "", "", false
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
			return BindToken{}, "", "", false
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
				return BindToken{}, "", "", false
			}
		}
		sess = &sessionEntry{
			id:          tok.SessionID,
			credID:      matchedCredID,
			lastSeenSec: nowSec,
			used:        true,
		}
		sess.laneEpoch[tok.Lane] = tok.Epoch
		sess.laneMask[tok.Lane] = 1
		sess.laneSeen[tok.Lane] = true
		g.sessions[tok.SessionID] = sess
		return tok, matchedCredID, matchedAccountID, true
	}

	if sess.credID != matchedCredID {
		g.rejected++
		return BindToken{}, "", "", false
	}
	if !checkAndMarkEpoch(&sess.laneSeen[tok.Lane], &sess.laneEpoch[tok.Lane], &sess.laneMask[tok.Lane], tok.Epoch) {
		g.rejected++
		return BindToken{}, "", "", false
	}
	sess.lastSeenSec = nowSec
	return tok, matchedCredID, matchedAccountID, true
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
	return g.checkAndRecordReplayForCred(nonce, tag, "", nowSec)
}

func (g *Gate) checkAndRecordReplayForCred(nonce [TokenNonceLen]byte, tag [TokenTagLen]byte, credID string, nowSec uint32) bool {
	now := uint64(nowSec)
	for g.replayCount > 0 && g.replay[g.replayHead].expiresSec < now {
		evicted := g.replay[g.replayHead]
		delete(g.replayIndex, evicted.key)
		if evicted.credID != "" && g.replayByCred != nil {
			if n := g.replayByCred[evicted.credID]; n <= 1 {
				delete(g.replayByCred, evicted.credID)
			} else {
				g.replayByCred[evicted.credID] = n - 1
			}
		}
		g.replayHead = (g.replayHead + 1) % ReplayCap
		g.replayCount--
	}
	key := replayKey{nonce: nonce, tag: tag}
	if _, exists := g.replayIndex[key]; exists || g.replayCount == ReplayCap {
		return false
	}
	if credID != "" && len(g.creds) > 1 && g.replayByCred != nil && g.replayByCred[credID] >= MaxReplayPerCred {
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
	g.replay[tail] = replayEntry{key: key, credID: credID, expiresSec: expires}
	g.replayIndex[key] = struct{}{}
	if credID != "" {
		if g.replayByCred == nil {
			g.replayByCred = make(map[string]int)
		}
		g.replayByCred[credID]++
	}
	g.replayCount++
	return true
}

func NewSessionID() ([SessionIDLen]byte, error) {
	var id [SessionIDLen]byte
	_, err := rand.Read(id[:])
	return id, err
}
