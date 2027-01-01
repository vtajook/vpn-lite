package main

import (
	"bufio"
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	mrand "math/rand"
	"net"
	"slices"
	"sync"
	"time"
)

// Telegram proxy (MTProto proxy) wire protocol: the obfuscated2 transport, optionally wrapped in
// "fake TLS" so that the connection looks like an ordinary HTTPS session to a real website.
// Every account has its own secret, so the secret a client proves identifies the account
// and the panel can count, limit and cut each account separately.
//
//   https://core.telegram.org/mtproto/mtproto-transports#transport-obfuscation
//   https://core.telegram.org/mtproto/mtproto-transports#transport-obfuscation (secrets: dd / ee prefixes)

const (
	mtRecCCS  = 0x14
	mtRecHS   = 0x16
	mtRecApp  = 0x17
	mtMaxRec  = 16384
	mtMaxData = mtMaxRec - 5 // one TLS record carries at most this much of the tunnel stream

	mtSkew = 15 * time.Minute // how far a client clock may be off (and how long a hello is replayable)
)

var (
	mtTagPadded = [4]byte{0xdd, 0xdd, 0xdd, 0xdd}
	mtTagInter  = [4]byte{0xee, 0xee, 0xee, 0xee}
	mtTagAbr    = [4]byte{0xef, 0xef, 0xef, 0xef}
)

// mtDCAddrs: the public addresses of Telegram's data centres (the proxy connects to them directly).
var mtDCAddrs = map[int][]string{
	1:   {"149.154.175.50:443"},
	2:   {"149.154.167.51:443", "95.161.76.100:443"},
	3:   {"149.154.175.100:443"},
	4:   {"149.154.167.91:443"},
	5:   {"149.154.171.5:443"},
	203: {"91.105.192.100:443"},
}

// mtDial connects to a Telegram address (replaced in tests).
var mtDial = func(addr string) (net.Conn, error) {
	return (&net.Dialer{Timeout: 8 * time.Second, KeepAlive: 30 * time.Second}).Dial("tcp4", addr)
}

// mtSecret is the account's proxy secret: derived, not stored, so every existing account has
// one at once and changing the account's password revokes the old link.
func mtSecret(master []byte, inbound int, username, password string) [16]byte {
	m := hmac.New(sha256.New, master)
	fmt.Fprintf(m, "mtproxy1|%d|%s|%s", inbound, username, password)
	var out [16]byte
	copy(out[:], m.Sum(nil))
	return out
}

// ---------------------------------------------------------------- fake TLS, server side

type mtClientHello struct {
	random  [32]byte
	zeroed  []byte // the whole record with the random field zeroed (what the client signed)
	session []byte
	cipher  uint16
	sni     []string
}

var errMtBadHello = errors.New("bad client hello")

// mtReadClientHello reads one TLS ClientHello (possibly split in several records). Every byte
// taken from r is also appended to *raw so that a failed handshake can be replayed to the
// real website.
func mtReadClientHello(r io.Reader, raw *[]byte) (*mtClientHello, error) {
	take := func(n int) ([]byte, error) {
		b := make([]byte, n)
		if _, err := io.ReadFull(r, b); err != nil {
			return nil, err
		}
		*raw = append(*raw, b...)
		return b, nil
	}
	var hs []byte
	done := false
	for frag := 0; frag < 10 && !done; frag++ {
		hdr, err := take(5)
		if err != nil {
			return nil, err
		}
		if hdr[0] != mtRecHS || hdr[1] != 3 || hdr[2] != 1 {
			return nil, errMtBadHello
		}
		n := int(binary.BigEndian.Uint16(hdr[3:]))
		if n == 0 || n > mtMaxRec {
			return nil, errMtBadHello
		}
		body, err := take(n)
		if err != nil {
			return nil, err
		}
		hs = append(hs, body...)
		if len(hs) >= 4 {
			if hs[0] != 1 {
				return nil, errMtBadHello
			}
			hl := int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3])
			switch {
			case hl > mtMaxRec:
				return nil, errMtBadHello
			case len(hs) == 4+hl:
				done = true
			case len(hs) > 4+hl:
				return nil, errMtBadHello
			}
		}
	}
	if !done {
		return nil, errMtBadHello
	}
	rec := make([]byte, 0, 5+len(hs))
	rec = append(rec, mtRecHS, 3, 1, byte(len(hs)>>8), byte(len(hs)))
	rec = append(rec, hs...)

	h := &mtClientHello{}
	p := hs[4:]
	off := 0
	need := func(n int) []byte {
		if n < 0 || off+n > len(p) {
			return nil
		}
		b := p[off : off+n]
		off += n
		return b
	}
	if need(2) == nil {
		return nil, errMtBadHello
	}
	rnd := need(32)
	if rnd == nil {
		return nil, errMtBadHello
	}
	copy(h.random[:], rnd)
	sl := need(1)
	if sl == nil {
		return nil, errMtBadHello
	}
	sid := need(int(sl[0]))
	if sid == nil && sl[0] != 0 {
		return nil, errMtBadHello
	}
	h.session = append([]byte(nil), sid...)
	cl := need(2)
	if cl == nil {
		return nil, errMtBadHello
	}
	cs := need(int(binary.BigEndian.Uint16(cl)))
	if cs == nil {
		return nil, errMtBadHello
	}
	for i := 0; i+1 < len(cs) && h.cipher == 0; i += 2 { // the first cipher that is not a GREASE value
		if c := binary.BigEndian.Uint16(cs[i:]); c&0x0f0f != 0x0a0a {
			h.cipher = c
		}
	}
	if h.cipher == 0 {
		return nil, errMtBadHello
	}
	cm := need(1)
	if cm == nil || need(int(cm[0])) == nil && cm[0] != 0 {
		return nil, errMtBadHello
	}
	if el := need(2); el != nil {
		if ext := need(int(binary.BigEndian.Uint16(el))); ext != nil {
			h.sni = mtParseSNI(ext)
		}
	}
	z := append([]byte(nil), rec...)
	for i := 11; i < 43; i++ { // record header 5 + handshake header 4 + version 2
		z[i] = 0
	}
	h.zeroed = z
	return h, nil
}

func mtParseSNI(ext []byte) []string {
	for len(ext) >= 4 {
		typ := binary.BigEndian.Uint16(ext)
		n := int(binary.BigEndian.Uint16(ext[2:]))
		if 4+n > len(ext) {
			return nil
		}
		data := ext[4 : 4+n]
		ext = ext[4+n:]
		if typ != 0 || len(data) < 3 {
			continue
		}
		list := data[2:]
		var names []string
		for len(list) >= 3 {
			l := int(binary.BigEndian.Uint16(list[1:]))
			if 3+l > len(list) {
				break
			}
			if list[0] == 0 {
				names = append(names, string(list[3:3+l]))
			}
			list = list[3+l:]
		}
		return names
	}
	return nil
}

// mtHelloMAC is the value the client puts in its random field for a secret: the HMAC of the
// hello with that field zeroed, xor-ed with the current time in the last four bytes.
func mtHelloMAC(secret []byte, zeroed []byte, ts uint32) (out [32]byte) {
	m := hmac.New(sha256.New, secret)
	m.Write(zeroed)
	copy(out[:], m.Sum(nil))
	var t [4]byte
	binary.LittleEndian.PutUint32(t[:], ts)
	for i := 0; i < 4; i++ {
		out[28+i] ^= t[i]
	}
	return out
}

// check reports whether the hello was signed with secret within the allowed clock skew.
func (h *mtClientHello) check(secret []byte, now time.Time) bool {
	m := hmac.New(sha256.New, secret)
	m.Write(h.zeroed)
	sum := m.Sum(nil)
	for i := range sum {
		sum[i] ^= h.random[i]
	}
	var zero [28]byte
	if subtle.ConstantTimeCompare(sum[:28], zero[:]) != 1 {
		return false
	}
	d := now.Sub(time.Unix(int64(binary.LittleEndian.Uint32(sum[28:])), 0))
	if d < 0 {
		d = -d
	}
	return d <= mtSkew
}

// mtServerHello builds what a real TLS 1.3 server answers with: ServerHello, a change-cipher
// record and one application-data record that stands in for the certificate. The random
// field of the ServerHello carries the proof that the server knows the secret.
func mtServerHello(secret []byte, h *mtClientHello) []byte {
	var body bytes.Buffer
	body.Write([]byte{3, 3})
	body.Write(make([]byte, 32))
	body.WriteByte(byte(len(h.session)))
	body.Write(h.session)
	binary.Write(&body, binary.BigEndian, h.cipher)
	body.Write([]byte{0x00, // no compression
		0x00, 0x2e, // 46 bytes of extensions
		0x00, 0x2b, 0x00, 0x02, 0x03, 0x04, // supported_versions: TLS 1.3
		0x00, 0x33, 0x00, 0x24, 0x00, 0x1d, 0x00, 0x20}) // key_share: x25519, 32 bytes
	if k, err := ecdh.X25519().GenerateKey(rand.Reader); err == nil {
		body.Write(k.PublicKey().Bytes())
	} else {
		body.Write(make([]byte, 32))
	}
	msg := []byte{0x02, byte(body.Len() >> 16), byte(body.Len() >> 8), byte(body.Len())}
	msg = append(msg, body.Bytes()...)

	var out bytes.Buffer
	out.Write([]byte{mtRecHS, 3, 3, byte(len(msg) >> 8), byte(len(msg))})
	out.Write(msg)
	out.Write([]byte{mtRecCCS, 3, 3, 0, 1, 1})
	noise := make([]byte, 2500+mrand.Intn(2200))
	rand.Read(noise)
	out.Write([]byte{mtRecApp, 3, 3, byte(len(noise) >> 8), byte(len(noise))})
	out.Write(noise)

	pkt := out.Bytes()
	m := hmac.New(sha256.New, secret)
	m.Write(h.random[:])
	m.Write(pkt)
	copy(pkt[11:], m.Sum(nil))
	return pkt
}

// mtTLSStream carries the tunnel stream inside TLS application-data records.
type mtTLSStream struct {
	c    net.Conn
	br   *bufio.Reader
	pend []byte
	rbuf []byte
	wbuf []byte
}

func newMtTLSStream(c net.Conn, br *bufio.Reader) *mtTLSStream {
	return &mtTLSStream{c: c, br: br, wbuf: make([]byte, mtMaxRec)}
}

func (t *mtTLSStream) Read(p []byte) (int, error) {
	for len(t.pend) == 0 {
		var hdr [5]byte
		if _, err := io.ReadFull(t.br, hdr[:]); err != nil {
			return 0, err
		}
		n := int(binary.BigEndian.Uint16(hdr[3:]))
		if n > mtMaxRec+256 {
			return 0, errors.New("tls record too large")
		}
		if cap(t.rbuf) < n {
			t.rbuf = make([]byte, n)
		}
		buf := t.rbuf[:n]
		if _, err := io.ReadFull(t.br, buf); err != nil {
			return 0, err
		}
		switch hdr[0] {
		case mtRecApp:
			t.pend = buf
		case mtRecCCS:
		default:
			return 0, fmt.Errorf("unexpected tls record %#x", hdr[0])
		}
	}
	n := copy(p, t.pend)
	t.pend = t.pend[n:]
	return n, nil
}

func (t *mtTLSStream) Write(p []byte) (int, error) {
	total := 0
	for len(p) > 0 {
		n := len(p)
		if n > mtMaxData {
			n = mtMaxData
		}
		b := t.wbuf[:5+n]
		b[0], b[1], b[2] = mtRecApp, 3, 3
		binary.BigEndian.PutUint16(b[3:], uint16(n))
		copy(b[5:], p[:n])
		if _, err := t.c.Write(b); err != nil {
			return total, err
		}
		p = p[n:]
		total += n
	}
	return total, nil
}

// ---------------------------------------------------------------- obfuscated2

type mtFrame [64]byte

func mtCipher(key, iv, secret []byte) cipher.Stream {
	if secret != nil {
		h := sha256.New()
		h.Write(key)
		h.Write(secret)
		key = h.Sum(nil)
	}
	b, _ := aes.NewCipher(key)
	return cipher.NewCTR(b, iv)
}

// mtClientFrame: the client's 64-byte handshake, decoded with one account's secret. dec decrypts
// what the client sends from now on, enc encrypts what is sent back to it.
func mtClientFrame(f *mtFrame, secret []byte) (dec, enc cipher.Stream, tag [4]byte, dc int, ok bool) {
	w := *f
	dec = mtCipher(w[8:40], w[40:56], secret)
	rev := w
	slices.Reverse(rev[8:56])
	enc = mtCipher(rev[8:40], rev[40:56], secret)
	dec.XORKeyStream(w[:], w[:])
	copy(tag[:], w[56:60])
	ok = tag == mtTagPadded || tag == mtTagInter || tag == mtTagAbr
	dc = int(int16(binary.LittleEndian.Uint16(w[60:62])))
	return
}

// mtFrameMatches is the cheap test used when the secret is unknown (plain, non-TLS clients):
// only the four tag bytes are decrypted.
func mtFrameMatches(f *mtFrame, secret []byte) bool {
	h := sha256.New()
	h.Write(f[8:40])
	h.Write(secret)
	b, _ := aes.NewCipher(h.Sum(nil))
	// the tag sits in the fourth 16-byte block (bytes 56..63): decrypt that block only
	ctr := make([]byte, 16)
	copy(ctr, f[40:56])
	for i := 0; i < 3; i++ { // counter + 3
		for j := 15; j >= 0; j-- {
			ctr[j]++
			if ctr[j] != 0 {
				break
			}
		}
	}
	ks := make([]byte, 16)
	b.Encrypt(ks, ctr)
	var tag [4]byte
	for i := 0; i < 4; i++ {
		tag[i] = f[56+i] ^ ks[8+i]
	}
	return tag == mtTagPadded || tag == mtTagInter || tag == mtTagAbr
}

// mtDCFrame makes the proxy's own handshake towards a Telegram data centre (no secret there).
func mtDCFrame(dc int, tag [4]byte) (out mtFrame, enc, dec cipher.Stream) {
	var f mtFrame
	for {
		rand.Read(f[:])
		if f[0] == 0xef {
			continue
		}
		switch binary.LittleEndian.Uint32(f[:4]) {
		case 0x44414548, 0x54534f50, 0x20544547, 0x4954504f, 0x02010316, 0xdddddddd, 0xeeeeeeee:
			continue
		}
		if f[4]|f[5]|f[6]|f[7] == 0 {
			continue
		}
		break
	}
	copy(f[56:60], tag[:])
	binary.LittleEndian.PutUint16(f[60:62], uint16(int16(dc)))
	plain := f
	enc = mtCipher(f[8:40], f[40:56], nil)
	rev := f
	slices.Reverse(rev[8:56])
	dec = mtCipher(rev[8:40], rev[40:56], nil)
	enc.XORKeyStream(f[:], f[:])
	copy(f[8:56], plain[8:56])
	return f, enc, dec
}

// ---------------------------------------------------------------- speed limiter

// mtBucket limits one direction of one session (bytes per second, 0 = unlimited). It is shared
// by all the connections of that session.
type mtBucket struct {
	mu     sync.Mutex
	rate   float64
	tokens float64
	last   time.Time
}

func (b *mtBucket) set(bytesPerSec float64) {
	b.mu.Lock()
	b.rate = bytesPerSec
	b.mu.Unlock()
}

func (b *mtBucket) wait(n int) {
	b.mu.Lock()
	if b.rate <= 0 {
		b.mu.Unlock()
		return
	}
	now := time.Now()
	burst := b.rate / 5
	if burst < 16384 {
		burst = 16384
	}
	if b.last.IsZero() {
		b.tokens = burst
	} else {
		b.tokens += now.Sub(b.last).Seconds() * b.rate
		if b.tokens > burst {
			b.tokens = burst
		}
	}
	b.last = now
	b.tokens -= float64(n)
	var d time.Duration
	if b.tokens < 0 {
		d = time.Duration(-b.tokens / b.rate * float64(time.Second))
	}
	b.mu.Unlock()
	if d > 0 {
		time.Sleep(d)
	}
}
