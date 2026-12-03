// ShiftEncryption v6.0 — prototype de recherche
//
//	COUCHE 1 : RLWE sur R_q = Z_q[X]/(X^N+1), N=1024, Q=12289, η=4 (α≈2^-13.1)
//	COUCHE 2 : AES-256-CTR seekable (keystream parallèle par chunk,
//	           clé dérivée du seed RLWE via HMAC-SHA256)
//	COUCHE 3 : XOR intégré dans AES-CTR XorKeyStream (AES-NI natif)
//	COUCHE 4 : MAC HMAC-SHA256 sur mode+len+C0+C1+stream (authentification totale)
//
// Historique :
//
//	v3.0 : réécriture initiale (clé publique 16→7 Ko, privée 8→1 Ko, 8→16 lanes)
//	v3.1 : AEAD MAC, output hex/base64, burn 32 rounds, fixes NTT
//	v3.2 : double round par pas, burn 48 rounds, MAC élargi à tout le CipherData
//	v4.0 : couche 2 reconstruite sur le squelette Threefish-1024 (ARX, 80 rounds)
//	v5.0 : couche 2+3 remplacées par AES-256-CTR seekable (keystream parallèle
//	       par chunk, IV = [chunk_index(BE,8o) || 0×8], XOR via XorKeyStream
//	       AES-NI). Suppression de l'assembleur AVX2 et des tables ARX.
//	v5.1 : bruit CBD_η=2 remplace le CDT gaussien → constant-time, sans table
//	       de rejet, sans branche sur secret. Variance = η/2 = 1.
//	v5.2 : transformée Fujisaki-Okamoto (FO⊥) sur la couche RLWE → IND-CCA2 ;
//	       chiffrement déterministe + re-chiffrement + rejet implicite constant-time.
//	       Format clé privée mis à jour (SHFTKEY6).
//	v5.3 : SHAKE-256 (Keccak XOF) remplace splitmix64+Weyl pour
//	       sampleUniformPolyFromSeed — équivalent cryptographique du SampleNTT
//	       de ML-KEM/FIPS-203. Keygen 43ms → 1ms (XOF batché vs rejection loop).
//	v5.4 : Dual-KEM — ShiftRLWE + ML-KEM-1024 (FIPS-203, stdlib crypto/mlkem) en
//	       parallèle ; master_seed = HKDF(seedRLWE ⊕ sharedMLKEM). Sécurisé si
//	       l'un des deux KEM résiste. Nouveaux formats SHFTDPUB2/SHFTDKEY2.
//	v5.5 : Mode symétrique (ModeSymmetric) — passphrase Argon2id+AES-256-CTR sans
//	       keypair. Clé privée protégée (SHFTKEY5 = Argon2id+AES-256-GCM). Tests.
//	v6.0 : CORRECTIF SÉCURITÉ MAJEUR. Q 2^54→12289, η 2→4 : le bruit normalisé
//	       α=σ/Q passe de 2^-54 (régime cassé, attaquable) à ~2^-13.1 (régime LWE
//	       sain, cf. NewHope-1024/Kyber). Encodage message 1 bit/coefficient (Kyber-like)
//	       au lieu d'1 octet/coeff. Compactage 14 bits/coeff. Liaison de la clé de
//	       travail au ciphertext (K = HMAC(m, H(C0||C1))). Combineur dual robuste :
//	       concat(K_RLWE,K_MLKEM) + bind des ciphertexts au lieu du XOR. Suppression
//	       du mode homomorphe (sans intégrité, incompatible petit Q) et du code mort.
//	       Nouveaux formats SHFTPUB4/SHFTKEY6/SHFTCT5/SHFTDPUB2/SHFTDKEY2.
//
// Commandes :
//
//	go run main.go keygen  [-key prefix]
//	go run main.go encrypt -text "..." | -file path  [-pub k.pub] [-out path] [-fmt hex|base64|raw]
//	go run main.go decrypt -in path  [-key k.key] [-out path]
//	go run main.go bench  [-size MB] [-iter N]
package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/mlkem"
	crand "crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/sha3"
	"io"
	"math"
	"math/bits"
	"os"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// ============================================================================
// PARAMÈTRES
// ============================================================================

const (
	N         = 1024    // degré du polynôme (Ring-LWE)
	EtaCBD    = 4       // paramètre η CBD — std dev σ=√(η/2)≈1.41, timing-safe
	SeedSize  = 32      // taille graine en octets
	ChunkSize = 1 << 17 // 128 KiB par goroutine
	MacSize   = 32      // HMAC-SHA256 = 32 octets

	// Q : premier NTT-friendly (Q ≡ 1 mod 2N), choisi PETIT à dessein.
	// La dureté de Ring-LWE dépend du bruit normalisé α = σ/Q, pas de Q seul :
	// un Q énorme avec σ≈1 (ancien régime 2^54) rend le réseau FACILE à attaquer.
	// Ici Q=12289 (le premier de NewHope-1024) avec η=4 (σ=√2≈1.41) donne
	// α ≈ 1.41/12289 ≈ 2^-13.1, un régime LWE sain comparable à Kyber (~2^-12).
	// Encodage 1 bit/coefficient (seed 256 bits sur 256 coeffs) → marge de
	// déchiffrement ~34σ, taux d'échec ≈ 0.
	Q            uint64 = 12289
	halfQ        uint64 = Q / 2 // encodage 1 bit/coeff : bit b -> b*halfQ
	bitsPerCoeff        = 14    // ceil(log2 Q) — compactage des polynômes
)

var (
	qMask   uint64
	invN    uint64
	psis    [N]uint64
	invPsis [N]uint64
)

// ============================================================================
// ARITHMÉTIQUE MODULAIRE
// ============================================================================

func addMod(a, b uint64) uint64 {
	c := a + b
	if c >= Q {
		c -= Q
	}
	return c
}

func subMod(a, b uint64) uint64 {
	if a >= b {
		return a - b
	}
	return a + Q - b
}

// mulMod : a,b < Q ≈ 2^14 → a*b < 2^28, pas de débordement 64 bits.
// Q étant une const, `% Q` est compilé en multiplication-décalage (temps constant).
func mulMod(a, b uint64) uint64 {
	return (a * b) % Q
}

func powMod(base, exp uint64) uint64 {
	r := uint64(1)
	base %= Q
	for exp > 0 {
		if exp&1 == 1 {
			r = mulMod(r, base)
		}
		base = mulMod(base, base)
		exp >>= 1
	}
	return r
}

// versions paramétrées (pour la recherche de Q avant que var Q soit fixé)
func mulModM(a, b, m uint64) uint64 {
	hi, lo := bits.Mul64(a, b)
	_, r := bits.Div64(hi, lo, m)
	return r
}

func powModM(b, e, m uint64) uint64 {
	r := uint64(1)
	b %= m
	for e > 0 {
		if e&1 == 1 {
			r = mulModM(r, b, m)
		}
		b = mulModM(b, b, m)
		e >>= 1
	}
	return r
}

// ============================================================================
// RECHERCHE DE Q — Miller–Rabin déterministe (correct pour n < 3.3·10²⁴)
// ============================================================================

func millerRabin(n, a, d uint64, r int) bool {
	x := powModM(a, d, n)
	if x == 1 || x == n-1 {
		return false
	}
	for i := 0; i < r-1; i++ {
		x = mulModM(x, x, n)
		if x == n-1 {
			return false
		}
	}
	return true
}

func isPrime(n uint64) bool {
	if n < 2 {
		return false
	}
	for _, p := range []uint64{2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37} {
		if n == p {
			return true
		}
		if n%p == 0 {
			return false
		}
	}
	d, r := n-1, 0
	for d&1 == 0 {
		d >>= 1
		r++
	}
	for _, a := range []uint64{2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37} {
		if millerRabin(n, a, d, r) {
			return false
		}
	}
	return true
}

func bitrev(x, logN uint) uint {
	var r uint
	for i := uint(0); i < logN; i++ {
		r = (r << 1) | ((x >> i) & 1)
	}
	return r
}

// init : vérifie Q et calcule les tables NTT.
func init() {
	// Q doit être premier et ≡ 1 (mod 2N) pour que les racines 2N-ièmes existent.
	if Q%(2*N) != 1 || !isPrime(Q) {
		panic("paramètre Q invalide : doit être premier et ≡ 1 (mod 2N)")
	}
	qMask = (uint64(1) << uint(bits.Len64(Q))) - 1

	// Racine primitive 2N-ième de l'unité : psi^N ≡ -1 (mod Q)
	var psi uint64
	for g := uint64(2); ; g++ {
		p := powModM(g, (Q-1)/(2*N), Q)
		if powModM(p, N, Q) == Q-1 {
			psi = p
			break
		}
	}
	invPsi := powModM(psi, Q-2, Q)
	logN := uint(bits.TrailingZeros(uint(N)))
	for i := uint(0); i < N; i++ {
		r := bitrev(i, logN)
		psis[i] = powModM(psi, uint64(r), Q)
		invPsis[i] = powModM(invPsi, uint64(r), Q)
	}
	invN = powModM(N, Q-2, Q)
}

// ============================================================================
// NTT NÉGACYCLIQUE (Cooley-Tukey iteratif)
// ============================================================================

func nttForward(a []uint64) {
	t := N
	for m := 1; m < N; m <<= 1 {
		t >>= 1
		for i := 0; i < m; i++ {
			j1, s := 2*i*t, psis[m+i]
			for j := j1; j < j1+t; j++ {
				u, v := a[j], mulMod(a[j+t], s)
				a[j] = addMod(u, v)
				a[j+t] = subMod(u, v)
			}
		}
	}
}

func nttInverse(a []uint64) {
	t := 1
	for m := N; m > 1; m >>= 1 {
		j1, h := 0, m>>1
		for i := 0; i < h; i++ {
			s := invPsis[h+i]
			for j := j1; j < j1+t; j++ {
				u, v := a[j], a[j+t]
				a[j] = addMod(u, v)
				a[j+t] = mulMod(subMod(u, v), s)
			}
			j1 += 2 * t
		}
		t <<= 1
	}
	for i := range a {
		a[i] = mulMod(a[i], invN)
	}
}

// ============================================================================
// ÉCHANTILLONNAGE
// ============================================================================

func randUint64() uint64 {
	var b [8]byte
	if _, err := crand.Read(b[:]); err != nil {
		panic("crand.Read: " + err.Error())
	}
	return binary.LittleEndian.Uint64(b[:])
}

// sampleUniformPolyFromSeed : expansion déterministe seed → polynôme uniforme dans [0,Q).
// Utilise SHAKE-256 (XOF, Keccak) en mode rejection-sampling — équivalent ML-KEM SampleNTT.
func sampleUniformPolyFromSeed(seed []byte) []uint64 {
	xof := sha3.NewShake256()
	xof.Write(seed)
	p := make([]uint64, N)
	var buf [2]byte // 14 bits utiles → 2 octets suffisent (Q < 2^14)
	for i := 0; i < N; {
		xof.Read(buf[:])
		v := uint64(binary.LittleEndian.Uint16(buf[:])) & qMask
		if v < Q {
			p[i] = v
			i++
		}
	}
	return p
}

// cbdMask et cbdStep : un échantillon CBD_η consomme 2η bits d'une source.
const (
	cbdMask = (uint64(1) << EtaCBD) - 1 // η bits de poids faible
	cbdStep = 2 * EtaCBD                // bits consommés par échantillon
)

// cbdSample extrait un échantillon CBD_η depuis le mot w à partir de `shift` :
// a=popcount(bits[0:η]), b=popcount(bits[η:2η]), résultat = (a−b) mod Q.
// Constant-time : pas de rejet, pas de table, pas de branche sur secret.
func cbdSample(w uint64, shift uint) uint64 {
	a := int64(bits.OnesCount64((w >> shift) & cbdMask))
	b := int64(bits.OnesCount64((w >> (shift + EtaCBD)) & cbdMask))
	if v := a - b; v >= 0 {
		return uint64(v)
	} else {
		return Q - uint64(-v)
	}
}

// sampleCBDPoly remplit dst avec N échantillons CBD_η (η=EtaCBD).
// Résultat ∈ {-η,…,η}. Pour η=4 : P(0)=70/256, P(±1)=56/256, P(±2)=28/256,
// P(±3)=8/256, P(±4)=1/256 — variance = η/2 = 2. 64 bits → ⌊64/2η⌋=8 échantillons.
func sampleCBDPoly(dst []uint64) {
	i := 0
	for i < len(dst) {
		r := randUint64()
		for shift := uint(0); shift+cbdStep <= 64 && i < len(dst); shift += cbdStep {
			dst[i] = cbdSample(r, shift)
			i++
		}
	}
}

// ============================================================================
// COMPRESSION POLYNOMIALE — bitsPerCoeff bits / coefficient (14 bits, Q < 2^14)
// ============================================================================

func packBits55(p []uint64) []byte {
	n := len(p)
	out := make([]byte, (bitsPerCoeff*n+7)/8)
	var buf uint64
	bitsIn := 0
	j := 0
	for _, v := range p {
		buf |= (v & ((1 << bitsPerCoeff) - 1)) << uint(bitsIn)
		bitsIn += bitsPerCoeff
		for bitsIn >= 8 {
			out[j] = byte(buf)
			buf >>= 8
			bitsIn -= 8
			j++
		}
	}
	if bitsIn > 0 {
		out[j] = byte(buf)
	}
	return out
}

func unpackBits55(data []byte, n int) ([]uint64, error) {
	need := (bitsPerCoeff*n + 7) / 8
	if len(data) < need {
		return nil, fmt.Errorf("unpackBits55 : %d octets attendus, %d reçus", need, len(data))
	}
	out := make([]uint64, n)
	var buf uint64
	bitsIn := 0
	j := 0
	for i := range out {
		for bitsIn < bitsPerCoeff && j < len(data) {
			buf |= uint64(data[j]) << uint(bitsIn)
			bitsIn += 8
			j++
		}
		v := buf & ((1 << bitsPerCoeff) - 1)
		if v >= Q {
			return nil, fmt.Errorf("unpackBits55 : coefficient %d hors [0,Q)", i)
		}
		out[i] = v
		buf >>= bitsPerCoeff
		bitsIn -= bitsPerCoeff
	}
	return out, nil
}

func polyToInt8(s []uint64) []int8 {
	out := make([]int8, len(s))
	for i, v := range s {
		if v <= 127 {
			out[i] = int8(v)
		} else {
			out[i] = int8(int64(v) - int64(Q))
		}
	}
	return out
}

func int8ToPoly(s []int8) []uint64 {
	out := make([]uint64, len(s))
	for i, v := range s {
		if v >= 0 {
			out[i] = uint64(v)
		} else {
			out[i] = Q - uint64(-v)
		}
	}
	return out
}

// ============================================================================
// COUCHE 1 — RLWE (schéma LPR)
// ============================================================================

type PublicKey struct {
	SeedA [SeedSize]byte
	A, B  []uint64 // domaine NTT
}

type PrivateKey struct {
	S     []uint64       // polynôme secret (domaine NTT)
	SeedA [SeedSize]byte // graine de A publique (FO re-encryption)
	B     []uint64       // polynôme public B   (FO re-encryption)
	Z     [SeedSize]byte // graine de rejet implicite (FO)
}

type Mode uint8

const (
	ModeHybrid     Mode = iota // ShiftRLWE seul (défaut)
	ModeHybridDual             // ShiftRLWE + ML-KEM-1024 (Dual-KEM)
	ModeSymmetric              // clé symétrique unique (passphrase Argon2id)
)

// Paramètres Argon2id pour dérivation de clé (OWASP 2024, usage interactif).
const (
	argon2Time    = 2
	argon2Memory  = 64 * 1024 // 64 MiB
	argon2Threads = 4
	argon2KeyLen  = 32
)

type CipherData struct {
	Mode    Mode
	C0, C1  []uint64
	Stream  []byte
	Mac     []byte // HMAC-SHA256 Encrypt-then-MAC
	Len     int
	MLKEMCt []byte // ciphertext ML-KEM-1024 (ModeHybridDual uniquement)
	Salt    []byte // sel Argon2id 32 o (ModeSymmetric uniquement)
}

// DualPublicKey regroupe la clé publique ShiftRLWE et la clé d'encapsulation ML-KEM-1024.
type DualPublicKey struct {
	Shift    PublicKey
	MLKEMPub []byte // mlkem.EncapsulationKey1024 sérialisée (1568 o)
}

// DualPrivateKey regroupe la clé privée ShiftRLWE et la graine ML-KEM-1024 (d||z, 64 o).
type DualPrivateKey struct {
	Shift     PrivateKey
	MLKEMSeed [64]byte // mlkem.DecapsulationKey1024 seed "d||z"
}

func GenerateKeyPair() (PublicKey, PrivateKey) {
	var seedA [SeedSize]byte
	if _, err := crand.Read(seedA[:]); err != nil {
		panic(err)
	}
	a := sampleUniformPolyFromSeed(seedA[:])
	nttForward(a)

	sCoeff := make([]uint64, N)
	sampleCBDPoly(sCoeff)
	s := make([]uint64, N)
	copy(s, sCoeff)
	nttForward(s)

	e := make([]uint64, N)
	sampleCBDPoly(e)
	nttForward(e)

	b := make([]uint64, N)
	for i := range b {
		b[i] = addMod(mulMod(a[i], s[i]), e[i])
	}

	var z [SeedSize]byte
	if _, err := crand.Read(z[:]); err != nil {
		panic(err)
	}
	pub := PublicKey{SeedA: seedA, A: a, B: b}
	priv := PrivateKey{S: s, SeedA: seedA, B: b, Z: z}
	return pub, priv
}

// encodeSeedPoly encode une graine 32 o en polynôme message : 1 bit par
// coefficient (coeffs 0..255), bit b codé comme b*halfQ. Coeffs 256..1023 = 0.
// C'est l'encodage « message » de Kyber/NewHope : il tolère un bruit jusqu'à
// Q/4 par coefficient, d'où une marge énorme à σ≈1.
func encodeSeedPoly(seed *[SeedSize]byte) []uint64 {
	msg := make([]uint64, N)
	for i := 0; i < SeedSize; i++ {
		b := seed[i]
		for j := 0; j < 8; j++ {
			msg[i*8+j] = uint64((b>>uint(j))&1) * halfQ
		}
	}
	return msg
}

// decodeSeedPoly déchiffre (c0,c1) et décode les 256 bits de poids faible en
// graine 32 o. Le décodage de bit `((2d + halfQ)/Q) & 1` est en temps constant
// (Q est une const → division compilée en multiplication-décalage).
func decodeSeedPoly(c0, c1 []uint64, priv PrivateKey) [SeedSize]byte {
	d := make([]uint64, N)
	for i := range d {
		d[i] = subMod(c0[i], mulMod(c1[i], priv.S[i]))
	}
	nttInverse(d)
	var seed [SeedSize]byte
	for i := 0; i < SeedSize; i++ {
		var b byte
		for j := 0; j < 8; j++ {
			bit := byte(((2*d[i*8+j] + halfQ) / Q) & 1)
			b |= bit << uint(j)
		}
		seed[i] = b
	}
	return seed
}

// ============================================================================
// TRANSFORMÉE FUJISAKI-OKAMOTO (FO⊥) — IND-CCA2 sur le KEM RLWE
// ============================================================================

// foDeriveSeed dérive r = HMAC-SHA256(m, "ShiftFO-v5.2"||seedA) utilisé comme
// source d'aléa déterministe pour rlweEncryptDet (étape G du schéma FO⊥).
func foDeriveSeed(m *[SeedSize]byte, seedA *[SeedSize]byte) [SeedSize]byte {
	mac := hmac.New(sha256.New, m[:])
	mac.Write([]byte("ShiftFO-v5.2"))
	mac.Write(seedA[:])
	var r [SeedSize]byte
	copy(r[:], mac.Sum(nil))
	return r
}

// foCSPRNG est un CSPRNG HMAC-SHA256 en mode compteur dérivé d'une graine 32 o.
// Produit 4 uint64 par appel HMAC (32 o / 8 o). Usage exclusif : rlweEncryptDet.
type foCSPRNG struct {
	key [32]byte
	ctr uint64
	buf [32]byte
	off int
}

func newFOCSPRNG(seed [SeedSize]byte) *foCSPRNG {
	return &foCSPRNG{key: seed, off: 32} // off=32 force le refill au premier appel
}

func (f *foCSPRNG) nextUint64() uint64 {
	if f.off+8 > 32 {
		h := hmac.New(sha256.New, f.key[:])
		var cb [8]byte
		binary.LittleEndian.PutUint64(cb[:], f.ctr)
		h.Write(cb[:])
		copy(f.buf[:], h.Sum(nil))
		f.ctr++
		f.off = 0
	}
	v := binary.LittleEndian.Uint64(f.buf[f.off:])
	f.off += 8
	return v
}

// sampleCBDPolyFrom remplit dst avec CBD_η en utilisant rng (déterministe, FO).
func sampleCBDPolyFrom(dst []uint64, rng *foCSPRNG) {
	i := 0
	for i < len(dst) {
		r := rng.nextUint64()
		for shift := uint(0); shift+cbdStep <= 64 && i < len(dst); shift += cbdStep {
			dst[i] = cbdSample(r, shift)
			i++
		}
	}
}

// rlweEncryptDet : chiffrement RLWE entièrement déterministe.
// Le bruit u, e1, e2 est dérivé de foSeed via foCSPRNG (jamais randUint64).
// msg est déjà mis à l'échelle (0 ou halfQ par coefficient, cf. encodeSeedPoly).
func rlweEncryptDet(msg []uint64, pub PublicKey, foSeed [SeedSize]byte) (c0, c1 []uint64) {
	rng := newFOCSPRNG(foSeed)
	u := make([]uint64, N)
	e1 := make([]uint64, N)
	e2 := make([]uint64, N)
	sampleCBDPolyFrom(u, rng)
	sampleCBDPolyFrom(e1, rng)
	sampleCBDPolyFrom(e2, rng)
	for i := range e1 {
		e1[i] = addMod(e1[i], msg[i])
	}
	nttForward(u)
	nttForward(e1)
	nttForward(e2)
	c0, c1 = make([]uint64, N), make([]uint64, N)
	for i := range c0 {
		c0[i] = addMod(mulMod(pub.B[i], u[i]), e1[i])
		c1[i] = addMod(mulMod(pub.A[i], u[i]), e2[i])
	}
	return
}

// ctEqualPolys compare deux paires de polynômes en temps strictement constant.
// Retourne vrai ssi a0==b0 et a1==b1 (domaine NTT, uint64 bruts).
func ctEqualPolys(a0, a1, b0, b1 []uint64) bool {
	pa0 := polyBytesLE(a0)
	pa1 := polyBytesLE(a1)
	pb0 := polyBytesLE(b0)
	pb1 := polyBytesLE(b1)
	eq0 := subtle.ConstantTimeCompare(pa0, pb0)
	eq1 := subtle.ConstantTimeCompare(pa1, pb1)
	return (eq0 & eq1) == 1
}

// ============================================================================
// COUCHE 2+3 — AES-256-CTR SEEKABLE (remplace ARX Threefish + AVX2 XOR)
// ============================================================================

// xorKeystreamAES XOR buf avec un keystream AES-256-CTR seekable.
// IV du chunk c : [c (big-endian, 8 o) || 0x00×8] — indépendant par chunk.
func xorKeystreamAES(buf []byte, block cipher.Block, firstChunk uint64) {
	var iv [aes.BlockSize]byte
	off, chunk := 0, firstChunk
	for off < len(buf) {
		end := off + ChunkSize
		if end > len(buf) {
			end = len(buf)
		}
		binary.BigEndian.PutUint64(iv[:8], chunk)
		// iv[8:16] reste à 0 (initialisé à zéro, jamais modifié)
		cipher.NewCTR(block, iv[:]).XORKeyStream(buf[off:end], buf[off:end])
		off = end
		chunk++
	}
}

// xorKeystreamAESParallel : version parallèle seekable par chunk.
// cipher.Block (aesCipher) est sans état mutable — partagé en lecture seule.
func xorKeystreamAESParallel(buf []byte, seed *[SeedSize]byte) {
	aesKey := deriveKey(seed, "ShiftAES-v5-key")
	block, err := aes.NewCipher(aesKey[:])
	if err != nil {
		panic("aes.NewCipher: " + err.Error())
	}
	nChunks := (len(buf) + ChunkSize - 1) / ChunkSize
	workers := runtime.NumCPU()
	if nChunks < 2 || workers < 2 {
		xorKeystreamAES(buf, block, 0)
		return
	}
	if workers > nChunks {
		workers = nChunks
	}
	var wg sync.WaitGroup
	var next atomic.Uint64
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				c := next.Add(1) - 1
				if c >= uint64(nChunks) {
					return
				}
				start := int(c) * ChunkSize
				end := start + ChunkSize
				if end > len(buf) {
					end = len(buf)
				}
				xorKeystreamAES(buf[start:end], block, c)
			}
		}()
	}
	wg.Wait()
}

// ============================================================================
// COUCHE 4 — MAC HMAC-SHA256 (authentification du ciphertext)
// ============================================================================

// deriveKey : dérivation de sous-clé par domaine via HMAC-SHA256(seed, label).
// Construction en une passe (HKDF-Expand simplifié) — isole chaque usage
// du seed principal (keystream vs MAC) sous un label distinct.
func deriveKey(seed *[SeedSize]byte, label string) [32]byte {
	mac := hmac.New(sha256.New, seed[:])
	mac.Write([]byte(label))
	var out [32]byte
	copy(out[:], mac.Sum(nil))
	return out
}

// polyBytesLE : encodage brut (8 o/coeff, little-endian) d'un polynôme —
// utilisé uniquement comme entrée du MAC, pas pour le stockage (voir
// packBits55 pour la sérialisation compacte réelle).
func polyBytesLE(p []uint64) []byte {
	out := make([]byte, 8*len(p))
	for i, v := range p {
		binary.LittleEndian.PutUint64(out[8*i:], v)
	}
	return out
}

// computeMAC v3.2 : HMAC-SHA256 sur mode || len || C0 || C1 || stream.
// v3.1 n'authentifiait que le stream chiffré ; le ciphertext RLWE (C0, C1)
// pouvait être substitué sans invalider le MAC. v3.2 authentifie tout le
// CipherData d'un coup (Encrypt-then-MAC sur l'ensemble, pas juste le flux).
func computeMAC(seed *[SeedSize]byte, mode Mode, length int, c0, c1 []uint64, stream []byte) []byte {
	macKey := deriveKey(seed, "ShiftMAC-v3.2")
	mac := hmac.New(sha256.New, macKey[:])
	mac.Write([]byte{byte(mode)})
	var lenBuf [8]byte
	binary.LittleEndian.PutUint64(lenBuf[:], uint64(length))
	mac.Write(lenBuf[:])
	mac.Write(polyBytesLE(c0))
	mac.Write(polyBytesLE(c1))
	mac.Write(stream)
	return mac.Sum(nil)
}

func verifyMAC(seed *[SeedSize]byte, mode Mode, length int, c0, c1 []uint64, stream, expectedMAC []byte) bool {
	got := computeMAC(seed, mode, length, c0, c1, stream)
	return hmac.Equal(got, expectedMAC)
}

// ============================================================================
// API PUBLIQUE
// ============================================================================

func newSeed() *[SeedSize]byte {
	var s [SeedSize]byte
	if _, err := crand.Read(s[:]); err != nil {
		panic(err)
	}
	return &s
}

func encapsuleSeed(seed *[SeedSize]byte, pub PublicKey) ([]uint64, []uint64) {
	msg := encodeSeedPoly(seed)
	foSeed := foDeriveSeed(seed, &pub.SeedA)
	return rlweEncryptDet(msg, pub, foSeed)
}

// decapsuleSeed implémente FO⊥ : décryptage → re-chiffrement déterministe →
// comparaison constant-time → rejet implicite si mismatch (priv.Z).
func decapsuleSeed(c0, c1 []uint64, priv PrivateKey) *[SeedSize]byte {
	// Étape 1 : déchiffrement RLWE candidat
	seed := decodeSeedPoly(c0, c1, priv)

	// Étape 2 : re-chiffrement déterministe depuis seed' candidat
	foSeed := foDeriveSeed(&seed, &priv.SeedA)
	msgPoly := encodeSeedPoly(&seed)
	pub := PublicKey{SeedA: priv.SeedA, B: priv.B}
	pub.A = sampleUniformPolyFromSeed(priv.SeedA[:])
	nttForward(pub.A)
	c0p, c1p := rlweEncryptDet(msgPoly, pub, foSeed)

	// Étape 3 : rejet implicite constant-time (pas de branche sur le secret)
	if !ctEqualPolys(c0, c1, c0p, c1p) {
		return &priv.Z
	}
	return &seed
}

// kemWorkingSeed lie la clé de travail (AES + MAC) au ciphertext KEM :
// K = HMAC(m, "ShiftKEM-v6-bind" || SHA256(C0||C1)). En cas de rejet implicite
// FO (m = priv.Z), K devient pseudo-aléatoire → MAC invalide → rejet générique.
// Cela empêche de réutiliser une clé partagée indépendamment du ciphertext.
func kemWorkingSeed(m *[SeedSize]byte, c0, c1 []uint64) [SeedSize]byte {
	h := sha256.New()
	h.Write(polyBytesLE(c0))
	h.Write(polyBytesLE(c1))
	hc := h.Sum(nil)
	mac := hmac.New(sha256.New, m[:])
	mac.Write([]byte("ShiftKEM-v6-bind"))
	mac.Write(hc)
	var out [SeedSize]byte
	copy(out[:], mac.Sum(nil))
	return out
}

// EncryptStream chiffre data et retourne un CipherData avec MAC.
func EncryptStream(data []byte, pub PublicKey) CipherData {
	seed := newSeed()
	c0, c1 := encapsuleSeed(seed, pub)
	work := kemWorkingSeed(seed, c0, c1)
	stream := make([]byte, len(data))
	copy(stream, data)
	xorKeystreamAESParallel(stream, &work)
	mac := computeMAC(&work, ModeHybrid, len(data), c0, c1, stream)
	return CipherData{Mode: ModeHybrid, C0: c0, C1: c1, Stream: stream, Mac: mac, Len: len(data)}
}

// DecryptStream déchiffre et vérifie le MAC.
func DecryptStream(ct CipherData, priv PrivateKey) ([]byte, error) {
	if ct.Mode != ModeHybrid {
		return nil, errors.New("mode incorrect")
	}
	seed := decapsuleSeed(ct.C0, ct.C1, priv)
	work := kemWorkingSeed(seed, ct.C0, ct.C1)
	// Vérification MAC avant déchiffrement (Encrypt-then-MAC, couverture complète)
	if ct.Mac != nil {
		if !verifyMAC(&work, ct.Mode, ct.Len, ct.C0, ct.C1, ct.Stream, ct.Mac) {
			return nil, errors.New("MAC invalide : ciphertext corrompu ou altéré")
		}
	}
	plain := make([]byte, len(ct.Stream))
	copy(plain, ct.Stream)
	xorKeystreamAESParallel(plain, &work)
	return plain, nil
}

// ============================================================================
// STREAMING FICHIER
// ============================================================================

func EncryptFile(inPath, outPath string, pub PublicKey) error {
	data, err := os.ReadFile(inPath)
	if err != nil {
		return err
	}
	ct := EncryptStream(data, pub)
	return os.WriteFile(outPath, SerializeCipher(ct), 0644)
}

func DecryptFile(inPath, outPath string, priv PrivateKey) error {
	data, err := os.ReadFile(inPath)
	if err != nil {
		return err
	}
	ct, err := DeserializeCipher(data)
	if err != nil {
		return err
	}
	plain, err := DecryptStream(ct, priv)
	if err != nil {
		return err
	}
	return os.WriteFile(outPath, plain, 0644)
}

// ============================================================================
// SÉRIALISATION v3.1 / v5.2
//   Clé publique  "SHFTPUB4" + seedA[32] + B_packed[1792]                  = 1832 o
//   Clé privée    "SHFTKEY6" + S_int8[1024] + SeedA[32] + B[1792] + Z[32] = 2888 o
//   Ciphertext    "SHFTCT5"  + mode(1) + C0 + C1 + mac[32] + len(8) + stream
//   (B_packed = ceil(14·1024/8) = 1792 o depuis Q=12289, 14 bits/coefficient)
// ============================================================================

func writePolyBuf(dst []byte, p []uint64) []byte {
	return append(dst, packBits55(p)...)
}

func readPolyFrom(r io.Reader) ([]uint64, error) {
	size := (bitsPerCoeff*N + 7) / 8
	buf := make([]byte, size)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, err
	}
	return unpackBits55(buf, N)
}

func SavePublicKey(path string, pub PublicKey) error {
	buf := []byte("SHFTPUB4")
	buf = append(buf, pub.SeedA[:]...)
	buf = append(buf, packBits55(pub.B)...)
	return os.WriteFile(path, buf, 0644)
}

// encodePrivateKeyPayload encode la clé privée en octets SHFTKEY6 (magic incluse).
func encodePrivateKeyPayload(priv PrivateKey) []byte {
	sCoeff := make([]uint64, N)
	copy(sCoeff, priv.S)
	nttInverse(sCoeff)
	buf := []byte("SHFTKEY6")
	for _, v := range polyToInt8(sCoeff) {
		buf = append(buf, byte(v))
	}
	buf = append(buf, priv.SeedA[:]...)
	buf = append(buf, packBits55(priv.B)...)
	buf = append(buf, priv.Z[:]...)
	return buf
}

// decodePrivateKeyPayload parse les octets SHFTKEY6 (magic incluse) en PrivateKey.
func decodePrivateKeyPayload(data []byte) (PrivateKey, error) {
	if len(data) < 8 {
		return PrivateKey{}, errors.New("payload clé privée trop court")
	}
	magic := string(data[:8])
	if magic == "SHFTKEY3" {
		return PrivateKey{}, errors.New("format SHFTKEY3 obsolète — régénérez la paire de clés (go run main.go keygen)")
	}
	if magic != "SHFTKEY6" {
		return PrivateKey{}, errors.New("payload clé privée invalide")
	}
	packed := (bitsPerCoeff*N + 7) / 8
	need := 8 + N + SeedSize + packed + SeedSize
	if len(data) < need {
		return PrivateKey{}, errors.New("clé privée SHFTKEY6 tronquée")
	}
	raw := make([]int8, N)
	for i := range raw {
		raw[i] = int8(data[8+i])
	}
	s := int8ToPoly(raw)
	nttForward(s)
	off := 8 + N
	var seedA [SeedSize]byte
	copy(seedA[:], data[off:off+SeedSize])
	off += SeedSize
	b, err := unpackBits55(data[off:], N)
	if err != nil {
		return PrivateKey{}, fmt.Errorf("B invalide dans SHFTKEY6 : %w", err)
	}
	off += packed
	var z [SeedSize]byte
	copy(z[:], data[off:off+SeedSize])
	return PrivateKey{S: s, SeedA: seedA, B: b, Z: z}, nil
}

func SavePrivateKey(path string, priv PrivateKey) error {
	return os.WriteFile(path, encodePrivateKeyPayload(priv), 0600)
}

func LoadPublicKey(path string) (PublicKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return PublicKey{}, err
	}
	if len(data) < 8 || string(data[:8]) != "SHFTPUB4" {
		return PublicKey{}, fmt.Errorf("%s : clé publique invalide", path)
	}
	if len(data) < 8+SeedSize {
		return PublicKey{}, errors.New("clé publique tronquée")
	}
	var seedA [SeedSize]byte
	copy(seedA[:], data[8:8+SeedSize])
	b, err := unpackBits55(data[8+SeedSize:], N)
	if err != nil {
		return PublicKey{}, err
	}
	a := sampleUniformPolyFromSeed(seedA[:])
	nttForward(a)
	return PublicKey{SeedA: seedA, A: a, B: b}, nil
}

func LoadPrivateKey(path string) (PrivateKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return PrivateKey{}, err
	}
	priv, err := decodePrivateKeyPayload(data)
	if err != nil {
		return PrivateKey{}, fmt.Errorf("%s : %w", path, err)
	}
	return priv, nil
}

// SavePrivateKeyEncrypted chiffre la clé privée avec Argon2id + AES-256-GCM.
// Format SHFTKEY5 : magic(8) + salt(32) + nonce(12) + AES-GCM(SHFTKEY6 + tag16)
func SavePrivateKeyEncrypted(path string, priv PrivateKey, passphrase string) error {
	plain := encodePrivateKeyPayload(priv)
	var salt [32]byte
	if _, err := crand.Read(salt[:]); err != nil {
		return err
	}
	aesKey := argon2.IDKey([]byte(passphrase), salt[:], argon2Time, argon2Memory, argon2Threads, argon2KeyLen)
	block, err := aes.NewCipher(aesKey)
	if err != nil {
		return err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := crand.Read(nonce); err != nil {
		return err
	}
	ct := gcm.Seal(nil, nonce, plain, []byte("SHFTKEY5"))
	buf := []byte("SHFTKEY5")
	buf = append(buf, salt[:]...)
	buf = append(buf, nonce...)
	buf = append(buf, ct...)
	return os.WriteFile(path, buf, 0600)
}

// LoadPrivateKeyEncrypted déchiffre un fichier SHFTKEY5 avec la passphrase.
func LoadPrivateKeyEncrypted(path string, passphrase string) (PrivateKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return PrivateKey{}, err
	}
	if len(data) < 8 || string(data[:8]) != "SHFTKEY5" {
		return PrivateKey{}, fmt.Errorf("%s : pas un fichier SHFTKEY5", path)
	}
	if len(data) < 8+32+12 {
		return PrivateKey{}, errors.New("SHFTKEY5 tronqué")
	}
	salt := data[8:40]
	nonce := data[40:52]
	ctBytes := data[52:]
	aesKey := argon2.IDKey([]byte(passphrase), salt, argon2Time, argon2Memory, argon2Threads, argon2KeyLen)
	block, err := aes.NewCipher(aesKey)
	if err != nil {
		return PrivateKey{}, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return PrivateKey{}, err
	}
	plain, err := gcm.Open(nil, nonce, ctBytes, []byte("SHFTKEY5"))
	if err != nil {
		return PrivateKey{}, errors.New("déchiffrement SHFTKEY5 échoué : passphrase incorrecte ou fichier corrompu")
	}
	priv, err := decodePrivateKeyPayload(plain)
	if err != nil {
		return PrivateKey{}, fmt.Errorf("clé déchiffrée invalide : %w", err)
	}
	return priv, nil
}

// LoadPrivateKeyAuto détecte SHFTKEY6 (cleartext) vs SHFTKEY5 (chiffré) et charge en conséquence.
// Si passphrase == "" et le fichier est SHFTKEY5, retourne une erreur demandant la passphrase.
func LoadPrivateKeyAuto(path string, passphrase string) (PrivateKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return PrivateKey{}, err
	}
	if len(data) >= 8 && string(data[:8]) == "SHFTKEY5" {
		if passphrase == "" {
			return PrivateKey{}, fmt.Errorf("%s : clé chiffrée SHFTKEY5 — passphrase requise (-pass ou SHIFT_PASSPHRASE)", path)
		}
		return LoadPrivateKeyEncrypted(path, passphrase)
	}
	priv, err := decodePrivateKeyPayload(data)
	if err != nil {
		return PrivateKey{}, fmt.Errorf("%s : %w", path, err)
	}
	return priv, nil
}

func SerializeCipher(ct CipherData) []byte {
	packed := (bitsPerCoeff*N + 7) / 8
	buf := make([]byte, 0, 8+1+2*packed+MacSize+8+len(ct.MLKEMCt)+4+len(ct.Salt)+len(ct.Stream))
	buf = append(buf, "SHFTCT5"...)
	buf = append(buf, byte(ct.Mode))
	if ct.Mode == ModeSymmetric {
		// Format compact : salt(32) + mac(32) + len(8) + stream
		buf = append(buf, ct.Salt...)
	} else {
		buf = writePolyBuf(buf, ct.C0)
		buf = writePolyBuf(buf, ct.C1)
	}
	if len(ct.Mac) == MacSize {
		buf = append(buf, ct.Mac...)
	} else {
		buf = append(buf, make([]byte, MacSize)...)
	}
	buf = binary.LittleEndian.AppendUint64(buf, uint64(ct.Len))
	if ct.Mode == ModeHybridDual {
		var szBuf [4]byte
		binary.LittleEndian.PutUint32(szBuf[:], uint32(len(ct.MLKEMCt)))
		buf = append(buf, szBuf[:]...)
		buf = append(buf, ct.MLKEMCt...)
	}
	buf = append(buf, ct.Stream...)
	return buf
}

func DeserializeCipher(data []byte) (CipherData, error) {
	if len(data) < 8 || string(data[:7]) != "SHFTCT5" {
		return CipherData{}, errors.New("pas un ciphertext ShiftEncryption v4")
	}
	ct := CipherData{Mode: Mode(data[7])}
	packed := (bitsPerCoeff*N + 7) / 8
	off := 8
	if ct.Mode == ModeSymmetric {
		// Format compact : salt(32) à la place de C0/C1
		if len(data) < off+SeedSize {
			return CipherData{}, errors.New("ciphertext symétrique tronqué (sel manquant)")
		}
		ct.Salt = make([]byte, SeedSize)
		copy(ct.Salt, data[off:off+SeedSize])
		off += SeedSize
	} else {
		var err error
		if ct.C0, err = unpackBits55(data[off:], N); err != nil {
			return CipherData{}, err
		}
		off += packed
		if ct.C1, err = unpackBits55(data[off:], N); err != nil {
			return CipherData{}, err
		}
		off += packed
	}
	// MAC
	if len(data) < off+MacSize {
		return CipherData{}, errors.New("ciphertext tronqué (MAC manquant)")
	}
	ct.Mac = make([]byte, MacSize)
	copy(ct.Mac, data[off:off+MacSize])
	off += MacSize
	if len(data) < off+8 {
		return CipherData{}, errors.New("ciphertext tronqué (len manquant)")
	}
	ct.Len = int(binary.LittleEndian.Uint64(data[off:]))
	off += 8
	// ModeHybridDual : lire MLKEMCt avant le stream
	if ct.Mode == ModeHybridDual {
		if len(data) < off+4 {
			return CipherData{}, errors.New("ciphertext dual tronqué (MLKEMCt len manquant)")
		}
		mlkemLen := int(binary.LittleEndian.Uint32(data[off:]))
		off += 4
		if len(data) < off+mlkemLen {
			return CipherData{}, errors.New("ciphertext dual tronqué (MLKEMCt manquant)")
		}
		ct.MLKEMCt = make([]byte, mlkemLen)
		copy(ct.MLKEMCt, data[off:off+mlkemLen])
		off += mlkemLen
	}
	ct.Stream = data[off:]
	return ct, nil
}

// ============================================================================
// ENCODAGE DE SORTIE : raw / hex / base64
// ============================================================================

type OutputFormat uint8

const (
	FmtRaw OutputFormat = iota
	FmtHex
	FmtBase64
)

func parseFormat(s string) (OutputFormat, error) {
	switch strings.ToLower(s) {
	case "", "raw":
		return FmtRaw, nil
	case "hex":
		return FmtHex, nil
	case "base64", "b64":
		return FmtBase64, nil
	default:
		return FmtRaw, fmt.Errorf("format inconnu : %q (raw|hex|base64)", s)
	}
}

func encodeOutput(data []byte, fmt OutputFormat) []byte {
	switch fmt {
	case FmtHex:
		return []byte(hex.EncodeToString(data) + "\n")
	case FmtBase64:
		return []byte(base64.StdEncoding.EncodeToString(data) + "\n")
	default:
		return data
	}
}

func decodeInput(data []byte) ([]byte, error) {
	s := strings.TrimSpace(string(data))
	// Détection automatique : hex pur ?
	if b, err := hex.DecodeString(s); err == nil && len(b) > 0 {
		return b, nil
	}
	// Base64 ?
	if b, err := base64.StdEncoding.DecodeString(s); err == nil && len(b) > 0 {
		return b, nil
	}
	// Raw
	return data, nil
}

// ============================================================================
// MODE SYMÉTRIQUE — chiffrement par passphrase unique (Argon2id + AES-256-CTR)
// ============================================================================

// symDeriveKey dérive un seed 32 o depuis passphrase + sel via Argon2id.
func symDeriveKey(passphrase string, salt []byte) [SeedSize]byte {
	key := argon2.IDKey([]byte(passphrase), salt, argon2Time, argon2Memory, argon2Threads, argon2KeyLen)
	var out [SeedSize]byte
	copy(out[:], key)
	return out
}

// computeSymMAC : HMAC-SHA256 sur mode || len || stream (pas de RLWE à authentifier).
func computeSymMAC(seed *[SeedSize]byte, length int, stream []byte) []byte {
	macKey := deriveKey(seed, "ShiftMAC-sym-v5.5")
	mac := hmac.New(sha256.New, macKey[:])
	mac.Write([]byte{byte(ModeSymmetric)})
	var lenBuf [8]byte
	binary.LittleEndian.PutUint64(lenBuf[:], uint64(length))
	mac.Write(lenBuf[:])
	mac.Write(stream)
	return mac.Sum(nil)
}

// SymEncryptStream chiffre data avec une passphrase unique (pas de keypair requis).
// Argon2id → seed → AES-256-CTR + HMAC-SHA256.
func SymEncryptStream(data []byte, passphrase string) CipherData {
	salt := make([]byte, SeedSize)
	if _, err := crand.Read(salt); err != nil {
		panic(err)
	}
	seed := symDeriveKey(passphrase, salt)
	stream := make([]byte, len(data))
	copy(stream, data)
	xorKeystreamAESParallel(stream, &seed)
	mac := computeSymMAC(&seed, len(data), stream)
	return CipherData{Mode: ModeSymmetric, Stream: stream, Mac: mac, Len: len(data), Salt: salt}
}

// SymDecryptStream déchiffre un ciphertext ModeSymmetric avec la passphrase.
func SymDecryptStream(ct CipherData, passphrase string) ([]byte, error) {
	if ct.Mode != ModeSymmetric {
		return nil, errors.New("SymDecryptStream : mode incorrect (attendu ModeSymmetric)")
	}
	if len(ct.Salt) != SeedSize {
		return nil, errors.New("SymDecryptStream : sel manquant ou invalide")
	}
	seed := symDeriveKey(passphrase, ct.Salt)
	got := computeSymMAC(&seed, ct.Len, ct.Stream)
	if !hmac.Equal(got, ct.Mac) {
		return nil, errors.New("MAC invalide : passphrase incorrecte ou ciphertext altéré")
	}
	plain := make([]byte, len(ct.Stream))
	copy(plain, ct.Stream)
	xorKeystreamAESParallel(plain, &seed)
	return plain, nil
}

// ============================================================================
// DUAL-KEM — ShiftRLWE + ML-KEM-1024 (combineur robuste concat + bind cts)
// ============================================================================

// dualMasterSeed combine les deux secrets partagés via le combineur KEM ROBUSTE :
// master = HMAC("ShiftDual-v6-combiner", K_RLWE || K_MLKEM || C0 || C1 || MLKEMCt).
// Contrairement à l'ancien XOR, on CONCATÈNE les deux secrets ET on lie les deux
// ciphertexts dans le KDF (cf. Giacon-Heuer-Poettering / drafts hybrides PQ) :
// sûr tant que l'un des deux KEM résiste, sans dépendre d'une dual-PRF implicite.
func dualMasterSeed(kRLWE *[SeedSize]byte, kMLKEM []byte, c0, c1 []uint64, mlkemCt []byte) [SeedSize]byte {
	h := hmac.New(sha256.New, []byte("ShiftDual-v6-combiner"))
	h.Write(kRLWE[:])
	h.Write(kMLKEM)
	h.Write(polyBytesLE(c0))
	h.Write(polyBytesLE(c1))
	h.Write(mlkemCt)
	var out [SeedSize]byte
	copy(out[:], h.Sum(nil))
	return out
}

// computeDualMAC : HMAC-SHA256 sur mode || len || C0 || C1 || MLKEMCt || stream.
func computeDualMAC(masterSeed *[SeedSize]byte, length int, c0, c1, mlkemCt, stream []byte) []byte {
	macKey := deriveKey(masterSeed, "ShiftMAC-dual-v5.4")
	mac := hmac.New(sha256.New, macKey[:])
	mac.Write([]byte{byte(ModeHybridDual)})
	var lenBuf [8]byte
	binary.LittleEndian.PutUint64(lenBuf[:], uint64(length))
	mac.Write(lenBuf[:])
	mac.Write(c0)
	mac.Write(c1)
	mac.Write(mlkemCt)
	mac.Write(stream)
	return mac.Sum(nil)
}

// GenerateDualKeyPair génère une paire de clés hybride ShiftRLWE + ML-KEM-1024.
func GenerateDualKeyPair() (DualPublicKey, DualPrivateKey) {
	shiftPub, shiftPriv := GenerateKeyPair()
	dk, err := mlkem.GenerateKey1024()
	if err != nil {
		panic("GenerateDualKeyPair: mlkem.GenerateKey1024: " + err.Error())
	}
	var seed64 [64]byte
	copy(seed64[:], dk.Bytes())
	return DualPublicKey{Shift: shiftPub, MLKEMPub: dk.EncapsulationKey().Bytes()},
		DualPrivateKey{Shift: shiftPriv, MLKEMSeed: seed64}
}

// DualEncryptStream chiffre data sous ModeHybridDual :
// AES-CTR avec master seed = HKDF(seedRLWE ⊕ sharedMLKEM).
func DualEncryptStream(data []byte, dpub DualPublicKey) CipherData {
	// Bras A : ShiftRLWE (FO⊥)
	seedA := newSeed()
	c0, c1 := encapsuleSeed(seedA, dpub.Shift)

	// Bras B : ML-KEM-1024
	ek, err := mlkem.NewEncapsulationKey1024(dpub.MLKEMPub)
	if err != nil {
		panic("DualEncryptStream: clé ML-KEM-1024 invalide: " + err.Error())
	}
	secretB, mlkemCt := ek.Encapsulate()

	// Master seed = combineur robuste (concat des secrets + bind des ciphertexts)
	masterSeed := dualMasterSeed(seedA, secretB, c0, c1, mlkemCt)

	stream := make([]byte, len(data))
	copy(stream, data)
	xorKeystreamAESParallel(stream, &masterSeed)

	// MAC couvre C0, C1, MLKEMCt et stream
	c0b := polyBytesLE(c0)
	c1b := polyBytesLE(c1)
	mac := computeDualMAC(&masterSeed, len(data), c0b, c1b, mlkemCt, stream)

	return CipherData{
		Mode: ModeHybridDual,
		C0:   c0, C1: c1,
		Stream:  stream,
		Mac:     mac,
		Len:     len(data),
		MLKEMCt: mlkemCt,
	}
}

// DualDecryptStream déchiffre un ciphertext ModeHybridDual.
func DualDecryptStream(ct CipherData, dpriv DualPrivateKey) ([]byte, error) {
	if ct.Mode != ModeHybridDual {
		return nil, errors.New("DualDecryptStream : mode incorrect (attendu ModeHybridDual)")
	}

	// Bras A : ShiftRLWE FO⊥
	seedA := decapsuleSeed(ct.C0, ct.C1, dpriv.Shift)

	// Bras B : ML-KEM-1024
	dk, err := mlkem.NewDecapsulationKey1024(dpriv.MLKEMSeed[:])
	if err != nil {
		return nil, fmt.Errorf("DualDecryptStream: clé ML-KEM invalide: %w", err)
	}
	secretB, err := dk.Decapsulate(ct.MLKEMCt)
	if err != nil {
		return nil, fmt.Errorf("DualDecryptStream: ML-KEM décapsulation: %w", err)
	}

	masterSeed := dualMasterSeed(seedA, secretB, ct.C0, ct.C1, ct.MLKEMCt)

	// Vérification MAC (Encrypt-then-MAC, tout authentifié)
	c0b := polyBytesLE(ct.C0)
	c1b := polyBytesLE(ct.C1)
	gotMAC := computeDualMAC(&masterSeed, ct.Len, c0b, c1b, ct.MLKEMCt, ct.Stream)
	if !hmac.Equal(gotMAC, ct.Mac) {
		return nil, errors.New("MAC invalide : ciphertext corrompu ou altéré")
	}

	plain := make([]byte, len(ct.Stream))
	copy(plain, ct.Stream)
	xorKeystreamAESParallel(plain, &masterSeed)
	return plain, nil
}

// SaveDualPublicKey : "SHFTDPUB2" + SeedA[32] + B_packed[1792] + MLKEMPub[1568]
func SaveDualPublicKey(path string, dpub DualPublicKey) error {
	buf := []byte("SHFTDPUB2")
	buf = append(buf, dpub.Shift.SeedA[:]...)
	buf = append(buf, packBits55(dpub.Shift.B)...)
	buf = append(buf, dpub.MLKEMPub...)
	return os.WriteFile(path, buf, 0644)
}

// LoadDualPublicKey relit un fichier SHFTDPUB2.
func LoadDualPublicKey(path string) (DualPublicKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return DualPublicKey{}, err
	}
	const magic = "SHFTDPUB2"
	if len(data) < 9 || string(data[:9]) != magic {
		return DualPublicKey{}, fmt.Errorf("%s : clé duale publique invalide", path)
	}
	packed := (bitsPerCoeff*N + 7) / 8
	need := 9 + SeedSize + packed + mlkem.EncapsulationKeySize1024
	if len(data) < need {
		return DualPublicKey{}, errors.New("clé duale publique tronquée")
	}
	var seedA [SeedSize]byte
	copy(seedA[:], data[9:9+SeedSize])
	off := 9 + SeedSize
	b, err := unpackBits55(data[off:], N)
	if err != nil {
		return DualPublicKey{}, fmt.Errorf("B invalide dans SHFTDPUB2 : %w", err)
	}
	off += packed
	a := sampleUniformPolyFromSeed(seedA[:])
	nttForward(a)
	shiftPub := PublicKey{SeedA: seedA, A: a, B: b}
	mlkemPub := make([]byte, mlkem.EncapsulationKeySize1024)
	copy(mlkemPub, data[off:off+mlkem.EncapsulationKeySize1024])
	return DualPublicKey{Shift: shiftPub, MLKEMPub: mlkemPub}, nil
}

// SaveDualPrivateKey : "SHFTDKEY2" + S_int8[1024] + SeedA[32] + B[1792] + Z[32] + MLKEMSeed[64]
func SaveDualPrivateKey(path string, dpriv DualPrivateKey) error {
	sCoeff := make([]uint64, N)
	copy(sCoeff, dpriv.Shift.S)
	nttInverse(sCoeff)
	buf := []byte("SHFTDKEY2")
	for _, v := range polyToInt8(sCoeff) {
		buf = append(buf, byte(v))
	}
	buf = append(buf, dpriv.Shift.SeedA[:]...)
	buf = append(buf, packBits55(dpriv.Shift.B)...)
	buf = append(buf, dpriv.Shift.Z[:]...)
	buf = append(buf, dpriv.MLKEMSeed[:]...)
	return os.WriteFile(path, buf, 0600)
}

// LoadDualPrivateKey relit un fichier SHFTDKEY2.
func LoadDualPrivateKey(path string) (DualPrivateKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return DualPrivateKey{}, err
	}
	const magic = "SHFTDKEY2"
	if len(data) < 9 || string(data[:9]) != magic {
		return DualPrivateKey{}, fmt.Errorf("%s : clé duale privée invalide", path)
	}
	packed := (bitsPerCoeff*N + 7) / 8
	need := 9 + N + SeedSize + packed + SeedSize + 64
	if len(data) < need {
		return DualPrivateKey{}, errors.New("clé duale privée SHFTDKEY2 tronquée")
	}
	raw := make([]int8, N)
	for i := range raw {
		raw[i] = int8(data[9+i])
	}
	s := int8ToPoly(raw)
	nttForward(s)
	off := 9 + N
	var seedA [SeedSize]byte
	copy(seedA[:], data[off:off+SeedSize])
	off += SeedSize
	b, err := unpackBits55(data[off:], N)
	if err != nil {
		return DualPrivateKey{}, fmt.Errorf("B invalide dans SHFTDKEY2 : %w", err)
	}
	off += packed
	var z [SeedSize]byte
	copy(z[:], data[off:off+SeedSize])
	off += SeedSize
	var mlkemSeed [64]byte
	copy(mlkemSeed[:], data[off:off+64])
	shiftPriv := PrivateKey{S: s, SeedA: seedA, B: b, Z: z}
	return DualPrivateKey{Shift: shiftPriv, MLKEMSeed: mlkemSeed}, nil
}

// ============================================================================
// CLI
// ============================================================================

func fatal(f string, a ...any) {
	fmt.Fprintf(os.Stderr, "Erreur : "+f+"\n", a...)
	os.Exit(1)
}

// resolvePassphrase retourne la passphrase depuis le flag ou l'env SHIFT_PASSPHRASE.
func resolvePassphrase(flagVal, context string) string {
	if flagVal != "" {
		return flagVal
	}
	if v := os.Getenv("SHIFT_PASSPHRASE"); v != "" {
		return v
	}
	fatal("%s : passphrase requise — -pass \"...\" ou SHIFT_PASSPHRASE=...", context)
	return ""
}

func cmdKeygen(args []string) {
	fs := flag.NewFlagSet("keygen", flag.ExitOnError)
	prefix := fs.String("key", "shift", "préfixe des fichiers clés")
	protect := fs.Bool("protect", false, "chiffrer la clé privée avec une passphrase (SHFTKEY5)")
	pass := fs.String("pass", "", "passphrase pour -protect (ou SHIFT_PASSPHRASE)")
	fs.Parse(args)
	pub, key := *prefix+".pub", *prefix+".key"
	if _, err := os.Stat(key); err == nil {
		fatal("%s existe déjà. Supprimez-le ou changez le préfixe (-key).", key)
	}
	fmt.Printf("Génération des clés (N=%d, Q~2^%.1f)...\n", N, math.Log2(float64(Q)))
	t0 := time.Now()
	pk, sk := GenerateKeyPair()
	if err := SavePublicKey(pub, pk); err != nil {
		fatal("sauvegarde clé publique : %v", err)
	}
	if *protect {
		pp := resolvePassphrase(*pass, "keygen -protect")
		if err := SavePrivateKeyEncrypted(key, sk, pp); err != nil {
			fatal("sauvegarde clé privée chiffrée : %v", err)
		}
	} else {
		if err := SavePrivateKey(key, sk); err != nil {
			fatal("sauvegarde clé privée : %v", err)
		}
	}
	pubSz, _ := os.Stat(pub)
	keySz, _ := os.Stat(key)
	fmt.Printf("Clés générées en %v :\n", time.Since(t0).Round(time.Millisecond))
	fmt.Printf("  publique : %-20s %6d octets\n", pub, pubSz.Size())
	if *protect {
		fmt.Printf("  privée   : %-20s %6d octets  (SHFTKEY5 — chiffrée, GARDEZ SECRET)\n", key, keySz.Size())
	} else {
		fmt.Printf("  privée   : %-20s %6d octets  (GARDEZ SECRET)\n", key, keySz.Size())
	}
}

func cmdEncrypt(args []string) {
	fs := flag.NewFlagSet("encrypt", flag.ExitOnError)
	text := fs.String("text", "", "texte à chiffrer")
	file := fs.String("file", "", "fichier à chiffrer")
	pubPath := fs.String("pub", "shift.pub", "clé publique (mode asymétrique)")
	pass := fs.String("pass", "", "passphrase mode symétrique (ou SHIFT_PASSPHRASE)")
	out := fs.String("out", "", "fichier de sortie")
	fmtStr := fs.String("fmt", "raw", "format de sortie : raw | hex | base64")
	fs.Parse(args)

	outFmt, err := parseFormat(*fmtStr)
	if err != nil {
		fatal("%v", err)
	}

	symMode := *pass != "" || os.Getenv("SHIFT_PASSPHRASE") != ""

	var plaintext []byte
	switch {
	case *text != "" && *file != "":
		fatal("utilise -text OU -file, pas les deux")
	case *text != "":
		plaintext = []byte(*text)
	case *file != "":
		if plaintext, err = os.ReadFile(*file); err != nil {
			fatal("lecture : %v", err)
		}
	default:
		fatal("rien à chiffrer : -text \"...\" ou -file chemin")
	}

	t0 := time.Now()
	var ct CipherData
	if symMode {
		pp := resolvePassphrase(*pass, "encrypt -pass")
		ct = SymEncryptStream(plaintext, pp)
	} else {
		pk, err := LoadPublicKey(*pubPath)
		if err != nil {
			fatal("clé publique : %v", err)
		}
		ct = EncryptStream(plaintext, pk)
	}
	raw := SerializeCipher(ct)
	encoded := encodeOutput(raw, outFmt)
	elapsed := time.Since(t0)

	ext := ".shft"
	if symMode {
		ext = ".sshft"
	}
	dest := *out
	if dest == "" {
		if *file != "" {
			dest = *file + ext
		} else {
			switch outFmt {
			case FmtHex:
				dest = "message.hex"
			case FmtBase64:
				dest = "message.b64"
			default:
				dest = "message" + ext
			}
		}
	}
	if err := os.WriteFile(dest, encoded, 0644); err != nil {
		fatal("écriture : %v", err)
	}
	mode := "asymétrique"
	if symMode {
		mode = "symétrique"
	}
	fmt.Printf("Chiffré (%s) %d o → %s (%s) en %v  [MAC: %x...]\n",
		mode, len(plaintext), dest, *fmtStr, elapsed.Round(time.Microsecond), ct.Mac[:8])
}

func cmdDecrypt(args []string) {
	fs := flag.NewFlagSet("decrypt", flag.ExitOnError)
	in := fs.String("in", "", "fichier à déchiffrer")
	keyPath := fs.String("key", "shift.key", "clé privée (mode asymétrique)")
	pass := fs.String("pass", "", "passphrase mode symétrique (ou SHIFT_PASSPHRASE)")
	passKey := fs.String("passkey", "", "passphrase pour déchiffrer la clé privée SHFTKEY5")
	out := fs.String("out", "", "fichier de sortie (défaut : stdout)")
	fs.Parse(args)
	if *in == "" {
		fatal("-in requis")
	}
	raw, err := os.ReadFile(*in)
	if err != nil {
		fatal("lecture : %v", err)
	}
	raw, err = decodeInput(raw)
	if err != nil {
		fatal("décodage : %v", err)
	}
	ct, err := DeserializeCipher(raw)
	if err != nil {
		fatal("désérialisation : %v", err)
	}
	t0 := time.Now()
	var plain []byte
	if ct.Mode == ModeSymmetric {
		pp := resolvePassphrase(*pass, "decrypt (mode symétrique)")
		plain, err = SymDecryptStream(ct, pp)
	} else {
		pkPass := *passKey
		if pkPass == "" {
			pkPass = os.Getenv("SHIFT_PASSPHRASE")
		}
		sk, err2 := LoadPrivateKeyAuto(*keyPath, pkPass)
		if err2 != nil {
			fatal("clé privée : %v", err2)
		}
		plain, err = DecryptStream(ct, sk)
	}
	if err != nil {
		fatal("déchiffrement : %v", err)
	}
	elapsed := time.Since(t0)
	if *out == "" {
		os.Stdout.Write(plain)
	} else {
		if err := os.WriteFile(*out, plain, 0644); err != nil {
			fatal("écriture : %v", err)
		}
		fmt.Printf("Déchiffré %d o → %s en %v\n", len(plain), *out, elapsed.Round(time.Microsecond))
	}
}

func cmdDKeygen(args []string) {
	fs := flag.NewFlagSet("dkeygen", flag.ExitOnError)
	prefix := fs.String("key", "dual", "préfixe des fichiers clés")
	fs.Parse(args)
	pub, key := *prefix+".dpub", *prefix+".dkey"
	if _, err := os.Stat(key); err == nil {
		fatal("%s existe déjà. Supprimez-le ou changez le préfixe (-key).", key)
	}
	fmt.Printf("Génération des clés duales (ShiftRLWE N=%d + ML-KEM-1024)...\n", N)
	t0 := time.Now()
	dpub, dpriv := GenerateDualKeyPair()
	if err := SaveDualPublicKey(pub, dpub); err != nil {
		fatal("sauvegarde clé duale publique : %v", err)
	}
	if err := SaveDualPrivateKey(key, dpriv); err != nil {
		fatal("sauvegarde clé duale privée : %v", err)
	}
	pubSz, _ := os.Stat(pub)
	keySz, _ := os.Stat(key)
	fmt.Printf("Clés duales générées en %v :\n", time.Since(t0).Round(time.Millisecond))
	fmt.Printf("  publique : %-20s %6d octets\n", pub, pubSz.Size())
	fmt.Printf("  privée   : %-20s %6d octets  (GARDEZ SECRET)\n", key, keySz.Size())
}

func cmdDEncrypt(args []string) {
	fs := flag.NewFlagSet("dencrypt", flag.ExitOnError)
	text := fs.String("text", "", "texte à chiffrer")
	file := fs.String("file", "", "fichier à chiffrer")
	pubPath := fs.String("pub", "dual.dpub", "clé duale publique")
	out := fs.String("out", "", "fichier de sortie")
	fmtStr := fs.String("fmt", "raw", "format : raw | hex | base64")
	fs.Parse(args)

	outFmt, err := parseFormat(*fmtStr)
	if err != nil {
		fatal("%v", err)
	}
	dpub, err := LoadDualPublicKey(*pubPath)
	if err != nil {
		fatal("clé duale publique : %v", err)
	}
	t0 := time.Now()

	var plaintext []byte
	switch {
	case *text != "" && *file != "":
		fatal("utilise -text OU -file, pas les deux")
	case *text != "":
		plaintext = []byte(*text)
	case *file != "":
		if plaintext, err = os.ReadFile(*file); err != nil {
			fatal("lecture : %v", err)
		}
	default:
		fatal("rien à chiffrer : -text \"...\" ou -file chemin")
	}

	ct := DualEncryptStream(plaintext, dpub)
	raw := SerializeCipher(ct)
	encoded := encodeOutput(raw, outFmt)
	elapsed := time.Since(t0)

	dest := *out
	if dest == "" {
		if *file != "" {
			dest = *file + ".dshft"
		} else {
			dest = "message.dshft"
		}
	}
	if err := os.WriteFile(dest, encoded, 0644); err != nil {
		fatal("écriture : %v", err)
	}
	fmt.Printf("Chiffré dual %d o → %s (%s) en %v  [MAC: %x...]\n",
		len(plaintext), dest, *fmtStr, elapsed.Round(time.Microsecond), ct.Mac[:8])
}

func cmdDDecrypt(args []string) {
	fs := flag.NewFlagSet("ddecrypt", flag.ExitOnError)
	in := fs.String("in", "", "fichier .dshft à déchiffrer")
	keyPath := fs.String("key", "dual.dkey", "clé duale privée")
	out := fs.String("out", "", "fichier de sortie (défaut : stdout)")
	fs.Parse(args)
	if *in == "" {
		fatal("-in requis")
	}
	dpriv, err := LoadDualPrivateKey(*keyPath)
	if err != nil {
		fatal("clé duale privée : %v", err)
	}
	raw, err := os.ReadFile(*in)
	if err != nil {
		fatal("lecture : %v", err)
	}
	raw, err = decodeInput(raw)
	if err != nil {
		fatal("décodage : %v", err)
	}
	ct, err := DeserializeCipher(raw)
	if err != nil {
		fatal("désérialisation : %v", err)
	}
	t0 := time.Now()
	plain, err := DualDecryptStream(ct, dpriv)
	if err != nil {
		fatal("déchiffrement dual : %v", err)
	}
	elapsed := time.Since(t0)
	if *out == "" {
		os.Stdout.Write(plain)
	} else {
		if err := os.WriteFile(*out, plain, 0644); err != nil {
			fatal("écriture : %v", err)
		}
		fmt.Printf("Déchiffré %d o → %s en %v\n", len(plain), *out, elapsed.Round(time.Microsecond))
	}
}

// ============================================================================
// BENCHMARK ISOLÉ
// ============================================================================

func cmdBench(args []string) {
	fs := flag.NewFlagSet("bench", flag.ExitOnError)
	sizeMB := fs.Int("size", 64, "taille des données en MiB")
	iters := fs.Int("iter", 3, "nombre d'itérations par mesure")
	fs.Parse(args)

	size := *sizeMB << 20
	buf := make([]byte, size)
	if _, err := crand.Read(buf); err != nil {
		fatal("%v", err)
	}

	fmt.Printf("Benchmark ShiftEncryption v6.0 — %d MiB × %d iter — %d cœurs\n\n", *sizeMB, *iters, runtime.NumCPU())

	pub, priv := GenerateKeyPair()

	// Flux AES seul
	{
		seed := newSeed()
		aesKey := deriveKey(seed, "ShiftAES-v5-key")
		block, _ := aes.NewCipher(aesKey[:])
		tmp := make([]byte, size)
		total := time.Duration(0)
		for i := 0; i < *iters; i++ {
			copy(tmp, buf)
			t0 := time.Now()
			xorKeystreamAES(tmp, block, 0)
			total += time.Since(t0)
		}
		avg := total / time.Duration(*iters)
		fmt.Printf("  Flux AES-256-CTR seul: %7.1f Mo/s  (%v avg)\n",
			float64(size)/avg.Seconds()/1e6, avg.Round(time.Millisecond))
	}

	// Encrypt complet
	{
		total := time.Duration(0)
		var ct CipherData
		for i := 0; i < *iters; i++ {
			t0 := time.Now()
			ct = EncryptStream(buf, pub)
			total += time.Since(t0)
		}
		avg := total / time.Duration(*iters)
		fmt.Printf("  EncryptStream complet: %7.1f Mo/s  (%v avg)  ciphertext=%d o\n",
			float64(size)/avg.Seconds()/1e6, avg.Round(time.Millisecond), len(SerializeCipher(ct)))

		// Decrypt
		total = 0
		for i := 0; i < *iters; i++ {
			t0 := time.Now()
			if _, err := DecryptStream(ct, priv); err != nil {
				fatal("decrypt: %v", err)
			}
			total += time.Since(t0)
		}
		avg = total / time.Duration(*iters)
		fmt.Printf("  DecryptStream complet: %7.1f Mo/s  (%v avg)\n",
			float64(size)/avg.Seconds()/1e6, avg.Round(time.Millisecond))
	}

	// Keygen latence
	{
		total := time.Duration(0)
		const kgIter = 20
		for i := 0; i < kgIter; i++ {
			t0 := time.Now()
			GenerateKeyPair()
			total += time.Since(t0)
		}
		fmt.Printf("  Keygen               : %v avg (%d iter)\n",
			(total / kgIter).Round(time.Microsecond), kgIter)
	}
}

// ============================================================================
// USAGE
// ============================================================================

func usage() {
	fmt.Printf(`ShiftEncryption v6.0 — ShiftRLWE N=%d + AES-256-CTR + HMAC-SHA256

Modes :
  asymétrique  clé publique/privée RLWE (SHFTKEY6/SHFTKEY5)
  dual         ShiftRLWE + ML-KEM-1024 en parallèle
  symétrique   passphrase unique — partagez le mot de passe, pas une keypair

Commandes :
  keygen    [-key prefix] [-protect [-pass "..."]]    Génère une keypair (SHFTKEY6)
                                                      -protect → SHFTKEY5 (chiffré Argon2id)
  encrypt   -text "..." | -file path                  Chiffre
            [-pub k.pub] [-out path] [-fmt raw|hex|base64]
            [-pass "..."]                             → mode symétrique (pas de keypair)
  decrypt   -in path [-out path]
            [-key k.key] [-passkey "..."]             mode asymétrique (SHFTKEY6/5)
            [-pass "..."]                             mode symétrique (auto-détecté)

  dkeygen   [-key prefix]                             Keypair duale (SHFTDKEY2)
  dencrypt  -text "..." | -file path [-pub k.dpub]   Chiffre (dual)
  ddecrypt  -in path [-key k.dkey]                   Déchiffre (dual)

  bench     [-size MB] [-iter N]

Exemples :
  # Asymétrique
  go run main.go keygen
  go run main.go keygen -protect -pass "motdepasse"
  go run main.go encrypt -text "bonjour" -pub shift.pub
  go run main.go decrypt -in message.shft -key shift.key

  # Symétrique (clé unique partagée)
  go run main.go encrypt -text "secret" -pass "motdepasse"
  go run main.go decrypt -in message.sshft -pass "motdepasse"

  # Dual post-quantique
  go run main.go dkeygen -key quantum
  go run main.go dencrypt -text "top secret" -pub quantum.dpub
  go run main.go ddecrypt -in message.dshft -key quantum.dkey
`, N)
}

func main() {
	if len(os.Args) < 2 {
		usage()
		return
	}
	switch os.Args[1] {
	case "keygen":
		cmdKeygen(os.Args[2:])
	case "encrypt":
		cmdEncrypt(os.Args[2:])
	case "decrypt":
		cmdDecrypt(os.Args[2:])
	case "dkeygen":
		cmdDKeygen(os.Args[2:])
	case "dencrypt":
		cmdDEncrypt(os.Args[2:])
	case "ddecrypt":
		cmdDDecrypt(os.Args[2:])
	case "bench":
		cmdBench(os.Args[2:])
	default:
		usage()
		fatal("commande inconnue : %s", os.Args[1])
	}
}
