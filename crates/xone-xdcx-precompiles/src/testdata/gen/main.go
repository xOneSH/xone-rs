// SPDX-License-Identifier: LGPL-3.0-or-later
package main

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	mrand "math/rand"
	"os"

	"github.com/XinFinOrg/XDPoSChain/core/vm/privacy"
	"github.com/XinFinOrg/XDPoSChain/crypto"
	"github.com/btcsuite/btcd/btcec/v2"
)

type Vec struct {
	Kind  string `json:"kind"`
	Note  string `json:"note"`
	Input string `json:"input"`
	Ok    bool   `json:"ok"`
	Panic bool   `json:"panic,omitempty"`
}

// ringRun mirrors XDPoSChain core/vm/contracts.go ringSignatureVerifier.Run.
func ringRun(proof []byte) (ok bool, panicked bool) {
	defer func() {
		if r := recover(); r != nil {
			ok, panicked = false, true
		}
	}()
	der, err := privacy.Deserialize(proof)
	if err != nil {
		return false, false
	}
	return privacy.Verify(der, false), false
}

// bpRun mirrors bulletproofVerifier.Run.
func bpRun(proof []byte) (ok bool, panicked bool) {
	defer func() {
		if r := recover(); r != nil {
			ok, panicked = false, true
		}
	}()
	mrp := new(privacy.MultiRangeProof)
	if mrp.Deserialize(proof) != nil {
		return false, false
	}
	return privacy.MRPVerify(mrp), false
}

var out []Vec
var rng = mrand.New(mrand.NewSource(1471))

func add(kind, note string, src []byte) {
	// The EVM hands a precompile a slice with len == cap (memory GetCopy / RLP-decoded data).
	in := make([]byte, len(src))
	copy(in, src)
	var ok, p bool
	if kind == "ring" {
		ok, p = ringRun(in)
	} else {
		ok, p = bpRun(in)
	}
	out = append(out, Vec{kind, note, hex.EncodeToString(in), ok, p})
}

func mutate(kind, note string, base []byte, n int) {
	for i := 0; i < n; i++ {
		c := append([]byte{}, base...)
		pos := rng.Intn(len(c))
		c[pos] ^= byte(1 + rng.Intn(255))
		add(kind, fmt.Sprintf("%s flip byte %d", note, pos), c)
	}
}

func main() {
	// ring signatures
	for _, d := range [][2]int{{1, 2}, {2, 3}, {3, 5}, {1, 10}} {
		s := rng.Intn(d[1])
		rings, privs, m, err := privacy.GenerateMultiRingParams(d[0], d[1], s)
		if err != nil {
			panic(err)
		}
		sig, err := privacy.Sign(m, rings, privs, s)
		if err != nil {
			panic(err)
		}
		b, err := sig.Serialize()
		if err != nil {
			panic(err)
		}
		note := fmt.Sprintf("ring numRing=%d size=%d", d[0], d[1])
		add("ring", note+" valid", b)
		mutate("ring", note, b, 12)
		add("ring", note+" truncated", b[:len(b)-1])
		add("ring", note+" extended", append(append([]byte{}, b...), 0))
		// S[0][0] = N
		c := append([]byte{}, b...)
		copy(c[80:112], crypto.S256().Params().N.Bytes())
		add("ring", note+" S00=N", c)
		// C = 0
		c = append([]byte{}, b...)
		copy(c[48:80], make([]byte, 32))
		add("ring", note+" C=0", c)
		// key image prefix byte flipped parity
		c = append([]byte{}, b...)
		c[len(c)-33] ^= 1
		add("ring", note+" image parity", c)
		// prefix byte replaced by 0x07 keeping parity
		c = append([]byte{}, b...)
		c[len(c)-33] = 0x06 | (c[len(c)-33] & 1)
		add("ring", note+" image prefix 06/07", c)
	}
	add("ring", "zero rings zero size (80 bytes)", make([]byte, 80))
	z := make([]byte, 80)
	z[7] = 1
	add("ring", "numRing=1 size=0", z)
	add("ring", "short", make([]byte, 15))
	add("ring", "empty", []byte{})
	h := make([]byte, 80)
	for i := 0; i < 8; i++ {
		h[i] = 0xff
		h[8+i] = 0xff
	}
	add("ring", "huge header", h)

	// bulletproofs
	for _, m := range []int{1, 2, 4, 8} {
		vals := make([]*big.Int, m)
		for i := range vals {
			vals[i] = new(big.Int).SetUint64(rng.Uint64())
		}
		if m == 1 {
			vals[0] = big.NewInt(0)
		}
		mrp, err := privacy.MRPProve(vals)
		if err != nil {
			panic(err)
		}
		b := mrp.Serialize()
		note := fmt.Sprintf("bp m=%d", m)
		add("bp", note+" valid", b)
		mutate("bp", note, b, 16)
		add("bp", note+" truncated 1", b[:len(b)-1])
		add("bp", note+" truncated 96", b[:len(b)-96])
		add("bp", note+" extended", append(append([]byte{}, b...), 1, 2, 3))
		// count header bumped
		c := append([]byte{}, b...)
		c[3]++
		add("bp", note+" count+1", c)
		// commitment 0 parity flip (off-curve or negated point)
		c = append([]byte{}, b...)
		c[4] ^= 1
		add("bp", note+" comm0 parity", c)
	}
	add("bp", "empty", []byte{})
	add("bp", "zero count", make([]byte, 400))
	add("bp", "short", []byte{0, 0, 0, 1})

	curveVectors()
	j, _ := json.MarshalIndent(out, "", " ")
	os.Stdout.Write(j)
}

func pad(b []byte) []byte { r := make([]byte, 32); copy(r[32-len(b):], b); return r }

// decompress mirrors privacy.DeserializeCompressed (no on-curve check).
func decompress(prefix byte, x *big.Int) (*big.Int, *big.Int) {
	b := append([]byte{prefix}, pad(x.Bytes())...)
	p := privacy.DeserializeCompressed(crypto.S256(), b)
	return p.X, p.Y
}

type CV struct {
	Op  string `json:"op"`
	In  string `json:"in"`
	Out string `json:"out"`
}

var cvs []CV

func mult(x, y *big.Int, k []byte) {
	rx, ry := btcec.S256().ScalarMult(x, y, k)
	in := append(append(pad(x.Bytes()), pad(y.Bytes())...), pad(k)...)
	cvs = append(cvs, CV{"mult", hex.EncodeToString(in), hex.EncodeToString(append(pad(rx.Bytes()), pad(ry.Bytes())...))})
}

func addv(x1, y1, x2, y2 *big.Int) {
	rx, ry := btcec.S256().Add(x1, y1, x2, y2)
	in := append(append(append(pad(x1.Bytes()), pad(y1.Bytes())...), pad(x2.Bytes())...), pad(y2.Bytes())...)
	cvs = append(cvs, CV{"add", hex.EncodeToString(in), hex.EncodeToString(append(pad(rx.Bytes()), pad(ry.Bytes())...))})
}

func curveVectors() {
	P := crypto.S256().Params().P
	N := crypto.S256().Params().N
	ks := [][]byte{{}, {1}, {2}, {3}, N.Bytes(), new(big.Int).Sub(N, big.NewInt(1)).Bytes(), pad([]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff})}
	for i := 0; i < 6; i++ {
		k := make([]byte, 32)
		rng.Read(k)
		ks = append(ks, k)
	}
	var pts [][2]*big.Int
	// on-curve and off-curve points from random x, both parities
	for i := 0; i < 8; i++ {
		xb := make([]byte, 32)
		rng.Read(xb)
		x := new(big.Int).Mod(new(big.Int).SetBytes(xb), P)
		px, py := decompress(byte(2+i%2), x)
		pts = append(pts, [2]*big.Int{px, py})
	}
	// raw x >= P: x0 + P for small x0
	for x0 := int64(1); x0 <= 4; x0++ {
		x := new(big.Int).Add(P, big.NewInt(x0))
		px, py := decompress(2, x)
		pts = append(pts, [2]*big.Int{px, py})
		qx, qy := decompress(2, big.NewInt(x0))
		pts = append(pts, [2]*big.Int{qx, qy})
		addv(px, py, qx, qy)
		addv(qx, qy, px, py)
		addv(px, py, px, py)
		qx2, qy2 := decompress(3, big.NewInt(x0))
		addv(px, py, qx2, qy2)
	}
	// y raw = P and the zero point
	pts = append(pts, [2]*big.Int{big.NewInt(5), new(big.Int).Set(P)})
	pts = append(pts, [2]*big.Int{big.NewInt(0), big.NewInt(0)})
	pts = append(pts, [2]*big.Int{new(big.Int).Set(P), big.NewInt(0)})
	for _, p := range pts {
		for _, k := range ks {
			mult(p[0], p[1], k)
		}
	}
	for i := 0; i+1 < len(pts); i++ {
		addv(pts[i][0], pts[i][1], pts[i+1][0], pts[i+1][1])
		addv(pts[i][0], pts[i][1], pts[i][0], pts[i][1])
		nx, ny := pts[i][0], new(big.Int).Mod(new(big.Int).Neg(pts[i][1]), P)
		addv(pts[i][0], pts[i][1], nx, ny)
	}
	j, _ := json.MarshalIndent(cvs, "", " ")
	os.WriteFile("curve.json", j, 0o644)
}
