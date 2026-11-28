// Golden vectors for xOneRS reward::tier_reward: floor(reward * Ether) as geth-XDC computes it
// (eth/hooks/engine_v2_hooks.go), big.Float.Mul of SetFloat64 and SetUint64, then Int. Go standard
// library only: go run main.go > ../tier_reward_bits.json
package main

import (
	"encoding/json"
	"math"
	"math/big"
	"math/rand"
	"os"
)

type Case struct {
	Bits   uint64 `json:"bits"`
	Reward string `json:"reward"`
}

func main() {
	r := rand.New(rand.NewSource(2439))
	var xs []float64
	xs = append(xs, 0, 1, 0.5, 63.42, 250, 4999.999, 1e-18, 5e-19, 1.5e-18, math.SmallestNonzeroFloat64, 2.2250738585072014e-308, 1e20, 123456789.123456789)
	for i := 0; i < 400; i++ {
		e := r.Intn(60) - 40
		xs = append(xs, r.Float64()*math.Pow(10, float64(e)))
	}
	// products whose low bits sit at the rounding boundary of the 64-bit mantissa
	for i := 0; i < 200; i++ {
		xs = append(xs, math.Float64frombits(0x3ff0000000000000|uint64(r.Int63n(1<<52)))*math.Pow(2, float64(r.Intn(40))))
	}
	var out []Case
	ether := new(big.Float).SetUint64(1_000_000_000_000_000_000)
	for _, x := range xs {
		v, _ := new(big.Float).Mul(new(big.Float).SetFloat64(x), ether).Int(nil)
		out = append(out, Case{Bits: math.Float64bits(x), Reward: v.String()})
	}
	b, _ := json.Marshal(out)
	os.Stdout.Write(b)
}
