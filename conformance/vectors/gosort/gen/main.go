// Golden vectors for xOneRS v1::gosort: runs geth-XDC's own common/sort.Slice on keyed
// inputs with many ties and prints the order of the input indices it leaves. Run it from the
// root of a geth-XDC checkout (README.md).
package main

import (
	"encoding/json"
	"fmt"
	"math/rand"
	"os"

	xsort "github.com/ethereum/go-ethereum/common/sort"
)

type Case struct {
	Keys  []int `json:"keys"`
	Order []int `json:"order"`
}

func run(keys []int) Case {
	idx := make([]int, len(keys))
	for i := range idx {
		idx[i] = i
	}
	xsort.Slice(idx, func(i, j int) bool { return keys[idx[i]] < keys[idx[j]] })
	k := make([]int, len(keys))
	copy(k, keys)
	return Case{Keys: k, Order: idx}
}

func main() {
	r := rand.New(rand.NewSource(2439))
	var out []Case
	for _, n := range []int{0, 1, 2, 3, 5, 12, 13, 14, 20, 40, 50, 51, 64, 100, 108, 150, 257, 600, 1500} {
		for _, distinct := range []int{1, 2, 3, 7, 1000000} {
			keys := make([]int, n)
			for i := range keys {
				keys[i] = r.Intn(distinct)
			}
			out = append(out, run(keys))
		}
		pat := func(f func(i int) int) {
			keys := make([]int, n)
			for i := range keys {
				keys[i] = f(i)
			}
			out = append(out, run(keys))
		}
		pat(func(i int) int { return i })      // sorted
		pat(func(i int) int { return n - i })  // reversed
		pat(func(i int) int { return i % 17 }) // sawtooth
		pat(func(i int) int {
			if i < n/2 {
				return i
			}
			return n - i
		}) // organ pipe
		pat(func(i int) int { return (i * 7919) % (n + 1) })
	}
	// median-of-three killer sequences push quickSort to its depth limit, so heapSort runs
	for _, n := range []int{64, 128, 256, 512, 1024} {
		keys := make([]int, n)
		for i := 0; i < n/2; i++ {
			if i%2 == 0 {
				keys[i] = i + 1
			} else {
				keys[i] = n/2 + i + (n/2)%2
			}
			keys[n/2+i] = (i + 1) * 2
		}
		out = append(out, run(keys))
	}
	b, _ := json.Marshal(out)
	os.Stdout.Write(b)
	fmt.Fprintln(os.Stderr, "cases", len(out))
}
