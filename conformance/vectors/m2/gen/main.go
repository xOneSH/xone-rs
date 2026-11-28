// Golden vectors for xOneRS v1::m2: runs geth-XDC's own contracts.DecryptRandomizeFromSecretsAndOpening,
// GenM2FromRandomize and BuildValidatorFromM2. Run it inside a geth-XDC checkout (README.md).
package main

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/rand"
	"os"
	"strconv"

	"github.com/ethereum/go-ethereum/contracts"
)

func encrypt(key []byte, text string, iv []byte) string {
	block, _ := aes.NewCipher(key)
	ct := make([]byte, aes.BlockSize+len(text))
	copy(ct, iv)
	cipher.NewCFBEncrypter(block, iv).XORKeyStream(ct[aes.BlockSize:], []byte(text))
	return base64.URLEncoding.EncodeToString(ct)
}

type MN struct {
	Secrets []string `json:"secrets"`
	Opening string   `json:"opening"`
	Value   int64    `json:"value"`
}
type Case struct {
	Masternodes []MN   `json:"masternodes"`
	Validators  string `json:"validators"`
}

func main() {
	r := rand.New(rand.NewSource(7))
	var cases []Case
	sizes := []int{1, 2, 3, 4, 5, 7, 16, 18, 40, 108, 150}
	for ci := 0; ci < 33; ci++ {
		n := sizes[ci%len(sizes)]
		var mns []MN
		var secretsAll [][][32]byte
		var openings [][32]byte
		var vals []int64
		for i := 0; i < n; i++ {
			var opening [32]byte
			if r.Intn(10) != 0 {
				r.Read(opening[:])
			}
			var secrets [][32]byte
			for k := 0; k < r.Intn(4); k++ {
				var s [32]byte
				iv := make([]byte, 16)
				r.Read(iv)
				var plain string
				switch r.Intn(8) {
				case 0:
					plain = "abc"
				case 1:
					plain = "-" + strconv.Itoa(r.Intn(99999))
				case 2:
					r.Read(s[:]) // junk
				default:
					plain = strconv.Itoa(r.Intn(100000000))
				}
				if plain != "" {
					if len(plain) > 8 {
						plain = plain[:8]
					}
					enc := encrypt(opening[:], plain, iv)
					if r.Intn(5) == 0 {
						copy(s[:], enc) // right padded with zeros
					} else {
						copy(s[32-len(enc):], enc) // left padded
					}
					if r.Intn(9) == 0 {
						s[31] = '!'
					}
				}
				secrets = append(secrets, s)
			}
			m := MN{Opening: hex.EncodeToString(opening[:])}
			for _, s := range secrets {
				m.Secrets = append(m.Secrets, hex.EncodeToString(s[:]))
			}
			m.Value, _ = contracts.DecryptRandomizeFromSecretsAndOpening(secrets, opening)
			mns = append(mns, m)
			secretsAll = append(secretsAll, secrets)
			openings = append(openings, opening)
			vals = append(vals, m.Value)
		}
		m2, _ := contracts.GenM2FromRandomize(vals, int64(n))
		cases = append(cases, Case{mns, hex.EncodeToString(contracts.BuildValidatorFromM2(m2))})
	}
	out, _ := json.Marshal(cases)
	os.Stdout.Write(out)
	fmt.Fprintln(os.Stderr, "cases", len(cases))
}
