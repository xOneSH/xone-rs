// Command gen builds the box-local Prague 60M-gas engine-replay fixtures
// (transfers, erc20, swap, compute, storage) with go-ethereum
// core.GenerateChainWithGenesis. The payloads are for engine_newPayloadV4
// + engine_forkchoiceUpdatedV3. They are not the original parity-tracker artifacts
// and must not be compared to that tracker.
package main

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/ethereum/go-ethereum/beacon/engine"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/consensus/beacon"
	"github.com/ethereum/go-ethereum/consensus/ethash"
	"github.com/ethereum/go-ethereum/core"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/params"
)

const (
	seed        = "xOneRS-engine-replay-v1"
	solcVersion = "0.8.28+commit.7893614a"

	// Runtime bytecode from contracts/Contracts.sol, solc 0.8.28, --optimize --optimize-runs 1000000.
	tokenRuntimeHex   = "608060405234801561000f575f5ffd5b5060043610610034575f3560e01c806370a0823114610038578063a9059cbb1461006a575b5f5ffd5b61005761004636600461010f565b5f6020819052908152604090205481565b6040519081526020015b60405180910390f35b61007d61007836600461012f565b61008d565b6040519015158152602001610061565b335f90815260208190526040812054828110156100a8575f5ffd5b335f908152602081905260408082209285900390925573ffffffffffffffffffffffffffffffffffffffff851681522080548301905550600192915050565b803573ffffffffffffffffffffffffffffffffffffffff8116811461010a575f5ffd5b919050565b5f6020828403121561011f575f5ffd5b610128826100e7565b9392505050565b5f5f60408385031215610140575f5ffd5b610149836100e7565b94602093909301359350505056fea2646970667358221220dc6cf96cba475828eee24c35370bfd4cce96f05bd661007c70c32751938ee5e164736f6c634300081c0033"
	swapRuntimeHex    = "608060405234801561000f575f5ffd5b5060043610610064575f3560e01c806358a3cfa51161004d57806358a3cfa5146100ae578063659621b5146100cd5780636ca5b5b0146100d6575f5ffd5b80632aea66051461006857806357761a951461007d575b5f5ffd5b61007b6100763660046101dc565b6100df565b005b61009c61008b36600461020e565b60016020525f908152604090205481565b60405190815260200160405180910390f35b61009c6100bc36600461020e565b5f6020819052908152604090205481565b61009c60025481565b61009c60035481565b8015610160575f826002546100f49190610275565b600354610101908561028e565b61010b91906102a5565b335f9081526020819052604090205490915083811015610129575f5ffd5b335f908152602081815260408083209387900390935560019052208054820190556002805484019055600380549190910390555050565b5f8260035461016f9190610275565b60025461017c908561028e565b61018691906102a5565b335f90815260016020526040902054909150838110156101a4575f5ffd5b335f90815260016020908152604080832093879003909355819052208054820190556003805484019055600280549190910390555050565b5f5f604083850312156101ed575f5ffd5b8235915060208301358015158114610203575f5ffd5b809150509250929050565b5f6020828403121561021e575f5ffd5b813573ffffffffffffffffffffffffffffffffffffffff81168114610241575f5ffd5b9392505050565b7f4e487b71000000000000000000000000000000000000000000000000000000005f52601160045260245ffd5b8082018082111561028857610288610248565b92915050565b808202811582820484141761028857610288610248565b5f826102d8577f4e487b71000000000000000000000000000000000000000000000000000000005f52601260045260245ffd5b50049056fea26469706673582212200d6ec0f1633aa764ada8950d8630dffa6515b545b1e15525db9aaa84a8eb67c264736f6c634300081c0033"
	computeRuntimeHex = "6080604052348015600e575f5ffd5b50600436106026575f3560e01c806342966c6814602a575b5f5ffd5b60396035366004609d565b603b565b005b805f5b82811015609057604080516020810184905201604080517fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe081840301815291905280516020909101209150600101603e565b50806099575f5ffd5b5050565b5f6020828403121560ac575f5ffd5b503591905056fea2646970667358221220a1794fc9c30d09506828b4841c57bba9488ffa9eda5cfd0f4c283fecd8cc836764736f6c634300081c0033"
	storageRuntimeHex = "6080604052348015600e575f5ffd5b50600436106026575f3560e01c80639c0e3f7a14602a575b5f5ffd5b603960353660046057565b603b565b005b5f5b8181101560525760018101908301819055603d565b505050565b5f5f604083850312156067575f5ffd5b5050803592602090910135915056fea2646970667358221220d348e84d8242b3a255036aeef3b6200f92197bcbe33d9ee45b636225f2cea2a664736f6c634300081c0033"

	selTransfer = "a9059cbb" // transfer(address,uint256)
	selSwap     = "2aea6605" // swap(uint256,bool)
	selBurn     = "42966c68" // burn(uint256)
	selWrite    = "9c0e3f7a" // write(uint256,uint256)
)

var (
	addrToken   = common.HexToAddress("0x0000000000000000000000000000000000001000")
	addrSwap    = common.HexToAddress("0x0000000000000000000000000000000000002000")
	addrCompute = common.HexToAddress("0x0000000000000000000000000000000000003000")
	addrStorage = common.HexToAddress("0x0000000000000000000000000000000000004000")
	addrCoin    = common.HexToAddress("0x000000000000000000000000000000000000c0de")
)

func mustHex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

func mappingSlot(addr common.Address, slot uint64) common.Hash {
	var buf [64]byte
	copy(buf[12:32], addr[:])
	binary.BigEndian.PutUint64(buf[56:64], slot)
	return crypto.Keccak256Hash(buf[:])
}

func beaconRoot(n uint64) common.Hash {
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], n)
	return crypto.Keccak256Hash([]byte("xone-bench-beacon"), b[:])
}

func keys(n int) []*ecdsa.PrivateKey {
	out := make([]*ecdsa.PrivateKey, n)
	for i := 0; i < n; i++ {
		var idx [8]byte
		binary.BigEndian.PutUint64(idx[:], uint64(i))
		h := crypto.Keccak256([]byte(seed), idx[:])
		k, err := crypto.ToECDSA(h)
		if err != nil {
			panic(err)
		}
		out[i] = k
	}
	return out
}

func pragueConfig(chainID *big.Int) *params.ChainConfig {
	zero := uint64(0)
	return &params.ChainConfig{
		ChainID:                       chainID,
		HomesteadBlock:                big.NewInt(0),
		EIP150Block:                   big.NewInt(0),
		EIP155Block:                   big.NewInt(0),
		EIP158Block:                   big.NewInt(0),
		ByzantiumBlock:                big.NewInt(0),
		ConstantinopleBlock:           big.NewInt(0),
		PetersburgBlock:               big.NewInt(0),
		IstanbulBlock:                 big.NewInt(0),
		MuirGlacierBlock:              big.NewInt(0),
		BerlinBlock:                   big.NewInt(0),
		LondonBlock:                   big.NewInt(0),
		ArrowGlacierBlock:             big.NewInt(0),
		GrayGlacierBlock:              big.NewInt(0),
		MergeNetsplitBlock:            big.NewInt(0),
		ShanghaiTime:                  &zero,
		CancunTime:                    &zero,
		PragueTime:                    &zero,
		TerminalTotalDifficulty:       big.NewInt(0),
		DepositContractAddress:        params.MainnetChainConfig.DepositContractAddress,
		Ethash:                        new(params.EthashConfig),
		BlobScheduleConfig: &params.BlobScheduleConfig{
			Cancun: params.DefaultCancunBlobConfig,
			Prague: params.DefaultPragueBlobConfig,
		},
	}
}

func bigInt(s string) *big.Int {
	n, ok := new(big.Int).SetString(s, 10)
	if !ok {
		panic(s)
	}
	return n
}

func buildGenesis(cfg *params.ChainConfig, gasLimit uint64, ks []*ecdsa.PrivateKey) *core.Genesis {
	balance := bigInt("1000000000000000000000000000000000000") // 1e36 wei
	tokens := bigInt("1000000000000000000000000000000")        // 1e30
	reserve := bigInt("1000000000000000000000000000000000000") // 1e36
	tokenAcc := types.Account{Code: mustHex(tokenRuntimeHex), Balance: big.NewInt(0), Storage: map[common.Hash]common.Hash{}}
	swapAcc := types.Account{Code: mustHex(swapRuntimeHex), Balance: big.NewInt(0), Storage: map[common.Hash]common.Hash{}}
	swapAcc.Storage[common.BigToHash(big.NewInt(2))] = common.BytesToHash(reserve.Bytes()) // r0
	swapAcc.Storage[common.BigToHash(big.NewInt(3))] = common.BytesToHash(reserve.Bytes()) // r1
	alloc := types.GenesisAlloc{
		addrCompute: {Code: mustHex(computeRuntimeHex), Balance: big.NewInt(0)},
		addrStorage: {Code: mustHex(storageRuntimeHex), Balance: big.NewInt(0)},
	}
	// Prague (and Cancun) system contracts: 4788, 2935, 7002, 7251, and later predeploys.
	for addr, acc := range core.SystemContractAllocs() {
		alloc[addr] = acc
	}
	for _, k := range ks {
		addr := crypto.PubkeyToAddress(k.PublicKey)
		alloc[addr] = types.Account{Balance: new(big.Int).Set(balance)}
		tokenAcc.Storage[mappingSlot(addr, 0)] = common.BytesToHash(tokens.Bytes())
		swapAcc.Storage[mappingSlot(addr, 0)] = common.BytesToHash(tokens.Bytes())
		swapAcc.Storage[mappingSlot(addr, 1)] = common.BytesToHash(tokens.Bytes())
	}
	alloc[addrToken] = tokenAcc
	alloc[addrSwap] = swapAcc
	return &core.Genesis{
		Config:     cfg,
		Timestamp:  1,
		ExtraData:  []byte("xOneRS engine-replay"),
		GasLimit:   gasLimit,
		Difficulty: big.NewInt(0),
		Mixhash:    common.Hash{},
		Coinbase:   addrCoin,
		Alloc:      alloc,
		BaseFee:    big.NewInt(params.InitialBaseFee),
	}
}

func signTx(key *ecdsa.PrivateKey, signer types.Signer, txdata types.TxData) *types.Transaction {
	tx, err := types.SignNewTx(key, signer, txdata)
	if err != nil {
		panic(err)
	}
	return tx
}

func dyn(chainID *big.Int, nonce uint64, to common.Address, gas uint64, value *big.Int, data []byte) *types.DynamicFeeTx {
	if value == nil {
		value = new(big.Int)
	}
	return &types.DynamicFeeTx{
		ChainID:   chainID,
		Nonce:     nonce,
		GasTipCap: big.NewInt(1_000_000_000),
		GasFeeCap: big.NewInt(1_000_000_000_000),
		Gas:       gas,
		To:        &to,
		Value:     value,
		Data:      data,
	}
}

func padAddr(a common.Address) []byte {
	var b [32]byte
	copy(b[12:], a[:])
	return b[:]
}

func padU256(n *big.Int) []byte {
	return common.LeftPadBytes(n.Bytes(), 32)
}

func padBool(v bool) []byte {
	var b [32]byte
	if v {
		b[31] = 1
	}
	return b[:]
}

func callData(sel string, parts ...[]byte) []byte {
	s, err := hex.DecodeString(sel)
	if err != nil {
		panic(err)
	}
	out := append([]byte{}, s...)
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

type kind string

const (
	kindTransfers kind = "transfers"
	kindERC20     kind = "erc20"
	kindSwap      kind = "swap"
	kindCompute   kind = "compute"
	kindStorage   kind = "storage"
)

type packPlan struct {
	// estimated gas reserved from the block gas pool per transaction
	txGas uint64
	// compute iterations / storage slots written per transaction
	param uint64
}

func makeTx(k kind, plan packPlan, gen *core.BlockGen, signer types.Signer, chainID *big.Int, ks []*ecdsa.PrivateKey, txIndex int, slotCursor *uint64) *types.Transaction {
	from := ks[txIndex%len(ks)]
	addr := crypto.PubkeyToAddress(from.PublicKey)
	nonce := gen.TxNonce(addr)
	toAcct := crypto.PubkeyToAddress(ks[(txIndex+1)%len(ks)].PublicKey)
	switch k {
	case kindTransfers:
		return signTx(from, signer, dyn(chainID, nonce, toAcct, 21_000, big.NewInt(1), nil))
	case kindERC20:
		data := callData(selTransfer, padAddr(toAcct), padU256(big.NewInt(1)))
		return signTx(from, signer, dyn(chainID, nonce, addrToken, plan.txGas, nil, data))
	case kindSwap:
		// Alternate direction so reserves stay roughly balanced.
		data := callData(selSwap, padU256(bigInt("1000000000000000000")), padBool(txIndex%2 == 0))
		return signTx(from, signer, dyn(chainID, nonce, addrSwap, plan.txGas, nil, data))
	case kindCompute:
		data := callData(selBurn, padU256(new(big.Int).SetUint64(plan.param)))
		return signTx(from, signer, dyn(chainID, nonce, addrCompute, plan.txGas, nil, data))
	case kindStorage:
		start := *slotCursor
		*slotCursor += plan.param
		data := callData(selWrite, padU256(new(big.Int).SetUint64(start)), padU256(new(big.Int).SetUint64(plan.param)))
		return signTx(from, signer, dyn(chainID, nonce, addrStorage, plan.txGas, nil, data))
	default:
		panic(k)
	}
}

func fillBlock(k kind, plan packPlan, gen *core.BlockGen, signer types.Signer, chainID *big.Int, ks []*ecdsa.PrivateKey, slotCursor *uint64) {
	gen.SetPoS()
	gen.SetCoinbase(addrCoin)
	gen.SetParentBeaconRoot(beaconRoot(gen.Number().Uint64()))
	for i := 0; gen.Gas() >= plan.txGas; i++ {
		tx := makeTx(k, plan, gen, signer, chainID, ks, i, slotCursor)
		gen.AddTx(tx)
	}
}

func generate(genesis *core.Genesis, n int, k kind, plan packPlan, ks []*ecdsa.PrivateKey) ([]*types.Block, []types.Receipts) {
	signer := types.LatestSigner(genesis.Config)
	chainID := genesis.Config.ChainID
	var slotCursor uint64
	eng := beacon.New(ethash.NewFaker())
	_, blocks, receipts := core.GenerateChainWithGenesis(genesis, eng, n, func(_ int, gen *core.BlockGen) {
		fillBlock(k, plan, gen, signer, chainID, ks, &slotCursor)
	})
	return blocks, receipts
}

func probePlan(genesis *core.Genesis, k kind, ks []*ecdsa.PrivateKey) packPlan {
	// Conservative first-guess reservations; refined from a 1-block probe.
	plan := packPlan{txGas: 80_000, param: 1}
	switch k {
	case kindTransfers:
		return packPlan{txGas: 21_000}
	case kindERC20:
		plan = packPlan{txGas: 80_000}
	case kindSwap:
		plan = packPlan{txGas: 120_000}
	case kindCompute:
		// ~2k keccak iterations, enough to be compute-heavy without being one-tx-per-block.
		plan = packPlan{txGas: 400_000, param: 2_500}
	case kindStorage:
		// ~16 fresh slots per tx (~22.1k gas each).
		plan = packPlan{txGas: 400_000, param: 16}
	}
	blocks, _ := generate(genesis, 1, k, plan, ks)
	if len(blocks) != 1 || len(blocks[0].Transactions()) == 0 {
		panic(fmt.Sprintf("probe %s produced no transactions", k))
	}
	nTx := uint64(len(blocks[0].Transactions()))
	used := blocks[0].GasUsed()
	per := used / nTx
	// Reserve slightly more than the observed used gas so packing stays legal.
	plan.txGas = per + per/20 + 1_000
	fmt.Printf("probe %s: %d txs, gasUsed=%d, ~%d gas/tx, reserve=%d, param=%d\n",
		k, nTx, used, per, plan.txGas, plan.param)
	return plan
}

type fixtureLine struct {
	BlockNumber           hexutil.Uint64  `json:"blockNumber"`
	BlockHash             common.Hash     `json:"blockHash"`
	ParentHash            common.Hash     `json:"parentHash"`
	GasUsed               hexutil.Uint64  `json:"gasUsed"`
	TxCount               int             `json:"txCount"`
	ParentBeaconBlockRoot common.Hash     `json:"parentBeaconBlockRoot"`
	VersionedHashes       []common.Hash   `json:"versionedHashes"`
	ExecutionRequests     []hexutil.Bytes `json:"executionRequests"`
	Payload               json.RawMessage `json:"payload"`
}

type kindMeta struct {
	File          string `json:"file"`
	Blocks        int    `json:"blocks"`
	Warmup        int    `json:"warmup"`
	Measured      int    `json:"measured"`
	Txs           int    `json:"txs"`
	MeasuredTxs   int    `json:"measuredTxs"`
	GasUsed       uint64 `json:"gasUsed"`
	MeasuredGas   uint64 `json:"measuredGas"`
	SHA256        string `json:"sha256"`
	TxGasReserved uint64 `json:"txGasReserved"`
	Param         uint64 `json:"param"`
}

type manifest struct {
	Label       string              `json:"label"`
	GeneratedAt string              `json:"generatedAt"`
	Generator   string              `json:"generator"`
	GoEthereum  string              `json:"goEthereum"`
	Solc        string              `json:"solc"`
	Seed        string              `json:"seed"`
	ChainID     uint64              `json:"chainId"`
	GasLimit    uint64              `json:"gasLimit"`
	Accounts    int                 `json:"accounts"`
	Warmup      int                 `json:"warmup"`
	Measured    int                 `json:"measured"`
	GenesisHash common.Hash         `json:"genesisHash"`
	Genesis     string              `json:"genesis"`
	GenesisSHA  string              `json:"genesisSha256"`
	Kinds       map[string]kindMeta `json:"kinds"`
}

func sha256File(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		panic(err)
	}
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func writeGenesis(path string, g *core.Genesis) common.Hash {
	block := g.ToBlock()
	raw, err := g.MarshalJSON()
	if err != nil {
		panic(err)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		panic(err)
	}
	// Nethermind's Geth-genesis loader requires 0x-prefixed alloc keys and
	// wants `config` first so it can detect the format.
	if allocRaw, ok := fields["alloc"]; ok {
		var alloc map[string]json.RawMessage
		if err := json.Unmarshal(allocRaw, &alloc); err != nil {
			panic(err)
		}
		fixed := make(map[string]json.RawMessage, len(alloc))
		for k, v := range alloc {
			if !strings.HasPrefix(k, "0x") && !strings.HasPrefix(k, "0X") {
				k = "0x" + k
			}
			fixed[k] = v
		}
		b, err := json.Marshal(fixed)
		if err != nil {
			panic(err)
		}
		fields["alloc"] = b
	}
	// Test-only header fields in geth's Genesis JSON are omitted so a hive-style
	// loader does not treat them as live values.
	for _, drop := range []string{"number", "gasUsed", "parentHash", "slotNumber"} {
		delete(fields, drop)
	}
	order := []string{
		"config", "nonce", "timestamp", "extraData", "gasLimit", "difficulty",
		"mixHash", "coinbase", "alloc", "baseFeePerGas", "excessBlobGas", "blobGasUsed",
	}
	var b strings.Builder
	b.WriteString("{\n")
	first := true
	write := func(k string) {
		v, ok := fields[k]
		if !ok {
			return
		}
		if !first {
			b.WriteString(",\n")
		}
		first = false
		b.WriteString("  ")
		key, _ := json.Marshal(k)
		b.Write(key)
		b.WriteString(": ")
		b.Write(indentRaw(v, 2))
		delete(fields, k)
	}
	for _, k := range order {
		write(k)
	}
	// Any remaining fields, in name order, still go out.
	rest := make([]string, 0, len(fields))
	for k := range fields {
		rest = append(rest, k)
	}
	sort.Strings(rest)
	for _, k := range rest {
		write(k)
	}
	b.WriteString("\n}\n")
	if err := os.WriteFile(path, []byte(b.String()), 0o644); err != nil {
		panic(err)
	}
	return block.Hash()
}

func indentRaw(raw json.RawMessage, base int) []byte {
	var buf bytes.Buffer
	if err := json.Indent(&buf, raw, strings.Repeat(" ", base), "  "); err != nil {
		return raw
	}
	return buf.Bytes()
}

func writeJSONL(path string, blocks []*types.Block) (txs int, gas uint64) {
	f, err := os.Create(path)
	if err != nil {
		panic(err)
	}
	defer f.Close()
	w := bufio.NewWriterSize(f, 1<<20)
	for _, b := range blocks {
		root := common.Hash{}
		if r := b.BeaconRoot(); r != nil {
			root = *r
		}
		env := engine.BlockToExecutableData(b, big.NewInt(0), nil, [][]byte{})
		// Prague payloads must not carry Amsterdam fields.
		env.ExecutionPayload.SlotNumber = nil
		env.ExecutionPayload.BlockAccessList = nil
		payload, err := json.Marshal(env.ExecutionPayload)
		if err != nil {
			panic(err)
		}
		reqs := make([]hexutil.Bytes, 0)
		if env.Requests != nil {
			for _, r := range env.Requests {
				reqs = append(reqs, r)
			}
		}
		line := fixtureLine{
			BlockNumber:           hexutil.Uint64(b.NumberU64()),
			BlockHash:             b.Hash(),
			ParentHash:            b.ParentHash(),
			GasUsed:               hexutil.Uint64(b.GasUsed()),
			TxCount:               len(b.Transactions()),
			ParentBeaconBlockRoot: root,
			VersionedHashes:       []common.Hash{},
			ExecutionRequests:     reqs,
			Payload:               payload,
		}
		row, err := json.Marshal(line)
		if err != nil {
			panic(err)
		}
		if _, err := w.Write(row); err != nil {
			panic(err)
		}
		if err := w.WriteByte('\n'); err != nil {
			panic(err)
		}
		txs += len(b.Transactions())
		gas += b.GasUsed()
	}
	if err := w.Flush(); err != nil {
		panic(err)
	}
	return txs, gas
}

func main() {
	outDir := flag.String("out", "fixtures", "output directory")
	accounts := flag.Int("accounts", 1024, "funded sender accounts")
	warmup := flag.Int("warmup", 5, "untimed prefix blocks per fixture")
	measured := flag.Int("blocks", 30, "timed blocks per fixture")
	chainID := flag.Uint64("chain-id", 2353, "chain id")
	gasLimit := flag.Uint64("gas-limit", 60_000_000, "block gas limit")
	kindsFlag := flag.String("kinds", "transfers,erc20,swap,compute,storage", "comma-separated fixture kinds")
	flag.Parse()

	if *warmup < 0 || *measured < 1 {
		fmt.Fprintln(os.Stderr, "need --warmup >= 0 and --blocks >= 1")
		os.Exit(2)
	}
	total := *warmup + *measured
	var kinds []kind
	for _, s := range strings.Split(*kindsFlag, ",") {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		kinds = append(kinds, kind(s))
	}

	if err := os.MkdirAll(*outDir, 0o755); err != nil {
		panic(err)
	}
	cfg := pragueConfig(new(big.Int).SetUint64(*chainID))
	ks := keys(*accounts)
	genesis := buildGenesis(cfg, *gasLimit, ks)
	genesisPath := filepath.Join(*outDir, "genesis.json")
	ghash := writeGenesis(genesisPath, genesis)
	fmt.Printf("genesis %s  hash=%s  accounts=%d\n", genesisPath, ghash, *accounts)

	man := manifest{
		Label:       "box-local, not comparable to the parity tracker",
		GeneratedAt: time.Now().Format(time.RFC3339),
		Generator:   "bench/engine-replay/gen (GenerateChainWithGenesis)",
		GoEthereum:  "v1.17.10",
		Solc:        solcVersion,
		Seed:        seed,
		ChainID:     *chainID,
		GasLimit:    *gasLimit,
		Accounts:    *accounts,
		Warmup:      *warmup,
		Measured:    *measured,
		GenesisHash: ghash,
		Genesis:     "genesis.json",
		GenesisSHA:  sha256File(genesisPath),
		Kinds:       map[string]kindMeta{},
	}

	for _, k := range kinds {
		plan := probePlan(genesis, k, ks)
		fmt.Printf("generating %s: %d blocks (warmup %d, measured %d)\n", k, total, *warmup, *measured)
		t0 := time.Now()
		blocks, _ := generate(genesis, total, k, plan, ks)
		path := filepath.Join(*outDir, string(k)+".jsonl")
		txs, gas := writeJSONL(path, blocks)
		var mTxs int
		var mGas uint64
		for i, b := range blocks {
			if i >= *warmup {
				mTxs += len(b.Transactions())
				mGas += b.GasUsed()
			}
		}
		meta := kindMeta{
			File:          filepath.Base(path),
			Blocks:        len(blocks),
			Warmup:        *warmup,
			Measured:      *measured,
			Txs:           txs,
			MeasuredTxs:   mTxs,
			GasUsed:       gas,
			MeasuredGas:   mGas,
			SHA256:        sha256File(path),
			TxGasReserved: plan.txGas,
			Param:         plan.param,
		}
		man.Kinds[string(k)] = meta
		fmt.Printf("  wrote %s  txs=%d measuredGas=%d  sha256=%s  in %s\n",
			path, txs, mGas, meta.SHA256, time.Since(t0).Round(time.Millisecond))
	}

	raw, err := json.MarshalIndent(man, "", "  ")
	if err != nil {
		panic(err)
	}
	if err := os.WriteFile(filepath.Join(*outDir, "manifest.json"), append(raw, '\n'), 0o644); err != nil {
		panic(err)
	}
	fmt.Println("wrote", filepath.Join(*outDir, "manifest.json"))
}
