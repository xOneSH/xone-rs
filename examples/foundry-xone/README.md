# Foundry on xone --dev (#668)

A small Foundry project that deploys and calls a contract on a local `xone --dev` node
(chain 1337, HTTP `127.0.0.1:8545`). It uses the PUBLIC Hardhat/Anvil test key that
`xone --dev` funds by default. Never point this at Apothem or mainnet, and never put a
real key here.

Requires [Foundry](https://book.getfoundry.sh/getting-started/installation) (`forge`, `cast`).

```sh
# terminal 1
xone --dev

# terminal 2
cd examples/foundry-xone
test "$(cast chain-id --rpc-url http://127.0.0.1:8545)" = 1337
ADDR=$(forge create src/Counter.sol:Counter \
  --rpc-url http://127.0.0.1:8545 \
  --private-key 0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80 \
  --broadcast \
  --json | jq -r .deployedTo)
cast send "$ADDR" "inc()" \
  --rpc-url http://127.0.0.1:8545 \
  --private-key 0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80
cast call "$ADDR" "value()(uint256)" --rpc-url http://127.0.0.1:8545
# expected: 1
```

`forge create` is refused by the chain-id check above if the endpoint is not the local
dev chain. `foundry.toml` names that endpoint `xone`.

`xone --dev` runs the EVM rules of the XDC mainnet head (Cancun, so PUSH0 works) from the
first block. The start lines print them (`rules: CANCUN (mainnet)`). Pick other rules with
`--dev.hardfork <mainnet|apothem|istanbul|shanghai|cancun|prague|osaka>`; a resume needs the
same value.
