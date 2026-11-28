# Licensing xOneRS

xOneRS is **open source** under the [GNU Affero General Public License v3.0 or later](LICENSE) (AGPL-3.0-or-later), and **xOneSH also offers it under a commercial license**. You choose which one you use.

This page is a plain-language summary, not legal advice. If it differs from [LICENSE](LICENSE), `LICENSE` controls.

## In one minute

| You want to | What applies |
| --- | --- |
| Use, study, build or test xOneRS, on any network, at a company of any size | AGPL. Free. |
| Run unmodified xOneRS nodes in production, including validators, masternodes and RPC nodes, your own or for customers | AGPL. Free. |
| Modify xOneRS and publish your changes under the AGPL | AGPL. Free. |
| Run a modified xOneRS that users reach over a network (a hosted RPC or node service, for example) and offer those users the modified source | AGPL. Free. |
| Run a modified xOneRS as a network service **without** publishing your changes | **Commercial license** |
| Ship xOneRS, modified or not, inside a closed-source product or appliance | **Commercial license** |
| Get terms the AGPL does not give: no copyleft obligations, warranty, indemnity or support | **Commercial license** |

## What the AGPL lets you do for free

- Use xOneRS for any purpose, commercial or not, with no fee and no registration.
- Copy, modify and redistribute it, provided you pass on the same AGPL rights and the complete corresponding source.
- **The network clause (AGPL section 13):** if you modify xOneRS and let users interact with it over a network, you must offer those users the source of your modified version. Running an unmodified node, or a modified node only you use, has no such obligation.

## When you need a commercial license

If you cannot or do not want to meet the AGPL's source-sharing terms, for example because you keep private changes in a hosted service, or because you embed xOneRS in a closed product, you need a commercial license from xOneSH.

1. Email **hello@xone.sh** with the subject `xOneRS commercial license`.
2. Tell us: your organization, the networks (for example XDC mainnet or Ethereum mainnet), how you use xOneRS (internal infrastructure, hosted service or closed product), and roughly how many nodes or deployments.
3. We reply with terms for your use. Terms are agreed per customer.

You can evaluate xOneRS under the AGPL while that happens.

## Earlier releases

Versions released earlier under GPL-3.0-or-later (for example v0.2.5 and the Homebrew formula of that time) keep those GPL rights for anyone who received them. The AGPL applies to versions released after this change.

## Separately licensed component: XDCx privacy precompiles

`crates/xone-xdcx-precompiles` (precompiles `0x1e` ring signature and `0x28` bulletproof, ported from XDPoSChain) is **LGPL-3.0-or-later**. It is not part of the dual license, and a commercial license does not change its terms. Its notices are in `crates/xone-xdcx-precompiles/{NOTICE,COPYING.LESSER,COPYING}` and ship with every release under `licenses/`.

- **It is in the default build.** XDC mainnet needs it to validate blocks 4 to 80,369,999 (`tip_xdcx_miner_disable = 80_370_000`).
- **Opt out for Ethereum and post-fork XDC use:** `RUSTFLAGS="--cfg xone_no_xdcx_privacy" cargo build -p xone`. The crate is then not in the dependency graph, and `0x1e` and `0x28` stop the node with a fatal error instead of diverging.
- Under the AGPL the full source is public, which meets the LGPL relinking requirement. A closed binary distributed under a commercial license must still provide this crate's source and a way to relink it (see the component NOTICE).

## Contributing

Contributions are accepted under the [Contributor License Agreement](CLA.md), so xOneSH can keep offering xOneRS under both the AGPL and the commercial license. See [CONTRIBUTING.md](CONTRIBUTING.md).

## Questions

hello@xone.sh
