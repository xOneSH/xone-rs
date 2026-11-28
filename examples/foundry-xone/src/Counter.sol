// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

/// Minimal contract used to show a deploy-and-call against `xone --dev`.
contract Counter {
    uint256 public value;

    function inc() external {
        value += 1;
    }
}
