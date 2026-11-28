// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

contract Token {
    mapping(address => uint256) public balanceOf;

    function transfer(address to, uint256 amount) external returns (bool) {
        uint256 fromBal = balanceOf[msg.sender];
        require(fromBal >= amount);
        unchecked {
            balanceOf[msg.sender] = fromBal - amount;
            balanceOf[to] += amount;
        }
        return true;
    }
}

contract Swap {
    mapping(address => uint256) public bal0;
    mapping(address => uint256) public bal1;
    uint256 public r0;
    uint256 public r1;

    function swap(uint256 amountIn, bool zeroForOne) external {
        if (zeroForOne) {
            uint256 out = (amountIn * r1) / (r0 + amountIn);
            uint256 b = bal0[msg.sender];
            require(b >= amountIn);
            unchecked {
                bal0[msg.sender] = b - amountIn;
                bal1[msg.sender] += out;
                r0 += amountIn;
                r1 -= out;
            }
        } else {
            uint256 out = (amountIn * r0) / (r1 + amountIn);
            uint256 b = bal1[msg.sender];
            require(b >= amountIn);
            unchecked {
                bal1[msg.sender] = b - amountIn;
                bal0[msg.sender] += out;
                r1 += amountIn;
                r0 -= out;
            }
        }
    }
}

contract Compute {
    function burn(uint256 n) external pure {
        bytes32 h = bytes32(n);
        for (uint256 i = 0; i < n; i++) {
            h = keccak256(abi.encodePacked(h));
        }
        require(h != bytes32(0));
    }
}

contract StorageWrite {
    function write(uint256 start, uint256 n) external {
        for (uint256 i = 0; i < n; i++) {
            assembly {
                sstore(add(start, i), add(i, 1))
            }
        }
    }
}
