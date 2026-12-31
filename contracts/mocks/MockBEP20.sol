// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {ERC20} from "@openzeppelin/contracts/token/ERC20/ERC20.sol";

/**
 * @title MockBEP20
 * @notice Local Hardhat test token mimicking 18-decimal BEP-20 USDT / USDC / WBNB.
 *         Never deployed to any live network.
 */
contract MockBEP20 is ERC20 {
    constructor(string memory name_, string memory symbol_) ERC20(name_, symbol_) {}

    function mint(address to, uint256 amount) external {
        _mint(to, amount);
    }
}
