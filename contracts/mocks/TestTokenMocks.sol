// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {ERC20} from "@openzeppelin/contracts/token/ERC20/ERC20.sol";

/**
 * @title MockFeeOnTransferBEP20
 * @notice Local Hardhat test mock taking a 1% transfer fee (never deployed).
 */
contract MockFeeOnTransferBEP20 is ERC20 {
    address public feeSink;

    constructor(address feeSink_) ERC20("Fee Token Mock", "mFEE") {
        feeSink = feeSink_;
    }

    function mint(address to, uint256 amount) external {
        _mint(to, amount);
    }

    function _update(address from, address to, uint256 value) internal override {
        if (from != address(0) && to != address(0) && to != feeSink) {
            uint256 fee = value / 100;
            super._update(from, feeSink, fee);
            super._update(from, to, value - fee);
        } else {
            super._update(from, to, value);
        }
    }
}

/**
 * @title MockNoReturnBEP20
 * @notice Local Hardhat test mock omitting boolean returns on transfer/transferFrom (like legacy USDT).
 */
contract MockNoReturnBEP20 {
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;

    function mint(address to, uint256 amount) external {
        balanceOf[to] += amount;
    }

    function approve(address spender, uint256 amount) external {
        allowance[msg.sender][spender] = amount;
    }

    function transfer(address to, uint256 amount) external {
        require(balanceOf[msg.sender] >= amount, "INSUFFICIENT");
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount;
    }

    function transferFrom(address from, address to, uint256 amount) external {
        require(balanceOf[from] >= amount, "INSUFFICIENT");
        require(allowance[from][msg.sender] >= amount, "ALLOWANCE");
        allowance[from][msg.sender] -= amount;
        balanceOf[from] -= amount;
        balanceOf[to] += amount;
    }
}

/**
 * @title MockFalseReturnBEP20
 * @notice Local Hardhat test mock returning false from transferFrom instead of reverting.
 */
contract MockFalseReturnBEP20 is ERC20 {
    constructor() ERC20("False Token Mock", "mFALSE") {}

    function mint(address to, uint256 amount) external {
        _mint(to, amount);
    }

    function transferFrom(address, address, uint256) public pure override returns (bool) {
        return false;
    }
}

/**
 * @title MockDownwardRebaseBEP20
 * @notice Local Hardhat test mock whose balanceOf drops unexpectedly during transferFrom.
 */
contract MockDownwardRebaseBEP20 is ERC20 {
    constructor() ERC20("Down Rebase Mock", "mDROP") {}

    function mint(address to, uint256 amount) external {
        _mint(to, amount);
    }

    function transferFrom(address from, address to, uint256 amount) public override returns (bool) {
        if (balanceOf(to) > 0) {
            _burn(to, balanceOf(to));
            return true;
        }
        return super.transferFrom(from, to, amount);
    }
}

/**
 * @title MockReentrantBEP20
 * @notice Local Hardhat test mock attempting reentrancy into QuietSlipIntentEscrow.clawbackExpired
 *         or settleFill inside transfer().
 */
contract MockReentrantBEP20 is ERC20 {
    address public target;
    bytes public attackCalldata;
    bool public reentrancyAttempted;
    bool public reentrancySucceeded;

    constructor() ERC20("Reentrant Token Mock", "mREENT") {}

    function mint(address to, uint256 amount) external {
        _mint(to, amount);
    }

    function arm(address target_, bytes calldata calldata_) external {
        target = target_;
        attackCalldata = calldata_;
        reentrancyAttempted = false;
        reentrancySucceeded = false;
    }

    function transfer(address to, uint256 amount) public override returns (bool) {
        bool ok = super.transfer(to, amount);
        if (target != address(0) && attackCalldata.length > 0 && !reentrancyAttempted) {
            reentrancyAttempted = true;
            (bool callOk, ) = target.call(attackCalldata);
            reentrancySucceeded = callOk;
        }
        return ok;
    }
}

/**
 * @title MockShortPullBEP20
 * @notice Local Hardhat test mock that returns true from transferFrom while pulling nothing.
 */
contract MockShortPullBEP20 is ERC20 {
    constructor() ERC20("Short Pull Mock", "mSHORT") {}

    function mint(address to, uint256 amount) external {
        _mint(to, amount);
    }

    function transferFrom(address, address, uint256) public pure override returns (bool) {
        return true;
    }
}
