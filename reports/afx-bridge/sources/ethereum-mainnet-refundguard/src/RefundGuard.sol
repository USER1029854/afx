// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.9;

import {Ownable} from "@openzeppelin/contracts/access/Ownable.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";

contract RefundGuard is Ownable {
    using SafeERC20 for IERC20;

    error TokenZeroAddress();
    error RecipientZeroAddress();

    function transfer(IERC20 erc20, address to, uint256 amount) external onlyOwner {
        if (address(erc20) == address(0)) {
            revert TokenZeroAddress();
        }
        if (to == address(0)) {
            revert RecipientZeroAddress();
        }

        erc20.safeTransfer(to, amount);
    }
}
