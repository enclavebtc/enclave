// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

// Stands in for the dstack app contract in test.mjs: two-step ownership (like Ownable2Step) and
// the compose hash setting of dstack 0.6.x (addComposeHashAtEpoch, epoch 0 only here).
contract MockApp {
    address public owner;
    address public pendingOwner;
    mapping(bytes32 => bool) public allowedComposeHashes;

    bool public allowAnyDevice; // false, as Phala's deploy leaves it
    bool public requireTcbUpToDate;

    constructor() { owner = msg.sender; }
    modifier onlyOwner() { require(msg.sender == owner, "not owner"); _; }
    function transferOwnership(address to) external onlyOwner { pendingOwner = to; }
    function acceptOwnership() external { require(msg.sender == pendingOwner, "not pending"); owner = msg.sender; pendingOwner = address(0); }
    function setAllowAnyDevice(bool v) external onlyOwner { allowAnyDevice = v; }
    function addComposeHashAtEpoch(uint256 epoch, bytes32 h) external onlyOwner { require(epoch == 0 && h != bytes32(0)); allowedComposeHashes[h] = true; }
}
