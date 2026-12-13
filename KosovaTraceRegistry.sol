// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {AccessControl} from "@openzeppelin/contracts/access/AccessControl.sol";
import {Context} from "@openzeppelin/contracts/utils/Context.sol";
import {ERC2771Context} from "@openzeppelin/contracts/metatx/ERC2771Context.sol";
import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {MessageHashUtils} from "@openzeppelin/contracts/utils/cryptography/MessageHashUtils.sol";

/// @title KosovaTraceRegistry
/// @notice Anchors SHA-256 hashes of Digital Product Passports and certifier co-signatures.
/// @dev WARNING: TESTNET DEMONSTRATION ONLY. This code is unaudited. Do not deploy to
///      mainnet or use with real funds before the audit checklist in ARCHITECTURE.md is done.
///      Only hashes and a storage URI (for example an IPFS CID) are stored: no personal
///      data and no trade secrets ever go on-chain (GDPR / commercial confidentiality).
contract KosovaTraceRegistry is AccessControl, ERC2771Context {
    using ECDSA for bytes32;
    using MessageHashUtils for bytes32;

    /// Companies verified off-chain (KYB) by the admin multisig. Sybil resistance.
    bytes32 public constant PRODUCER_ROLE = keccak256("PRODUCER_ROLE");
    /// Accredited institutions (ISO auditors, labs, food and veterinary agency).
    bytes32 public constant CERTIFIER_ROLE = keccak256("CERTIFIER_ROLE");
    uint256 public constant MAX_CERTIFIERS = 16; // bounds the array, so no unbounded loops

    struct Passport {
        bytes32 dataHash; // SHA-256 of the canonical off-chain JSON record
        address issuer;
        uint64 timestamp;
        bool revoked;
        string uri; // pointer to the off-chain record, for example ipfs://CID
    }

    mapping(bytes32 => Passport) private _passports;
    mapping(bytes32 => address[]) private _certifiers;
    mapping(bytes32 => mapping(address => bool)) private _certified;

    event IssuerRegistered(address indexed account, bytes32 indexed role);
    event IssuerRemoved(address indexed account, bytes32 indexed role);
    event PassportCreated(bytes32 indexed key, address indexed issuer, bytes32 dataHash, string uri);
    event CertificationAdded(bytes32 indexed key, address indexed certifier);
    event PassportRevoked(bytes32 indexed key, address indexed by, string reason);

    error AlreadyExists();
    error NotFound();
    error IsRevoked();
    error NotAuthorized();
    error BadRole();
    error AlreadyCertified();
    error TooManyCertifiers();

    /// @param admin Multisig that manages roles (never a single EOA in production).
    /// @param trustedForwarder ERC-2771 forwarder run by our relayer (gasless UX).
    constructor(address admin, address trustedForwarder) ERC2771Context(trustedForwarder) {
        _grantRole(DEFAULT_ADMIN_ROLE, admin);
    }

    // ---------------------------------------------------------------- issuers

    /// @notice Register a KYB-verified producer. Only the admin can call this.
    function registerProducer(address account) external onlyRole(DEFAULT_ADMIN_ROLE) {
        _grantRole(PRODUCER_ROLE, account);
        emit IssuerRegistered(account, PRODUCER_ROLE);
    }

    /// @notice Register an accredited certifier. Only the admin can call this.
    function registerCertifier(address account) external onlyRole(DEFAULT_ADMIN_ROLE) {
        _grantRole(CERTIFIER_ROLE, account);
        emit IssuerRegistered(account, CERTIFIER_ROLE);
    }

    /// @notice Remove a compromised or delisted issuer. Existing passports stay readable.
    function removeIssuer(bytes32 role, address account) external onlyRole(DEFAULT_ADMIN_ROLE) {
        if (role != PRODUCER_ROLE && role != CERTIFIER_ROLE) revert BadRole();
        _revokeRole(role, account);
        emit IssuerRemoved(account, role);
    }

    // -------------------------------------------------------------- passports

    /// @notice Key = hash(issuer, batchId). Namespacing by issuer stops batch-ID squatting.
    function passportKey(address issuer, string memory batchId) public pure returns (bytes32) {
        return keccak256(abi.encodePacked(issuer, batchId));
    }

    /// @notice Anchor a passport hash. Callable by producers, directly or through the forwarder.
    /// @dev Reentrancy: no external calls and no ETH transfers, and state is written before
    ///      the event, so there is no reentrancy surface. Access: PRODUCER_ROLE on _msgSender().
    function createPassport(string calldata batchId, bytes32 dataHash, string calldata uri)
        external
        onlyRole(PRODUCER_ROLE)
        returns (bytes32 key)
    {
        address issuer = _msgSender();
        key = passportKey(issuer, batchId);
        if (_passports[key].timestamp != 0) revert AlreadyExists();
        _passports[key] = Passport(dataHash, issuer, uint64(block.timestamp), false, uri);
        emit PassportCreated(key, issuer, dataHash, uri);
    }

    /// @notice Attach a certifier's signature over (chainid, this contract, key, dataHash).
    /// @dev Anyone (for example our relayer) may submit it: authority comes from the recovered
    ///      signer, who must hold CERTIFIER_ROLE. The digest binds chain, contract, passport and
    ///      hash, so a signature cannot be replayed elsewhere or after the data changes.
    function addCertification(bytes32 key, bytes calldata signature) external {
        Passport storage p = _passports[key];
        if (p.timestamp == 0) revert NotFound();
        if (p.revoked) revert IsRevoked();
        bytes32 digest = keccak256(abi.encodePacked(block.chainid, address(this), key, p.dataHash))
            .toEthSignedMessageHash();
        address signer = digest.recover(signature); // reverts on malformed signatures
        if (!hasRole(CERTIFIER_ROLE, signer)) revert NotAuthorized();
        if (_certified[key][signer]) revert AlreadyCertified();
        if (_certifiers[key].length >= MAX_CERTIFIERS) revert TooManyCertifiers();
        _certified[key][signer] = true;
        _certifiers[key].push(signer);
        emit CertificationAdded(key, signer);
    }

    /// @notice Revoke a compromised passport. Issuer or admin only. Revocation is permanent.
    function revokePassport(bytes32 key, string calldata reason) external {
        Passport storage p = _passports[key];
        if (p.timestamp == 0) revert NotFound();
        address caller = _msgSender();
        if (caller != p.issuer && !hasRole(DEFAULT_ADMIN_ROLE, caller)) revert NotAuthorized();
        p.revoked = true;
        emit PassportRevoked(key, caller, reason);
    }

    // ------------------------------------------------------------------ views

    /// @notice Check an off-chain record: recompute its SHA-256 off-chain and pass it here.
    function verifyPassport(bytes32 key, bytes32 dataHash)
        external
        view
        returns (bool exists, bool matches, bool revoked, uint256 certifierCount, uint64 timestamp)
    {
        Passport storage p = _passports[key];
        exists = p.timestamp != 0;
        return (exists, exists && p.dataHash == dataHash, p.revoked, _certifiers[key].length, p.timestamp);
    }

    function getPassport(bytes32 key) external view returns (Passport memory) {
        return _passports[key];
    }

    function getCertifiers(bytes32 key) external view returns (address[] memory) {
        return _certifiers[key];
    }

    // ------------------------------------------- ERC-2771 / AccessControl glue

    function _msgSender() internal view override(Context, ERC2771Context) returns (address) {
        return ERC2771Context._msgSender();
    }

    function _msgData() internal view override(Context, ERC2771Context) returns (bytes calldata) {
        return ERC2771Context._msgData();
    }

    function _contextSuffixLength() internal view override(Context, ERC2771Context) returns (uint256) {
        return ERC2771Context._contextSuffixLength();
    }
}
