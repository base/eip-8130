// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Keystore} from "../../../src/Keystore.sol";
import {ThresholdAuthenticator} from "../../../src/authenticators/ThresholdAuthenticator.sol";
import {ActorId} from "../../../src/libraries/ActorId.sol";
import {Scopes} from "../../../src/libraries/Scopes.sol";
import {KeystoreTest} from "../../lib/KeystoreTest.sol";

/// @notice Comprehensive unit tests for {ThresholdAuthenticator}: weighted M-of-N multisig, mixed authenticators
///         (K1 + P-256 + WebAuthn), minimal-quorum canonicality, top-8 reachability, versioned atomic rotation,
///         owner/approval bounds, and recursion prevention.
contract ThresholdAuthenticatorTest is KeystoreTest {
    function _k1Owner(uint256 pk, uint8 weight) internal view returns (ThresholdAuthenticator.Owner memory) {
        return ThresholdAuthenticator.Owner({
            authenticator: k1Authenticator, actorId: ActorId.fromAddress(vm.addr(pk)), weight: weight
        });
    }

    function _sortOwners(ThresholdAuthenticator.Owner[] memory owners, uint256[] memory tags) internal pure {
        for (uint256 i; i < owners.length; i++) {
            for (uint256 j = i + 1; j < owners.length; j++) {
                if (
                    owners[j].authenticator < owners[i].authenticator
                        || (owners[j].authenticator == owners[i].authenticator && owners[j].actorId < owners[i].actorId)
                ) {
                    (owners[i], owners[j]) = (owners[j], owners[i]);
                    if (tags.length == owners.length) (tags[i], tags[j]) = (tags[j], tags[i]);
                }
            }
        }
    }

    /// @notice Mixed weighted 3-of-4 multisig combining K1 (weight 2), P-256 (weight 1), and WebAuthn (weight 1).
    function test_authenticate_mixedAuthenticatorsWeightedQuorum(bytes32 hash) public view {
        uint256 k1Pk = 0x1001;
        uint256 p256Pk = 0x2002;
        uint256 waPk = 0x3003;

        ThresholdAuthenticator.Owner[] memory owners = new ThresholdAuthenticator.Owner[](3);
        owners[0] = _k1Owner(k1Pk, 2);
        owners[1] = ThresholdAuthenticator.Owner({
            authenticator: address(p256Authenticator), actorId: _p256ActorId(p256Pk), weight: 1
        });
        owners[2] = ThresholdAuthenticator.Owner({
            authenticator: address(webAuthnAuthenticator), actorId: _p256ActorId(waPk), weight: 1
        });

        uint256[] memory tags = new uint256[](3);
        tags[0] = 0; // k1
        tags[1] = 1; // p256
        tags[2] = 2; // webauthn
        _sortOwners(owners, tags);

        ThresholdAuthenticator.Config memory cfg =
            ThresholdAuthenticator.Config({salt: bytes32("corp"), version: 0, threshold: 3, owners: owners});
        bytes32 cfgId = thresholdAuthenticator.computeConfigHash(cfg);
        bytes32 digest = thresholdAuthenticator.approvalDigest(hash, cfgId);

        // Pick K1 (weight 2) + WebAuthn (weight 1) = weight 3 >= threshold 3.
        uint8 idxK1;
        uint8 idxWa;
        for (uint8 i; i < 3; i++) {
            if (tags[i] == 0) idxK1 = i;
            if (tags[i] == 2) idxWa = i;
        }

        ThresholdAuthenticator.Approval[] memory approvals = new ThresholdAuthenticator.Approval[](2);
        if (idxK1 < idxWa) {
            approvals[0] = ThresholdAuthenticator.Approval({ownerIndex: idxK1, signature: _signDigest(k1Pk, digest)});
            approvals[1] =
                ThresholdAuthenticator.Approval({ownerIndex: idxWa, signature: _webauthnSignData(waPk, digest)});
        } else {
            approvals[0] =
                ThresholdAuthenticator.Approval({ownerIndex: idxWa, signature: _webauthnSignData(waPk, digest)});
            approvals[1] = ThresholdAuthenticator.Approval({ownerIndex: idxK1, signature: _signDigest(k1Pk, digest)});
        }

        bytes32 resolved = thresholdAuthenticator.authenticate(hash, abi.encode(cfg, approvals));
        assertEq(resolved, cfgId);
    }

    /// @notice Atomic versioned rotation via Keystore.applySignedAccountChanges: v0 quorum signs a batch authorizing v1
    ///         and revoking v0 in a single atomic transaction.
    function test_versionedRotationEndToEnd() public {
        uint256 pk1 = 0xA1;
        uint256 pk2 = 0xA2;
        uint256 pk3 = 0xA3;

        ThresholdAuthenticator.Owner[] memory o0 = new ThresholdAuthenticator.Owner[](2);
        uint256[] memory pks0 = new uint256[](2);
        o0[0] = _k1Owner(pk1, 1);
        o0[1] = _k1Owner(pk2, 1);
        pks0[0] = pk1;
        pks0[1] = pk2;
        _sortOwners(o0, pks0);

        ThresholdAuthenticator.Config memory cfg0 =
            ThresholdAuthenticator.Config({salt: bytes32(0), version: 0, threshold: 2, owners: o0});
        bytes32 id0 = thresholdAuthenticator.computeConfigHash(cfg0);

        Keystore.InitialActor[] memory initActors = new Keystore.InitialActor[](1);
        initActors[0] =
            Keystore.InitialActor({actorId: id0, authenticator: address(thresholdAuthenticator), scope: Scopes.ADMIN});
        address account = factory.createAccount(bytes32("multisig"), defaultAccountImplementation, initActors);

        ThresholdAuthenticator.Owner[] memory o1 = new ThresholdAuthenticator.Owner[](2);
        uint256[] memory pks1 = new uint256[](2);
        o1[0] = _k1Owner(pk2, 1);
        o1[1] = _k1Owner(pk3, 1);
        pks1[0] = pk2;
        pks1[1] = pk3;
        _sortOwners(o1, pks1);

        ThresholdAuthenticator.Config memory cfg1 =
            ThresholdAuthenticator.Config({salt: bytes32(0), version: 1, threshold: 2, owners: o1});
        bytes32 id1 = thresholdAuthenticator.computeConfigHash(cfg1);
        assertTrue(id0 != id1);

        Keystore.ActorUpdate[] memory updates = new Keystore.ActorUpdate[](2);
        updates[0] = _authorizeUpdate(id1, address(thresholdAuthenticator), Scopes.ADMIN, 0);
        updates[1] = _revokeUpdate(id0);

        bytes32 batchDigest = keystore.changesDigest(account, Keystore.AccountChangeChannel.Local, 0, updates);
        bytes32 approvalDigest0 = thresholdAuthenticator.approvalDigest(batchDigest, id0);
        ThresholdAuthenticator.Approval[] memory app0 = new ThresholdAuthenticator.Approval[](2);
        app0[0] = ThresholdAuthenticator.Approval({ownerIndex: 0, signature: _signDigest(pks0[0], approvalDigest0)});
        app0[1] = ThresholdAuthenticator.Approval({ownerIndex: 1, signature: _signDigest(pks0[1], approvalDigest0)});

        keystore.applySignedAccountChanges(
            account,
            Keystore.SignedAccountChanges({
                channel: Keystore.AccountChangeChannel.Local,
                sequence: 0,
                updates: updates,
                signature: abi.encodePacked(address(thresholdAuthenticator), abi.encode(cfg0, app0))
            })
        );

        assertFalse(_isActor(account, id0));
        assertTrue(_isActor(account, id1));
    }

    /// @notice Minimal-quorum canonicality: if dropping the smallest-weight signer still reaches threshold, revert RedundantApproval.
    function test_revert_redundantApproval(bytes32 hash) public {
        ThresholdAuthenticator.Owner[] memory owners = new ThresholdAuthenticator.Owner[](3);
        uint256[] memory pks = new uint256[](3);
        owners[0] = _k1Owner(0x11, 2);
        owners[1] = _k1Owner(0x22, 2);
        owners[2] = _k1Owner(0x33, 1);
        pks[0] = 0x11;
        pks[1] = 0x22;
        pks[2] = 0x33;
        _sortOwners(owners, pks);

        ThresholdAuthenticator.Config memory cfg =
            ThresholdAuthenticator.Config({salt: bytes32(0), version: 0, threshold: 3, owners: owners});
        bytes32 cfgId = thresholdAuthenticator.computeConfigHash(cfg);
        bytes32 digest = thresholdAuthenticator.approvalDigest(hash, cfgId);

        ThresholdAuthenticator.Approval[] memory approvals = new ThresholdAuthenticator.Approval[](3);
        for (uint8 i; i < 3; i++) {
            approvals[i] = ThresholdAuthenticator.Approval({ownerIndex: i, signature: _signDigest(pks[i], digest)});
        }

        vm.expectRevert(ThresholdAuthenticator.RedundantApproval.selector);
        thresholdAuthenticator.authenticate(hash, abi.encode(cfg, approvals));
    }

    /// @notice Top-8 reachability: 10 owners of weight 1 cannot reach threshold 9 (max 8 approvals => max weight 8).
    function test_revert_unreachableThresholdTop8() public {
        ThresholdAuthenticator.Owner[] memory owners = new ThresholdAuthenticator.Owner[](10);
        uint256[] memory pks = new uint256[](10);
        for (uint256 i; i < 10; i++) {
            pks[i] = 0x100 + i;
            owners[i] = _k1Owner(pks[i], 1);
        }
        _sortOwners(owners, pks);

        ThresholdAuthenticator.Config memory cfg =
            ThresholdAuthenticator.Config({salt: bytes32(0), version: 0, threshold: 9, owners: owners});
        vm.expectRevert(ThresholdAuthenticator.ThresholdUnreachable.selector);
        thresholdAuthenticator.computeConfigHash(cfg);
    }

    /// @notice 48 owners is allowed; 49 owners reverts TooManyOwners.
    function test_ownerCountBounds() public {
        ThresholdAuthenticator.Owner[] memory ok48 = new ThresholdAuthenticator.Owner[](48);
        for (uint256 i; i < 48; i++) {
            ok48[i] = ThresholdAuthenticator.Owner({authenticator: k1Authenticator, actorId: bytes32(i + 1), weight: 1});
        }
        ThresholdAuthenticator.Config memory cfg48 =
            ThresholdAuthenticator.Config({salt: bytes32(0), version: 0, threshold: 8, owners: ok48});
        assertTrue(thresholdAuthenticator.computeConfigHash(cfg48) != bytes32(0));

        ThresholdAuthenticator.Owner[] memory bad49 = new ThresholdAuthenticator.Owner[](49);
        for (uint256 i; i < 49; i++) {
            bad49[i] =
                ThresholdAuthenticator.Owner({authenticator: k1Authenticator, actorId: bytes32(i + 1), weight: 1});
        }
        ThresholdAuthenticator.Config memory cfg49 =
            ThresholdAuthenticator.Config({salt: bytes32(0), version: 0, threshold: 1, owners: bad49});
        vm.expectRevert(ThresholdAuthenticator.TooManyOwners.selector);
        thresholdAuthenticator.computeConfigHash(cfg49);
    }

    /// @notice Nesting ThresholdAuthenticator or DelegateAuthenticator as a leaf reverts NestedAuthenticatorNotAllowed.
    function test_revert_nestedAuthenticatorsForbidden() public {
        ThresholdAuthenticator.Owner[] memory selfLeaf = new ThresholdAuthenticator.Owner[](1);
        selfLeaf[0] = ThresholdAuthenticator.Owner({
            authenticator: address(thresholdAuthenticator), actorId: bytes32(uint256(1)), weight: 1
        });
        vm.expectRevert(ThresholdAuthenticator.NestedAuthenticatorNotAllowed.selector);
        thresholdAuthenticator.computeConfigHash(
            ThresholdAuthenticator.Config({salt: bytes32(0), version: 0, threshold: 1, owners: selfLeaf})
        );

        ThresholdAuthenticator.Owner[] memory delLeaf = new ThresholdAuthenticator.Owner[](1);
        delLeaf[0] = ThresholdAuthenticator.Owner({
            authenticator: address(delegateAuthenticator), actorId: bytes32(uint256(1)), weight: 1
        });
        vm.expectRevert(ThresholdAuthenticator.NestedAuthenticatorNotAllowed.selector);
        thresholdAuthenticator.computeConfigHash(
            ThresholdAuthenticator.Config({salt: bytes32(0), version: 0, threshold: 1, owners: delLeaf})
        );

        ThresholdAuthenticator.Owner[] memory polLeaf = new ThresholdAuthenticator.Owner[](1);
        polLeaf[0] = ThresholdAuthenticator.Owner({
            authenticator: keystore.POLICY_AUTHENTICATOR(), actorId: bytes32(uint256(1)), weight: 1
        });
        vm.expectRevert(ThresholdAuthenticator.InvalidOwnerAuthenticator.selector);
        thresholdAuthenticator.computeConfigHash(
            ThresholdAuthenticator.Config({salt: bytes32(0), version: 0, threshold: 1, owners: polLeaf})
        );
    }

    /// @notice Insufficient weight or bad signature returns bytes32(0); duplicate approvals or >8 approvals revert.
    function test_approvalGuards(bytes32 hash) public {
        ThresholdAuthenticator.Owner[] memory owners = new ThresholdAuthenticator.Owner[](2);
        uint256[] memory pks = new uint256[](2);
        owners[0] = _k1Owner(0x111, 1);
        owners[1] = _k1Owner(0x222, 1);
        pks[0] = 0x111;
        pks[1] = 0x222;
        _sortOwners(owners, pks);

        ThresholdAuthenticator.Config memory cfg =
            ThresholdAuthenticator.Config({salt: bytes32(0), version: 0, threshold: 2, owners: owners});
        bytes32 cfgId = thresholdAuthenticator.computeConfigHash(cfg);
        bytes32 digest = thresholdAuthenticator.approvalDigest(hash, cfgId);

        // Insufficient weight (1 < 2) returns bytes32(0).
        ThresholdAuthenticator.Approval[] memory oneApp = new ThresholdAuthenticator.Approval[](1);
        oneApp[0] = ThresholdAuthenticator.Approval({ownerIndex: 0, signature: _signDigest(pks[0], digest)});
        assertEq(thresholdAuthenticator.authenticate(hash, abi.encode(cfg, oneApp)), bytes32(0));

        // Wrong signer on ownerIndex 1 returns bytes32(0).
        ThresholdAuthenticator.Approval[] memory badSig = new ThresholdAuthenticator.Approval[](2);
        badSig[0] = oneApp[0];
        badSig[1] = ThresholdAuthenticator.Approval({ownerIndex: 1, signature: _signDigest(0x9999, digest)});
        assertEq(thresholdAuthenticator.authenticate(hash, abi.encode(cfg, badSig)), bytes32(0));

        // Duplicate approval index reverts ApprovalsNotSortedOrDuplicate.
        ThresholdAuthenticator.Approval[] memory dupApp = new ThresholdAuthenticator.Approval[](2);
        dupApp[0] = oneApp[0];
        dupApp[1] = oneApp[0];
        vm.expectRevert(ThresholdAuthenticator.ApprovalsNotSortedOrDuplicate.selector);
        thresholdAuthenticator.authenticate(hash, abi.encode(cfg, dupApp));

        // > 8 approvals reverts InvalidApprovalCount.
        ThresholdAuthenticator.Approval[] memory nineApps = new ThresholdAuthenticator.Approval[](9);
        vm.expectRevert(ThresholdAuthenticator.InvalidApprovalCount.selector);
        thresholdAuthenticator.authenticate(hash, abi.encode(cfg, nineApps));
    }

    function test_typehashesInRlpStringRange() public view {
        uint8 bCfg = uint8(thresholdAuthenticator.THRESHOLD_CONFIG_TYPEHASH()[0]);
        uint8 bApp = uint8(thresholdAuthenticator.THRESHOLD_APPROVAL_TYPEHASH()[0]);
        assertTrue(bCfg >= 0x80 && bCfg <= 0xbf);
        assertTrue(bApp >= 0x80 && bApp <= 0xbf);
    }
}
