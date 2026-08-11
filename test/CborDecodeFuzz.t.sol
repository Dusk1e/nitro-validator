// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.26;

import {Test} from "forge-std/Test.sol";
import {CborDecode} from "../src/CborDecode.sol";
import {Asn1Decode, LibAsn1Ptr, Asn1Ptr} from "../src/Asn1Decode.sol";

contract CborFuzzHarness {
    using CborDecode for bytes;
    using Asn1Decode for bytes;
    using LibAsn1Ptr for Asn1Ptr;

    function skipValue(bytes memory cbor, uint256 ix) external pure returns (uint256) {
        return cbor.skipValue(ix);
    }

    function rootBounds(bytes memory der) external pure returns (uint256 header, uint256 content, uint256 len) {
        Asn1Ptr ptr = der.root();
        return (ptr.header(), ptr.content(), ptr.length());
    }
}

/// @notice Fuzz coverage for the attacker-facing walk over an attestation: `CborDecode.skipValue`
///         and `Asn1Decode.root`.
/// @dev    The existing suites pin hand-written vectors one shape at a time. These assert the
///         properties that have to hold for *every* input, which is what a caller relies on:
///         a successful parse never reports a region outside the buffer, and it never consumes
///         more than the item it was asked to skip.
///
///         Uniformly random bytes almost never form a parseable CBOR item, so the raw-bytes tests
///         mostly exercise the rejection paths. The structured tests build well-formed nestings
///         first and then perturb them, which is what reaches the recursive container paths and
///         the `MAX_CBOR_DEPTH` guard.
contract CborDecodeFuzzTest is Test {
    CborFuzzHarness public h;

    /// Mirrors `CborDecode.MAX_CBOR_DEPTH` (internal, so it cannot be read from here).
    uint256 internal constant MAX_CBOR_DEPTH = 64;

    function setUp() public {
        h = new CborFuzzHarness();
    }

    // ---------------------------------------------------------------- raw bytes

    /// @notice A successful `skipValue` never returns an index past the end of the buffer.
    function testFuzz_skipValue_neverReturnsPastEnd(bytes memory cbor) public view {
        vm.assume(cbor.length > 0);
        try h.skipValue(cbor, 0) returns (uint256 next) {
            assertLe(next, cbor.length, "returned past the end of the buffer");
        } catch {
            // Rejecting malformed input is the expected outcome.
        }
    }

    /// @notice Same property from an arbitrary start index, and the walk must always advance.
    function testFuzz_skipValue_advancesAndStaysInBounds(bytes memory cbor, uint256 ix) public view {
        vm.assume(cbor.length > 0);
        ix = bound(ix, 0, cbor.length - 1);
        try h.skipValue(cbor, ix) returns (uint256 next) {
            assertLe(next, cbor.length, "returned past the end of the buffer");
            assertGt(next, ix, "skipValue must consume at least the header");
        } catch {
            // Rejecting malformed input is the expected outcome.
        }
    }

    /// @notice A parsed ASN.1 root always describes a region inside the buffer.
    function testFuzz_asn1Root_staysInBounds(bytes memory der) public view {
        vm.assume(der.length > 1);
        try h.rootBounds(der) returns (uint256 header, uint256 content, uint256 len) {
            assertLt(header, der.length, "header index outside the buffer");
            assertGe(content, header, "content must not precede the header");
            assertLe(content + len, der.length, "content + length runs past the end");
        } catch {
            // Rejecting malformed DER is the expected outcome.
        }
    }

    // ---------------------------------------------------------------- structured

    /// Wraps `inner` in `depth` definite-length one-element arrays (`0x81`).
    function _nestDefinite(bytes memory inner, uint256 depth) internal pure returns (bytes memory out) {
        out = inner;
        for (uint256 i = 0; i < depth; i++) {
            out = abi.encodePacked(bytes1(0x81), out);
        }
    }

    /// Wraps `inner` in `depth` indefinite-length arrays (`0x9f` … `0xff`).
    function _nestIndefinite(bytes memory inner, uint256 depth) internal pure returns (bytes memory out) {
        out = inner;
        for (uint256 i = 0; i < depth; i++) {
            out = abi.encodePacked(bytes1(0x9f), out, bytes1(0xff));
        }
    }

    /// @notice Definite-length nesting parses up to the depth cap and is rejected beyond it.
    /// @dev Exercises the counted-loop container path.
    function testFuzz_definiteNesting_honoursDepthCap(uint8 depthSeed) public view {
        uint256 depth = bound(depthSeed, 0, 100);
        bytes memory payload = _nestDefinite(hex"00", depth);

        try h.skipValue(payload, 0) returns (uint256 next) {
            assertLe(depth, MAX_CBOR_DEPTH, "parsed deeper than MAX_CBOR_DEPTH");
            assertEq(next, payload.length, "a fully nested item must consume the whole buffer");
        } catch {
            assertGe(depth, MAX_CBOR_DEPTH, "rejected a nesting inside the cap");
        }
    }

    /// @notice Indefinite-length nesting honours the same cap via the break-marker loop.
    function testFuzz_indefiniteNesting_honoursDepthCap(uint8 depthSeed) public view {
        uint256 depth = bound(depthSeed, 0, 100);
        bytes memory payload = _nestIndefinite(hex"00", depth);

        try h.skipValue(payload, 0) returns (uint256 next) {
            assertLe(depth, MAX_CBOR_DEPTH, "parsed deeper than MAX_CBOR_DEPTH");
            assertEq(next, payload.length, "a fully nested item must consume the whole buffer");
        } catch {
            assertGe(depth, MAX_CBOR_DEPTH, "rejected a nesting inside the cap");
        }
    }

    /// @notice Truncating a well-formed nesting never yields an in-bounds-looking success.
    function testFuzz_truncatedNesting_neverOverruns(uint8 depthSeed, uint16 cutSeed) public view {
        uint256 depth = bound(depthSeed, 1, 30);
        bytes memory full = _nestIndefinite(hex"00", depth);
        uint256 cut = bound(cutSeed, 1, full.length - 1);

        bytes memory truncated = new bytes(cut);
        for (uint256 i = 0; i < cut; i++) {
            truncated[i] = full[i];
        }

        try h.skipValue(truncated, 0) returns (uint256 next) {
            assertLe(next, truncated.length, "returned past the end of a truncated buffer");
        } catch {
            // Expected: the closing break marker was cut off.
        }
    }

    /// @notice An array header declaring more items than the buffer holds is rejected rather than
    ///         read past the end.
    function testFuzz_overDeclaredArray_isRejected(uint8 declaredSeed, uint8 presentSeed) public {
        uint256 declared = bound(declaredSeed, 1, 23); // 1-byte header form
        uint256 present = bound(presentSeed, 0, declared - 1); // strictly fewer than declared

        bytes memory items = "";
        for (uint256 i = 0; i < present; i++) {
            items = abi.encodePacked(items, bytes1(0x00));
        }
        bytes memory payload = abi.encodePacked(bytes1(uint8(0x80 | declared)), items);

        try h.skipValue(payload, 0) returns (uint256) {
            fail();
        } catch {
            // Expected: the header promises more items than are present.
        }
    }

    /// @notice Bytes after a complete item are left for the caller, never absorbed into it.
    function testFuzz_trailingBytes_areNotConsumed(uint8 depthSeed, bytes memory tail) public view {
        uint256 depth = bound(depthSeed, 0, 20);
        bytes memory item = _nestDefinite(hex"00", depth);
        bytes memory payload = abi.encodePacked(item, tail);

        assertEq(h.skipValue(payload, 0), item.length, "consumed bytes outside the item");
    }
}
