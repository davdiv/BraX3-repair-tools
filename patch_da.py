#!/usr/bin/env python3
"""
patch_da.py — produce DA_BR_patched.bin from the stock BraX3
download agent.

This script applies 16 byte-level patches to the stock Mediatek
download agent (file DA_BR.bin, 849,768 bytes) that is shipped on
the BraX3 device, then refreshes the trailing DA2 SHA-256 hash
slot so the brom still accepts the modified image.

The patches fall into three groups, all of which are needed to
make `mtk w <partition>` work on the bricked BraX3:

  1. Eleven "deny-check" patches — replace the `cmp rX, #N`
     instruction at every deny-check site with `mov rX, #0`, so
     the cmp always evaluates to "equal" and the deny branch is
     never taken. Eight sites use `cmp r0, #0`, three use
     `cmp r0, #1`. These neutralise the per-partition security
     gates `hash_binding`, `dl_forbidden` and `img_auth_required`.

  2. Three "bug-fix" patches — sites 4, 5 and 7 use the pattern
     `cmp r0, #1; beq deny`, which the patch in group 1 turns
     into an *unconditional* deny (because `mov r0, #0` always
     satisfies `beq`). For these three sites we NOP both the
     `cmp` and the `beq` so the deny path is never reachable.

  3. One "printf-NOP" patch — the `Signature(Entity) invalid.`
     deny uses a separate code path. Replace the `bl printf`
     call with `mov r6, #0`, which both silences the error
     message and sets the function's return value to success.

  4. One "store-NOP" patch — the WRITE-FLASH dispatcher reads
     the partition's `img_auth_required` byte from a policy
     buffer that is populated by a `strb r0, [r4, #2]`
     instruction. NOPing that store makes the byte stay 0
     (the buffer is zero-initialised), which skips the SBC
     signature-verification gate that would otherwise fail
     on a raw backup image.

After applying the 16 byte-level patches, the script recomputes
the SHA-256 of the modified DA2 region and writes it into the
48-byte hash slot at file offset 0x72e38 (the first 32 bytes are
the SHA-256 of the DA2 payload, the trailing 16 bytes are reset
to zero). Without this hash refresh, the brom rejects the
modified DA before it ever starts executing.

Usage:
    python3 patch_da.py \
        --input  DA_BR.bin \
        --output DA_BR_patched.bin
"""
import argparse
import hashlib
import os
import sys


# ---------------------------------------------------------------------------
# DA layout (from disassembly; see PATCHES.md)
# ---------------------------------------------------------------------------

# The DA binary is laid out as DA1 (the loader, ends at 0x72fac
# with the trailing 0x30-byte hash slot + 0x100-byte signature)
# followed by DA2 (the actual download-agent kernel that answers
# XML commands). The hash slot at the end of DA1 contains the
# SHA-256 of the DA2 region, recomputed every time DA2 is
# modified.
DA1_FILE_OFFSET = 0xbc
DA1_LENGTH = 0x72eac           # bytes of DA1 content
DA1_SIG_LEN = 0x100            # trailing DA1 signature
DA2_FILE_OFFSET = 0x72f68      # DA2 begins here
DA2_LENGTH = 0x5c800           # bytes of DA2 content
DA2_SIG_LEN = 0x100            # trailing DA2 signature
HASH_LEN = DA2_LENGTH - DA2_SIG_LEN       # bytes actually hashed
HASH_SLOT_SIZE = 0x30                     # 48-byte slot
HASH_SLOT_FILE_OFFSET = (DA1_FILE_OFFSET
                         + (DA1_LENGTH - DA1_SIG_LEN - HASH_SLOT_SIZE))
# HASH_SLOT_FILE_OFFSET == 0x72e38, HASH_LEN == 0x5c700


# ---------------------------------------------------------------------------
# Patch sites
# ---------------------------------------------------------------------------

# (file_offset, original_bytes, patched_bytes, label)
#
# Three patch patterns are used:
#   * 000050e3 -> 0000a0e3   cmp r0, #0  -> mov r0, #0
#   * 010050e3 -> 0000a0e3   cmp r0, #1  -> mov r0, #0   (group 1 only;
#                                                    group 2 overrides at sites 4/5/7)
#   * 000056e3 -> 0060a0e3   cmp r6, #0  -> mov r6, #0
#
# Sites 1, 2, 3, 6, 8, 9, 10, 11 use cmp r0, #0; beq/bne deny.
# Sites 4, 5, 7 use cmp r0, #1; beq deny — see GROUP_2_NOP_SITES for
# the bug-fix NOPs that override the group-1 mov at those three sites.
# The printf site (file 0xa6990) uses bl printf -> mov r6, #0.
# The store site (file 0xa3c08) uses strb r0, [r4, #2] -> nop (4x 00).
PATCH_CMP_R0_0_ORIG = bytes.fromhex("000050e3")
PATCH_CMP_R0_0_PATCHED = bytes.fromhex("0000a0e3")
PATCH_CMP_R0_1_ORIG = bytes.fromhex("010050e3")
PATCH_CMP_R0_1_PATCHED = bytes.fromhex("0000a0e3")

# The `bl printf` call at 0xa6990, encoded as a PC-relative branch
# with displacement to the printf implementation at runtime ~0x7c4e0.
PRINTF_BL_ORIG = bytes.fromhex("d256ffeb")
# `mov r6, #0` has the same 4-byte encoding as cmp r6, #0 -> mov r6, #0.
MOV_R6_0_PATCHED = bytes.fromhex("0060a0e3")

# The `strb r0, [r4, #2]` instruction at 0xa3c08 — its encoding is
# 0xe5c40002 in big-endian halfword order, i.e. file bytes 02 00 c4 e5.
STRB_ORIG = bytes.fromhex("0200c4e5")
NOP4 = b"\x00\x00\x00\x00"


# Group 1: deny-check patches (eleven cmp + one printf).
GROUP_1_PATCHES = [
    # --- cmp r0, #0 sites (8) ---
    (0x75bec, PATCH_CMP_R0_0_ORIG, PATCH_CMP_R0_0_PATCHED,
     "deny-check site 1 (cmp r0, #0; bne deny)"),
    (0x7625c, PATCH_CMP_R0_0_ORIG, PATCH_CMP_R0_0_PATCHED,
     "deny-check site 2 (cmp r0, #0; bne deny)"),
    (0x766d0, PATCH_CMP_R0_0_ORIG, PATCH_CMP_R0_0_PATCHED,
     "deny-check site 3 (cmp r0, #0; bne deny)"),
    (0x76d78, PATCH_CMP_R0_1_ORIG, PATCH_CMP_R0_1_PATCHED,
     "deny-check site 4 (cmp r0, #1; beq deny) — overridden by group 2"),
    (0x76d84, PATCH_CMP_R0_1_ORIG, PATCH_CMP_R0_1_PATCHED,
     "deny-check site 5 (cmp r0, #1; beq deny) — overridden by group 2"),
    (0x775e4, PATCH_CMP_R0_0_ORIG, PATCH_CMP_R0_0_PATCHED,
     "deny-check site 6 (cmp r0, #0; beq deny)"),
    (0x77a98, PATCH_CMP_R0_1_ORIG, PATCH_CMP_R0_1_PATCHED,
     "deny-check site 7 (cmp r0, #1; beq deny) — overridden by group 2"),
    (0x77fa4, PATCH_CMP_R0_0_ORIG, PATCH_CMP_R0_0_PATCHED,
     "deny-check site 8 (cmp r0, #0; bne deny)"),
    (0x7835c, PATCH_CMP_R0_0_ORIG, PATCH_CMP_R0_0_PATCHED,
     "deny-check site 9 (cmp r0, #0; bne deny)"),
    (0x78d08, PATCH_CMP_R0_0_ORIG, PATCH_CMP_R0_0_PATCHED,
     "deny-check site 10 (cmp r0, #0; bne deny)"),
    (0x79584, PATCH_CMP_R0_0_ORIG, PATCH_CMP_R0_0_PATCHED,
     "deny-check site 11 (cmp r0, #0; bne deny)"),
    # --- Signature(Entity) printf site ---
    (0xa6990, PRINTF_BL_ORIG, MOV_R6_0_PATCHED,
     "Signature deny printf (bl printf -> mov r6, #0)"),
]

# Group 2: bug-fix NOPs at sites 4, 5, 7.
#
# The group-1 patch converts `cmp r0, #1; beq deny` into
# `mov r0, #0; beq deny`, which makes the deny UNCONDITIONAL
# (because `beq` is taken whenever the zero flag is set, and
# `mov r0, #0` always sets it). The correct fix is to NOP
# *both* the `cmp` and the `beq` so the deny path is never
# reachable at all.
#
# (file_offset, label) — both the cmp and the beq at each site
# become 4 bytes of NOPs.
GROUP_2_NOP_SITES = [
    # site 4
    (0x76d78, "deny-check site 4 cmp"),
    (0x76d7c, "deny-check site 4 beq"),
    # site 5
    (0x76d84, "deny-check site 5 cmp"),
    (0x76d90, "deny-check site 5 beq"),
    # site 7
    (0x77a98, "deny-check site 7 cmp"),
    (0x77a9c, "deny-check site 7 beq"),
]

# Group 3: the store-NOP patch at 0xa3c08.
GROUP_3_PATCHES = [
    (0xa3c08, STRB_ORIG, NOP4,
     "img_auth_required store (strb r0, [r4, #2] -> nop)"),
]


# ---------------------------------------------------------------------------
# Verification helpers
# ---------------------------------------------------------------------------

def _verify_magic_and_strings(data: bytes) -> bool:
    """Sanity-check that the input is the expected DA revision."""
    if not data.startswith(b"MTK_DOWNLOAD_AGENT"):
        print("ERROR: input does not start with the MTK_DOWNLOAD_AGENT "
              "magic; refusing to patch.", file=sys.stderr)
        return False
    deny_str = b"Security deny for [%s]."
    if data[0xb9e7b:0xb9e7b + len(deny_str)] != deny_str:
        print(f"ERROR: deny string not at expected file offset 0xb9e7b.",
              file=sys.stderr)
        return False
    sig_str = b"Signature(Entity) invalid."
    if data[0xc6b30:0xc6b30 + len(sig_str)] != sig_str:
        print(f"ERROR: Signature string not at expected file offset 0xc6b30.",
              file=sys.stderr)
        return False
    return True


def _verify_hash_slot(data: bytes) -> bool:
    """The trailing hash slot must match SHA-256(DA2)."""
    da2 = data[DA2_FILE_OFFSET:DA2_FILE_OFFSET + DA2_LENGTH]
    expected = hashlib.sha256(da2[:HASH_LEN]).digest()
    actual = data[HASH_SLOT_FILE_OFFSET:HASH_SLOT_FILE_OFFSET + 0x20]
    if actual != expected:
        print(f"ERROR: hash slot at 0x{HASH_SLOT_FILE_OFFSET:x} does not "
              f"match SHA-256 of DA2; refusing to patch.",
              file=sys.stderr)
        return False
    return True


# ---------------------------------------------------------------------------
# Patch application
# ---------------------------------------------------------------------------

def apply_patches(data: bytes) -> bytes:
    """Return a copy of `data` with all 16 byte-level patches applied.

    Order:
      1. Group 1 — the eleven cmp->mov patches and the printf->mov
         patch.
      2. Group 2 — the six NOPs that override the (now-broken)
         group-1 mov at sites 4, 5, 7.
      3. Group 3 — the single strb->nop at 0xa3c08.

    The DA2 SHA-256 hash slot is refreshed after the patches are
    applied so the brom still accepts the image.

    Raises ValueError if any expected original byte sequence is not
    present — the script refuses to produce a partial / mismatched
    output rather than silently corrupting the binary.
    """
    out = bytearray(data)

    # Group 1
    #
    # Sites 4, 5, 7 are special: they will be overwritten with NOPs by
    # group 2 below. Accept the group-1 intermediate state (mov r0, #0)
    # OR the final NOP4 as "already patched" at those sites, so the
    # script is idempotent on a previously patched input.
    group1_final_for_sites_4_5_7 = {
        0x76d78: NOP4,  # site 4 cmp
        0x76d84: NOP4,  # site 5 cmp
        0x77a98: NOP4,  # site 7 cmp
    }
    for offset, expected_orig, patched, label in GROUP_1_PATCHES:
        actual = bytes(out[offset:offset + 4])
        if actual == patched:
            # already patched, nothing to do
            continue
        if offset in group1_final_for_sites_4_5_7 and actual == group1_final_for_sites_4_5_7[offset]:
            # already fully patched by a previous group 2, nothing to do
            continue
        if actual != expected_orig:
            raise ValueError(
                f"{label} at file 0x{offset:x}: got {actual.hex()}, "
                f"expected {expected_orig.hex()} (original) or "
                f"{patched.hex()} (patched). The input is not the DA "
                f"revision this script was designed for; refusing to patch."
            )
        out[offset:offset + 4] = patched

    # Group 2 — must run AFTER group 1 because for sites 4/5/7 the
    # bytes at the cmp offsets are now the group-1 "patched" pattern
    # (mov r0, #0). Group 2 overwrites them with NOPs.
    for offset, label in GROUP_2_NOP_SITES:
        actual = bytes(out[offset:offset + 4])
        if actual == NOP4:
            continue
        # Either we are patching the cmp that group 1 just turned
        # into `mov r0, #0` (bytes 0000a0e3), or the beq that group
        # 1 left untouched (its original encoding). Accept both.
        if actual not in (PATCH_CMP_R0_1_PATCHED,
                          bytes.fromhex("1100000a"),
                          bytes.fromhex("0c00000a"),
                          bytes.fromhex("0500000a")):
            raise ValueError(
                f"{label} at file 0x{offset:x}: got {actual.hex()}, "
                f"which is neither the expected group-1 output "
                f"({PATCH_CMP_R0_1_PATCHED.hex()}) nor a known beq "
                f"encoding. Refusing to patch."
            )
        out[offset:offset + 4] = NOP4

    # Group 3
    for offset, expected_orig, patched, label in GROUP_3_PATCHES:
        actual = bytes(out[offset:offset + 4])
        if actual == patched:
            continue
        if actual != expected_orig:
            raise ValueError(
                f"{label} at file 0x{offset:x}: got {actual.hex()}, "
                f"expected {expected_orig.hex()} (original) or "
                f"{patched.hex()} (patched). Refusing to patch."
            )
        out[offset:offset + 4] = patched

    # Refresh the DA2 SHA-256 hash slot.
    da2 = bytes(out[DA2_FILE_OFFSET:DA2_FILE_OFFSET + DA2_LENGTH])
    new_hash = hashlib.sha256(da2[:HASH_LEN]).digest()
    out[HASH_SLOT_FILE_OFFSET:HASH_SLOT_FILE_OFFSET + 0x20] = new_hash
    out[HASH_SLOT_FILE_OFFSET + 0x20:HASH_SLOT_FILE_OFFSET + HASH_SLOT_SIZE] = (
        b"\x00" * (HASH_SLOT_SIZE - 0x20)
    )

    return bytes(out)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main() -> int:
    ap = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    ap.add_argument("--input", "-i", required=True,
                    help="Stock BraX3 download agent "
                         "(DA_BR.bin, 849,768 bytes).")
    ap.add_argument("--output", "-o", required=True,
                    help="Path to write the patched DA "
                         "(e.g. DA_BR_patched.bin).")
    ap.add_argument("--dry-run", action="store_true",
                    help="Validate the patch sites and print what would "
                         "change, but do not write the output file.")
    args = ap.parse_args()

    if not os.path.exists(args.input):
        print(f"ERROR: input file not found: {args.input}", file=sys.stderr)
        return 1

    with open(args.input, "rb") as f:
        original = f.read()

    if len(original) != DA1_FILE_OFFSET + DA1_LENGTH + DA2_LENGTH:
        print(
            f"ERROR: input is {len(original)} bytes; expected "
            f"{DA1_FILE_OFFSET + DA1_LENGTH + DA2_LENGTH} bytes for this "
            f"DA revision. Refusing to patch.",
            file=sys.stderr,
        )
        return 2

    if not _verify_magic_and_strings(original):
        return 3
    if not _verify_hash_slot(original):
        return 3

    print(f"Input:  {args.input}")
    print(f"  size: {len(original)} bytes")
    print(f"  SHA256: {hashlib.sha256(original).hexdigest()}")
    print()

    print("Group 1 — deny-check cmp->mov patches:")
    for offset, expected_orig, patched, label in GROUP_1_PATCHES:
        actual = bytes(original[offset:offset + 4])
        state = "will patch" if actual == expected_orig else (
            "already patched" if actual == patched else "MISMATCH")
        print(f"  file 0x{offset:x}: {actual.hex()} -> {patched.hex()}"
              f"  [{state}]  ({label})")
    print()
    print("Group 2 — bug-fix NOPs (overrides group 1 at sites 4, 5, 7):")
    for offset, label in GROUP_2_NOP_SITES:
        actual = bytes(original[offset:offset + 4])
        print(f"  file 0x{offset:x}: {actual.hex()} -> {NOP4.hex()}"
              f"  ({label})")
    print()
    print("Group 3 — store-NOP (img_auth_required):")
    for offset, expected_orig, patched, label in GROUP_3_PATCHES:
        actual = bytes(original[offset:offset + 4])
        state = "will patch" if actual == expected_orig else (
            "already patched" if actual == patched else "MISMATCH")
        print(f"  file 0x{offset:x}: {actual.hex()} -> {patched.hex()}"
              f"  [{state}]  ({label})")
    print()
    print("After all 16 patches: refresh the 32-byte DA2 SHA-256 hash "
          f"slot at file offset 0x{HASH_SLOT_FILE_OFFSET:x}.")
    print()

    if args.dry_run:
        print("Dry run — output file not written.")
        return 0

    patched = apply_patches(original)

    with open(args.output, "wb") as f:
        f.write(patched)

    print(f"Output: {args.output}")
    print(f"  size: {len(patched)} bytes (unchanged)")
    print(f"  SHA256: {hashlib.sha256(patched).hexdigest()}")
    print()

    # Sanity: hash slot must now match the recomputed hash.
    da2_out = patched[DA2_FILE_OFFSET:DA2_FILE_OFFSET + DA2_LENGTH]
    expected = hashlib.sha256(da2_out[:HASH_LEN]).digest()
    actual_slot = patched[HASH_SLOT_FILE_OFFSET:HASH_SLOT_FILE_OFFSET + 0x20]
    if actual_slot != expected:
        print(f"ERROR: hash slot at 0x{HASH_SLOT_FILE_OFFSET:x} does not "
              f"match SHA-256 of the modified DA2.",
              file=sys.stderr)
        return 5
    print(f"  Hash slot at 0x{HASH_SLOT_FILE_OFFSET:x} matches SHA-256 "
          f"of the modified DA2 (first 8 bytes: "
          f"{actual_slot[:8].hex()}).")
    print()
    print("Total bytes changed: 64 (16 patches x 4 bytes each) plus the "
          "32-byte hash slot refresh.")
    print("Every other byte in the file is identical to the input.")
    return 0


if __name__ == "__main__":
    sys.exit(main())