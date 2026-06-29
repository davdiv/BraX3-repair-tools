# Technical reference for the BraX3 read/write patches

This document is the byte-level reference for every patch applied
by `patch_preloader.py` and `patch_da.py`. For each patch site it
lists:

- the file offset in the source binary,
- the exact original bytes,
- the exact patched bytes,
- the disassembly of both,
- the runtime behaviour change, and
- the reason the change is needed for mtkclient to read/write
  partitions on a BraX3 phone bricked by SP Flash Tool's
  "Format All + Download" failing with an empty error message
  partway through flashing.

All file offsets are absolute byte offsets in the stock binary.
All values are little-endian on disk unless explicitly stated.

## Source of the stock binaries

The stock `DA_BR.bin` and `preloader_k6835v1_64.bin` that this
repository patches come from the [LunarOS firmware](https://mega.nz/file/UXgyTLCL#c58IjLBObpTzVyRzyE-06RxdCRbTdNAtP3EYTreVCfM) shared in [this post](https://community.braxtech.net/t/how-to-change-the-imei-number-on-your-brax3/30/13) of the Brax community forum.

Exact SHA-256 sums of the stock binaries:

| File | Size | SHA-256 |
|---|---|---|
| `preloader_k6835v1_64.bin` | 386,004 bytes | `64b218d2ea054af02017abffff52310806702d827e7b775376ea7e15ce655434` |
| `DA_BR.bin` | 849,768 bytes | `97e22d89126a1aabedb2773b8f4ac50ea0dcb58c6e8c4cb95abe5a0b95ea0fe3` |

The prebuilt patched binaries produced by the scripts:

| File | Size | SHA-256 |
|---|---|---|
| `preloader_k6835v1_64_patched.bin` | 386,004 bytes | `a6068ad61f3c778531dc8dbe64f99298940c248ac5f459fd186d0adadfad3481` |
| `DA_BR_patched.bin` | 849,768 bytes | `21ab67dc6759b2726f11c2d734ba76f80a9077330bf48eea6b99726ed4bd6ffe` |


## Part 1 — preloader patches

The preloader is the small piece of code Mediatek ships in flash
that runs immediately after the bootrom (brom) finishes its
handshake. On the bricked BraX3 the stock preloader dies quickly
because, during DRAM init, the `dramc_top.c:1778/1791/1798` asserts
fire, and the assert macro calls `mtk_wdt_reset()` to watchdog-reset
the SoC back into brom.

Another problem happens when using `mtk peek`: the preloader USB `read32`
handler returns `0x1000 CRYPTO_INIT_FAIL` for every address — because
the deeper auth check at file `0x35e98` returns `-1` (the authorised-ranges
pool is empty: the `seclib_init` at file `0x25428` never populates it, since
the secure-monitor firmware blob in `seccfg` is corrupted after "Format All").

The four preloader patches fix both problems.

### 1.1 — ASSERT NOP at file 0x1c9d4 (`dramc_top.c:1778`)

| Field | Value |
|---|---|
| File offset | `0x1c9d4` |
| Original bytes | `12 f0 7c fd` |
| Patched bytes | `00 bf 00 bf` |
| Original disassembly | `bl 0x2f4d0` (Thumb-2, branch with link to `mtk_wdt_reset`) |
| Patched disassembly | `nop.n; nop.n` (two 16-bit Thumb NOPs) |
| Runtime behaviour | The watchdog-reset call inside the `dramc_top.c:1778` assert (`check_qvl err -1`) is skipped. The function returns an error code to its caller instead of resetting the SoC. |
| Why | On the bricked device the DRAM QVL check fails. Without the NOP the assert would call `mtk_wdt_reset` and the SoC would watchdog-reset back to brom before mtkclient's first USB command is processed. |

### 1.2 — ASSERT NOP at file 0x1cb88 (`dramc_top.c:1791`)

| Field | Value |
|---|---|
| File offset | `0x1cb88` |
| Original bytes | `12 f0 a2 fc` |
| Patched bytes | `00 bf 00 bf` |
| Original disassembly | `bl 0x2f4d0` (Thumb-2, branch with link to `mtk_wdt_reset`) |
| Patched disassembly | `nop.n; nop.n` |
| Runtime behaviour | Same as 1.1 — the watchdog-reset call inside the second DRAM QVL assert is skipped. |
| Why | Same reason. The second QVL check (line 1791) also fires on the bricked device. |

### 1.3 — ASSERT NOP at file 0x1cbaa (`dramc_top.c:1798`)

| Field | Value |
|---|---|
| File offset | `0x1cbaa` |
| Original bytes | `12 f0 91 fc` |
| Patched bytes | `00 bf 00 bf` |
| Original disassembly | `bl 0x2f4d0` |
| Patched disassembly | `nop.n; nop.n` |
| Runtime behaviour | Same as 1.1 — the watchdog-reset call inside the third DRAM QVL assert is skipped. |
| Why | Same reason. The third QVL check (line 1798) also fires. |

### 1.4 — Crypto bypass at file 0x35ef0 (read32 deeper-auth failure return)

| Field | Value |
|---|---|
| File offset | `0x35ef0` |
| Original bytes | `4f f0 ff 30` |
| Patched bytes | `00 20 00 20` |
| Original disassembly | `mov.w r0, #0xffffffff` (32-bit Thumb-2) |
| Patched disassembly | `movs r0, #0; movs r0, #0` (two 16-bit Thumb instructions) |
| Runtime behaviour | The deeper auth check at file `0x35e98` (runtime `0x02036da8`) now returns `0` (success) on its failure path. The outer validator at `0x35f18` returns `0` (success) to the USB `read32` handler at `0x7488`, which then proceeds to the success path and serves the requested read. |
| Why | The auth check is supposed to verify that the requested read range is inside an "authorised" memory window. The authorised-windows list is populated by the `seclib_init` function during boot (file `0x25428`). On the bricked device, the secure-monitor firmware blob in `seccfg` is missing, so `seclib_init` fails and the list stays empty. The preloader USB `read32` handler then returns `0x1000 CRYPTO_INIT_FAIL` for every address — which breaks `mtk peek`, the diagnostic command used to verify the preloader is alive. Bypassing the failure return makes `mtk peek` succeed. (The patched preloader also needs to serve the `mtkclient` USB commands that upload the DA to DRAM; the read/write path used by `send_da` shares the same `read32`/`write32` infrastructure.) |

The size-overflow check at file `0x35f1e` (`adds r0, r0, r1; bcc
0x35f32`) is left intact — only the auth-failure return is
patched, so genuinely malformed requests are still rejected.

---

## Part 2 — download-agent patches

The download agent (DA) is a small ARM-mode binary that mtkclient
sends to DRAM via the running preloader. The DA answers the XML
protocol used by `mtk r` / `mtk w` / `mtk printgpt`. The stock DA
on the bricked BraX3 is fine for reads (with `--stock` so
mtkclient takes the un-patched DA2 upload path), but refuses
writes with `Security deny for [<partition>].` or
`Signature(Entity) invalid.` because of three layers of policy
checks. All three layers need to be neutralised before
`mtk w <partition>` succeeds.

### 2.0 — DA layout (for context)

```
File offset  Content
-----------  -------
0x000        DA1 header
0x0bc        DA1 content begins
0x72e38      DA2 hash slot begins (48 bytes)
0x72e68      DA1 header fields end (zeros in this DA — the
             `m_start_offset` field is unused; mtkclient only
             uses `m_start_addr`, see mtkclient's
             `mtkclient/Library/DA/xmlflash/xml_lib.py:289`)
0x72f68      DA2 content begins (the actual XML protocol engine)
0xcf768      DA2 content ends; trailing 0x100 bytes are unused
             (zeros in this DA)
```

The DA carries a SHA-256 hash of its own DA2 region in the
48-byte slot at file `0x72e38` (first 32 bytes = the hash
itself, trailing 16 bytes are reset to zero), and the
**preloader** (not the brom) recomputes that hash in its
`usbdl_verify_da` function (the error string
`usbdl_verify_da: da_len (0x%x) is less than sig_len (0x%x)`
is at preloader file offset `0x45984`) before jumping to DA2.
After any byte-level modification of the DA, the hash slot must
be refreshed (see §2.5).

The DA2 region to hash is `0x5c700` bytes (file `0x72f68..0x72f68+0x5c700`),
which is `DA2_LENGTH (0x5c800) - DA2_TAIL (0x100)`.

### 2.1 — Eleven deny-check patches

The per-partition `Security deny for [<partition>].` is raised by
the WRITE-FLASH dispatcher's security-policy check. The check is
a series of `cmp rX, #N; beq/bne deny` pairs scattered across
several functions. The cleanest neutralisation is to overwrite
each `cmp` with a `mov rX, #0` (which always sets the flag the
deny-bypass wants), so the deny branch is never taken.

#### Sites using `cmp r0, #0` (eight sites)

| File offset | Original | Patched | Encoded as |
|---|---|---|---|
| 0x75bec | `00 00 50 e3` (`cmp r0, #0`) | `00 00 a0 e3` (`mov r0, #0`) | "Site 1" |
| 0x7625c | `00 00 50 e3` | `00 00 a0 e3` | "Site 2" |
| 0x766d0 | `00 00 50 e3` | `00 00 a0 e3` | "Site 3" |
| 0x775e4 | `00 00 50 e3` | `00 00 a0 e3` | "Site 6" |
| 0x77fa4 | `00 00 50 e3` | `00 00 a0 e3` | "Site 8" |
| 0x7835c | `00 00 50 e3` | `00 00 a0 e3` | "Site 9" |
| 0x78d08 | `00 00 50 e3` | `00 00 a0 e3` | "Site 10" |
| 0x79584 | `00 00 50 e3` | `00 00 a0 e3` | "Site 11" |

The eight sites correspond to the eight per-partition policy
fields read from the partition policy table. Each site is
followed by either `bne deny` (when the deny is "flag set means
deny") or `beq deny` (when the deny is "flag clear means deny").
Replacing the `cmp` with `mov r0, #0` makes the deny branch
never taken regardless of which way the conditional branch goes.

#### Sites using `cmp r0, #1` (three sites)

| File offset | Original | Patched | Encoded as |
|---|---|---|---|
| 0x76d78 | `01 00 50 e3` (`cmp r0, #1`) | `00 00 a0 e3` (`mov r0, #0`) | "Site 4" (group 2 override) |
| 0x76d84 | `01 00 50 e3` | `00 00 a0 e3` | "Site 5" (group 2 override) |
| 0x77a98 | `01 00 50 e3` | `00 00 a0 e3` | "Site 7" (group 2 override) |

These three sites are followed by `beq deny` (not `bne`), and the
patch above is BUGGY for them: `mov r0, #0` always sets the Z
flag, so `beq deny` becomes an *unconditional* deny. The fix is
in §2.2.

### 2.2 — Six NOPs at sites 4, 5, 7 (bug-fix override)

The three `cmp r0, #1; beq deny` sites need a different fix:
NOP **both** the `cmp` and the `beq` so the deny path is
unreachable. After the §2.1 group of patches has run, the three
`cmp` bytes are already `00 00 a0 e3`; the §2.2 group overwrites
them again, this time with all-zero NOPs.

| File offset | Original (post §2.1) | Patched | What it NOPs |
|---|---|---|---|
| 0x76d78 | `00 00 a0 e3` (or `01 00 50 e3` if applied first) | `00 00 00 00` | site 4 `cmp r0, #1` |
| 0x76d7c | `11 00 00 0a` (`beq +0x11` to deny) | `00 00 00 00` | site 4 `beq deny` |
| 0x76d84 | `00 00 a0 e3` (or `01 00 50 e3`) | `00 00 00 00` | site 5 `cmp r0, #1` |
| 0x76d90 | `0c 00 00 0a` (`beq +0x0c` to deny) | `00 00 00 00` | site 5 `beq deny` |
| 0x77a98 | `00 00 a0 e3` (or `01 00 50 e1`) | `00 00 00 00` | site 7 `cmp r0, #1` |
| 0x77a9c | `05 00 00 0a` (`beq +0x05` to deny) | `00 00 00 00` | site 7 `beq deny` |

**Why all three sites matter:** sites 4 and 5 are in the
function at file `0x76a00` (the WRITE-FLASH dispatcher's
security-policy validator); site 7 is in a separate function
at file `0x776a4`. Some partitions (e.g. `dram_para`) hit the
dispatcher path; others (e.g. `para`) hit the second function.
Both paths must be NOP'd to cover every partition.

### 2.3 — Signature deny printf-NOP at file 0xa6990

| Field | Value |
|---|---|
| File offset | `0xa6990` |
| Original bytes | `d2 56 ff eb` |
| Patched bytes | `00 60 a0 e3` |
| Original disassembly | `bl 0x7c4e0` (PC-relative branch with link to the printf implementation) |
| Patched disassembly | `mov r6, #0` |
| Runtime behaviour | The function's deny block calls `printf("Security deny [%s] Signature(Entity) invalid.")`. Replacing the call with `mov r6, #0` (a) silences the error message, and (b) sets the function's return register to 0 so the caller's `cmp r0, #0; bne error` falls through to the success path. |
| Why | After §2.1 + §2.2, the WRITE-FLASH dispatcher reaches the img-auth check (which is the *Signature(Entity)* gate, distinct from the per-partition `Security deny` gate). The deny path uses `bl printf` then `str r6, [r0, #0xe4]; b return` — so overwriting the `bl printf` with `mov r6, #0` both suppresses the message and makes the function return success. |

### 2.4 — img_auth_required store-NOP at file 0xa3c08

| Field | Value |
|---|---|
| File offset | `0xa3c08` |
| Original bytes | `02 00 c4 e5` |
| Patched bytes | `00 00 00 00` |
| Original disassembly | `strb r0, [r4, #2]` (store byte of register r0 to address r4+2) |
| Patched disassembly | `nop` (32-bit NOP) |
| Runtime behaviour | The policy-buffer population function at file `0xa3bd8` writes four flag bytes into a 16-byte policy buffer at `[fp-0x90]`. The byte at offset 2 is the `img_auth_required` flag. NOPing the store makes the flag stay at its initial value (0, from the zero-initialised buffer). The WRITE-FLASH dispatcher later reads this flag and triggers SBC signature verification if it is non-zero. Skipping the store skips the SBC check. |
| Why | Even with §2.1 + §2.2 + §2.3, the WRITE-FLASH dispatcher would still trigger the SBC (Secure Boot Control) signature verification on any partition whose default policy has `img_auth_required = 1`. The stock DA sets `img_auth_required = 1` for several partitions including `para`. Raw partition backups do not carry a valid signature, so the SBC check fails with `[SBC] Verification fail(0xc002002a)`. NOPing the store makes the byte stay 0 so SBC verification is skipped. |

### 2.5 — DA2 SHA-256 hash slot refresh

| Field | Value |
|---|---|
| Hash slot file offset | `0x72e38` |
| Hash slot size | `0x30` bytes (first `0x20` = SHA-256, trailing `0x10` = zeros) |
| Hashed region | file `0x72f68..0x72f68+0x5c700` (DA2 content excluding its trailing 0x100 bytes, which are unused zeros in this DA) |
| Algorithm | SHA-256 |

After the 16 byte-level patches in §2.1–§2.4 are applied, the
DA2 region's SHA-256 is recomputed and written to the hash slot
at file `0x72e38..0x72e58`. The trailing 16 bytes of the slot
are reset to zero. **Without this refresh, the preloader
rejects the modified DA** when it runs `usbdl_verify_da` before
jumping to DA2, because the hash slot no longer matches the
SHA-256 of the DA2 region.

For the patched DA shipped in this repository, the recomputed
SHA-256 (file `0x72e38..0x72e58`) is:

```
b7ce 86d8 51fc 3814 54e2 346d e726 2f8f
42a3 8f93 27de 15c6 6f1f 69df 4a16 892f
```

(The first 8 bytes shown are `b7ce 86d8 51fc 3814`.)

---

## Summary of bytes changed

| Binary | Bytes changed | Description |
|---|---|---|
| `preloader_k6835v1_64.bin` | 16 | 4 patches × 4 bytes each |
| `DA_BR.bin` | 64 + 32 | 16 patches × 4 bytes each + 32-byte SHA-256 hash slot refresh |

The 64 patched bytes are at file offsets documented in
[§2.1](#21--eleven-deny-check-patches),
[§2.2](#22--six-nops-at-sites-4-5-7-bug-fix-override),
[§2.3](#23--signature-deny-printf-nop-at-file-0xa6990), and
[§2.4](#24--img_auth_required-store-nop-at-file-0xa3c08).

Every other byte in both output files is byte-for-byte identical
to the input. This is what makes the patched binaries "minimum
diff": only the gates that block mtkclient's read/write flow are
modified.

## Why these patches are safe

The preloader patches only affect the dead-end paths:

- The three ASSERT NOPs prevent *watchdog resets that would
  otherwise kill the preloader* — on a working device these
  resets would fire only if DRAM training actually failed (which
  would be a hardware fault, not a normal condition).
- The crypto bypass only affects the failure return of the auth
  check — the size-overflow check, the success return, and the
  function epilogue are all unchanged.

The DA patches only affect the per-partition policy check and
one Signature deny printf — they do not change the XML protocol
handling, the storage I/O, or the WRITE-FLASH data path. The
write still goes through the original storage driver and the
original partition table parser; only the upfront policy gate is
bypassed.
