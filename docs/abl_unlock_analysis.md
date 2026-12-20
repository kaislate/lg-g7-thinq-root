# ABL unlock analysis (LG G7 ThinQ LM-G710TM, judyln)

Date: 2026-12-20. Offline analysis of local images only; nothing was written to a
bootloader partition for this report.
Note: DeepSeek V4.1 Flash was asked to help but hit its free usage limit, so this
first pass was done by the main agent and can be cross-checked later.

## Images

| File | What it is | Size |
|---|---|---|
| `lab/abl_a.bak` | stock ABL, slot a (pulled with root) | 1 MiB partition, ELF32 wrapper |
| `lab/abl_b.bak` | stock ABL, slot b (running) | 1 MiB partition |
| `lab/eabl.img` | staged "engineering" ABL | 1 MiB |
| `lab/unlock845/.../tools/abl.bin` | second prototype from Unlock845 toolkit | 1 MiB |

## Container format (proven from bytes)

- The partition image is an ELF32 (3 program headers). The real payload is
  **LZMA-compressed** at file offset `0x3078` (header `5d 00 00 ...`,
  `lzma.FORMAT_ALONE` decompresses with EOF).
- Decompressed: stock = 708,808 bytes; V35 prototype = 606,408 bytes
  (`lab/stock_a_abl.bin`, `lab/proto_v35_abl.bin`).
- The decompressed payload is an **EFI Firmware Volume** (`_FVH`) containing one
  FFS file (type 0x09 DXE driver), which embeds a **PE32+ AArch64** image
  (`machine=0xaa64`, sections `.text` RVA 0x1000 size 0x78000, `.data` 0x79000,
  `.reloc` 0xac000, ImageBase 0). The strings "LinuxLoader" (UTF-16) precede the
  `MZ` header.

## Prototype identification (DECISIVE)

The V35 prototype payload contains LG build paths such as
`/data001/jenkins/SBS9001/recovery/judyp_lao_com_att_debug_298889/...`
- **judyp = LG V40 ThinQ**, AT&T, a *debug* build. It is not a G7 (judyln)
  image. Its EFI certificate names a wildcard `MODEL_ID=0x0000` (stock names
  `MODEL_ID=0x0277`, matching this phone's fused ID). Booting it on a G7 is
  not a recoverable experiment: it is the wrong device image.

## Stock ABL unlock machinery (strings, proven from bytes)

Around file offset 0x6a800-0x6b400:

- Verified-unlock / boot-state: `VerifiedUnlockProtocol OK`,
  `Unable to locate VerifiedUnlock protocol`, `Boot State is : %d`,
  `Device is unlocked, Skipping boot verification`.
- `IsAllowUnlock is %d` is printed **right after** `Error Reading FRP
  partition: %r` - i.e. the "Allow OEM unlock" toggle is read from the **FRP
  partition**.
- LG unlock key handling: `KSUT:: ...` (sig or output is NULL, Wrong signature,
  Can't parse Signature, Unlock type error, KSUT Verify fail, No Unlock Key) and
  `BLUNLOCK:: ...` (No memory, No Unlock Key, Verify fail, UNLLOCKED),
  `Error!! Wrong unlock key size`, `Error!! Bootloader Unlock key write fail`.
- Fastboot guidance at 0x83000-0x84000:
  `1) Read Device ID : fastboot oem device-id`,
  `2) Write Unlock Key : fastboot flash unlock unlock.bin`,
  `3) Check bootloader is unlocked : fastboot getvar unlocked`,
  plus `Please check "Enable OEM unlock" in Developer options`.

## What this means

1. The official LG unlock flow on this device is exactly:
   `oem device-id` -> LG issues a signed `unlock.bin` -> `fastboot flash unlock
   unlock.bin` -> ABL verifies it (KSUT/BLUNLOCK) and writes the unlock state.
2. The FRP-based `IsAllowUnlock` toggle is only a precondition; the actual
   unlock is **signature-checked**. Without LG's private key a valid
   `unlock.bin` cannot be produced.
3. An "engineering ABL" only helps if it is a **judyln (G7) image signed by LG**
   that skips the key check. The staged `eabl.img` is a judyp debug image and is
   unusable for that purpose.

## Xref methodology note

Direct references to the unlock strings were not found by literal-pool
(4-byte VA), `MOVW/MOVT`, ARM/Thumb `ADR`, or AArch64 `ADRP+ADD/LDR` scans - the
image is fully position-independent and reaches its string table indirectly
(relocations/GOT). Deeper control-flow work needs a real RE tool (IDA/Ghidra)
with the PE32+ module loaded at its runtime base.

## Conclusion

With the currently available images, **bootloader unlock via ABL replacement is
not a viable path**: the only candidate ABL is for a different device, and the
stock ABL enforces an LG signature for the official route. Root on this phone
remains per-boot (see ROOT_STATE.md).

## Addendum (same day, main agent continuation)

- The PE32+ module's .reloc section (RVA 0xac000, 0x1000 bytes) is EMPTY: no
  relocation blocks at all. The ABL is linked for a fixed load address
  (0x9FA00000) with absolute addresses baked in.
- Yet a scan of the whole payload found only ONE in-image VA referenced by a
  literal word (0x9fa104ac). The unlock strings are therefore not addressed by
  pointer anywhere in the image: they are almost certainly reached through an
  indexed message/offset table (the strings are consecutive: BLUNLOCK::,
  KSUT::, BLUNLOCK UNLLOCKED, ...), whose entries are small offsets rather than
  absolute addresses.
- Chasing that table requires a proper disassembler/RE tool (IDA or Ghidra)
  with the PE32+ module loaded; shell-script heuristics have hit their limit.
- DeepSeek V4.1 Flash and Hy4 Flash were both rate-limited during this session
  and could not contribute; this pass is the main agent's.

## Addendum 2 - Ghidra 12.2 pass (installed in lab\tools\ghidra_12.2_PUBLIC, JDK 25)

The PE32+ AArch64 module was imported at its runtime base 0x9FA00000 and
auto-analyzed in Ghidra (project at %TEMP%\opencode\ghidra_proj; Ghidra rejects
path elements starting with '.' so the project cannot live under .t3).

- Direct xrefs to the unlock strings: 0 for all nine strings.
- Ghidra's own decompiler was run over every function touching the string pages
  (0x9fa60000-0x9fa6c000 and 0x9fa83000-0x9fa87000): 1242 functions scanned,
  713 decompiled, and NONE materialises an unlock-string address as a constant.
- Conclusion: the string table is reached through runtime-computed indirection
  (loaded base + index), not through any statically foldable expression. Going
  further needs dynamic analysis (running the ABL in an emulator or on the
  device under a debugger), not static RE.
- Ghidra + JDK 25 are now installed and the analyzed project is cached, so
  follow-up scripts are cheap to run if needed.
