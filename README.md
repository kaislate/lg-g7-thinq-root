# LG G7 ThinQ (LM-G710TM) root research - CVE-2021-1905

Open research log, exploit source and results for the **LG G7 ThinQ
(LM-G710TM, `judyln`, Qualcomm SDM845, Android 10, bootloader locked)**.

The goal was to root the device and use that to write an engineering ABL and
unlock the bootloader. We got root (per boot) and determined that bootloader
unlock is not achievable with the assets we have - see below.

![device](images/device.svg)

## Result in one line

A working exploit chain on a fully patched, locked retail device:
KGSL SVM UAF -> SMMU page-table reclaim -> GPU arbitrary physical read/write ->
CPU-visible alias -> SELinux off -> `modprobe_path` -> **root helper running as
`uid=0` in the kernel domain**.

Bootloader unlock: **not achieved** - the stock ABL requires an LG-signed
`unlock.bin`, and the only available "engineering" ABL turned out to be a debug
image for a different phone (LG V40, `judyp`).

![chain](images/exploit_chain.svg)

## Status

| Milestone | State |
|---|---|
| KGSL SVM UAF trigger on device | done |
| Freed pages reclaimed as our SMMU L3 page table | done |
| Ownership proof of the reclaimed page | done |
| GPU arbitrary physical read/write | done |
| CPU-visible alias (rewrite our own CPU PTE) | done |
| Kernel Image base (KASLR defeat) | done |
| SELinux disabled (`selinux_enforcing` at phys `0x8286e000`) | done |
| `modprobe_path` repointed, helper runs as root | done |
| Persistent root / bootloader unlock | **not achieved** |

Root is per boot: a reboot restores SELinux enforcement. Persistent
modification is blocked by AVB + dm-verity + a locked bootloader.

## Repository layout

```
src/kgsl_smmu_reclaim.c   the exploit (all stages, env-gated)
scripts/                  grind + automation scripts (set your device serial)
docs/ROOT_STATE.md        living state-of-knowledge summary (constants, lessons)
docs/abl_unlock_analysis.md  ABL reverse engineering (payload LZMA -> EFI FV -> PE32+)
docs/progress.html        progress chart
images/                   diagrams of the device, the chain and the results
wanted/WANTED.md          the files/data that would let us continue
```

## Key technical facts (verified on the device)

- Kernel base physical `0x80080000`; `selinux_enforcing` at Image base +
  `0x286e000`; `modprobe_path` at Image base + `0x25aed40`; `init_task` at
  Image base + `0x2621f80`; `task_struct.comm` at `0x720`.
- The KGSL page pool is unbounded (no `mempool-max-pages` in the SDM845 DTS), so
  the pool shrinker must run during the spray; 8 KB spray objects maximise
  page-table pages.
- The ABL payload is LZMA-compressed, contains an EFI firmware volume and a
  PE32+ AArch64 DXE module; the stock ABL's unlock path is LG's
  `BLUNLOCK`/`KSUT` signature check of `unlock.bin`.

## Responsible use

This is research on hardware we own. It is published for study and
interoperability. Do not use it on devices you do not own. Kernel exploits can
corrupt data or brick hardware - every step here was run on a disposable phone
that had been factory reset first.

## License

MIT - see LICENSE.
