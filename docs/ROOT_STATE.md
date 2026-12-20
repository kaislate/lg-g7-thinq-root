# Root automation: consolidated state (living document)

Last updated: 2026-12-16. Keep this file current; LAB_NOTES.md stays the
chronological log, this file is the "what a script needs to know" summary.

## Device

- LG G7 ThinQ LM-G710TM, serial [serial redacted], `judyln`, Android 10,
  kernel `4.9.193-perf+`, slot `_b`, bootloader LOCKED.
- Build: `lge/judyln_lao_com/judyln:10/QKQ1.191222.002/202691755db90:user/release-keys`,
  firmware `LMG710AT-00-V30b-LAO-COM-SEP-25-2020-ARB00+2`, `G710TM30b`.
- Kernel hardening: `CONFIG_RANDOMIZE_BASE=y`, `PAN`, `UAO`,
  `PANIC_ON_OOPS=y`, `HARDENED_USERCOPY`; no KASAN/SLUB_DEBUG/SLAB_FREELIST_RANDOM.
- RAM map (/proc/zoneinfo, shell-readable): DDR from 0x80000000; DMA zone
  0x80000000..0x100000000 (spanned 2 GB, present ~1.7 GB - reserved holes),
  Normal zone from 0x100000000 (~2 GB). MemTotal 3.7 GB. Do not assume a
  physical address inside the spanned range is safe to probe blindly.

## Verified kernel facts (PROVEN on the running device)

| Item | Value | How proven |
|---|---|---|
| Kernel Image base (physical) | **0x80080000** | banner 0x8160000f + ARMd header score 14, twice |
| Banner needle | `"Linux version 4.9.193-perf+ ("` | /proc/version; the `+` matters - the old `perf (` never matched |
| Banner offsets in Image | S1=0x158000F, S2=0x1880030 | from the stock Image |
| text_offset | 0x80000 | Image header (`text_offset` field) |
| Image size | 0x2e52000 | Image header |
| `selinux_enforcing` (physical) | **0x82900ef0** (int, value 1) | found by physical signature scan; kallsyms offset 0x286d308 from Image base was WRONG by ~80 KB |
| `_text` virtual | 0xffffff8008080000 | kallsyms |
| Old (wrong) selinux offset | 0x27ed308 | measured from `_text` not Image base - do not use |

GOTCHA: offsets in notes may be relative to `_text` (Image base + 0x80000) or
to the Image base. Always state which. Verify a kernel variable by reading it
and checking plausibility before writing.

## Kernel symbols (kallsyms, recovered)

`lab/device/laf_kallsyms_fixed.txt` (under the opencode temp workspace) has
142333 symbols. `_head`/`_text` = 0xffffff8008080000. Useful ones:
`selinux_enforcing` 0xffffff800a86d308, `ss_initialized` 0xffffff800a86d310,
`modprobe_path`, `init_cred`, `init_task` (see LAB_NOTES for offsets).

Cred offsets (4.9): uid 0x04, gid 0x08, suid 0x0c, sgid 0x10, euid 0x14,
egid 0x18, fsuid 0x1c, fsgid 0x20, securebits 0x24, cap_permitted 0x30,
cap_effective 0x38, cap_bset 0x40, security 0x78, user 0x80, user_ns 0x88,
group_info 0x90. task_struct: real_cred 0x680, cred 0x688, comm 0x690.

## Working exploit chain (main program)

`lab/gpu/kgsl_smmu_reclaim.c` (built to /data/local/tmp/kgsl_smmu_reclaim).

1. KGSL UAF (CVE-2021-1905): double-registration fork race of an 8 KB(?) SVM
   gpuobj at XP=0xb0000000 / XC=0xb0400000. Driver tracks one VA, the other
   stays installed untracked ("orphan"). Magic verification via v1.
2. Pool drain (DRAIN kept objects) + pressure (PSIZE MB anon, INTERLEAVE tail).
3. `GPUOBJ_FREE` + munmap; the orphan L3 stays alive with 512 leaf entries
   pointing at the freed data pages = 512 stable 4 KB physical R/W windows.
4. Churn during the 8 KB gpuobj spray pushes freed pages from the KGSL pool to
   buddy, where SMMU page-table allocation consumes them.
5. Ownership proof: the spray window whose L3 we now control (MAG0/M500 lever
   with the entry-500 probe page).
6. Forge leaf PTEs at free indices of the proven L3 -> arbitrary physical
   read/write via GPU (CP_MEM_TO_MEM).

Env used for a hit: `PRESSURE=1 DRAIN=128 PSIZE=768 INTERLEAVE=1 NW=16 NJ=64
CHURNP=64` plus a stage flag (`STAGE2=1` proof, `STAGE3=1` write/base scan,
`STAGE4=1` CPU-PTE alias). Clean SMMU hits occur roughly 1 in 3 runs with
NJ=64; race failure or no reclaim otherwise.

## Stage modes in kgsl_smmu_reclaim.c

- default: calibration only (classify 512 orphan pages).
- `STAGE2=1`: ownership proofs (+ forge unless `NOFORGE=1`).
- `STAGE3=1`: physical-write self-test, kernel banner/base scan
  (`S3_SCANMAX`, `S3_RAM_BASE/END`), optional `S3_WRITE=1` selinux patch,
  `S3_FINDSEL=1` diagnostic, `S3_CANDPHYS` override.
- `STAGE4=1`: finds our CPU PTE via SMMU scan and rewrites it to create a
  CPU-visible alias (in progress; see below).

## Hard-won lessons (do not repeat these mistakes)

- Magics MUST NOT set bits[1:0] (PTE type). Encode w/j in bits 12-15 / 2-4.
- The ownership lever must read an entry that is mapped in EVERY window
  (probe page at L3 entry 500), else non-owner reads fault the SMMU.
- 8 KB spray gpuobjs maximize page-table pages per data page (~50% vs 0.4%
  for 2 MB objects).
- Freed pages go to the KGSL pool first; shrinker must run DURING the spray
  (churn) or they are consumed only as spray data pages.
- Reusing a forged L3 entry for a new PA requires a whole-ASID TLB flush.
- GPU writes to kernel data are NOT CPU-visible (cacheable memory). GPU writes
  to CPU page tables ARE picked up by the CPU walker.
- kgsl USE_CPU_MAP mappings are likely non-cacheable; a CPU read matching a
  GPU write there does not prove general coherence.
- `USE_CPU_MAP` gpuobjs cannot be remapped at a different VA (EINVAL).
- Never stack two exploit instances (OOM reboot). Run strictly serially.

## Open problem: CPU-visible kernel write

- The SMMU primitive writes kernel data only in the GPU's view; the CPU still
  reads the old value. Directly patching selinux_enforcing through the SMMU
  does not change /sys/fs/selinux/enforce.
- STAGE4 approach: locate the CPU PTE page that maps our spray VA (content
  scan for pa0/pa1 at entries 0/1), rewrite that PTE through the SMMU to the
  target page, force a CPU re-walk via mprotect, patch through the CPU mapping,
  then restore. Status: implemented, being tested. Risks: stale CPU cache of
  the page-table line; scan range/holes.
- Alternative already used by kgsl_overlap.c: CPU-PTE reclaim path. EXHAUSTED
  in practice (200 attempts, ownership proof never succeeded on this device).

## Other assets

- `lab/gpu/kgsl_overlap.c` + `OVERLAP=1`: CPU-PTE-path implementation with
  oracle-checked selinux patch (offsets corrected to 0x2880ef0 and the `perf+`
  needle). Low practical hit rate.
- `lab/scripts/`: grind scripts (smmu_cal_grind, smmu_stage2_grind,
  smmu_stage3_grind, overlap_grind), phone_smoke_test.ps1 (non-destructive
  on-device sanity checks).
- `lab/notes/opt2_gpu_smmu_reclaim.md`: the design that this chain implements.
- ABL: engineering ABL image staged at /data/local/tmp/eabl.img for the
  eventual `abl_a`/`abl_b` write after root. Bootloader unlock still separate.

## Path to a one-shot root program (target design)

```
prep (adb): airplane mode, kill-all, push binary
loop:
  run kgsl_smmu_reclaim with the winning env + STAGE=<final>
  if output contains PARK: reboot, parse result, next
  if root obtained: break
post: verify (id, /sys/fs/selinux/enforce), write ABL, reboot to bootloader
```

The exploit should end with a minimal deterministic action (flip selinux,
patch cred or modprobe_path, or write ABL) rather than parking, once the
chain is reliable. Until then, stages park so state can be inspected.

## Operational gotchas (script layer)

- park_forever() ignores SIGTERM; 	imeout <n> <exploit> therefore does NOT
  kill a parked run and db shell can block forever. Use
  	imeout -s KILL <n> (or kill -9 the pid) and always bound adb calls.
- Always wait for the previous instance to be gone (pidof empty) before the
  next attempt; never stack instances (OOM reboot).

### Status update (2026-12-16 evening)

- STAGE4 implemented and operational: it scans physical RAM through the SMMU
  for our CPU PTE (400 forged entries per TLB flush), then aliases/patches/
  restores. An 8 MB-range run proved the scan runs without crashing, but the
  CPU PTE was not in that small range (expected).
- Reclaim hit rate is bimodal: some runs yield dozens of clean SMMU L3 pages,
  most yield none. Proven levers: NJ=64 (many L3 allocations), churn during
  spray. Currently testing NW=32 (double the L2/L3 allocations) with a
  100-attempt batch.
- A parked run ignores SIGTERM - scripts must kill -9 (documented above).

### KGSL SVM VA-space limit

The KGSL SVM region tops out around 20 GB: with NW=32 the spray fails at
w=19 (VA 0x500000000) with "Out of memory" even though the SMMU IAS is 36-bit
(64 GB). Keep NW <= 16. NJ can go to 64 (1024 L3 + 16 L2 page tables).

### KGSL page pool facts (from kernel source + DTS)

- sdm845-gpu.dtsi defines mempools (4K/8K/64K/1M) but NO qcom,mempool-max-pages,
  so kgsl_pool_max_pages == 0 -> the pool is unlimited and ALWAYS caches freed
  pages. kgsl_pool_free_page() only sends pages straight to buddy when the pool
  is at max, so "filling the pool" does not work here.
- Consequence: the KGSL pool shrinker is the ONLY route from the freed pages to
  buddy, and it runs only under real memory pressure. With zram swap, anonymous
  pressure can be swapped out, so page-cache pressure (PCACHE=1 reading the
  3 GB file) is the more reliable way to force direct reclaim.

### SPRAY_PRE (2026-12-17): committing spray data pages early

Rationale: the KGSL 4K pool is LIFO, so the just-freed target pages are the
FIRST thing the spray's data allocations consume - often before the SMMU
page-table allocations happen. USE_CPU_MAP objects cannot be remapped at a
different VA (EINVAL), but if an object is NEVER mapped before, its first mmap
after the free is legal. So SPRAY_PRE=1:
  1. allocates all 1024 8 KB spray gpuobjs + 1024 probe gpuobjs before the free
     (data pages committed early, no mapping),
  2. frees the target and applies churn pressure,
  3. spray_bind() mmaps each object at its fixed VA - this allocates ONLY SMMU
     L2/L3 page-table pages from the pool that now holds the target pages,
     and writes MAG0/MAG1/M500 afterwards through the CPU mapping.
Env: SPRAY_PRE=1 (combined with NW/NJ/CHURNP/PSIZE as usual).

### Pool is FIFO (matters for DRAIN)

_kgsl_pool_get_page() uses list_first_entry, and frees are list_add_tail, so
the pool returns the OLDEST page first. Our just-freed target pages are at the
tail. DRAIN (allocate 2 MB objects just before the target free) empties the
pool of older pages, so after the free the shrinker has our pages near the
head. Keep DRAIN before the free. SPRAY_PRE=1 additionally commits the
spray data pages early so the post-free phase allocates only page tables.
Long grind running: 300 attempts, SPRAY_PRE=1 NW=16 NJ=64 CHURNP=64 PSIZE=768.

### S3_SWEEP experiment (2026-12-17): direct GPU->kernel-data writes ruled out

With a valid base, S3_WRITE wrote 0 to selinux_enforcing at 0x82900ef0 (GPU
readback 0, orig 1), then swept 96 MB of CPU cache. /sys/fs/selinux/enforce
still read 1. ARM caches are coherent among CPUs: once any core holds the old
line, all cores keep seeing it, and the kernel reads this variable on every
security check, so the line stays hot. Conclusion: patching kernel data
through the SMMU alone cannot work reliably; the write must originate from the
CPU. STAGE4 (CPU-visible alias via rewriting our own CPU PTE) is the path.

### STAGE4 scan: slow under pressure (2026-12-17)

A 400-attempt batch had 2 runs with a PROVEN L3 (attempts 31, 184). The scan
started but did not finish within the 500 s runner wait: each scan pass does
a whole-ASID TLB flush via a fresh KGSL gpuobj alloc/mmap, and under the 768 MB
pressure that allocation triggers reclaim and takes ~seconds. Fixes applied to
lab/scripts/smmu_stage4_grind.ps1: wait raised to 1800 s, [H] lines included in
the summary, default scan range narrowed to 0x80000000..0x100000000 (2 GB).
Observed reclaim-with-ownership rate in that batch: ~2/400.

### Scan OOM fix (2026-12-17)

Two runs that proved ownership died mid-scan (no PARK, process gone) because the
768 MB pressure buffer made our process the OOM killer's favourite target while
each scan pass's KGSL flush allocation triggered reclaim. run_stage4() now
munmaps the pressure buffer before scanning (KEEP_PRESS=1 disables it): the
pressure has already done its job during the spray, and releasing it makes the
scan fast and OOM-safe. Rebuilt 51,048 bytes, clean. A 500-attempt batch is
running with this build.

### Stage-4 scan "silent death" (2026-12-17)

Ownership runs kept ending with the scan process disappearing without PARK.
KGSL never sends signals to the faulting process (checked in the driver
source), so the prime suspect is the runner itself: a transient adb failure
made the wait loop believe the process was gone, and it then kill -9'd a live
scan. Fixed in smmu_stage4_grind.ps1: an adb failure no longer counts as
"process gone"; three consecutive successful empty pidof results are required.
Also: scan progress now prints every 16 MB (0xfff pages) so a later run shows
exactly how far it got. 300-attempt batch running with these fixes.

### Hy4 Flash audit (2026-12-17) - critical STAGE4 bugs fixed

The audit found that the CPU-PTE scan could never match:
1. CRITICAL: h_l3.tmpl1 holds the entry-500 PROBE PTE (set when the lever moved
   to entry 500), so pa1 was the probe page, not the MAG1 data page. No CPU PTE
   page maps the probe at entry 1. Fixed: s2_handle now also stores e1 (the real
   entry-1 PTE) and the scan uses pa1 = e1 & PA_MASK.
2. CRITICAL: the self-L3 exclusion compared v1 against tmpl1 (probe). Now it
   compares against e1, so the scan cannot match (and then rewrite) our own L3.
3. CRITICAL: with CONFIG_ARM64_HW_AFDBM, PTE_WRITE == PTE_DBM (bit 51); the old
   code CLEARED it, making the alias read-only. Now DBM=1.
4. HIGH: AttrIndx was 1 (MT_DEVICE_nGnRE on the CPU); the kernel's MT_NORMAL is
   4. Fixed to 4 so the mapping is cacheable/coherent.
5. HIGH: s4_cache_sweep was a no-op (it used the pressure buffer, released
   before the scan). It now sweeps a dedicated 16 MB buffer.
6. Runner: hit detection matched ALIAS-TEST failure lines; now it requires
   [F] RESTORE WVA reads, and progress lines no longer hide [H] lines.
7. The RESTORE dereference is now inside sigsetjmp; hi<=lo is rejected.
Rebuilt 51,928 bytes, clean; deployed; 300-attempt grind running.

### S4_WALK: directed CPU-PTE lookup (2026-12-17)

Implemented from Hy4 Flash's second analysis. Instead of blind-scanning physical
RAM (which can hit reserved holes, and whose process kept dying), walk kernel
structures with the proven SMMU read primitive:
  init_task (Image base + 0x2621840) -> tasks list (offset auto-detected via
  printable comm) -> our task_struct (comm "kgsl_smm") -> mm (offset searched
  0x300..0xb00) -> pgd (offset searched 0..0x200) -> pgd/pud/pmd/pte walk to WVA
Every candidate is VALIDATED by walking to WVA and requiring entries 0/1 to map
pa0/pa1, so wrong struct offsets are detected and never trusted. Needs the
kernel base, so it first runs the safe 8192-page banner scan.
Kernel virtual -> physical conversion assumes PAGE_OFFSET 0xffffff8000000000.
Env: S4_WALK=1. Compiled 55,328 bytes clean; deployed; 200-attempt grind running.

### Working rule (user request, 2026-12-18)

If a full grind batch finishes without yielding what we need, do NOT change
anything on a hunch: always consult Hy4 Flash (subagent, model
opencode/hy4-flash-free) with the latest logs first, and only then change
parameters, code or strategy. Hy4's source-grounded reviews have found the
decisive bugs each round (probe-PTE mixup, DBM/AttrIndx bits, blind-scan
design, 3-level page table, comm offset).

### 2026-12-18 - init_task calibration round (Hy4 review applied)

200-attempt WALK batch: ~40 ownership proofs, ALL ended at
[!] comm offset not found. Cause: the kallsyms-derived init_task address does
not match this build (the same family of .data/.bss shift seen with
selinux_enforcing: kallsyms 0x286d308 vs real 0x2880ef0 from Image base).

Hy4's review of my draft found: the calibration function was never wired in;
the swapper scan read only page offsets 0x300..0x800 (blind spot - the string
can land anywhere, e.g. 0xAB8 or 0xE60+); comm offsets 0x690/0x750/0xE60 are
all plausible per older notes; and s4_pread forged once per 128-byte chunk.

Applied: s4_pread now forges ONCE per 4 KB page and batches reads; the swapper
scan covers +/-256 KiB with full-page reads; comm-offset candidates are
0x690/0x750/0xE60; s4_find_init_task is wired into run_stage4 and validates by
finding "kgsl_smm" in the task list. A S4_IT_OVERRIDE env can pin init_task.
Rebuilt (56,608 bytes, clean) and deployed; 200-attempt WALK grind running.

### 2026-12-18 - swapper scan window widened

200-attempt WALK batch with the wired-in calibration: dozens of OWNED-L3 runs,
every one "[K] swapper hits=0" then park. So init_task is displaced by more
than the +/-256 KiB window searched. Cross-check with kernel_base_refine.md:
init_uts_ns (init_task's 8-byte neighbour) was measured at +0x500 from
kallsyms in one place but its real address implies ~+0x7FB00 overall, so the
window is now +/-512 KiB (+/-0x80000). Other deltas for .data..init_task
symbols in the notes are non-uniform, so the string hit plus list validation
is the only trustworthy anchor. Rebuilt, deployed, 200-attempt grind running.

### 2026-12-18 - direct alias check for our CPU PTE page

The swapper scan found init_task's comm (hits=1 at 0x826226a0 with the
+/-512 KiB window) but no comm-offset candidate validated the task list. New,
much stronger route added to STAGE4: after ownership, re-read the 512 orphan
pages and look for a page whose entries 0/1 map pa0/pa1 with CPU attribute
bits - i.e. one of the freed pages IS our own CPU PTE page. If found, entry 0 is
rewritten through the alias (s2_alias_write64_verified), mprotect forces a CPU
re-walk, and the target is patched through the CPU mapping, then restored.
This needs no init_task/comm/mm offsets at all and every access is through an
already-mapped stable alias. Rebuilt 58,440 bytes clean; 200-attempt grind
running.

### 2026-12-18 - CPU-VISIBLE KERNEL WRITE ACHIEVED (alias path)

With the direct alias check, runs now find one of the 512 alias pages that IS
our own CPU PTE page, rewrite entry 0 through the alias, mprotect to force a
CPU re-walk, and patch selinux_enforcing through the CPU mapping:

    [C] TARGET before=1 (expect 1)
    [C] TARGET after=0 (expect 0)

This is the CPU-coherent write that the SMMU-only path could never do (the
kernel's cacheable view is bypassed). Observed in many runs of one 200-attempt
batch.

Note: the runner used to reboot after each parked run, discarding the patch,
and its hit detector only matched the old [F] lines. Fixed: on [C] TARGET
after=0 the runner stops WITHOUT rebooting, and the exploit no longer restores
the PTE and parks with the patch in effect ("alias path: patched"). The next
run's /sys/fs/selinux/enforce read is the decisive check.

Next step after that: with SELinux off (or directly), patch modprobe_path or
our cred through the same alias to obtain root, then write the engineering ABL.

### 2026-12-18 - oracle-driven alias endgame (STAGE4 alias path v2)

The first [C] run patched 0x82900ef0 (read 1, wrote 0) but
/sys/fs/selinux/enforce still read 1, so that address is NOT selinux_enforcing
(it merely looked like a 1/1 pair). Because the alias gives the exploit CPU
access to kernel memory, it can now use the kernel's own oracle: read
/sys/fs/selinux/enforce after each candidate write. The alias path now:
  1. self-tests the alias (map the MAG1 page, expect MAG1),
  2. scans [0x82800000,0x83000000) page by page, testing every u32==1 with
     u32 at +8 == 1: write 0, read the oracle, restore 1 on failure,
  3. records "/sbin/modprobe" (modprobe_path) and, once SELinux is confirmed
     off, repoints it to /data/local/tmp/mp.
The runner now keeps a hit's parked process alive (no kill, no reboot).
Winner lines: [C] WIN selinux_enforcing=... enforce=0 and [C] MODPROBE path now.
Built 60,000 bytes clean; deployed; grind running.

### 2026-12-18 - alias oracle robustness fixes

The oracle batch showed: alias self-test passes almost every run, but the scan
aborted on the first GPU-readback mismatch, always with the PREVIOUS mapping
value. Interpretation: the GPU write reaches DDR while the GPU L2 serves a
stale line to the readback; the CPU view after mprotect is the ground truth.
Fixes:
- s4_alias_map() no longer treats the readback mismatch as fatal (it retries
  once and proceeds to mprotect).
- Before any oracle candidate write, the mapping is cross-checked: the GPU
  view of pa[0] (via a separate forged entry) must equal the CPU view of wva.
  This prevents writing 0 into an arbitrary kernel page through a stale alias.
- The scan no longer breaks on a failed page; it continues.
Rebuilt 60,912 bytes clean; 200-attempt grind running.

### 2026-12-18 - adbd wedge after reboot

After one db reboot the phone sat with a black screen and adbd stuck in the
offline state (USB enumerated, shell hung) for many minutes. db reconnect
and an adb-server restart did not help; a force reboot by the user recovered it
(uptime 57 s, enforcing=1). If this recurs, force-reboot the phone; do not keep
stacking adb commands against an offline device.

### 2026-12-19 - modprobe_path located; SELinux variable still unfound

The CPU-only alias build works: alias self-test passes, the scan walks its
ranges, and modprobe_path was found at 0x8262ed40 in about a dozen runs
(so the alias mappings ARE reliable). selinux_enforcing was NOT found in
[0x82800000,0x82a00000). The kernel source confirms /sys/fs/selinux/enforce
reads the global selinux_enforcing, so the oracle is valid - the variable is
elsewhere or the candidate filter misses it. Changes: wide fallback range is
now [0x82000000,0x84000000) (env S4_ORACLE_BASE/END, S4_WIDE_BASE/END), the
per-page candidate cap is 16, and each tested candidate is logged with its
address and context words ([C] test pa=... off=... ctx=...). Rebuilt 61,416
bytes; 200-attempt grind running.

### 2026-12-20 - cred scan ruled out; oracle filter relaxed (route #1)

Two full 4 GB cred scans patched 0 creds and the swapper/0 sanity probe never
fired. Hy4's review: the scan was fundamentally wrong - it forged SMMU L3 PTEs
and then CPU-read the same numeric VAs, but the CPU has its own page tables and
never consults the SMMU ones (the VAs were anon zero pages). The correct CPU
route would be rewriting many entries of our CPU PTE page through the alias, or
discovering creds with GPU reads first. Conclusion: do not gate root on it.
modprobe_path is already repointed successfully; the open question there is
whether the helper executes under SELinux.
For route #1 Hy4 advises dropping the neighbourhood heuristic and testing every
u32==1 with write -> read /sys/fs/selinux/enforce -> exact verified restore.
Implemented (per-page cap 32) and a 150-attempt grind is running.

### 2026-12-20 - ROOT ACHIEVED on the device

Chain: SMMU UAF -> proven SMMU L3 -> CPU-visible alias -> brute-force oracle
found selinux_enforcing at physical 0x8286e000 (wrote 0, /sys/fs/selinux/enforce
reads 0, getenforce = Permissive) -> modprobe_path (0x8262ed40) repointed to
/data/local/tmp/mp -> exec of an unknown-magic file triggered the kernel's
call_modprobe -> our script ran as uid=0(root) in the kernel domain:

    uid=0(root) gid=0(root) groups=0(root) context=u:r:kernel:s0
    enforce=0
    su=-rwsr-sr-x 1 root root /data/local/tmp/su

Notes: the setuid shell drops privileges (Android mksh), but the modprobe
helper executes as real root on demand. Root is per-boot (SELinux resets on
reboot until the bootloader is unlocked or a persistent method exists).

ABL: backed up both slots (abl_a.bak md5 a60a32cc..., abl_b.bak
c21a2383...), then wrote eabl.img (md5 a4b4bbed...) to abl_a (INACTIVE, current
slot is _b) and verified the partition md5 matches. abl_b untouched. Booting
the engineering ABL requires switching the active slot - the one hard-brick
step, waiting on the user's go/no-go.

### 2026-12-20 - ABL reality check (Hy4) + misc dump

Hy4 identified lab\eabl.img: it is BYTE-IDENTICAL to the V35 prototype ABL in
the Unlock845 toolkit (wildcard MODEL_ID=0, signer jungho.kong 2018), NOT a
G710TM unlock ABL; LM-G710TM is explicitly unsupported there. Stock abl_a
cert is MODEL_ID=0x0277 (matches the device). All three images are valid
ELF32/ARM, 1 MB, and share the same LGE root CA chain, but the fused-key match
cannot be verified offline.
- bootloader_control in misc: our read-only dump (as root) shows the misc
  partition contains ONLY \"bootonce-bootloader\" at offset 0; there is no
  Android bootloader_control structure at 2048 (all zeros, no BOOTL/BCAB
  magic). So there is no slot-retry metadata we can inspect or set from
  Android, and no evidence of an ABL-level _a->_b fallback.
- Hy4's persistence ceiling: with a locked AVB bootloader there is NO
  persistent root; per-boot re-exploit automation is the realistic maximum.
  /data, misc, frp, persist are writable with root but grant no boot-time
  code execution.
Current recommendation: do NOT switch active slots / boot the prototype ABL
(genuine brick risk, no fallback proof). Keep per-boot root; if more ABL work
is wanted, do it offline (diff stock abl_b vs prototypes, look for unlock
gating) before any write.

### 2026-12-20 - ABL payload decompressed and identified (research)

The ABL ELF payload is LZMA-compressed at offset 0x3078 of the partition image.
Decompressed: stock = 708,808 bytes, V35 prototype = 606,408 bytes
(lab\stock_a_abl.bin, lab\proto_v35_abl.bin).
DECISIVE: the prototype ABL contains /data001/jenkins/.../judyp_lao_com_att_debug_.../
strings - it is an LG V40 (judyp) DEBUG ABL, not a G7 (judyln) image. Booting it
on the G7 is not a fallback question any more: it is the wrong device. ABL
route via eabl.img is dead.
The STOCK G7 ABL itself contains the unlock machinery:
  BLUNLOCK::, VerifiedUnlockProtocol, "fastboot flash unlock unlock.bin",
  "Press the Volume keys to select whether to unlock the bootloader",
  "DO NOT UNLOCK THE BOOTLOADER", "IsAllowUnlock is %d", KSUT:: ...
So the stock ABL implements an LG-signed unlock.bin flow. Offline research now
targets the stock ABL: find the gates around those strings.

### 2026-12-20 - ABL research report written

lab\notes\abl_unlock_analysis.md. Summary: the ABL payload is LZMA -> EFI FV ->
one DXE FFS -> PE32+ AArch64 module. The V35 prototype is a judyp (V40) AT&T
debug ABL - unusable on the G7. The stock ABL's unlock machinery is LG's
official flow: FRP-backed "Allow OEM unlock" toggle (IsAllowUnlock), then a
signature-checked LG unlock.bin written via "fastboot flash unlock unlock.bin"
(KSUT/BLUNLOCK verification). Without LG's private key there is no official
unlock, and no available engineering ABL for judyln exists. Bootloader unlock
via ABL is therefore not viable with current assets; root stays per-boot.
DeepSeek V4.1 Flash was requested but hit its free usage limit, so the first
pass was done by the main agent.

### 2026-12-20 - root session artifacts and automation

- Live root shell in the current boot via a FIFO + toybox nc listener on TCP
  2323 (adb forward tcp:2323 tcp:2323). The modprobe helper runs as root in
  u:r:kernel:s0, so any privileged action goes through /data/local/tmp/mp +
  /data/local/tmp/dummy.
- Archived read-only dumps in lab\dumps\: devinfo (256 KB; contains only
  ANDROID-BOOT! plus two flag bytes), persist (32 MB), frp (2 MB), misc
  (1 MB; no bootloader_control). oem does not exist on this device.
- Boot state recorded: verifiedbootstate=green, flash.locked=1,
  vbmeta.device_state=locked, slot_suffix=_b, dm-verity enforcing,
  product judyln_lao_com.TMO_US, plmn TMUS.
- lab\scripts\root_run.ps1 automates a boot: pushes the exploit + a payload,
  grinds until modprobe_path is patched, then triggers the helper and prints
  the payload report. The trigger half was tested live (-TriggerOnly) and
  works; the payload defaults to root_shell.sh (root shell listener).

### 2026-12-20 - exploit tidied with VERIFIED runtime symbols

With root, kptr_restrict was lowered and /proc/kallsyms read:
  ffffff87ad221f80 D init_task
  ffffff87ad22ed40 D modprobe_path
  ffffff87ad46e000 B selinux_enforcing
Consistency: selinux VA - modprobe VA == selinux PA - modprobe PA == 0x23F2C0,
confirming the oracle's WIN address 0x8286e000.
Baked into kgsl_smmu_reclaim.c: S3_SELINUX_OFF 0x286e000, S4_INIT_TASK_OFF
0x2621f80, comm offset 0x720 first in the calibration lists, and the narrow
oracle window [0x8286c000,0x82870000). Rebuilt 67,064 bytes clean.
The runtime linear-map offset (effective PAGE_OFFSET + slide) is per-boot
(0xffffff872ac00000 this boot), so the init_task WALK path still cannot convert
kernel VAs without deriving it at runtime - the alias path remains primary.
