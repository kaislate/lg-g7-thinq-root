# WANTED - the missing pieces

We are looking for any of the following. If you have one, please open an issue
(or a PR adding it under `wanted/`).

1. **A judyln (LG G7) engineering / debug ABL**, or any LG-signed ABL for this
   platform that skips the unlock key check. Factory/service firmware images
   are ideal. (The `eabl.img` circulating in some toolkits is an LG V40
   `judyp` debug image - it does not help the G7.)
2. **A valid LG `unlock.bin` for an LM-G710TM** (issued for the device id /
   IMEI by LG's developer unlock service), or documentation of the exact
   verification LG performs on it.
3. **A G710TM-compatible firehose / EDL programmer** (Qualcomm PBL
   `MODEL_ID 0x0277`; public SDM845 loaders are `0x0288` and are rejected).
4. **LG G7 engineering firmware, LAF factory images, or bootloader sources**
   that document the `BLUNLOCK`/`KSUT` key flow.
5. **Real `task_struct`/`mm_struct` layouts for this exact LG 4.9.193 build**
   (we recovered several fields empirically; a definite layout would complete
   the kernel-structure walk).

What we can offer in return: a fully working GPU arbitrary physical R/W
primitive on this device (see `src/`), the CPU-visible alias technique, and all
the offsets we verified from runtime symbols (`docs/ROOT_STATE.md`).
