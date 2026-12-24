# rigmesh-ram

Distributed RAM pooling for `rigmesh` (PHP `^8.6`, ReactPHP, encrypted RM01 transport) with compressed memory pages, encrypted local spill failover, donor pressure shedding, explicit zeroization, and loopback **NBD** / **iSCSI** block bridges so unmodified Linux and Windows processes can page into pooled remote RAM without unsigned kernel drivers.

## Design & Honest Latency Reality

Over consumer LAN/Wi-Fi (1–5 ms RTT vs ~80 ns local DRAM), hot memory instructions cannot stall across a network socket. `rigmesh-ram` provides:

1. **Cooperative Distributed RAM Pool (`VirtualRamPool`, `LocalRamSlab`, `RemoteRamSlab`, `RamServer`, `RamClient`)**
   - Page-granular compressed memory slabs (`gzdeflate` level 1 via `PageCodec`, storing raw if compression does not shrink the page).
   - Bounded hot local LRU cache + SHA-256 verification on every write/read.
   - Configurable replication factor + **`EncryptedSpillStore`** (XChaCha20-Poly1305 with an ephemeral RAM-only key) so disconnecting all remote peers degrades gracefully instead of crashing processes.
   - `shedUnderPressure()` migrates pages off a memory-pressured donor before the donor slows down; `zeroizeAll()` wipes buffers via `sodium_memzero()` on eviction, emergency stop, or shutdown.
   - Plaintext memory contents are never logged.

2. **Loopback OS Swap / Block Bridges (`NbdBlockServer`, `IscsiBlockServer`)**
   - **`NbdBlockServer`** (`127.0.0.1` only): Fixed-newstyle NBD TCP protocol (`IHAVEOPT`, `NBD_OPT_GO`, `READ`, `WRITE`, `FLUSH`, `TRIM`, `WRITE_ZEROES`, `DISC`) for Linux `nbd-client` swap attachment.
   - **`IscsiBlockServer`** (`127.0.0.1` only): RFC 7143 iSCSI target (Login, Text `SendTargets=All`, NOP, SCSI `TEST UNIT READY`, `INQUIRY`, `REPORT LUNS`, `READ CAPACITY(10)/(16)`, `MODE SENSE(6)`, `SYNCHRONIZE CACHE(10)`, `READ(10)/(16)`, `WRITE(10)/(16)` ImmediateData + R2T/Data-Out, Logout) for Windows's built-in Microsoft iSCSI Initiator.

## Security Policy (`SharePolicy`)

- Split scopes: `ram_pool_read`, `ram_pool_write`.
- Enforces `maxSharedRamBytes`, `minHostFreeRamPercent`, `allowRamPoolOnBattery`, and instant emergency stop + slab zeroization.
- Both NBD and iSCSI bridges bind strictly to loopback (`127.0.0.1`) and refuse wildcard binds.

## CLI

```bash
php bin/rigmesh-ram pool-demo
php bin/rigmesh-ram serve-nbd [region_bytes] [port]
php bin/rigmesh-ram serve-iscsi [region_bytes] [port]
```

## Provenance

- Offline PHPUnit tests cover compression, tamper rejection, encrypted spill recovery, replica failover, pressure shedding, zeroization, and live TCP protocol wire tests for both `NbdBlockServer` and `IscsiBlockServer` (`measured` on `linux-native` and GitHub Actions `ubuntu-latest` / `windows-latest`).
- Attaching real kernel `nbd-client`/`swapon` on Linux, inbox `iscsicli` / pagefile on Windows, physical LAN latency/throughput, and CRIU whole-process live migration are `untested` and scheduled for future hardware validation / v0.2+.
