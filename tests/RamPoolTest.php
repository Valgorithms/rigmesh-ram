<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Ram\Tests;

use PHPUnit\Framework\TestCase;
use React\EventLoop\StreamSelectLoop;
use RecursiveDirectoryIterator;
use RecursiveIteratorIterator;
use RuntimeException;
use SplFileInfo;
use Valgorithms\Rigmesh\Protocol\Enum\CapabilityScope;
use Valgorithms\Rigmesh\Protocol\Enum\OsEnvironment;
use Valgorithms\Rigmesh\Protocol\Enum\Provenance;
use Valgorithms\Rigmesh\Ram\Bridge\IscsiBlockServer;
use Valgorithms\Rigmesh\Ram\Bridge\NbdBlockServer;
use Valgorithms\Rigmesh\Ram\EncryptedSpillStore;
use Valgorithms\Rigmesh\Ram\LocalRamSlab;
use Valgorithms\Rigmesh\Ram\MemoryPressureMonitor;
use Valgorithms\Rigmesh\Ram\PageCodec;
use Valgorithms\Rigmesh\Ram\RamClient;
use Valgorithms\Rigmesh\Ram\RamServer;
use Valgorithms\Rigmesh\Ram\RemoteRamSlab;
use Valgorithms\Rigmesh\Ram\VirtualRamPool;
use Valgorithms\Rigmesh\Security\DeviceIdentity;
use Valgorithms\Rigmesh\Security\SharePolicy;
use Valgorithms\Rigmesh\Security\TrustStore;
use Valgorithms\Rigmesh\Transport\TcpTransportClient;

final class RamPoolTest extends TestCase
{
    /** @var list<string> */
    private array $tempDirs = [];

    protected function tearDown(): void
    {
        foreach ($this->tempDirs as $dir) {
            self::removeDir($dir);
        }
        $this->tempDirs = [];
    }

    public function testPageCodecCompressionPassthroughTamperAndZeroize(): void
    {
        $compressible = str_repeat('AAAA-RIGMESH-PAGE-', 256);
        $enc = PageCodec::encode($compressible, enableCompression: true);
        self::assertTrue($enc['compressed']);
        self::assertLessThan(strlen($compressible), $enc['stored_size']);
        self::assertSame($compressible, PageCodec::decode($enc['payload'], true, $enc['sha256']));

        $random = random_bytes(4_096);
        $encRaw = PageCodec::encode($random, enableCompression: true);
        self::assertFalse($encRaw['compressed']);
        self::assertSame($random, PageCodec::decode($encRaw['payload'], false, $encRaw['sha256']));

        $tampered = $encRaw['payload'];
        $tampered[0] = chr(ord($tampered[0]) ^ 0xFF);
        try {
            PageCodec::decode($tampered, false, $encRaw['sha256']);
            self::fail('Expected SHA-256 verification failure.');
        } catch (RuntimeException) {
            $this->addToAssertionCount(1);
        }

        $secret = str_repeat('S', 64);
        PageCodec::zeroize($secret);
        self::assertSame('', $secret);
    }

    public function testLocalSlabAndEncryptedSpillStore(): void
    {
        $spillDir = $this->makeTempDir();
        $spill = new EncryptedSpillStore($spillDir);
        $secret = 'TOP-SECRET-PROCESS-MEMORY-PAYLOAD-' . str_repeat('X', 200);
        $enc = PageCodec::encode($secret, enableCompression: false);
        $spill->put('proc1:0', $enc['payload'], false, $enc['raw_size'], $enc['sha256']);

        // Verify disk blob does not contain plaintext
        $files = glob($spillDir . DIRECTORY_SEPARATOR . '*.rspill') ?: [];
        self::assertCount(1, $files);
        self::assertStringNotContainsString('TOP-SECRET-PROCESS-MEMORY', (string) file_get_contents($files[0]));

        $fetched = $spill->get('proc1:0');
        self::assertNotNull($fetched);
        self::assertSame($secret, PageCodec::decode($fetched['payload'], $fetched['compressed'], $fetched['sha256']));

        $wiped = $spill->zeroizeAll();
        self::assertSame(1, $wiped);
        self::assertFalse($spill->has('proc1:0'));

        // LocalRamSlab quota & pressure monitor
        $freeBytes = 8_000_000_000;
        $monitor = new MemoryPressureMonitor(minFreePercent: 25.0, sampler: static function () use (&$freeBytes): array {
            return ['total_bytes' => 10_000_000_000, 'free_bytes' => $freeBytes, 'provenance' => Provenance::Simulated];
        }, osEnv: OsEnvironment::LinuxNative);

        $slab = new LocalRamSlab('local', 'slab-0', 'Local', capacityBytes: 8_192, pageSizeBytes: 4_096, compressionEnabled: false, pressureMonitor: $monitor);
        self::assertFalse($slab->isUnderPressure());
        $freeBytes = 1_500_000_000; // 15% < 25%
        self::assertTrue($slab->isUnderPressure());

        $p = random_bytes(4_096);
        $e = PageCodec::encode($p, enableCompression: false);
        $stored = [];
        $slab->putPage('r:0', $e['payload'], false, 4_096, $e['sha256'])->then(static function (bool $ok) use (&$stored): void {
            $stored[] = $ok;
        });
        $slab->putPage('r:1', $e['payload'], false, 4_096, $e['sha256'])->then(static function (bool $ok) use (&$stored): void {
            $stored[] = $ok;
        });
        $slab->putPage('r:2', $e['payload'], false, 4_096, $e['sha256'])->then(static function (bool $ok) use (&$stored): void {
            $stored[] = $ok;
        });
        self::assertSame([true, true, false], $stored);
        $slab->zeroizeAll();
        self::assertSame(0, $slab->usedBytes());
    }

    public function testEncryptedVirtualRamPoolFailoverSpillPressureAndKillSwitch(): void
    {
        $loop = new StreamSelectLoop();
        $spill = new EncryptedSpillStore($this->makeTempDir());

        $coordId = DeviceIdentity::generate();
        $p1Id = DeviceIdentity::generate();
        $p2Id = DeviceIdentity::generate();

        $srvTrust = new TrustStore();
        $srvTrust->trust($coordId->publicKey, 'coord', [CapabilityScope::RamPoolRead, CapabilityScope::RamPoolWrite]);
        $cliTrust = new TrustStore();
        $cliTrust->trust($p1Id->publicKey, 'peer-1', [CapabilityScope::RamPoolRead]);
        $cliTrust->trust($p2Id->publicKey, 'peer-2', [CapabilityScope::RamPoolRead]);

        $p1Free = 6_000_000_000;
        $p1Monitor = new MemoryPressureMonitor(25.0, static function () use (&$p1Free): array {
            return ['total_bytes' => 10_000_000_000, 'free_bytes' => $p1Free, 'provenance' => Provenance::Simulated];
        });
        $p1Slab = new LocalRamSlab($p1Id->peerId, 'slab-p1', 'Peer 1 RAM', 65_536, 4_096, true, $p1Monitor, Provenance::Simulated);
        $p2Slab = new LocalRamSlab($p2Id->peerId, 'slab-p2', 'Peer 2 RAM', 65_536, 4_096, true, null, Provenance::Simulated);

        $p1Policy = new SharePolicy(networkEnabled: true, enabledScopes: [CapabilityScope::RamPoolRead, CapabilityScope::RamPoolWrite], maxSharedRamBytes: 65_536, minHostFreeRamPercent: 25.0);
        $p2Policy = new SharePolicy(networkEnabled: true, enabledScopes: [CapabilityScope::RamPoolRead, CapabilityScope::RamPoolWrite], maxSharedRamBytes: 65_536, minHostFreeRamPercent: 10.0);

        $srv1 = new RamServer($p1Slab, $p1Policy, $srvTrust);
        $srv2 = new RamServer($p2Slab, $p2Policy, $srvTrust);
        $uri1 = $srv1->listen($p1Id, '127.0.0.1:0', $loop);
        $uri2 = $srv2->listen($p2Id, '127.0.0.1:0', $loop);

        $t1 = new TcpTransportClient($uri1, $coordId, $cliTrust, 5.0, $loop);
        $t2 = new TcpTransportClient($uri2, $coordId, $cliTrust, 5.0, $loop);
        $localSlab = new LocalRamSlab('local-coord', 'slab-local', 'Local RAM', 65_536, 4_096, true, null, Provenance::Simulated);
        $remote1 = new RemoteRamSlab($p1Id->peerId, $t1, 65_536, 4_096, 'slab-p1', 'Peer 1', 0, Provenance::Simulated);
        $remote2 = new RemoteRamSlab($p2Id->peerId, $t2, 65_536, 4_096, 'slab-p2', 'Peer 2', 0, Provenance::Simulated);

        $pool = new VirtualRamPool('ram-main', 'Virtual RAM', [$localSlab, $remote1, $remote2], 4_096, 2, $spill, 2, true, Provenance::Simulated);
        $pool->createRegion('procA', 16_384); // 4 pages

        $data = str_repeat('VM-PROC-SEGMENT-', 400); // 6,400 bytes across pages 0..2
        $res = [];

        $pool->writeRange('procA', 1_024, $data)
            ->then(static function () use ($pool, &$res): \React\Promise\PromiseInterface {
                // Sparse page 3 must be zeroes
                return $pool->readPage('procA', 3, bypassCache: true)->then(static function (string $zeroPage) use (&$res): void {
                    $res['sparse_zero'] = $zeroPage === str_repeat("\0", 4_096);
                });
            })
            ->then(static function () use ($pool, $localSlab, &$res): \React\Promise\PromiseInterface {
                // Local slab down -> failover read from remote peers
                $localSlab->setHealthy(false);

                return $pool->readRange('procA', 1_024, 6_400, bypassCache: true);
            })
            ->then(static function (string $failover) use ($pool, $remote1, $remote2, &$res): \React\Promise\PromiseInterface {
                $res['failover'] = $failover;

                // ALL slabs down -> encrypted local spill recovery still succeeds!
                $remote1->setHealthy(false);
                $remote2->setHealthy(false);

                return $pool->readRange('procA', 1_024, 6_400, bypassCache: true);
            })
            ->then(static function (string $spilled) use ($pool, $localSlab, $remote1, $remote2, $p1Id, &$res): \React\Promise\PromiseInterface {
                $res['spill_recovery'] = $spilled;

                // Bring peers back and test pressure shedding off peer-1
                $localSlab->setHealthy(true);
                $remote1->setHealthy(true);
                $remote2->setHealthy(true);

                return $pool->shedUnderPressure($p1Id->peerId);
            })
            ->then(static function (array $shed) use ($pool, $p1Policy, $t1, &$res, $p2Id): \React\Promise\PromiseInterface {
                $res['shed'] = $shed;

                // Trigger emergency stop on peer-1 -> read denied and slab zeroized
                $p1Policy->triggerEmergencyStop();
                $c1 = new RamClient($t1);

                return $c1->stat()->then(
                    static function () use (&$res): void {
                        $res['estop_error'] = '';
                    },
                    static function (\Throwable $e) use (&$res): void {
                        $res['estop_error'] = $e->getMessage();
                    }
                )->then(static fn (): \React\Promise\PromiseInterface => $pool->evictMember($p2Id->peerId));
            })
            ->then(static function (array $evict) use ($pool, &$res, $srv1, $srv2, $loop): void {
                $res['evict'] = $evict;
                $pool->destroyRegion('procA')->then(static function () use ($pool, $srv1, $srv2, $loop, &$res): void {
                    $res['desc_after_destroy'] = $pool->descriptor()->toArray();
                    $pool->zeroizeAll();
                    $srv1->close();
                    $srv2->close();
                    $loop->stop();
                });
            });

        $loop->addTimer(6.0, static function () use ($srv1, $srv2, $loop): void {
            $srv1->close();
            $srv2->close();
            $loop->stop();
        });
        $loop->run();

        self::assertTrue($res['sparse_zero'] ?? false);
        self::assertSame($data, $res['failover'] ?? null);
        self::assertSame($data, $res['spill_recovery'] ?? null);
        self::assertSame(0, $res['shed']['lost_pages'] ?? -1);
        self::assertStringContainsString('Emergency stop', $res['estop_error'] ?? '');
        self::assertSame(0, $res['evict']['lost_pages'] ?? -1);
        self::assertSame(0, $res['desc_after_destroy']['region_count'] ?? -1);
        self::assertSame(0, $p1Slab->usedBytes());
    }

    public function testLoopbackNbdBlockServerWireRoundTrip(): void
    {
        $loop = new StreamSelectLoop();
        $slab = new LocalRamSlab('local', 'slab-nbd', 'NBD Backing RAM', 65_536, 4_096, true, null, Provenance::Simulated);
        $pool = new VirtualRamPool('ram-nbd', 'NBD Pool', [$slab], 4_096, 1, null, 4, true, Provenance::Simulated);
        $pool->createRegion('swap0', 16_384);

        $nbd = new NbdBlockServer($pool, 'swap0', 'rigmesh-ram0', $loop);
        $addr = $nbd->listen('127.0.0.1:0');
        $hostPort = preg_replace('/^tcp:\/\//i', '', $addr) ?? $addr;

        // Verify non-loopback bind is rejected
        try {
            $nbd->listen('0.0.0.0:0');
            self::fail('Expected non-loopback bind rejection.');
        } catch (RuntimeException) {
            $this->addToAssertionCount(1);
        }

        $connector = new \React\Socket\Connector(['dns' => false, 'timeout' => 3.0], $loop);
        $out = [];
        $payload = str_repeat('NBD-BLOCK-SWAP-DATA-', 256); // 5,120 bytes

        $connector->connect($hostPort)->then(static function (\React\Socket\ConnectionInterface $conn) use (&$out, $payload, $nbd, $loop): void {
            $buf = '';
            $stage = 'greeting';
            $conn->on('data', static function (string $chunk) use ($conn, &$buf, &$stage, &$out, $payload, $nbd, $loop): void {
                $buf .= $chunk;

                if ($stage === 'greeting' && strlen($buf) >= 18) {
                    $out['magic'] = substr($buf, 0, 8);
                    $buf = substr($buf, 18);
                    // Send client flags (FIXED_NEWSTYLE | NO_ZEROES = 3) + NBD_OPT_GO(7)
                    $export = 'rigmesh-ram0';
                    $optData = pack('N', strlen($export)) . $export . pack('n', 0);
                    $conn->write(pack('N', 3) . 'IHAVEOPT' . pack('NN', 7, strlen($optData)) . $optData);
                    $stage = 'go_reply';
                }

                if ($stage === 'go_reply') {
                    // Consume NBD_REP_INFO (20 + 12) + NBD_REP_ACK (20)
                    if (strlen($buf) >= 52) {
                        $info = unpack('Jmagic/Nopt/Ntype/Nlen', substr($buf, 0, 20));
                        $out['info_type'] = $info['type'];
                        $buf = substr($buf, 52);
                        // Send NBD_CMD_WRITE (1) at offset 512, len 5120
                        $conn->write(pack('Nnna8JN', 0x25609513, 0, 1, 'WRIT0001', 512, strlen($payload)) . $payload);
                        $stage = 'write_reply';
                    }
                }

                if ($stage === 'write_reply' && strlen($buf) >= 16) {
                    $wrep = unpack('Nmagic/Nerr/a8handle', substr($buf, 0, 16));
                    $out['write_err'] = $wrep['err'];
                    $buf = substr($buf, 16);
                    // Send NBD_CMD_READ (0) at offset 512, len 5120
                    $conn->write(pack('Nnna8JN', 0x25609513, 0, 0, 'READ0001', 512, strlen($payload)));
                    $stage = 'read_reply';
                }

                if ($stage === 'read_reply' && strlen($buf) >= 16 + strlen($payload)) {
                    $rrep = unpack('Nmagic/Nerr/a8handle', substr($buf, 0, 16));
                    $out['read_err'] = $rrep['err'];
                    $out['read_data'] = substr($buf, 16, strlen($payload));
                    $buf = substr($buf, 16 + strlen($payload));
                    // Send NBD_CMD_FLUSH (3)
                    $conn->write(pack('Nnna8JN', 0x25609513, 0, 3, 'FLSH0001', 0, 0));
                    $stage = 'flush_reply';
                }

                if ($stage === 'flush_reply' && strlen($buf) >= 16) {
                    $frep = unpack('Nmagic/Nerr/a8handle', substr($buf, 0, 16));
                    $out['flush_err'] = $frep['err'];
                    // Send NBD_CMD_DISC (2)
                    $conn->write(pack('Nnna8JN', 0x25609513, 0, 2, 'DISC0001', 0, 0));
                    $conn->end();
                    $nbd->close();
                    $loop->stop();
                }
            });
        });

        $loop->addTimer(4.0, static function () use ($nbd, $loop): void {
            $nbd->close();
            $loop->stop();
        });
        $loop->run();

        self::assertSame('NBDMAGIC', $out['magic'] ?? null);
        self::assertSame(3, $out['info_type'] ?? null); // NBD_REP_INFO
        self::assertSame(0, $out['write_err'] ?? -1);
        self::assertSame(0, $out['read_err'] ?? -1);
        self::assertSame($payload, $out['read_data'] ?? null);
        self::assertSame(0, $out['flush_err'] ?? -1);
    }

    public function testLoopbackIscsiBlockServerWireRoundTrip(): void
    {
        $loop = new StreamSelectLoop();
        $slab = new LocalRamSlab('local', 'slab-iscsi', 'iSCSI Backing RAM', 65_536, 4_096, true, null, Provenance::Simulated);
        $pool = new VirtualRamPool('ram-iscsi', 'iSCSI Pool', [$slab], 4_096, 1, null, 4, true, Provenance::Simulated);
        $pool->createRegion('swap0', 16_384); // 32 sectors of 512 B

        $iscsi = new IscsiBlockServer($pool, 'swap0', 'iqn.2026-12.com.valgorithms:test', $loop);
        $addr = $iscsi->listen('127.0.0.1:0');
        $hostPort = preg_replace('/^tcp:\/\//i', '', $addr) ?? $addr;

        $connector = new \React\Socket\Connector(['dns' => false, 'timeout' => 3.0], $loop);
        $out = [];
        $sectorData = str_repeat('ISCSI-SECTOR-DATA!', 56) . str_repeat('Z', 16); // 1024 B (2 sectors)

        $makePdu = static function (int $op, int $flags, int $itt, int $expLen, string $cdb, string $data = ''): string {
            $len = strlen($data);
            $lenB = chr(($len >> 16) & 0xFF) . chr(($len >> 8) & 0xFF) . chr($len & 0xFF);
            $bhs = chr($op) . chr($flags) . "\x00\x00\x00" . $lenB . str_repeat("\0", 8) . pack('NNNN', $itt, $expLen, 1, 1) . str_pad($cdb, 16, "\0");
            $pad = (4 - ($len % 4)) % 4;

            return $bhs . $data . str_repeat("\0", $pad);
        };

        $connector->connect($hostPort)->then(static function (\React\Socket\ConnectionInterface $conn) use (&$out, $makePdu, $sectorData, $iscsi, $loop): void {
            $buf = '';
            $stage = 'login';
            $loginKv = "InitiatorName=iqn.test\0SessionType=Normal\0";
            $loginLen = strlen($loginKv);
            $loginBhs = chr(0x03) . chr(0x87) . "\x00\x00\x00" . chr(($loginLen >> 16) & 0xFF) . chr(($loginLen >> 8) & 0xFF) . chr($loginLen & 0xFF) . "\x00\x02\x3d\x00\x00\x00\x00\x00" . pack('NNNNNNNN', 1, 0, 1, 1, 0, 0, 0, 0);
            $pad = (4 - ($loginLen % 4)) % 4;
            $conn->write($loginBhs . $loginKv . str_repeat("\0", $pad));

            $conn->on('data', static function (string $chunk) use ($conn, &$buf, &$stage, &$out, $makePdu, $sectorData, $iscsi, $loop): void {
                $buf .= $chunk;
                while (strlen($buf) >= 48) {
                    $op = ord($buf[0]) & 0x3F;
                    $dlen = (ord($buf[5]) << 16) | (ord($buf[6]) << 8) | ord($buf[7]);
                    $plen = ($dlen + 3) & ~3;
                    if (strlen($buf) < 48 + $plen) {
                        return;
                    }
                    $data = substr($buf, 48, $dlen);
                    $buf = substr($buf, 48 + $plen);

                    if ($stage === 'login') {
                        $out['login_op'] = $op;
                        $conn->write($makePdu(0x01, 0xC1, 2, 36, "\x12\x00\x00\x00\x24\x00")); // INQUIRY
                        $stage = 'inquiry';
                    } elseif ($stage === 'inquiry') {
                        $out['vendor'] = substr($data, 8, 8);
                        $conn->write($makePdu(0x01, 0xC1, 3, 8, "\x25" . str_repeat("\0", 9))); // READ CAPACITY(10)
                        $stage = 'cap';
                    } elseif ($stage === 'cap') {
                        $cap = unpack('Nlast_lba/Nblk', $data);
                        $out['last_lba'] = $cap['last_lba'];
                        $out['blk_size'] = $cap['blk'];
                        // WRITE(10) LBA 2, 2 sectors with ImmediateData
                        $cdb = pack('CCNCnC', 0x2A, 0, 2, 0, 2, 0);
                        $conn->write($makePdu(0x01, 0xA1, 4, strlen($sectorData), $cdb, $sectorData));
                        $stage = 'write';
                    } elseif ($stage === 'write') {
                        $out['write_op'] = $op;
                        // READ(10) LBA 2, 2 sectors
                        $cdb = pack('CCNCnC', 0x28, 0, 2, 0, 2, 0);
                        $conn->write($makePdu(0x01, 0xC1, 5, strlen($sectorData), $cdb));
                        $stage = 'read';
                    } elseif ($stage === 'read') {
                        $out['read_data'] = $data;
                        // LOGOUT
                        $conn->write($makePdu(0x06, 0x80, 6, 0, ''));
                        $stage = 'logout';
                    } elseif ($stage === 'logout') {
                        $out['logout_op'] = $op;
                        $iscsi->close();
                        $loop->stop();

                        return;
                    }
                }
            });
        });

        $loop->addTimer(4.0, static function () use ($iscsi, $loop): void {
            $iscsi->close();
            $loop->stop();
        });
        $loop->run();

        self::assertSame(0x23, $out['login_op'] ?? -1);
        self::assertSame('RIGMESH ', $out['vendor'] ?? null);
        self::assertSame(31, $out['last_lba'] ?? -1);
        self::assertSame(512, $out['blk_size'] ?? -1);
        self::assertSame(0x21, $out['write_op'] ?? -1);
        self::assertSame($sectorData, $out['read_data'] ?? null);
        self::assertSame(0x26, $out['logout_op'] ?? -1);
    }

    private function makeTempDir(): string
    {
        $dir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'rigmesh-ram-test-' . bin2hex(random_bytes(5));
        if (!@mkdir($dir, 0700, true) && !is_dir($dir)) {
            self::fail("Failed to create temp dir: {$dir}");
        }
        $this->tempDirs[] = $dir;

        return $dir;
    }

    private static function removeDir(string $dir): void
    {
        if (!is_dir($dir)) {
            return;
        }
        $it = new RecursiveIteratorIterator(
            new RecursiveDirectoryIterator($dir, RecursiveDirectoryIterator::SKIP_DOTS),
            RecursiveIteratorIterator::CHILD_FIRST
        );
        /** @var SplFileInfo $item */
        foreach ($it as $item) {
            if ($item->isDir() && !$item->isLink()) {
                @rmdir($item->getPathname());
            } else {
                @unlink($item->getPathname());
            }
        }
        @rmdir($dir);
    }
}
