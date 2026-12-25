<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Ram\Tests;

use DateInterval;
use Generator;
use InvalidArgumentException;
use PHPUnit\Framework\TestCase;
use Psr\SimpleCache\CacheInterface as Psr16CacheInterface;
use Psr\SimpleCache\InvalidArgumentException as PsrInvalidArgumentException;
use React\Cache\CacheInterface as ReactCacheInterface;
use React\Promise\Deferred;
use React\Promise\PromiseInterface;
use RecursiveDirectoryIterator;
use RecursiveIteratorIterator;
use RuntimeException;
use SplFileInfo;
use Valgorithms\Rigmesh\Protocol\Enum\Provenance;
use Valgorithms\Rigmesh\Ram\Cache\InvalidCacheKeyException;
use Valgorithms\Rigmesh\Ram\Cache\RamCacheStore;
use Valgorithms\Rigmesh\Ram\Cache\RigmeshPsr16Cache;
use Valgorithms\Rigmesh\Ram\Cache\RigmeshRamCache;
use Valgorithms\Rigmesh\Ram\EncryptedSpillStore;
use Valgorithms\Rigmesh\Ram\LocalRamSlab;
use Valgorithms\Rigmesh\Ram\VirtualRamPool;

final class RamCacheAdaptersTest extends TestCase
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

    public function testReactCacheFullContractOnLocalRamSlab(): void
    {
        $now = 100.0;
        $clock = static function () use (&$now): float {
            return $now;
        };

        $slab = new LocalRamSlab('local', 'slab-cache', 'Cache Slab', 65_536, 4_096, true, null, Provenance::Simulated);
        $cache = new RigmeshRamCache($slab, namespace: 'discord', compressionEnabled: true, clock: $clock);
        $sibling = new RigmeshRamCache($slab, namespace: 'metrics', compressionEnabled: true, clock: $clock);

        self::assertInstanceOf(ReactCacheInterface::class, $cache);

        // Miss vs default sentinel
        self::assertNull(self::await($cache->get('missing')));
        self::assertSame('SENTINEL', self::await($cache->get('missing', 'SENTINEL')));
        self::assertFalse(self::await($cache->has('missing')));

        // Stored null vs miss
        self::assertTrue(self::await($cache->set('nullable', null)));
        self::assertTrue(self::await($cache->has('nullable')));
        self::assertNull(self::await($cache->get('nullable', 'SENTINEL')));

        // Scalar & array round-trips (including 1.0 zero fraction, false, empty string, '0' key)
        $payload = [
            'guild' => '123456789012345678',
            'active' => true,
            'muted' => false,
            'count' => 42,
            'ratio' => 1.0,
            'empty' => '',
            'nested' => ['a' => [1, 2, 3], 'label' => 'utf8-✓'],
        ];
        self::assertTrue(self::await($cache->set('discord:guild:123456789012345678:member:987654321098765432', $payload)));
        self::assertSame($payload, self::await($cache->get('discord:guild:123456789012345678:member:987654321098765432')));
        self::assertTrue(self::await($cache->set('0', 'zero-key')));
        self::assertSame('zero-key', self::await($cache->get('0')));
        self::assertTrue(self::await($cache->set('route/a/b.json@v1{id}(x)', 'special')));
        self::assertSame('special', self::await($cache->get('route/a/b.json@v1{id}(x)')));

        // Distinct punctuation keys do not collide
        self::assertTrue(self::await($cache->set('a:b', 'colon')));
        self::assertTrue(self::await($cache->set('a.b', 'dot')));
        self::assertTrue(self::await($cache->set('a/b', 'slash')));
        self::assertSame('colon', self::await($cache->get('a:b')));
        self::assertSame('dot', self::await($cache->get('a.b')));
        self::assertSame('slash', self::await($cache->get('a/b')));

        // Overwrite & delete (including deleting nonexistent key -> true per React\Cache contract)
        self::assertTrue(self::await($cache->set('a:b', 'updated')));
        self::assertSame('updated', self::await($cache->get('a:b')));
        self::assertTrue(self::await($cache->delete('a:b')));
        self::assertFalse(self::await($cache->has('a:b')));
        self::assertTrue(self::await($cache->delete('never-existed')));

        // Multiple ops (including numeric Discord snowflake array key coerced to int by PHP)
        self::assertSame([], self::await($cache->getMultiple([])));
        self::assertTrue(self::await($cache->setMultiple([])));
        self::assertTrue(self::await($cache->deleteMultiple([])));
        self::assertTrue(self::await($cache->setMultiple([
            '123456789012345678' => 'snowflake',
            'k1' => 123,
            'k2' => null,
        ])));
        self::assertSame([
            '123456789012345678' => 'snowflake',
            'k1' => 123,
            'k2' => null,
            'absent' => 'DEFAULT',
        ], self::await($cache->getMultiple(['123456789012345678', 'k1', 'k2', 'absent'], 'DEFAULT')));
        self::assertTrue(self::await($cache->deleteMultiple(['k1', 'absent'])));
        self::assertFalse(self::await($cache->has('k1')));
        self::assertTrue(self::await($cache->has('k2')));

        // Namespace isolation on clear()
        self::assertTrue(self::await($sibling->set('keep', 'alive')));
        self::assertTrue(self::await($cache->clear()));
        self::assertFalse(self::await($cache->has('k2')));
        self::assertSame('alive', self::await($sibling->get('keep')));
        self::assertTrue(self::await($sibling->clear()));
        self::assertSame(0, $slab->usedBytes());

        // TTL expiry via injected clock + lazy deletion reclaims slab bytes
        self::assertTrue(self::await($cache->set('ttl', 'alive', 10.5)));
        self::assertGreaterThan(0, $slab->usedBytes());
        $now = 110.499;
        self::assertTrue(self::await($cache->has('ttl')));
        self::assertSame('alive', self::await($cache->get('ttl')));
        $now = 110.5;
        self::assertFalse(self::await($cache->has('ttl')));
        self::assertSame('EXPIRED', self::await($cache->get('ttl', 'EXPIRED')));
        self::assertSame(0, $slab->usedBytes());

        // Zero / negative / -INF TTL delete existing items; +INF persists
        self::assertTrue(self::await($cache->set('z', 'v')));
        self::assertTrue(self::await($cache->set('z', 'v2', 0)));
        self::assertFalse(self::await($cache->has('z')));
        self::assertTrue(self::await($cache->set('n', 'v')));
        self::assertTrue(self::await($cache->set('n', 'v2', -2.5)));
        self::assertFalse(self::await($cache->has('n')));
        self::assertTrue(self::await($cache->set('ni', 'v')));
        self::assertTrue(self::await($cache->set('ni', 'v2', -INF)));
        self::assertFalse(self::await($cache->has('ni')));
        self::assertTrue(self::await($cache->set('inf', 'forever', INF)));
        $now = 999_999.0;
        self::assertSame('forever', self::await($cache->get('inf')));

        // Invalid TTLs
        foreach ([NAN, '10s'] as $badTtl) {
            try {
                $cache->set('bad-ttl', 'x', $badTtl);
                self::fail('Expected InvalidArgumentException for invalid TTL.');
            } catch (InvalidArgumentException) {
                $this->addToAssertionCount(1);
            }
        }

        // Invalid keys (empty, control chars, oversized, non-string)
        foreach (['', "a\x00b", "a\nb", "a\x7Fb", str_repeat('x', 256), 123] as $badKey) {
            try {
                $cache->get($badKey);
                self::fail('Expected InvalidCacheKeyException for invalid React cache key.');
            } catch (InvalidCacheKeyException $e) {
                self::assertInstanceOf(PsrInvalidArgumentException::class, $e);
            }
        }

        // Atomic validation in setMultiple
        self::assertTrue(self::await($cache->clear()));
        try {
            $cache->setMultiple(['good' => 1, "bad\x00key" => 2]);
            self::fail('Expected InvalidCacheKeyException.');
        } catch (InvalidCacheKeyException) {
            self::assertFalse(self::await($cache->has('good')));
        }
    }

    public function testPsr16CacheFullContractAndStrictKeys(): void
    {
        $now = 50.0;
        $clock = static function () use (&$now): float {
            return $now;
        };

        $slab = new LocalRamSlab('local', 'slab-psr16', 'PSR-16 Slab', 65_536, 4_096, true, null, Provenance::Simulated);
        $psr16 = new RigmeshPsr16Cache($slab, namespace: 'shared', compressionEnabled: true, clock: $clock);
        $react = new RigmeshRamCache($slab, namespace: 'shared', compressionEnabled: true, clock: $clock);
        $otherNs = new RigmeshPsr16Cache($slab, namespace: 'other', compressionEnabled: true, clock: $clock);

        self::assertInstanceOf(Psr16CacheInterface::class, $psr16);

        // Interop with RigmeshRamCache on the same slab + namespace
        self::assertTrue($psr16->set('user_123', ['role' => 'admin'], 30));
        self::assertSame(['role' => 'admin'], self::await($react->get('user_123')));
        self::assertTrue($psr16->set('nullable_key', null));
        self::assertTrue($psr16->has('nullable_key'));
        self::assertNull($psr16->get('nullable_key', 'MISS'));
        self::assertSame('MISS', $psr16->get('absent_key', 'MISS'));

        // DateInterval TTL (positive, zero, negative/inverted)
        self::assertTrue($psr16->set('interval_pos', 'ok', new DateInterval('PT10S')));
        $now = 59.5;
        self::assertSame('ok', $psr16->get('interval_pos'));
        $now = 60.0;
        self::assertFalse($psr16->has('interval_pos'));

        self::assertTrue($psr16->set('interval_zero', 'gone', new DateInterval('PT0S')));
        self::assertFalse($psr16->has('interval_zero'));

        $neg = new DateInterval('PT5S');
        $neg->invert = 1;
        self::assertTrue($psr16->set('interval_neg', 'gone', $neg));
        self::assertFalse($psr16->has('interval_neg'));

        // Generators / iterables for getMultiple, setMultiple, deleteMultiple
        $setGen = (static function (): Generator {
            yield 'gen_a' => 'alpha';
            yield '123456789012345678' => 'beta';
        })();
        self::assertTrue($psr16->setMultiple($setGen, 20));

        $getGen = (static function (): Generator {
            yield 'gen_a';
            yield '123456789012345678';
            yield 'missing';
        })();
        self::assertSame([
            'gen_a' => 'alpha',
            '123456789012345678' => 'beta',
            'missing' => 'DEF',
        ], $psr16->getMultiple($getGen, 'DEF'));

        $delGen = (static function (): Generator {
            yield 'gen_a';
            yield 'missing';
        })();
        self::assertTrue($psr16->deleteMultiple($delGen));
        self::assertFalse($psr16->has('gen_a'));
        self::assertTrue($psr16->has('123456789012345678'));

        // Unserializable values return false
        self::assertFalse($psr16->set('bad_nan', NAN));
        self::assertFalse($psr16->has('bad_nan'));

        // Namespace isolation on clear()
        self::assertTrue($otherNs->set('stay', 'here'));
        self::assertTrue($psr16->clear());
        self::assertFalse($psr16->has('123456789012345678'));
        self::assertSame('here', $otherNs->get('stay'));

        // Strict PSR-16 reserved characters: {}()/\@: plus empty, control, oversized
        $invalidKeys = ['', 'a{b', 'a}b', 'a(b', 'a)b', 'a/b', 'a\\b', 'a@b', 'a:b', "a\x00b", str_repeat('k', 256)];
        foreach ($invalidKeys as $badKey) {
            foreach (['get', 'set', 'delete', 'has'] as $method) {
                try {
                    if ($method === 'set') {
                        $psr16->set($badKey, 'val');
                    } else {
                        $psr16->{$method}($badKey);
                    }
                    self::fail("Expected Psr\\SimpleCache\\InvalidArgumentException for {$method}(" . json_encode($badKey) . ').');
                } catch (PsrInvalidArgumentException) {
                    $this->addToAssertionCount(1);
                }
            }
        }

        // Atomic validation in setMultiple with generator
        try {
            $badGen = (static function (): Generator {
                yield 'valid_atomic' => 1;
                yield 'bad:key' => 2;
            })();
            $psr16->setMultiple($badGen);
            self::fail('Expected Psr\\SimpleCache\\InvalidArgumentException.');
        } catch (PsrInvalidArgumentException) {
            self::assertFalse($psr16->has('valid_atomic'));
        }
    }

    public function testVirtualRamPoolEncryptedSpillSurvival(): void
    {
        $spillDir = $this->makeTempDir();
        $spill = new EncryptedSpillStore($spillDir);

        // Slab holds exactly 2 uncompressed 4 KiB pages; entries 3..6 must spill encrypted to disk.
        $slab = new LocalRamSlab('local', 'slab-spill', 'Small Primary Slab', 8_192, 4_096, false, null, Provenance::Simulated);
        $pool = new VirtualRamPool('ram-cache', 'Cache Pool', [$slab], 4_096, 1, $spill, 1, false, Provenance::Simulated);
        $pool->createRegion('swap0', 4_096);

        $react = new RigmeshRamCache($pool, namespace: 'discord', compressionEnabled: false);
        $psr16 = new RigmeshPsr16Cache($pool, namespace: 'discord', compressionEnabled: false);

        $entries = [];
        for ($i = 0; $i < 6; $i++) {
            $marker = "SPILL-SECRET-ENTRY-{$i}-";
            // Incompressible base64 random payload (~2.9 KiB) so every entry takes exactly 1 x 4 KiB page.
            $value = $marker . base64_encode(random_bytes(2_100));
            $key = "entry_{$i}";
            $entries[$key] = $value;
            self::assertTrue(self::await($react->set($key, $value)));
        }

        // Primary slab is completely full (2 pages), and all 6 entries exist as encrypted .rspill files.
        self::assertSame(8_192, $slab->usedBytes());
        $spillFiles = glob($spillDir . DIRECTORY_SEPARATOR . '*.rspill') ?: [];
        self::assertCount(6, $spillFiles);

        foreach ($spillFiles as $file) {
            $raw = (string) file_get_contents($file);
            self::assertStringNotContainsString('SPILL-SECRET-ENTRY-', $raw);
        }

        // Read all 6 entries back (spilled entries 2..5 are absent from slab AND evicted from 1-page LRU).
        foreach ($entries as $key => $expected) {
            self::assertSame($expected, self::await($react->get($key)));
            self::assertSame($expected, $psr16->get($key));
        }

        // Total primary slab failure + wipe: encrypted spill still serves all 6 entries cleanly.
        $slab->setHealthy(false);
        self::await($slab->zeroizeAll());
        $pool->clearLocalCache();
        foreach ($entries as $key => $expected) {
            self::assertSame($expected, self::await($react->get($key)));
        }

        // Region resize: 2 pages -> 1 page -> 2 pages.
        $big = base64_encode(random_bytes(4_500));
        self::assertTrue(self::await($react->set('entry_0', $big)));
        self::assertSame($big, self::await($react->get('entry_0')));
        self::assertTrue(self::await($react->set('entry_0', 'tiny')));
        self::assertSame('tiny', self::await($react->get('entry_0')));

        // clear() wipes only cache regions, preserving non-cache 'swap0'.
        self::assertTrue(self::await($react->clear()));
        self::assertNotNull($pool->regionInfo('swap0'));
        self::assertFalse(self::await($react->has('entry_5')));

        // Pool without spill store rejects writes cleanly when slab is full and leaves no orphan region.
        $noSpillSlab = new LocalRamSlab('local', 'slab-nospill', 'No Spill', 4_096, 4_096, false, null, Provenance::Simulated);
        $noSpillPool = new VirtualRamPool('ram-nospill', 'No Spill Pool', [$noSpillSlab], 4_096, 1, null, 1, false, Provenance::Simulated);
        $noSpillCache = new RigmeshRamCache($noSpillPool, namespace: 'ns', compressionEnabled: false);
        self::assertTrue(self::await($noSpillCache->set('first', str_repeat('A', 2_000))));
        self::assertFalse(self::await($noSpillCache->set('second', str_repeat('B', 2_000))));
        self::assertFalse(self::await($noSpillCache->has('second')));
        self::assertCount(1, $noSpillPool->listRegions());
    }

    public function testCompressionToggleSafeJsonCustomSerializerAndZeroRedis(): void
    {
        $smallSlab = new LocalRamSlab('local', 'slab-comp', 'Comp Slab', 4_096, 4_096, true, null, Provenance::Simulated);
        $compressed = new RigmeshRamCache($smallSlab, namespace: 'comp', compressionEnabled: true);
        $uncompressed = new RigmeshRamCache($smallSlab, namespace: 'raw', compressionEnabled: false);

        $repetitive = str_repeat('RIGMESH-CACHE-COMPRESSIBLE-', 400); // ~10.8 KiB
        self::assertTrue(self::await($compressed->set('doc', $repetitive)));
        self::assertSame($repetitive, self::await($compressed->get('doc')));
        self::assertLessThan(4_096, $smallSlab->usedBytes());

        $keys = self::await($smallSlab->listPageKeys());
        self::assertCount(1, $keys);
        $stored = self::await($smallSlab->getPage($keys[0]));
        self::assertNotNull($stored);
        self::assertTrue($stored['compressed']);

        // Uncompressed ~10.8 KiB payload exceeds 4 KiB slab capacity.
        self::assertFalse(self::await($uncompressed->set('doc', $repetitive)));

        // Larger slab with compressionEnabled: false stores raw payload.
        $largeSlab = new LocalRamSlab('local', 'slab-raw', 'Raw Slab', 32_768, 4_096, false, null, Provenance::Simulated);
        $rawCache = new RigmeshRamCache($largeSlab, namespace: 'raw', compressionEnabled: false);
        self::assertTrue(self::await($rawCache->set('doc', $repetitive)));
        $rawKeys = self::await($largeSlab->listPageKeys());
        $rawStored = self::await($largeSlab->getPage($rawKeys[0]));
        self::assertNotNull($rawStored);
        self::assertFalse($rawStored['compressed']);
        self::assertSame($repetitive, self::await($rawCache->get('doc')));

        // Safe JSON default never invokes PHP unserialize() on serialized object payloads.
        $serializedProbe = 'O:11:"EvilGadget":1:{s:4:"boom";b:1;}';
        self::assertTrue(self::await($rawCache->set('untrusted', $serializedProbe)));
        $decoded = self::await($rawCache->get('untrusted'));
        self::assertIsString($decoded);
        self::assertSame($serializedProbe, $decoded);

        // Custom binary serializer/deserializer (non-UTF-8 bytes, verifying sodium_memzero CoW safety)
        // and deserializer failure falling back to $default.
        $binarySlab = new LocalRamSlab('local', 'slab-bin', 'Bin Slab', 16_384, 4_096, false, null, Provenance::Simulated);
        $binaryCache = new RigmeshRamCache(
            $binarySlab,
            namespace: 'bin',
            compressionEnabled: false,
            serializer: static fn (mixed $v): string => (string) $v,
            deserializer: static fn (string $s): string => $s,
        );
        $binaryBytes = "\x00\xFF\x80\xFEbinary-payload\x00";
        self::assertTrue(self::await($binaryCache->set('blob', $binaryBytes)));
        self::assertSame($binaryBytes, self::await($binaryCache->get('blob')));

        $failingDeserializer = new RigmeshRamCache(
            $binarySlab,
            namespace: 'bin',
            compressionEnabled: false,
            serializer: static fn (mixed $v): string => (string) $v,
            deserializer: static function (): never {
                throw new RuntimeException('Corrupt payload');
            },
        );
        self::assertSame('FALLBACK', self::await($failingDeserializer->get('blob', 'FALLBACK')));

        // Verify zero-Redis composer manifest.
        $composer = json_decode((string) file_get_contents(dirname(__DIR__) . '/composer.json'), true, 512, JSON_THROW_ON_ERROR);
        $requires = array_keys($composer['require'] ?? []);
        foreach ($requires as $pkg) {
            self::assertStringNotContainsString('redis', strtolower($pkg));
        }
    }

    public function testConstructorGuardsUnhealthySlabAndAsyncPromiseRejection(): void
    {
        $slab = new LocalRamSlab('local', 'slab-guard', 'Guard Slab', 8_192, 4_096, true, null, Provenance::Simulated);

        foreach (['', "bad\x00ns"] as $badNs) {
            try {
                new RigmeshRamCache($slab, namespace: $badNs);
                self::fail('Expected InvalidArgumentException for invalid namespace.');
            } catch (InvalidArgumentException) {
                $this->addToAssertionCount(1);
            }
        }

        try {
            new RigmeshRamCache($slab, serializer: static fn (mixed $v): string => json_encode($v, JSON_THROW_ON_ERROR));
            self::fail('Expected InvalidArgumentException when deserializer missing.');
        } catch (InvalidArgumentException) {
            $this->addToAssertionCount(1);
        }

        try {
            new RigmeshRamCache($slab, maxKeyLength: 0);
            self::fail('Expected InvalidArgumentException for non-positive maxKeyLength.');
        } catch (InvalidArgumentException) {
            $this->addToAssertionCount(1);
        }

        $cache = new RigmeshRamCache($slab);
        self::assertTrue(self::await($cache->set('k', 'v')));
        $slab->setHealthy(false);
        self::assertSame('MISS', self::await($cache->get('k', 'MISS')));
        self::assertFalse(self::await($cache->has('k')));
        self::assertFalse(self::await($cache->set('k2', 'v2')));
        self::assertFalse(self::await($cache->delete('k')));
        self::assertFalse(self::await($cache->clear()));

        // Pending async promise must fail loudly in RamCacheStore::awaitSync().
        $deferred = new Deferred();
        try {
            RamCacheStore::awaitSync($deferred->promise());
            self::fail('Expected RuntimeException for unsettled async promise.');
        } catch (RuntimeException $e) {
            self::assertStringContainsString('RigmeshRamCache', $e->getMessage());
        }
    }

    /**
     * @template T
     * @param PromiseInterface<T> $promise
     * @return T
     */
    private static function await(PromiseInterface $promise): mixed
    {
        return RamCacheStore::awaitSync($promise);
    }

    private function makeTempDir(): string
    {
        $dir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'rigmesh-ram-cache-test-' . bin2hex(random_bytes(5));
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
            RecursiveIteratorIterator::CHILD_FIRST,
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
