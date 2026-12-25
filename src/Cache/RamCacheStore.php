<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Ram\Cache;

use Closure;
use InvalidArgumentException;
use React\Promise\PromiseInterface;
use RuntimeException;
use Throwable;
use Valgorithms\Rigmesh\Ram\PageCodec;
use Valgorithms\Rigmesh\Ram\RamSlabInterface;
use Valgorithms\Rigmesh\Ram\VirtualRamPool;

use function React\Promise\reject;
use function React\Promise\resolve;

/**
 * Shared backing store for RigmeshRamCache (React\Cache) and RigmeshPsr16Cache (PSR-16).
 *
 * Encapsulates deterministic SHA-256 key mapping, binary-safe envelope framing, safe JSON
 * serialization by default (never invoking PHP unserialize()), optional deflate level-1
 * compression via PageCodec, monotonic per-entry TTL with lazy expiry, and transparent
 * support for both RamSlabInterface and VirtualRamPool (including EncryptedSpillStore).
 */
final class RamCacheStore
{
    private const int ENVELOPE_VERSION = 1;
    private const int FLAG_HAS_EXPIRY = 0x01;
    private const int ENVELOPE_HEADER_BYTES = 42; // 1 version + 1 flags + 8 double expiry + 32 raw sha256(key)
    private const int POOL_FRAME_HEADER_BYTES = 37; // 1 compressed flag + 4 uint32 length + 32 raw sha256(payload)
    private const string PSR16_RESERVED_CHARS = '{}()/\\@:';

    private readonly string $namespaceHash;
    private readonly Closure $clock;
    private readonly Closure $serializer;
    private readonly Closure $deserializer;

    /**
     * @param VirtualRamPool|RamSlabInterface $backend
     * @param string $namespace Logical namespace isolating keys when sharing a pool or slab.
     * @param bool $compressionEnabled Enable deflate level-1 compression via PageCodec.
     * @param (callable(): float)|null $clock Optional clock returning seconds (defaults to monotonic hrtime).
     * @param (callable(mixed): string)|null $serializer Optional custom serializer (defaults to safe JSON).
     * @param (callable(string): mixed)|null $deserializer Optional custom deserializer (defaults to safe JSON).
     * @param int $maxKeyLength Maximum allowed raw key length in bytes.
     */
    public function __construct(
        private readonly VirtualRamPool|RamSlabInterface $backend,
        private readonly string $namespace = 'default',
        private readonly bool $compressionEnabled = true,
        ?callable $clock = null,
        ?callable $serializer = null,
        ?callable $deserializer = null,
        private readonly int $maxKeyLength = 255,
    ) {
        if ($namespace === '' || preg_match('/[\x00-\x1F\x7F]/', $namespace) === 1) {
            throw new InvalidArgumentException('Cache namespace must be non-empty and contain no control characters.');
        }
        if ($maxKeyLength < 1) {
            throw new InvalidArgumentException('Cache maxKeyLength must be positive.');
        }
        if (($serializer === null) !== ($deserializer === null)) {
            throw new InvalidArgumentException('Custom serializer and deserializer must both be provided together.');
        }

        $this->namespaceHash = substr(hash('sha256', $namespace), 0, 12);
        $this->clock = $clock !== null
            ? $clock(...)
            : static function (): float {
                $now = hrtime(true);

                return $now / 1_000_000_000.0;
            };
        $this->serializer = $serializer !== null
            ? $serializer(...)
            : static function (mixed $value): string {
                return json_encode(
                    $value,
                    JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_PRESERVE_ZERO_FRACTION,
                );
            };
        $this->deserializer = $deserializer !== null
            ? $deserializer(...)
            : static function (string $payload): mixed {
                return json_decode($payload, true, 512, JSON_THROW_ON_ERROR);
            };
    }

    public function validateKey(mixed $key, bool $psr16Strict): string
    {
        if (!is_string($key)) {
            throw new InvalidCacheKeyException('Cache key must be a string.');
        }
        if ($key === '') {
            throw new InvalidCacheKeyException('Cache key must not be empty.');
        }
        if (strlen($key) > $this->maxKeyLength) {
            throw new InvalidCacheKeyException("Cache key exceeds maximum length of {$this->maxKeyLength} bytes.");
        }
        if (preg_match('/[\x00-\x1F\x7F]/', $key) === 1) {
            throw new InvalidCacheKeyException('Cache key must not contain control characters.');
        }
        if ($psr16Strict && strpbrk($key, self::PSR16_RESERVED_CHARS) !== false) {
            throw new InvalidCacheKeyException('PSR-16 cache key must not contain reserved characters {}()/\\@:.');
        }

        return $key;
    }

    /**
     * Validate a map key from setMultiple(), accepting PHP's coerced int array keys for numeric strings.
     */
    public function validateMultipleMapKey(mixed $key, bool $psr16Strict): string
    {
        if (is_int($key)) {
            $key = (string) $key;
        }

        return $this->validateKey($key, $psr16Strict);
    }

    /**
     * @return PromiseInterface<mixed>
     */
    public function get(string $key, mixed $default = null): PromiseInterface
    {
        return $this->readEnvelope($key)->then(
            function (?string $encodedPayload) use ($default): mixed {
                if ($encodedPayload === null) {
                    return $default;
                }

                try {
                    return ($this->deserializer)($encodedPayload);
                } catch (Throwable) {
                    return $default;
                } finally {
                    PageCodec::zeroize($encodedPayload);
                }
            },
            static fn (): mixed => $default,
        );
    }

    /**
     * @return PromiseInterface<bool>
     */
    public function has(string $key): PromiseInterface
    {
        return $this->readEnvelope($key)->then(
            static function (?string $encodedPayload): bool {
                if ($encodedPayload === null) {
                    return false;
                }
                PageCodec::zeroize($encodedPayload);

                return true;
            },
            static fn (): bool => false,
        );
    }

    /**
     * @return PromiseInterface<bool>
     */
    public function set(string $key, mixed $value, ?float $ttlSeconds = null): PromiseInterface
    {
        if ($ttlSeconds !== null) {
            if (is_nan($ttlSeconds)) {
                throw new InvalidArgumentException('Cache TTL must not be NaN.');
            }
            if ($ttlSeconds === INF) {
                $ttlSeconds = null;
            } elseif ($ttlSeconds <= 0.0) {
                return $this->delete($key);
            }
        }

        try {
            $encodedPayload = ($this->serializer)($value);
        } catch (Throwable) {
            return resolve(false);
        }

        if (!is_string($encodedPayload)) {
            return resolve(false);
        }

        $expiresAt = $ttlSeconds !== null ? ($this->now() + $ttlSeconds) : null;
        $envelope = $this->packEnvelope($key, $encodedPayload, $expiresAt);
        PageCodec::zeroize($encodedPayload);

        return $this->writeRaw($key, $envelope)->then(
            static function (bool $stored) use (&$envelope): bool {
                PageCodec::zeroize($envelope);

                return $stored;
            },
            static function () use (&$envelope): bool {
                PageCodec::zeroize($envelope);

                return false;
            },
        );
    }

    /**
     * @return PromiseInterface<bool>
     */
    public function delete(string $key): PromiseInterface
    {
        if ($this->backend instanceof VirtualRamPool) {
            $regionId = $this->regionId($key);
            if ($this->backend->regionInfo($regionId) === null) {
                return resolve(true);
            }

            return $this->backend->destroyRegion($regionId)->then(
                static fn (): bool => true,
                static fn (): bool => false,
            );
        }

        if (!$this->backend->isHealthy()) {
            return resolve(false);
        }

        return $this->backend->deletePage($this->pageKey($key))->then(
            static fn (): bool => true,
            static fn (): bool => false,
        );
    }

    /**
     * @param list<string> $keys
     * @return PromiseInterface<array<string, mixed>>
     */
    public function getMultiple(array $keys, mixed $default = null): PromiseInterface
    {
        $results = [];
        $promise = resolve(null);

        foreach ($keys as $key) {
            $promise = $promise->then(function () use ($key, $default, &$results): PromiseInterface {
                return $this->get($key, $default)->then(static function (mixed $value) use ($key, &$results): void {
                    $results[$key] = $value;
                });
            });
        }

        return $promise->then(static function () use (&$results): array {
            return $results;
        });
    }

    /**
     * @param array<array-key, mixed> $entries
     * @return PromiseInterface<bool>
     */
    public function setMultiple(array $entries, ?float $ttlSeconds = null): PromiseInterface
    {
        if ($ttlSeconds !== null) {
            if (is_nan($ttlSeconds)) {
                throw new InvalidArgumentException('Cache TTL must not be NaN.');
            }
            if ($ttlSeconds === INF) {
                $ttlSeconds = null;
            }
        }

        $allOk = true;
        $promise = resolve(null);

        foreach ($entries as $key => $value) {
            $keyStr = (string) $key;
            $promise = $promise->then(function () use ($keyStr, $value, $ttlSeconds, &$allOk): PromiseInterface {
                return $this->set($keyStr, $value, $ttlSeconds)->then(static function (bool $ok) use (&$allOk): void {
                    if (!$ok) {
                        $allOk = false;
                    }
                });
            });
        }

        return $promise->then(static function () use (&$allOk): bool {
            return $allOk;
        });
    }

    /**
     * @param list<string> $keys
     * @return PromiseInterface<bool>
     */
    public function deleteMultiple(array $keys): PromiseInterface
    {
        $allOk = true;
        $promise = resolve(null);

        foreach ($keys as $key) {
            $promise = $promise->then(function () use ($key, &$allOk): PromiseInterface {
                return $this->delete($key)->then(static function (bool $ok) use (&$allOk): void {
                    if (!$ok) {
                        $allOk = false;
                    }
                });
            });
        }

        return $promise->then(static function () use (&$allOk): bool {
            return $allOk;
        });
    }

    /**
     * Removes only entries belonging to this cache namespace without disturbing sibling data.
     *
     * @return PromiseInterface<bool>
     */
    public function clear(): PromiseInterface
    {
        if ($this->backend instanceof VirtualRamPool) {
            $prefix = $this->regionPrefix();
            $allOk = true;
            $promise = resolve(null);

            foreach ($this->backend->listRegions() as $region) {
                $regionId = $region['region_id'] ?? null;
                if (!is_string($regionId) || !str_starts_with($regionId, $prefix)) {
                    continue;
                }
                $pool = $this->backend;
                $promise = $promise->then(static function () use ($pool, $regionId, &$allOk): PromiseInterface {
                    return $pool->destroyRegion($regionId)->then(
                        static function (): void {
                        },
                        static function () use (&$allOk): void {
                            $allOk = false;
                        },
                    );
                });
            }

            return $promise->then(static function () use (&$allOk): bool {
                return $allOk;
            });
        }

        if (!$this->backend->isHealthy()) {
            return resolve(false);
        }

        $prefix = $this->pageKeyPrefix();
        $slab = $this->backend;

        return $slab->listPageKeys()->then(
            static function (array $keys) use ($slab, $prefix): PromiseInterface {
                $allOk = true;
                $promise = resolve(null);

                foreach ($keys as $pageKey) {
                    if (!str_starts_with($pageKey, $prefix)) {
                        continue;
                    }
                    $promise = $promise->then(static function () use ($slab, $pageKey, &$allOk): PromiseInterface {
                        return $slab->deletePage($pageKey)->then(
                            static function (): void {
                            },
                            static function () use (&$allOk): void {
                                $allOk = false;
                            },
                        );
                    });
                }

                return $promise->then(static function () use (&$allOk): bool {
                    return $allOk;
                });
            },
            static fn (): bool => false,
        );
    }

    /**
     * Resolve a promise synchronously for PSR-16 callers. Fails loudly on truly async remote slabs.
     *
     * @template T
     * @param PromiseInterface<T> $promise
     * @return T
     */
    public static function awaitSync(PromiseInterface $promise): mixed
    {
        $settled = false;
        $value = null;
        $error = null;

        $promise->then(
            static function (mixed $v) use (&$settled, &$value): void {
                $settled = true;
                $value = $v;
            },
            static function (Throwable $e) use (&$settled, &$error): void {
                $settled = true;
                $error = $e;
            },
        );

        if (!$settled) {
            throw new RuntimeException(
                'Asynchronous remote RAM slab operations require RigmeshRamCache (React\\Cache\\CacheInterface) instead of synchronous RigmeshPsr16Cache.',
            );
        }
        if ($error !== null) {
            throw $error;
        }

        return $value;
    }

    /**
     * @return PromiseInterface<string|null>
     */
    private function readEnvelope(string $key): PromiseInterface
    {
        return $this->readRaw($key)->then(
            function (?string $envelope) use ($key): PromiseInterface {
                if ($envelope === null) {
                    return resolve(null);
                }

                $unpacked = $this->unpackEnvelope($key, $envelope);
                PageCodec::zeroize($envelope);

                if ($unpacked === null) {
                    return resolve(null);
                }

                if ($unpacked['expires_at'] !== null && $this->now() >= $unpacked['expires_at']) {
                    PageCodec::zeroize($unpacked['payload']);

                    return $this->delete($key)->then(
                        static fn (): null => null,
                        static fn (): null => null,
                    );
                }

                return resolve($unpacked['payload']);
            },
            static fn (): null => null,
        );
    }

    /**
     * @return PromiseInterface<bool>
     */
    private function writeRaw(string $key, string $envelope): PromiseInterface
    {
        $encoded = PageCodec::encode($envelope, $this->compressionEnabled);

        if ($this->backend instanceof VirtualRamPool) {
            $pool = $this->backend;
            $regionId = $this->regionId($key);
            $shaBin = hex2bin($encoded['sha256']);
            if ($shaBin === false || strlen($shaBin) !== 32) {
                return reject(new RuntimeException('Invalid page SHA-256 digest.'));
            }

            $frame = pack('CN', $encoded['compressed'] ? 1 : 0, strlen($encoded['payload']))
                . $shaBin
                . $encoded['payload'];
            PageCodec::zeroize($encoded['payload']);

            $pageSize = $pool->pageSizeBytes;
            $pageCount = max(1, (int) ceil(strlen($frame) / $pageSize));
            $regionBytes = $pageCount * $pageSize;
            $padded = str_pad($frame, $regionBytes, "\0");
            PageCodec::zeroize($frame);

            $oldInfo = $pool->regionInfo($regionId);
            $prepare = ($oldInfo !== null && $oldInfo['page_count'] !== $pageCount)
                ? $pool->destroyRegion($regionId)->then(static function () use ($pool, $regionId, $regionBytes): void {
                    $pool->createRegion($regionId, $regionBytes);
                })
                : resolve(null)->then(static function () use ($pool, $regionId, $regionBytes, $oldInfo): void {
                    if ($oldInfo === null || $oldInfo['size_bytes'] !== $regionBytes) {
                        $pool->createRegion($regionId, $regionBytes);
                    }
                });

            $writeChain = $prepare;
            for ($i = 0; $i < $pageCount; $i++) {
                $pageBytes = substr($padded, $i * $pageSize, $pageSize);
                $pageIndex = $i;
                $writeChain = $writeChain->then(static function () use ($pool, $regionId, $pageIndex, $pageBytes): PromiseInterface {
                    return $pool->writePage($regionId, $pageIndex, $pageBytes);
                });
            }

            return $writeChain->then(
                static function () use (&$padded): bool {
                    PageCodec::zeroize($padded);

                    return true;
                },
                static function () use ($pool, $regionId, &$padded): PromiseInterface {
                    PageCodec::zeroize($padded);

                    return $pool->destroyRegion($regionId)->then(
                        static fn (): bool => false,
                        static fn (): bool => false,
                    );
                },
            );
        }

        if (!$this->backend->isHealthy()) {
            PageCodec::zeroize($encoded['payload']);

            return resolve(false);
        }

        return $this->backend->putPage(
            $this->pageKey($key),
            $encoded['payload'],
            $encoded['compressed'],
            $encoded['raw_size'],
            $encoded['sha256'],
        )->then(
            static function (bool $stored) use (&$encoded): bool {
                PageCodec::zeroize($encoded['payload']);

                return $stored;
            },
            static function () use (&$encoded): bool {
                PageCodec::zeroize($encoded['payload']);

                return false;
            },
        );
    }

    /**
     * @return PromiseInterface<string|null>
     */
    private function readRaw(string $key): PromiseInterface
    {
        if ($this->backend instanceof VirtualRamPool) {
            $pool = $this->backend;
            $regionId = $this->regionId($key);
            $info = $pool->regionInfo($regionId);
            if ($info === null) {
                return resolve(null);
            }

            $pageCount = (int) $info['page_count'];
            $buffer = '';
            $promise = resolve(null);

            for ($i = 0; $i < $pageCount; $i++) {
                $pageIndex = $i;
                $promise = $promise->then(static function () use ($pool, $regionId, $pageIndex, &$buffer): PromiseInterface {
                    return $pool->readPage($regionId, $pageIndex)->then(static function (string $pageBytes) use (&$buffer): void {
                        $buffer .= $pageBytes;
                        PageCodec::zeroize($pageBytes);
                    });
                });
            }

            return $promise->then(
                static function () use (&$buffer): ?string {
                    if (strlen($buffer) < self::POOL_FRAME_HEADER_BYTES) {
                        PageCodec::zeroize($buffer);

                        return null;
                    }

                    /** @var array{compressed: int, len: int} $header */
                    $header = unpack('Ccompressed/Nlen', substr($buffer, 0, 5));
                    $len = $header['len'];
                    if ($len < 0 || self::POOL_FRAME_HEADER_BYTES + $len > strlen($buffer)) {
                        PageCodec::zeroize($buffer);

                        return null;
                    }

                    $expectedSha256 = bin2hex(substr($buffer, 5, 32));
                    $payload = substr($buffer, self::POOL_FRAME_HEADER_BYTES, $len);
                    PageCodec::zeroize($buffer);

                    try {
                        return PageCodec::decode($payload, $header['compressed'] === 1, $expectedSha256);
                    } catch (Throwable) {
                        return null;
                    } finally {
                        PageCodec::zeroize($payload);
                    }
                },
                static function () use (&$buffer): null {
                    PageCodec::zeroize($buffer);

                    return null;
                },
            );
        }

        if (!$this->backend->isHealthy()) {
            return resolve(null);
        }

        return $this->backend->getPage($this->pageKey($key))->then(
            static function (?array $entry): ?string {
                if ($entry === null) {
                    return null;
                }

                try {
                    return PageCodec::decode($entry['payload'], $entry['compressed'], $entry['sha256']);
                } catch (Throwable) {
                    return null;
                }
            },
            static fn (): null => null,
        );
    }

    private function packEnvelope(string $key, string $encodedPayload, ?float $expiresAt): string
    {
        $flags = $expiresAt !== null ? self::FLAG_HAS_EXPIRY : 0;
        $rawKeyHash = hash('sha256', $key, true);

        return chr(self::ENVELOPE_VERSION)
            . chr($flags)
            . pack('E', $expiresAt ?? 0.0)
            . $rawKeyHash
            . $encodedPayload;
    }

    /**
     * @return array{expires_at: float|null, payload: string}|null
     */
    private function unpackEnvelope(string $key, string $envelope): ?array
    {
        if (strlen($envelope) < self::ENVELOPE_HEADER_BYTES) {
            return null;
        }
        if (ord($envelope[0]) !== self::ENVELOPE_VERSION) {
            return null;
        }

        $flags = ord($envelope[1]);
        if (($flags & ~self::FLAG_HAS_EXPIRY) !== 0) {
            return null;
        }
        $storedKeyHash = substr($envelope, 10, 32);
        if (!hash_equals(hash('sha256', $key, true), $storedKeyHash)) {
            return null;
        }

        $expiresAt = null;
        if (($flags & self::FLAG_HAS_EXPIRY) !== 0) {
            /** @var array{exp: float} $unpacked */
            $unpacked = unpack('Eexp', substr($envelope, 2, 8));
            $expiresAt = $unpacked['exp'];
        }

        return [
            'expires_at' => $expiresAt,
            'payload' => substr($envelope, self::ENVELOPE_HEADER_BYTES),
        ];
    }

    private function now(): float
    {
        return (float) ($this->clock)();
    }

    private function regionPrefix(): string
    {
        return 'c-' . $this->namespaceHash . '-';
    }

    private function regionId(string $key): string
    {
        return $this->regionPrefix() . substr(hash('sha256', $this->namespace . "\0" . $key), 0, 48);
    }

    private function pageKeyPrefix(): string
    {
        return 'c:' . $this->namespaceHash . ':';
    }

    private function pageKey(string $key): string
    {
        return $this->pageKeyPrefix() . hash('sha256', $this->namespace . "\0" . $key);
    }
}
