<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Ram\Cache;

use DateInterval;
use DateTimeImmutable;
use DateTimeZone;
use Psr\SimpleCache\CacheInterface;
use Valgorithms\Rigmesh\Ram\RamSlabInterface;
use Valgorithms\Rigmesh\Ram\VirtualRamPool;

/**
 * Zero-Redis PSR-16 (Psr\SimpleCache\CacheInterface) adapter backed by rigmesh-ram's
 * VirtualRamPool (with optional EncryptedSpillStore failover) or synchronous RamSlabInterface.
 */
final class RigmeshPsr16Cache implements CacheInterface
{
    private readonly RamCacheStore $store;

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
        VirtualRamPool|RamSlabInterface $backend,
        string $namespace = 'default',
        bool $compressionEnabled = true,
        ?callable $clock = null,
        ?callable $serializer = null,
        ?callable $deserializer = null,
        int $maxKeyLength = 255,
    ) {
        $this->store = new RamCacheStore(
            backend: $backend,
            namespace: $namespace,
            compressionEnabled: $compressionEnabled,
            clock: $clock,
            serializer: $serializer,
            deserializer: $deserializer,
            maxKeyLength: $maxKeyLength,
        );
    }

    public function get(string $key, mixed $default = null): mixed
    {
        return RamCacheStore::awaitSync(
            $this->store->get($this->store->validateKey($key, psr16Strict: true), $default),
        );
    }

    public function set(string $key, mixed $value, null|int|DateInterval $ttl = null): bool
    {
        $validKey = $this->store->validateKey($key, psr16Strict: true);

        return RamCacheStore::awaitSync(
            $this->store->set($validKey, $value, self::ttlToSeconds($ttl)),
        );
    }

    public function delete(string $key): bool
    {
        return RamCacheStore::awaitSync(
            $this->store->delete($this->store->validateKey($key, psr16Strict: true)),
        );
    }

    public function clear(): bool
    {
        return RamCacheStore::awaitSync($this->store->clear());
    }

    /**
     * @param iterable<string> $keys
     * @return array<string, mixed>
     */
    public function getMultiple(iterable $keys, mixed $default = null): iterable
    {
        $validated = [];
        foreach ($keys as $key) {
            $validated[] = $this->store->validateKey($key, psr16Strict: true);
        }

        return RamCacheStore::awaitSync($this->store->getMultiple($validated, $default));
    }

    /**
     * @param iterable<array-key, mixed> $values
     */
    public function setMultiple(iterable $values, null|int|DateInterval $ttl = null): bool
    {
        $validated = [];
        foreach ($values as $key => $value) {
            $validated[$this->store->validateMultipleMapKey($key, psr16Strict: true)] = $value;
        }

        return RamCacheStore::awaitSync($this->store->setMultiple($validated, self::ttlToSeconds($ttl)));
    }

    /**
     * @param iterable<string> $keys
     */
    public function deleteMultiple(iterable $keys): bool
    {
        $validated = [];
        foreach ($keys as $key) {
            $validated[] = $this->store->validateKey($key, psr16Strict: true);
        }

        return RamCacheStore::awaitSync($this->store->deleteMultiple($validated));
    }

    public function has(string $key): bool
    {
        return RamCacheStore::awaitSync(
            $this->store->has($this->store->validateKey($key, psr16Strict: true)),
        );
    }

    private static function ttlToSeconds(null|int|DateInterval $ttl): ?float
    {
        if ($ttl === null) {
            return null;
        }
        if (is_int($ttl)) {
            return (float) $ttl;
        }

        $now = new DateTimeImmutable('now', new DateTimeZone('UTC'));
        $expiresAt = $now->add($ttl);

        return (float) ($expiresAt->getTimestamp() - $now->getTimestamp())
            + (((float) $expiresAt->format('u') - (float) $now->format('u')) / 1_000_000.0);
    }
}
