<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Ram\Cache;

use InvalidArgumentException;
use React\Cache\CacheInterface;
use React\Promise\PromiseInterface;
use Valgorithms\Rigmesh\Ram\RamSlabInterface;
use Valgorithms\Rigmesh\Ram\VirtualRamPool;

/**
 * Zero-Redis React\Cache\CacheInterface adapter backed by rigmesh-ram's VirtualRamPool
 * (with optional EncryptedSpillStore failover) or RamSlabInterface.
 *
 * Compatible directly with DiscordPHP (`new CacheConfig(new RigmeshRamCache($pool))`)
 * and any ReactPHP application.
 */
final class RigmeshRamCache implements CacheInterface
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

    /**
     * @param string $key
     * @param mixed $default
     * @return PromiseInterface<mixed>
     */
    public function get($key, $default = null): PromiseInterface
    {
        return $this->store->get($this->store->validateKey($key, psr16Strict: false), $default);
    }

    /**
     * @param string $key
     * @param mixed $value
     * @param ?float $ttl
     * @return PromiseInterface<bool>
     */
    public function set($key, $value, $ttl = null): PromiseInterface
    {
        $validKey = $this->store->validateKey($key, psr16Strict: false);

        return $this->store->set($validKey, $value, self::normalizeTtl($ttl));
    }

    /**
     * @param string $key
     * @return PromiseInterface<bool>
     */
    public function delete($key): PromiseInterface
    {
        return $this->store->delete($this->store->validateKey($key, psr16Strict: false));
    }

    /**
     * @param string[] $keys
     * @param mixed $default
     * @return PromiseInterface<array<string, mixed>>
     */
    public function getMultiple(array $keys, $default = null): PromiseInterface
    {
        $validated = [];
        foreach ($keys as $key) {
            $validated[] = $this->store->validateKey($key, psr16Strict: false);
        }

        return $this->store->getMultiple($validated, $default);
    }

    /**
     * @param array<array-key, mixed> $values
     * @param ?float $ttl
     * @return PromiseInterface<bool>
     */
    public function setMultiple(array $values, $ttl = null): PromiseInterface
    {
        $validated = [];
        foreach ($values as $key => $value) {
            $validated[$this->store->validateMultipleMapKey($key, psr16Strict: false)] = $value;
        }

        return $this->store->setMultiple($validated, self::normalizeTtl($ttl));
    }

    /**
     * @param string[] $keys
     * @return PromiseInterface<bool>
     */
    public function deleteMultiple(array $keys): PromiseInterface
    {
        $validated = [];
        foreach ($keys as $key) {
            $validated[] = $this->store->validateKey($key, psr16Strict: false);
        }

        return $this->store->deleteMultiple($validated);
    }

    /**
     * @return PromiseInterface<bool>
     */
    public function clear(): PromiseInterface
    {
        return $this->store->clear();
    }

    /**
     * @param string $key
     * @return PromiseInterface<bool>
     */
    public function has($key): PromiseInterface
    {
        return $this->store->has($this->store->validateKey($key, psr16Strict: false));
    }

    private static function normalizeTtl(mixed $ttl): ?float
    {
        if ($ttl === null) {
            return null;
        }
        if (!is_int($ttl) && !is_float($ttl)) {
            throw new InvalidArgumentException('Cache TTL must be null, int, or float.');
        }

        return (float) $ttl;
    }
}
