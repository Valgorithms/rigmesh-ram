<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Ram;

use InvalidArgumentException;
use React\Promise\PromiseInterface;
use RuntimeException;
use Valgorithms\Rigmesh\Protocol\Dto\MemoryPressureSample;
use Valgorithms\Rigmesh\Protocol\Dto\RamSlabDescriptor;
use Valgorithms\Rigmesh\Protocol\Enum\OsEnvironment;
use Valgorithms\Rigmesh\Protocol\Enum\Provenance;
use Valgorithms\Rigmesh\Protocol\HostDomain;

use function React\Promise\resolve;

/**
 * Bounded in-memory RAM page slab with SHA-256 verification, donor memory-pressure awareness,
 * and explicit sodium_memzero() wiping on delete/evict/stop.
 */
final class LocalRamSlab implements RamSlabInterface
{
    /** @var array<string, array{payload: string, compressed: bool, raw_size: int, stored_size: int, sha256: string}> */
    private array $pages = [];
    private int $usedBytes = 0;
    private bool $healthy = true;
    private readonly MemoryPressureMonitor $pressureMonitor;

    public function __construct(
        private readonly string $peerId,
        private readonly string $slabId,
        private readonly string $displayName,
        private readonly int $capacityBytes,
        private readonly int $pageSizeBytes = 4_096,
        private readonly bool $compressionEnabled = true,
        ?MemoryPressureMonitor $pressureMonitor = null,
        private readonly Provenance $provenance = Provenance::Measured,
        private readonly ?OsEnvironment $osEnv = null,
        ?string $hostDomain = null,
    ) {
        if ($capacityBytes <= 0 || $pageSizeBytes <= 0) {
            throw new InvalidArgumentException('RAM slab capacity and page size must be positive.');
        }
        $this->pressureMonitor = $pressureMonitor ?? new MemoryPressureMonitor();
        $this->hostDomain = HostDomain::normalize($hostDomain);
    }

    private readonly ?string $hostDomain;

    public function peerId(): string
    {
        return $this->peerId;
    }

    public function slabId(): string
    {
        return $this->slabId;
    }

    public function capacityBytes(): int
    {
        return $this->capacityBytes;
    }

    public function usedBytes(): int
    {
        return $this->usedBytes;
    }

    public function availableBytes(): int
    {
        return max(0, $this->capacityBytes - $this->usedBytes);
    }

    public function pageSizeBytes(): int
    {
        return $this->pageSizeBytes;
    }

    public function isHealthy(): bool
    {
        return $this->healthy;
    }

    public function setHealthy(bool $healthy): void
    {
        $this->healthy = $healthy;
    }

    public function isLocal(): bool
    {
        return true;
    }

    public function pressureSample(): MemoryPressureSample
    {
        return $this->pressureMonitor->sample($this->usedBytes);
    }

    public function isUnderPressure(): bool
    {
        return $this->pressureSample()->underPressure;
    }

    public function putPage(string $pageKey, string $storedPayload, bool $compressed, int $rawSizeBytes, string $sha256): PromiseInterface
    {
        self::validatePageKey($pageKey);
        $raw = PageCodec::decode($storedPayload, $compressed, $sha256);
        if (strlen($raw) !== $rawSizeBytes) {
            PageCodec::zeroize($raw);
            throw new RuntimeException('RAM page raw size mismatch.');
        }
        PageCodec::zeroize($raw);

        $newSize = strlen($storedPayload);
        $oldSize = isset($this->pages[$pageKey]) ? $this->pages[$pageKey]['stored_size'] : 0;
        if (($this->usedBytes - $oldSize) + $newSize > $this->capacityBytes) {
            return resolve(false);
        }

        if (isset($this->pages[$pageKey])) {
            PageCodec::zeroize($this->pages[$pageKey]['payload']);
            $this->usedBytes -= $oldSize;
        }

        $this->pages[$pageKey] = [
            'payload' => $storedPayload,
            'compressed' => $compressed,
            'raw_size' => $rawSizeBytes,
            'stored_size' => $newSize,
            'sha256' => strtolower($sha256),
        ];
        $this->usedBytes += $newSize;

        return resolve(true);
    }

    public function getPage(string $pageKey): PromiseInterface
    {
        self::validatePageKey($pageKey);
        if (!isset($this->pages[$pageKey])) {
            return resolve(null);
        }
        $entry = $this->pages[$pageKey];
        $raw = PageCodec::decode($entry['payload'], $entry['compressed'], $entry['sha256']);
        PageCodec::zeroize($raw);

        return resolve([
            'payload' => $entry['payload'],
            'compressed' => $entry['compressed'],
            'raw_size' => $entry['raw_size'],
            'sha256' => $entry['sha256'],
        ]);
    }

    public function deletePage(string $pageKey): PromiseInterface
    {
        self::validatePageKey($pageKey);
        if (!isset($this->pages[$pageKey])) {
            return resolve(false);
        }
        PageCodec::zeroize($this->pages[$pageKey]['payload']);
        $this->usedBytes = max(0, $this->usedBytes - $this->pages[$pageKey]['stored_size']);
        unset($this->pages[$pageKey]);

        return resolve(true);
    }

    public function zeroizeAll(): PromiseInterface
    {
        $wiped = 0;
        foreach (array_keys($this->pages) as $key) {
            PageCodec::zeroize($this->pages[$key]['payload']);
            unset($this->pages[$key]);
            $wiped++;
        }
        $this->usedBytes = 0;

        return resolve($wiped);
    }

    public function listPageKeys(): PromiseInterface
    {
        $keys = array_keys($this->pages);
        sort($keys);

        return resolve($keys);
    }

    public function descriptor(): RamSlabDescriptor
    {
        $sample = $this->pressureSample();
        $os = $this->osEnv ?? $sample->osEnv;

        return new RamSlabDescriptor(
            slabId: $this->slabId,
            displayName: $this->displayName,
            capacityBytes: $this->capacityBytes,
            usedBytes: $this->usedBytes,
            availableBytes: $this->availableBytes(),
            pageSizeBytes: $this->pageSizeBytes,
            pageCount: count($this->pages),
            compressionEnabled: $this->compressionEnabled,
            underPressure: $sample->underPressure,
            peerId: $this->peerId,
            provenance: $this->provenance,
            osEnv: $os,
            hostDomain: $this->hostDomain,
        );
    }

    public static function validatePageKey(string $pageKey): void
    {
        if (preg_match('/^[a-zA-Z0-9._:-]{1,128}$/', $pageKey) !== 1) {
            throw new InvalidArgumentException('Invalid RAM page key.');
        }
    }
}
