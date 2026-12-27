<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Ram;

use InvalidArgumentException;
use React\Promise\PromiseInterface;
use RuntimeException;
use Throwable;
use Valgorithms\Rigmesh\Protocol\Dto\RamPageDescriptor;
use Valgorithms\Rigmesh\Protocol\Dto\RamPoolDescriptor;
use Valgorithms\Rigmesh\Protocol\Enum\OsEnvironment;
use Valgorithms\Rigmesh\Protocol\Enum\Provenance;
use Valgorithms\Rigmesh\Protocol\HostDomain;

use function React\Promise\reject;
use function React\Promise\resolve;

/**
 * Unified cooperative RAM pool combining local and encrypted remote RAM slabs with
 * fast page compression, hot local LRU cache, write-through encrypted spill protection,
 * donor pressure shedding, eviction, and sodium_memzero() wiping.
 */
final class VirtualRamPool
{
    public readonly int $pageSizeBytes;
    public readonly int $replicationFactor;

    /** @var array<string, RamSlabInterface> */
    private array $members = [];

    /**
     * @var array<string, array{region_id: string, size_bytes: int, page_count: int, created_at_unix: int}>
     */
    private array $regions = [];

    /** @var array<string, RamPageDescriptor> pageKey => descriptor */
    private array $pages = [];

    /** @var array<string, string> Hot local LRU cache: pageKey => raw page bytes */
    private array $lruCache = [];

    /**
     * @param list<RamSlabInterface> $members
     */
    public function __construct(
        public readonly string $poolId,
        public readonly string $displayName,
        array $members = [],
        int $pageSizeBytes = 4_096,
        int $replicationFactor = 1,
        private readonly ?EncryptedSpillStore $spillStore = null,
        private readonly int $lruCacheMaxPages = 16,
        private readonly bool $compressionEnabled = true,
        private readonly Provenance $provenance = Provenance::Measured,
        private readonly ?OsEnvironment $osEnv = null,
        private readonly bool $enforceDistinctHostDomains = true,
    ) {
        $this->pageSizeBytes = max(4_096, min(65_536, $pageSizeBytes));
        $this->replicationFactor = max(1, $replicationFactor);

        foreach ($members as $member) {
            $this->addMember($member);
        }
    }

    public function addMember(RamSlabInterface $member): void
    {
        $this->members[$member->peerId()] = $member;
    }

    /**
     * @return list<RamSlabInterface>
     */
    public function members(): array
    {
        return array_values($this->members);
    }

    public function hasSpillStore(): bool
    {
        return $this->spillStore !== null;
    }

    public function descriptor(): RamPoolDescriptor
    {
        $total = 0;
        $used = 0;
        $available = 0;
        $descs = [];
        /** @var array<string, array{cap: int, used: int}> $domainTotals */
        $domainTotals = [];

        foreach ($this->members as $member) {
            $d = $member->descriptor();
            $descs[] = $d;
            $domain = HostDomain::effectiveDomain($d->hostDomain, $member->peerId());
            if (!isset($domainTotals[$domain])) {
                $domainTotals[$domain] = ['cap' => 0, 'used' => 0];
            }
            $domainTotals[$domain]['cap'] = max($domainTotals[$domain]['cap'], $d->capacityBytes);
            $domainTotals[$domain]['used'] += $d->usedBytes;
        }

        foreach ($domainTotals as $dt) {
            $cappedUsed = min($dt['cap'], $dt['used']);
            $total += $dt['cap'];
            $used += $cappedUsed;
            $available += max(0, $dt['cap'] - $cappedUsed);
        }

        $os = $this->osEnv ?? match (PHP_OS_FAMILY) {
            'Windows' => OsEnvironment::Windows,
            'Linux' => OsEnvironment::LinuxNative,
            default => OsEnvironment::Unknown,
        };

        return new RamPoolDescriptor(
            poolId: $this->poolId,
            displayName: $this->displayName,
            totalCapacityBytes: $total,
            usedBytes: $used,
            availableBytes: $available,
            pageSizeBytes: $this->pageSizeBytes,
            replicationFactor: $this->replicationFactor,
            localSpillEnabled: $this->spillStore !== null,
            regionCount: count($this->regions),
            pageCount: count($this->pages),
            members: $descs,
            provenance: $this->provenance,
            osEnv: $os,
        );
    }

    /**
     * @return array{region_id: string, size_bytes: int, page_count: int, page_size_bytes: int, created_at_unix: int}
     */
    public function createRegion(string $regionId, int $sizeBytes): array
    {
        if (preg_match('/^[a-zA-Z0-9._-]{1,64}$/', $regionId) !== 1) {
            throw new InvalidArgumentException('Invalid RAM region ID.');
        }
        if ($sizeBytes <= 0) {
            throw new InvalidArgumentException('RAM region size must be positive.');
        }
        $pageCount = (int) ceil($sizeBytes / $this->pageSizeBytes);
        $now = time();
        $this->regions[$regionId] = [
            'region_id' => $regionId,
            'size_bytes' => $sizeBytes,
            'page_count' => $pageCount,
            'created_at_unix' => $now,
        ];

        return [
            'region_id' => $regionId,
            'size_bytes' => $sizeBytes,
            'page_count' => $pageCount,
            'page_size_bytes' => $this->pageSizeBytes,
            'created_at_unix' => $now,
        ];
    }

    /**
     * @return array<string, mixed>|null
     */
    public function regionInfo(string $regionId): ?array
    {
        if (!isset($this->regions[$regionId])) {
            return null;
        }
        $r = $this->regions[$regionId];

        return [...$r, 'page_size_bytes' => $this->pageSizeBytes];
    }

    /**
     * @return list<array<string, mixed>>
     */
    public function listRegions(): array
    {
        $ids = array_keys($this->regions);
        sort($ids);
        $out = [];
        foreach ($ids as $id) {
            $info = $this->regionInfo($id);
            if ($info !== null) {
                $out[] = $info;
            }
        }

        return $out;
    }

    /**
     * @return PromiseInterface<bool>
     */
    public function destroyRegion(string $regionId): PromiseInterface
    {
        if (!isset($this->regions[$regionId])) {
            return resolve(false);
        }

        $prefix = $regionId . ':';
        $keysToDelete = [];
        foreach (array_keys($this->pages) as $pageKey) {
            if (str_starts_with($pageKey, $prefix)) {
                $keysToDelete[] = $pageKey;
            }
        }

        $promise = resolve(null);
        foreach ($keysToDelete as $pageKey) {
            $meta = $this->pages[$pageKey];
            foreach ($meta->replicaPeerIds as $peerId) {
                $member = $this->members[$peerId] ?? null;
                if ($member === null || !$member->isHealthy()) {
                    continue;
                }
                $promise = $promise->then(static function () use ($member, $pageKey): PromiseInterface {
                    return $member->deletePage($pageKey)->then(
                        static function (): null {
                            return null;
                        },
                        static function (): null {
                            return null;
                        }
                    );
                });
            }
            $this->spillStore?->delete($pageKey);
            $this->cacheRemove($pageKey);
            unset($this->pages[$pageKey]);
        }

        unset($this->regions[$regionId]);

        return $promise->then(static function (): bool {
            return true;
        });
    }

    /**
     * @return PromiseInterface<RamPageDescriptor>
     */
    public function writePage(string $regionId, int $pageIndex, string $rawPageBytes): PromiseInterface
    {
        if (!isset($this->regions[$regionId])) {
            return reject(new RuntimeException("RAM region '{$regionId}' does not exist."));
        }
        $region = $this->regions[$regionId];
        if ($pageIndex < 0 || $pageIndex >= $region['page_count']) {
            return reject(new InvalidArgumentException("Page index {$pageIndex} out of bounds for region '{$regionId}'."));
        }
        if (strlen($rawPageBytes) !== $this->pageSizeBytes) {
            return reject(new InvalidArgumentException("Page payload must be exactly {$this->pageSizeBytes} bytes."));
        }

        $pageKey = self::pageKey($regionId, $pageIndex);
        $encoded = PageCodec::encode($rawPageBytes, $this->compressionEnabled);
        $spilled = false;
        if ($this->spillStore !== null) {
            $this->spillStore->put($pageKey, $encoded['payload'], $encoded['compressed'], $encoded['raw_size'], $encoded['sha256']);
            $spilled = true;
        }

        $candidates = $this->rankedHealthyMembers(excludePeerIds: []);
        $placed = [];
        /** @var array<string, true> $usedDomains */
        $usedDomains = [];
        $oldMeta = $this->pages[$pageKey] ?? null;
        $version = $oldMeta !== null ? $oldMeta->version + 1 : 1;
        $promise = resolve(null);

        foreach ($candidates as $member) {
            $promise = $promise->then(function () use ($member, $pageKey, $encoded, &$placed, &$usedDomains): PromiseInterface {
                if (count($placed) >= $this->replicationFactor) {
                    return resolve(null);
                }
                $domain = $this->memberEffectiveDomain($member);
                if ($this->enforceDistinctHostDomains && isset($usedDomains[$domain])) {
                    return resolve(null);
                }

                return $member->putPage($pageKey, $encoded['payload'], $encoded['compressed'], $encoded['raw_size'], $encoded['sha256'])->then(
                    static function (bool $stored) use ($member, $domain, &$placed, &$usedDomains): void {
                        if ($stored) {
                            $placed[] = $member->peerId();
                            $usedDomains[$domain] = true;
                        }
                    },
                    static function (): null {
                        return null;
                    }
                );
            });
        }

        return $promise->then(function () use ($regionId, $pageIndex, $pageKey, $encoded, $version, $spilled, $rawPageBytes, &$placed): RamPageDescriptor {
            if ($placed === [] && !$spilled) {
                throw new RuntimeException("Insufficient healthy RAM pool capacity for page {$pageKey}.");
            }

            $desc = new RamPageDescriptor(
                regionId: $regionId,
                pageIndex: $pageIndex,
                rawSizeBytes: $encoded['raw_size'],
                storedSizeBytes: $encoded['stored_size'],
                compressed: $encoded['compressed'],
                sha256: $encoded['sha256'],
                version: $version,
                replicaPeerIds: array_values(array_unique($placed)),
                spilledLocally: $spilled,
            );
            $this->pages[$pageKey] = $desc;
            $this->cachePut($pageKey, $rawPageBytes);

            return $desc;
        });
    }

    /**
     * Read a page from hot LRU cache, healthy remote/local slabs (with failover),
     * or encrypted local spill backup on total peer loss. Sparse unwritten pages return zero bytes.
     *
     * @return PromiseInterface<string>
     */
    public function readPage(string $regionId, int $pageIndex, bool $bypassCache = false): PromiseInterface
    {
        if (!isset($this->regions[$regionId])) {
            return reject(new RuntimeException("RAM region '{$regionId}' does not exist."));
        }
        $region = $this->regions[$regionId];
        if ($pageIndex < 0 || $pageIndex >= $region['page_count']) {
            return reject(new InvalidArgumentException("Page index {$pageIndex} out of bounds for region '{$regionId}'."));
        }

        $pageKey = self::pageKey($regionId, $pageIndex);
        if (!$bypassCache && isset($this->lruCache[$pageKey])) {
            $val = $this->lruCache[$pageKey];
            unset($this->lruCache[$pageKey]);
            $this->lruCache[$pageKey] = $val;

            return resolve($val);
        }

        if (!isset($this->pages[$pageKey])) {
            return resolve(str_repeat("\0", $this->pageSizeBytes));
        }

        $meta = $this->pages[$pageKey];

        return $this->fetchFromReplicasOrSpill($pageKey, $meta)->then(function (string $raw) use ($pageKey): string {
            $this->cachePut($pageKey, $raw);

            return $raw;
        });
    }

    /**
     * @return PromiseInterface<int> number of bytes written
     */
    public function writeRange(string $regionId, int $offset, string $data): PromiseInterface
    {
        if (!isset($this->regions[$regionId])) {
            return reject(new RuntimeException("RAM region '{$regionId}' does not exist."));
        }
        $len = strlen($data);
        $size = $this->regions[$regionId]['size_bytes'];
        if ($offset < 0 || $offset + $len > $size) {
            return reject(new InvalidArgumentException('Write range exceeds RAM region bounds.'));
        }
        if ($len === 0) {
            return resolve(0);
        }

        $ps = $this->pageSizeBytes;
        $startPage = intdiv($offset, $ps);
        $endPage = intdiv($offset + $len - 1, $ps);
        $promise = resolve(null);
        $dataPos = 0;

        for ($p = $startPage; $p <= $endPage; $p++) {
            $pageBase = $p * $ps;
            $sliceStart = max($offset, $pageBase) - $pageBase;
            $sliceLen = min($ps - $sliceStart, $len - $dataPos);
            $chunk = substr($data, $dataPos, $sliceLen);
            $dataPos += $sliceLen;

            $promise = $promise->then(function () use ($regionId, $p, $sliceStart, $sliceLen, $chunk, $ps): PromiseInterface {
                if ($sliceStart === 0 && $sliceLen === $ps) {
                    return $this->writePage($regionId, $p, $chunk);
                }

                return $this->readPage($regionId, $p)->then(
                    function (string $existing) use ($regionId, $p, $sliceStart, $sliceLen, $chunk): PromiseInterface {
                        $updated = substr_replace($existing, $chunk, $sliceStart, $sliceLen);
                        PageCodec::zeroize($existing);

                        return $this->writePage($regionId, $p, $updated);
                    }
                );
            });
        }

        return $promise->then(static function () use ($len): int {
            return $len;
        });
    }

    /**
     * @return PromiseInterface<string>
     */
    public function readRange(string $regionId, int $offset, int $length, bool $bypassCache = false): PromiseInterface
    {
        if (!isset($this->regions[$regionId])) {
            return reject(new RuntimeException("RAM region '{$regionId}' does not exist."));
        }
        $size = $this->regions[$regionId]['size_bytes'];
        if ($offset < 0 || $length < 0 || $offset + $length > $size) {
            return reject(new InvalidArgumentException('Read range exceeds RAM region bounds.'));
        }
        if ($length === 0) {
            return resolve('');
        }

        $ps = $this->pageSizeBytes;
        $startPage = intdiv($offset, $ps);
        $endPage = intdiv($offset + $length - 1, $ps);
        $buffer = '';
        $remaining = $length;
        $promise = resolve(null);

        for ($p = $startPage; $p <= $endPage; $p++) {
            $pageBase = $p * $ps;
            $sliceStart = max($offset, $pageBase) - $pageBase;
            $sliceLen = min($ps - $sliceStart, $remaining);
            $remaining -= $sliceLen;

            $promise = $promise->then(function () use ($regionId, $p, $sliceStart, $sliceLen, $bypassCache, &$buffer): PromiseInterface {
                return $this->readPage($regionId, $p, $bypassCache)->then(
                    static function (string $pageBytes) use ($sliceStart, $sliceLen, &$buffer): void {
                        $buffer .= substr($pageBytes, $sliceStart, $sliceLen);
                        PageCodec::zeroize($pageBytes);
                    }
                );
            });
        }

        return $promise->then(static function () use (&$buffer): string {
            return $buffer;
        });
    }

    /**
     * Migrate all pooled pages off a pressured donor onto healthy peers (or encrypted local spill)
     * and wipe the donor's copy.
     *
     * @return PromiseInterface<array{shed_pages: int, migrated_pages: int, spilled_pages: int, lost_pages: int}>
     */
    public function shedUnderPressure(string $peerId): PromiseInterface
    {
        return $this->drainPeer($peerId, removeMember: false);
    }

    /**
     * Drain all pages off a peer, wipe it, and remove it from the pool.
     *
     * @return PromiseInterface<array{shed_pages: int, migrated_pages: int, spilled_pages: int, lost_pages: int}>
     */
    public function evictMember(string $peerId): PromiseInterface
    {
        return $this->drainPeer($peerId, removeMember: true);
    }

    /**
     * Zeroize all hot cache entries, member RAM slabs, and encrypted spill storage.
     *
     * @return PromiseInterface<int>
     */
    public function zeroizeAll(): PromiseInterface
    {
        foreach (array_keys($this->lruCache) as $k) {
            PageCodec::zeroize($this->lruCache[$k]);
            unset($this->lruCache[$k]);
        }

        $totalWiped = 0;
        $promise = resolve(null);
        foreach ($this->members as $member) {
            if (!$member->isHealthy()) {
                continue;
            }
            $promise = $promise->then(static function () use ($member, &$totalWiped): PromiseInterface {
                return $member->zeroizeAll()->then(
                    static function (int $wiped) use (&$totalWiped): void {
                        $totalWiped += $wiped;
                    },
                    static function (): null {
                        return null;
                    }
                );
            });
        }

        if ($this->spillStore !== null) {
            $totalWiped += $this->spillStore->zeroizeAll();
        }

        $this->pages = [];
        $this->regions = [];

        return $promise->then(static function () use (&$totalWiped): int {
            return $totalWiped;
        });
    }

    public function clearLocalCache(): void
    {
        foreach (array_keys($this->lruCache) as $k) {
            PageCodec::zeroize($this->lruCache[$k]);
            unset($this->lruCache[$k]);
        }
    }

    /**
     * @return PromiseInterface<array{shed_pages: int, migrated_pages: int, spilled_pages: int, lost_pages: int}>
     */
    private function drainPeer(string $peerId, bool $removeMember): PromiseInterface
    {
        $source = $this->members[$peerId] ?? null;
        if ($source === null) {
            return resolve(['shed_pages' => 0, 'migrated_pages' => 0, 'spilled_pages' => 0, 'lost_pages' => 0]);
        }

        $shed = 0;
        $migrated = 0;
        $spilledCount = 0;
        $lost = 0;
        $pageKeys = array_keys($this->pages);
        sort($pageKeys);
        $promise = resolve(null);

        foreach ($pageKeys as $pageKey) {
            $meta = $this->pages[$pageKey];
            if (!in_array($peerId, $meta->replicaPeerIds, true)) {
                continue;
            }
            $shed++;

            $promise = $promise->then(function () use ($peerId, $source, $pageKey, &$migrated, &$spilledCount, &$lost): PromiseInterface {
                $meta = $this->pages[$pageKey];
                $remainingPeers = array_values(array_filter(
                    $meta->replicaPeerIds,
                    static fn (string $id): bool => $id !== $peerId
                ));

                $hasHealthySurvivor = false;
                foreach ($remainingPeers as $id) {
                    if (isset($this->members[$id]) && $this->members[$id]->isHealthy()) {
                        $hasHealthySurvivor = true;
                        break;
                    }
                }

                if ($hasHealthySurvivor) {
                    $this->pages[$pageKey] = new RamPageDescriptor(
                        $meta->regionId,
                        $meta->pageIndex,
                        $meta->rawSizeBytes,
                        $meta->storedSizeBytes,
                        $meta->compressed,
                        $meta->sha256,
                        $meta->version,
                        $remainingPeers,
                        $meta->spilledLocally,
                    );

                    return $source->deletePage($pageKey)->then(
                        static function (): null {
                            return null;
                        },
                        static function (): null {
                            return null;
                        }
                    );
                }

                return $this->fetchFromReplicasOrSpill($pageKey, $meta)->then(
                    function (string $raw) use ($source, $pageKey, $peerId, $meta, $remainingPeers, &$migrated, &$spilledCount, &$lost): PromiseInterface {
                        $encoded = PageCodec::encode($raw, $this->compressionEnabled);
                        $sourceDomain = $this->memberEffectiveDomain($source);
                        $candidates = $this->rankedHealthyMembers([$peerId]);
                        usort($candidates, function (RamSlabInterface $a, RamSlabInterface $b) use ($sourceDomain): int {
                            $sameA = $this->memberEffectiveDomain($a) === $sourceDomain ? 1 : 0;
                            $sameB = $this->memberEffectiveDomain($b) === $sourceDomain ? 1 : 0;

                            return $sameA <=> $sameB;
                        });
                        /** @var array<string, true> $existingDomains */
                        $existingDomains = [];
                        foreach ($remainingPeers as $remId) {
                            $remMember = $this->members[$remId] ?? null;
                            if ($remMember !== null && $remMember->isHealthy()) {
                                $existingDomains[$this->memberEffectiveDomain($remMember)] = true;
                            }
                        }
                        $placed = [];
                        $p = resolve(null);

                        foreach ($candidates as $target) {
                            $p = $p->then(function () use ($target, $pageKey, $encoded, &$placed, &$existingDomains): PromiseInterface {
                                if ($placed !== []) {
                                    return resolve(null);
                                }
                                $domain = $this->memberEffectiveDomain($target);
                                if ($this->enforceDistinctHostDomains && isset($existingDomains[$domain])) {
                                    return resolve(null);
                                }

                                return $target->putPage($pageKey, $encoded['payload'], $encoded['compressed'], $encoded['raw_size'], $encoded['sha256'])->then(
                                    static function (bool $stored) use ($target, $domain, &$placed, &$existingDomains): void {
                                        if ($stored) {
                                            $placed[] = $target->peerId();
                                            $existingDomains[$domain] = true;
                                        }
                                    },
                                    static function (): null {
                                        return null;
                                    }
                                );
                            });
                        }

                        return $p->then(function () use ($source, $pageKey, $meta, $remainingPeers, $encoded, &$raw, &$placed, &$migrated, &$spilledCount, &$lost): PromiseInterface {
                            $spilled = $meta->spilledLocally;
                            if ($placed !== []) {
                                $migrated++;
                            } elseif ($this->spillStore !== null) {
                                if (!$spilled) {
                                    $this->spillStore->put($pageKey, $encoded['payload'], $encoded['compressed'], $encoded['raw_size'], $encoded['sha256']);
                                    $spilled = true;
                                }
                                $spilledCount++;
                            } else {
                                $lost++;
                                PageCodec::zeroize($raw);

                                return resolve(null);
                            }

                            PageCodec::zeroize($raw);
                            $this->pages[$pageKey] = new RamPageDescriptor(
                                $meta->regionId,
                                $meta->pageIndex,
                                $meta->rawSizeBytes,
                                $meta->storedSizeBytes,
                                $meta->compressed,
                                $meta->sha256,
                                $meta->version,
                                array_values(array_unique([...$remainingPeers, ...$placed])),
                                $spilled,
                            );

                            return $source->deletePage($pageKey)->then(
                                static function (): null {
                                    return null;
                                },
                                static function (): null {
                                    return null;
                                }
                            );
                        });
                    },
                    static function () use (&$lost): void {
                        $lost++;
                    }
                );
            });
        }

        return $promise->then(function () use ($peerId, $removeMember, &$shed, &$migrated, &$spilledCount, &$lost): array {
            if ($removeMember) {
                unset($this->members[$peerId]);
            }

            return [
                'shed_pages' => $shed,
                'migrated_pages' => $migrated,
                'spilled_pages' => $spilledCount,
                'lost_pages' => $lost,
            ];
        });
    }

    /**
     * @return PromiseInterface<string>
     */
    private function fetchFromReplicasOrSpill(string $pageKey, RamPageDescriptor $meta): PromiseInterface
    {
        $healthyPeers = [];
        foreach ($meta->replicaPeerIds as $peerId) {
            $member = $this->members[$peerId] ?? null;
            if ($member !== null && $member->isHealthy()) {
                $healthyPeers[] = $member;
            }
        }

        $attempt = function (int $idx) use (&$attempt, $healthyPeers, $pageKey, $meta): PromiseInterface {
            if ($idx >= count($healthyPeers)) {
                if ($this->spillStore !== null && $this->spillStore->has($pageKey)) {
                    $spilled = $this->spillStore->get($pageKey);
                    if ($spilled !== null) {
                        return resolve(PageCodec::decode($spilled['payload'], $spilled['compressed'], $spilled['sha256']));
                    }
                }

                return reject(new RuntimeException("No healthy RAM replica or encrypted spill found for page {$pageKey}."));
            }

            return $healthyPeers[$idx]->getPage($pageKey)->then(
                static function (?array $entry) use (&$attempt, $idx, $meta): PromiseInterface {
                    if ($entry !== null) {
                        try {
                            $raw = PageCodec::decode($entry['payload'], $entry['compressed'], $meta->sha256);

                            return resolve($raw);
                        } catch (Throwable) {
                            return $attempt($idx + 1);
                        }
                    }

                    return $attempt($idx + 1);
                },
                static function (Throwable $_) use (&$attempt, $idx): PromiseInterface {
                    return $attempt($idx + 1);
                }
            );
        };

        return $attempt(0);
    }

    /**
     * @param list<string> $excludePeerIds
     * @return list<RamSlabInterface>
     */
    private function rankedHealthyMembers(array $excludePeerIds): array
    {
        $candidates = [];
        foreach ($this->members as $peerId => $member) {
            if (!$member->isHealthy() || $member->isUnderPressure() || in_array($peerId, $excludePeerIds, true)) {
                continue;
            }
            $candidates[] = $member;
        }
        usort($candidates, static function (RamSlabInterface $a, RamSlabInterface $b): int {
            $cmp = $b->availableBytes() <=> $a->availableBytes();
            if ($cmp !== 0) {
                return $cmp;
            }

            return strcmp($a->peerId(), $b->peerId());
        });

        return $candidates;
    }

    private function cachePut(string $pageKey, string $raw): void
    {
        if ($this->lruCacheMaxPages <= 0) {
            return;
        }
        unset($this->lruCache[$pageKey]);
        $this->lruCache[$pageKey] = $raw;
        while (count($this->lruCache) > $this->lruCacheMaxPages) {
            $oldestKey = array_key_first($this->lruCache);
            if ($oldestKey === null) {
                break;
            }
            PageCodec::zeroize($this->lruCache[$oldestKey]);
            unset($this->lruCache[$oldestKey]);
        }
    }

    private function cacheRemove(string $pageKey): void
    {
        if (isset($this->lruCache[$pageKey])) {
            PageCodec::zeroize($this->lruCache[$pageKey]);
            unset($this->lruCache[$pageKey]);
        }
    }

    private function memberEffectiveDomain(RamSlabInterface $member): string
    {
        return HostDomain::effectiveDomain($member->descriptor()->hostDomain, $member->peerId());
    }

    private static function pageKey(string $regionId, int $pageIndex): string
    {
        return "{$regionId}:{$pageIndex}";
    }
}
