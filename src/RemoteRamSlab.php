<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Ram;

use React\Promise\PromiseInterface;
use RuntimeException;
use Throwable;
use Valgorithms\Rigmesh\Protocol\Dto\RamSlabDescriptor;
use Valgorithms\Rigmesh\Protocol\Enum\OsEnvironment;
use Valgorithms\Rigmesh\Protocol\Enum\Provenance;
use Valgorithms\Rigmesh\Protocol\Framing\Frame;
use Valgorithms\Rigmesh\Protocol\HostDomain;
use Valgorithms\Rigmesh\Transport\TransportInterface;

/**
 * Remote peer RAM slab over any encrypted rigmesh TransportInterface.
 */
final class RemoteRamSlab implements RamSlabInterface
{
    private bool $healthy = true;
    private bool $underPressure = false;
    private int $cachedUsedBytes;
    private int $cachedPageCount = 0;

    public function __construct(
        private readonly string $peerId,
        private readonly TransportInterface $transport,
        private readonly int $capacityBytes,
        private readonly int $pageSizeBytes = 4_096,
        private readonly string $slabId = 'slab-remote',
        private readonly string $displayName = 'Remote Peer RAM Slab',
        int $initialUsedBytes = 0,
        private readonly Provenance $provenance = Provenance::Measured,
        private readonly OsEnvironment $osEnv = OsEnvironment::Unknown,
        ?string $hostDomain = null,
    ) {
        $this->cachedUsedBytes = max(0, $initialUsedBytes);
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
        return $this->cachedUsedBytes;
    }

    public function availableBytes(): int
    {
        return max(0, $this->capacityBytes - $this->cachedUsedBytes);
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
        return false;
    }

    public function isUnderPressure(): bool
    {
        return $this->underPressure;
    }

    public function putPage(string $pageKey, string $storedPayload, bool $compressed, int $rawSizeBytes, string $sha256): PromiseInterface
    {
        LocalRamSlab::validatePageKey($pageKey);

        return $this->transport->sendFrame(new Frame([
            'op' => 'ram_page_put',
            'page_key' => $pageKey,
            'compressed' => $compressed,
            'raw_size' => $rawSizeBytes,
            'sha256' => strtolower($sha256),
            'projected_ram_bytes' => $this->cachedUsedBytes + strlen($storedPayload),
        ], $storedPayload))->then(
            function (Frame $reply): bool {
                if (isset($reply->header['error'])) {
                    if (str_contains((string) $reply->header['error'], 'free RAM')) {
                        $this->underPressure = true;
                    }
                    throw new RuntimeException((string) $reply->header['error']);
                }
                $this->syncStatsFromHeader($reply->header);
                $this->healthy = true;

                return (bool) ($reply->header['stored'] ?? false);
            },
            function (Throwable $e): never {
                $this->healthy = false;
                throw $e;
            }
        );
    }

    public function getPage(string $pageKey): PromiseInterface
    {
        LocalRamSlab::validatePageKey($pageKey);

        return $this->transport->sendFrame(new Frame([
            'op' => 'ram_page_get',
            'page_key' => $pageKey,
        ]))->then(
            function (Frame $reply): ?array {
                if (isset($reply->header['error'])) {
                    throw new RuntimeException((string) $reply->header['error']);
                }
                $this->healthy = true;
                if (!($reply->header['found'] ?? false)) {
                    return null;
                }
                $compressed = (bool) ($reply->header['compressed'] ?? false);
                $rawSize = (int) ($reply->header['raw_size'] ?? strlen($reply->payload));
                $sha = (string) ($reply->header['sha256'] ?? '');
                $raw = PageCodec::decode($reply->payload, $compressed, $sha);
                PageCodec::zeroize($raw);

                return [
                    'payload' => $reply->payload,
                    'compressed' => $compressed,
                    'raw_size' => $rawSize,
                    'sha256' => $sha,
                ];
            },
            function (Throwable $e): never {
                $this->healthy = false;
                throw $e;
            }
        );
    }

    public function deletePage(string $pageKey): PromiseInterface
    {
        LocalRamSlab::validatePageKey($pageKey);

        return $this->transport->sendFrame(new Frame([
            'op' => 'ram_page_delete',
            'page_key' => $pageKey,
        ]))->then(
            function (Frame $reply): bool {
                if (isset($reply->header['error'])) {
                    throw new RuntimeException((string) $reply->header['error']);
                }
                $this->syncStatsFromHeader($reply->header);
                $this->healthy = true;

                return (bool) ($reply->header['deleted'] ?? false);
            },
            function (Throwable $e): never {
                $this->healthy = false;
                throw $e;
            }
        );
    }

    public function zeroizeAll(): PromiseInterface
    {
        return $this->transport->sendFrame(new Frame(['op' => 'ram_slab_zeroize']))->then(
            function (Frame $reply): int {
                if (isset($reply->header['error'])) {
                    throw new RuntimeException((string) $reply->header['error']);
                }
                $this->syncStatsFromHeader($reply->header);

                return (int) ($reply->header['wiped_pages'] ?? 0);
            }
        );
    }

    public function listPageKeys(): PromiseInterface
    {
        return $this->transport->sendFrame(new Frame([
            'op' => 'ram_slab_stat',
            'include_keys' => true,
        ]))->then(
            function (Frame $reply): array {
                if (isset($reply->header['error'])) {
                    throw new RuntimeException((string) $reply->header['error']);
                }
                $this->syncStatsFromHeader($reply->header);
                $this->healthy = true;
                $raw = $reply->header['page_keys'] ?? [];
                if (!is_array($raw)) {
                    return [];
                }

                return array_values(array_map(static fn (mixed $v): string => (string) $v, $raw));
            },
            function (Throwable $e): never {
                $this->healthy = false;
                throw $e;
            }
        );
    }

    public function descriptor(): RamSlabDescriptor
    {
        return new RamSlabDescriptor(
            slabId: $this->slabId,
            displayName: $this->displayName,
            capacityBytes: $this->capacityBytes,
            usedBytes: $this->cachedUsedBytes,
            availableBytes: $this->availableBytes(),
            pageSizeBytes: $this->pageSizeBytes,
            pageCount: $this->cachedPageCount,
            compressionEnabled: true,
            underPressure: $this->underPressure,
            peerId: $this->peerId,
            provenance: $this->provenance,
            osEnv: $this->osEnv,
            hostDomain: $this->hostDomain,
        );
    }

    /**
     * @param array<string, mixed> $header
     */
    private function syncStatsFromHeader(array $header): void
    {
        if (isset($header['used_bytes'])) {
            $this->cachedUsedBytes = max(0, (int) $header['used_bytes']);
        }
        if (isset($header['page_count'])) {
            $this->cachedPageCount = max(0, (int) $header['page_count']);
        }
        if (isset($header['under_pressure'])) {
            $this->underPressure = (bool) $header['under_pressure'];
        }
    }
}
