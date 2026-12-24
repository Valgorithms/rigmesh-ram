<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Ram;

use React\EventLoop\LoopInterface;
use React\Promise\PromiseInterface;
use RuntimeException;
use Throwable;
use Valgorithms\Rigmesh\Protocol\Enum\CapabilityScope;
use Valgorithms\Rigmesh\Protocol\Framing\Frame;
use Valgorithms\Rigmesh\Protocol\Privacy\PrivacySanitizer;
use Valgorithms\Rigmesh\Security\DeviceIdentity;
use Valgorithms\Rigmesh\Security\SharePolicy;
use Valgorithms\Rigmesh\Security\TrustStore;
use Valgorithms\Rigmesh\Transport\TcpTransportServer;

use function React\Promise\resolve;

/**
 * Policy-guarded RM01 server exposing a donor LocalRamSlab over encrypted TCP.
 * Default-closed: refuses listen() unless SharePolicy enables networking, and zeroizes
 * the slab on emergency stop or close().
 */
final class RamServer
{
    private ?TcpTransportServer $server = null;

    public function __construct(
        private readonly LocalRamSlab $slab,
        private readonly SharePolicy $policy,
        private readonly TrustStore $trustStore,
    ) {
    }

    public function listen(DeviceIdentity $identity, string $uri = '127.0.0.1:0', ?LoopInterface $loop = null): string
    {
        if (!$this->policy->networkEnabled) {
            throw new RuntimeException('Cannot start RAM pool listener: SharePolicy disables network sharing.');
        }
        $server = new TcpTransportServer(
            identity: $identity,
            trustStore: $this->trustStore,
            handler: fn (Frame $frame, string $peerId): Frame|PromiseInterface => $this->handleFrame($frame, $peerId),
            loop: $loop,
        );
        $address = $server->listen($uri);
        $this->server = $server;

        return $address;
    }

    public function address(): ?string
    {
        return $this->server?->address();
    }

    public function close(): void
    {
        $this->slab->zeroizeAll();
        if ($this->server !== null) {
            $this->server->close();
            $this->server = null;
        }
    }

    /**
     * @return Frame|PromiseInterface<Frame>
     */
    public function handleFrame(Frame $frame, string $remotePeerId): Frame|PromiseInterface
    {
        if ($this->policy->isEmergencyStopped()) {
            $this->slab->zeroizeAll();

            return new Frame(['error' => 'Emergency stop is active on this machine.']);
        }

        $peer = $this->trustStore->get($remotePeerId);
        if ($peer === null) {
            return new Frame(['error' => 'untrusted peer']);
        }

        $op = (string) ($frame->header['op'] ?? '');
        $scope = self::scopeForOp($op);
        if ($scope === null) {
            return new Frame(['error' => "unsupported ram op: {$op}"]);
        }

        $sample = $this->slab->pressureSample();
        $context = [];
        if ($op === 'ram_page_put') {
            $context['projected_ram_bytes'] = $this->slab->usedBytes() + strlen($frame->payload);
            if ($sample->totalHostRamBytes > 0) {
                $context['host_free_ram_percent'] = $sample->freeHostRamPercent;
            }
        }
        if (isset($frame->header['on_battery'])) {
            $context['on_battery'] = (bool) $frame->header['on_battery'];
        }

        $decision = $this->policy->authorize($peer, $scope, $context);
        if (!$decision->allowed) {
            return new Frame(['error' => PrivacySanitizer::sanitizeString($decision->reason)]);
        }

        try {
            return $this->dispatchOp($op, $frame);
        } catch (Throwable $e) {
            return new Frame(['error' => PrivacySanitizer::sanitizeString($e->getMessage())]);
        }
    }

    /**
     * @return Frame|PromiseInterface<Frame>
     */
    private function dispatchOp(string $op, Frame $frame): Frame|PromiseInterface
    {
        $h = $frame->header;

        if ($op === 'ram_page_put') {
            $pageKey = (string) ($h['page_key'] ?? '');
            $compressed = (bool) ($h['compressed'] ?? false);
            $rawSize = (int) ($h['raw_size'] ?? strlen($frame->payload));
            $sha = (string) ($h['sha256'] ?? '');

            return $this->slab->putPage($pageKey, $frame->payload, $compressed, $rawSize, $sha)->then(
                fn (bool $stored): Frame => new Frame(['ok' => true, 'stored' => $stored, ...$this->stats()])
            );
        }

        if ($op === 'ram_page_get') {
            $pageKey = (string) ($h['page_key'] ?? '');

            return $this->slab->getPage($pageKey)->then(
                static fn (?array $entry): Frame => $entry === null
                    ? new Frame(['ok' => true, 'found' => false])
                    : new Frame([
                        'ok' => true,
                        'found' => true,
                        'compressed' => $entry['compressed'],
                        'raw_size' => $entry['raw_size'],
                        'sha256' => $entry['sha256'],
                    ], $entry['payload'])
            );
        }

        if ($op === 'ram_page_delete') {
            $pageKey = (string) ($h['page_key'] ?? '');

            return $this->slab->deletePage($pageKey)->then(
                fn (bool $deleted): Frame => new Frame(['ok' => true, 'deleted' => $deleted, ...$this->stats()])
            );
        }

        if ($op === 'ram_slab_zeroize') {
            return $this->slab->zeroizeAll()->then(
                fn (int $wiped): Frame => new Frame(['ok' => true, 'wiped_pages' => $wiped, ...$this->stats()])
            );
        }

        $includeKeys = (bool) ($h['include_keys'] ?? false);
        if (!$includeKeys) {
            return resolve(new Frame(['ok' => true, ...$this->stats()]));
        }

        return $this->slab->listPageKeys()->then(
            fn (array $keys): Frame => new Frame(['ok' => true, 'page_keys' => $keys, ...$this->stats()])
        );
    }

    /**
     * @return array<string, mixed>
     */
    private function stats(): array
    {
        $desc = $this->slab->descriptor();

        return [
            'slab_id' => $desc->slabId,
            'capacity_bytes' => $desc->capacityBytes,
            'used_bytes' => $desc->usedBytes,
            'available_bytes' => $desc->availableBytes,
            'page_count' => $desc->pageCount,
            'under_pressure' => $desc->underPressure,
        ];
    }

    private static function scopeForOp(string $op): ?CapabilityScope
    {
        return match ($op) {
            'ram_page_get', 'ram_slab_stat' => CapabilityScope::RamPoolRead,
            'ram_page_put', 'ram_page_delete', 'ram_slab_zeroize' => CapabilityScope::RamPoolWrite,
            default => null,
        };
    }
}
