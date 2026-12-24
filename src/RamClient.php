<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Ram;

use React\Promise\PromiseInterface;
use RuntimeException;
use Valgorithms\Rigmesh\Protocol\Framing\Frame;
use Valgorithms\Rigmesh\Transport\TransportInterface;

/**
 * Lightweight async helper client for querying and zeroizing a remote RamServer slab.
 */
final class RamClient
{
    public function __construct(
        private readonly TransportInterface $transport,
    ) {
    }

    /**
     * @return PromiseInterface<array<string, mixed>>
     */
    public function stat(bool $includeKeys = false): PromiseInterface
    {
        return $this->transport->sendFrame(new Frame([
            'op' => 'ram_slab_stat',
            'include_keys' => $includeKeys,
        ]))->then(static function (Frame $reply): array {
            if (isset($reply->header['error'])) {
                throw new RuntimeException((string) $reply->header['error']);
            }

            return $reply->header;
        });
    }

    /**
     * @return PromiseInterface<int>
     */
    public function zeroize(): PromiseInterface
    {
        return $this->transport->sendFrame(new Frame(['op' => 'ram_slab_zeroize']))->then(static function (Frame $reply): int {
            if (isset($reply->header['error'])) {
                throw new RuntimeException((string) $reply->header['error']);
            }

            return (int) ($reply->header['wiped_pages'] ?? 0);
        });
    }
}
