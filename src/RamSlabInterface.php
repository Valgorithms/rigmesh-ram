<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Ram;

use React\Promise\PromiseInterface;
use Valgorithms\Rigmesh\Protocol\Dto\RamSlabDescriptor;

interface RamSlabInterface
{
    public function peerId(): string;

    public function slabId(): string;

    public function capacityBytes(): int;

    public function usedBytes(): int;

    public function availableBytes(): int;

    public function pageSizeBytes(): int;

    public function isHealthy(): bool;

    public function setHealthy(bool $healthy): void;

    public function isLocal(): bool;

    public function isUnderPressure(): bool;

    /**
     * @return PromiseInterface<bool>
     */
    public function putPage(string $pageKey, string $storedPayload, bool $compressed, int $rawSizeBytes, string $sha256): PromiseInterface;

    /**
     * @return PromiseInterface<array{payload: string, compressed: bool, raw_size: int, sha256: string}|null>
     */
    public function getPage(string $pageKey): PromiseInterface;

    /**
     * @return PromiseInterface<bool>
     */
    public function deletePage(string $pageKey): PromiseInterface;

    /**
     * @return PromiseInterface<int> number of pages wiped
     */
    public function zeroizeAll(): PromiseInterface;

    /**
     * @return PromiseInterface<list<string>>
     */
    public function listPageKeys(): PromiseInterface;

    public function descriptor(): RamSlabDescriptor;
}
