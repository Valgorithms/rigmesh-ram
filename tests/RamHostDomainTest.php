<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Ram\Tests;

use PHPUnit\Framework\TestCase;
use Valgorithms\Rigmesh\Ram\LocalRamSlab;
use Valgorithms\Rigmesh\Ram\VirtualRamPool;

final class RamHostDomainTest extends TestCase
{
    public function testDescriptorDeduplicatesSharedHostCapacityAndEnforcesDistinctDomainReplicas(): void
    {
        $pageSize = 4096;
        $host = new LocalRamSlab('peer_host', 'slab-host', 'Host', 16 * $pageSize, $pageSize, hostDomain: 'host-alpha');
        $vm = new LocalRamSlab('peer_vm', 'slab-vm', 'VM', 12 * $pageSize, $pageSize, hostDomain: 'HOST-ALPHA');
        $beta = new LocalRamSlab('peer_beta', 'slab-beta', 'Beta', 8 * $pageSize, $pageSize, hostDomain: 'host-beta');

        $pool = new VirtualRamPool('ram-pool', 'Pool', [$host, $vm, $beta], pageSizeBytes: $pageSize, replicationFactor: 2);
        $desc = $pool->descriptor();

        // host-alpha counts max(16, 12) = 16 pages; host-beta counts 8 pages => 24 pages total.
        self::assertSame(24 * $pageSize, $desc->totalCapacityBytes);

        $pageDesc = null;
        $pool->createRegion('r1', 2 * $pageSize);
        $pool->writePage('r1', 0, str_repeat('A', $pageSize))->then(static function ($d) use (&$pageDesc): void {
            $pageDesc = $d;
        });

        self::assertNotNull($pageDesc);
        // Must place replicas across host-alpha and host-beta, never both on peer_host + peer_vm.
        self::assertCount(2, $pageDesc->replicaPeerIds);
        self::assertContains('peer_host', $pageDesc->replicaPeerIds);
        self::assertContains('peer_beta', $pageDesc->replicaPeerIds);
        self::assertNotContains('peer_vm', $pageDesc->replicaPeerIds);
    }

    public function testReplicationCapsAtOneWhenOnlySameHostPeersExistUnlessDisabled(): void
    {
        $pageSize = 4096;
        $host = new LocalRamSlab('peer_host', 'slab-host', 'Host', 8 * $pageSize, $pageSize, hostDomain: 'host-alpha');
        $vm = new LocalRamSlab('peer_vm', 'slab-vm', 'VM', 8 * $pageSize, $pageSize, hostDomain: 'host-alpha');

        $strictPool = new VirtualRamPool('ram-strict', 'Strict', [$host, $vm], pageSizeBytes: $pageSize, replicationFactor: 2, enforceDistinctHostDomains: true);
        $strictPool->createRegion('r1', $pageSize);
        $strictPage = null;
        $strictPool->writePage('r1', 0, str_repeat('B', $pageSize))->then(static function ($d) use (&$strictPage): void {
            $strictPage = $d;
        });
        self::assertNotNull($strictPage);
        self::assertCount(1, $strictPage->replicaPeerIds);

        $relaxedPool = new VirtualRamPool('ram-relaxed', 'Relaxed', [$host, $vm], pageSizeBytes: $pageSize, replicationFactor: 2, enforceDistinctHostDomains: false);
        $relaxedPool->createRegion('r2', $pageSize);
        $relaxedPage = null;
        $relaxedPool->writePage('r2', 0, str_repeat('C', $pageSize))->then(static function ($d) use (&$relaxedPage): void {
            $relaxedPage = $d;
        });
        self::assertNotNull($relaxedPage);
        self::assertCount(2, $relaxedPage->replicaPeerIds);
    }
}
