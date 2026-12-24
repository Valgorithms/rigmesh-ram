<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Ram;

use Valgorithms\Rigmesh\Protocol\Dto\MemoryPressureSample;
use Valgorithms\Rigmesh\Protocol\Enum\OsEnvironment;
use Valgorithms\Rigmesh\Protocol\Enum\Provenance;

/**
 * Samples donor host RAM availability and flags pressure before the host begins thrashing.
 */
final class MemoryPressureMonitor
{
    /** @var (callable(): array{total_bytes: int, free_bytes: int, provenance: Provenance})|null */
    private $sampler;

    /**
     * @param (callable(): array{total_bytes: int, free_bytes: int, provenance: Provenance})|null $sampler
     */
    public function __construct(
        private readonly float $minFreePercent = 20.0,
        ?callable $sampler = null,
        private readonly ?OsEnvironment $osEnv = null,
    ) {
        $this->sampler = $sampler;
    }

    public function sample(int $allocatedPoolBytes = 0): MemoryPressureSample
    {
        $os = $this->osEnv ?? match (PHP_OS_FAMILY) {
            'Windows' => OsEnvironment::Windows,
            'Linux' => OsEnvironment::LinuxNative,
            default => OsEnvironment::Unknown,
        };

        if ($this->sampler !== null) {
            $reading = ($this->sampler)();
            $total = max(0, $reading['total_bytes']);
            $free = max(0, $reading['free_bytes']);
            $prov = $reading['provenance'];
        } else {
            [$total, $free, $prov] = $this->readHostMeminfo();
        }

        $freePct = $total > 0 ? round(($free / $total) * 100.0, 2) : 0.0;
        $underPressure = $total > 0 && $freePct < $this->minFreePercent;

        return new MemoryPressureSample(
            totalHostRamBytes: $total,
            freeHostRamBytes: $free,
            freeHostRamPercent: $freePct,
            allocatedPoolBytes: max(0, $allocatedPoolBytes),
            underPressure: $underPressure,
            provenance: $prov,
            osEnv: $os,
        );
    }

    /**
     * @return array{0: int, 1: int, 2: Provenance}
     */
    private function readHostMeminfo(): array
    {
        if (PHP_OS_FAMILY === 'Linux' && is_readable('/proc/meminfo')) {
            $raw = @file_get_contents('/proc/meminfo');
            if (is_string($raw)) {
                $totalKb = 0;
                $availKb = 0;
                $freeKb = 0;
                if (preg_match('/^MemTotal:\s+(\d+)\s+kB$/m', $raw, $m) === 1) {
                    $totalKb = (int) $m[1];
                }
                if (preg_match('/^MemAvailable:\s+(\d+)\s+kB$/m', $raw, $m) === 1) {
                    $availKb = (int) $m[1];
                }
                if (preg_match('/^MemFree:\s+(\d+)\s+kB$/m', $raw, $m) === 1) {
                    $freeKb = (int) $m[1];
                }
                $bestFreeKb = $availKb > 0 ? $availKb : $freeKb;
                if ($totalKb > 0) {
                    return [$totalKb * 1024, $bestFreeKb * 1024, Provenance::Measured];
                }
            }
        }

        return [0, 0, Provenance::Untested];
    }
}
