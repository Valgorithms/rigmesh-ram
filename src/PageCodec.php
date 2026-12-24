<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Ram;

use RuntimeException;

/**
 * Fast lossless page compression (deflate level 1) with SHA-256 verification and memory zeroization.
 */
final class PageCodec
{
    /**
     * @return array{payload: string, compressed: bool, raw_size: int, stored_size: int, sha256: string}
     */
    public static function encode(string $rawBytes, bool $enableCompression = true): array
    {
        $rawSize = strlen($rawBytes);
        $sha = hash('sha256', $rawBytes);

        if ($enableCompression && $rawSize >= 128) {
            $deflated = @gzdeflate($rawBytes, 1);
            if (is_string($deflated) && strlen($deflated) < $rawSize) {
                return [
                    'payload' => $deflated,
                    'compressed' => true,
                    'raw_size' => $rawSize,
                    'stored_size' => strlen($deflated),
                    'sha256' => $sha,
                ];
            }
        }

        return [
            'payload' => $rawBytes,
            'compressed' => false,
            'raw_size' => $rawSize,
            'stored_size' => $rawSize,
            'sha256' => $sha,
        ];
    }

    public static function decode(string $payload, bool $compressed, string $expectedSha256): string
    {
        if ($compressed) {
            $raw = @gzinflate($payload);
            if (!is_string($raw)) {
                throw new RuntimeException('Failed to decompress RAM page payload.');
            }
        } else {
            $raw = $payload;
        }

        if (!hash_equals(strtolower($expectedSha256), hash('sha256', $raw))) {
            self::zeroize($raw);
            throw new RuntimeException('RAM page SHA-256 verification failed.');
        }

        return $raw;
    }

    public static function zeroize(string &$buffer): void
    {
        if ($buffer === '') {
            return;
        }
        sodium_memzero($buffer);
        $buffer = '';
    }
}
