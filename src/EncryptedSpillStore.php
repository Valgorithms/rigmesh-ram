<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Ram;

use RuntimeException;

/**
 * Local XChaCha20-Poly1305 encrypted disk spill store keyed by an ephemeral RAM-only key.
 * Protects pooled RAM regions from total remote peer loss without ever storing plaintext memory on disk.
 */
final class EncryptedSpillStore
{
    private readonly string $rootPath;
    private string $key;
    /** @var array<string, string> pageKey => sha256 */
    private array $index = [];

    public function __construct(string $rootPath)
    {
        if (!is_dir($rootPath) && !@mkdir($rootPath, 0700, true) && !is_dir($rootPath)) {
            throw new RuntimeException('Unable to create encrypted RAM spill directory.');
        }
        $real = realpath($rootPath);
        if ($real === false) {
            throw new RuntimeException('Unable to resolve encrypted RAM spill directory.');
        }
        $this->rootPath = $real;
        $this->key = random_bytes(SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_KEYBYTES);
    }

    public function put(string $pageKey, string $storedPayload, bool $compressed, int $rawSizeBytes, string $sha256): void
    {
        LocalRamSlab::validatePageKey($pageKey);
        if ($this->key === '') {
            throw new RuntimeException('Encrypted spill store has been closed and zeroized.');
        }

        $nonce = random_bytes(SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_NPUBBYTES);
        $meta = pack('CN', $compressed ? 1 : 0, $rawSizeBytes) . strtolower($sha256); // 1 + 4 + 64 = 69 bytes
        $plaintext = $meta . $storedPayload;
        $cipher = sodium_crypto_aead_xchacha20poly1305_ietf_encrypt($plaintext, $pageKey, $nonce, $this->key);
        PageCodec::zeroize($plaintext);

        $target = $this->filePath($pageKey);
        $tmp = $target . '.tmp-' . bin2hex(random_bytes(4));
        $fh = @fopen($tmp, 'wb');
        if ($fh === false) {
            throw new RuntimeException('Unable to write encrypted spill temp file.');
        }
        try {
            $blob = $nonce . $cipher;
            $written = fwrite($fh, $blob);
            if ($written !== strlen($blob)) {
                throw new RuntimeException('Incomplete encrypted spill write.');
            }
            fflush($fh);
        } finally {
            fclose($fh);
        }

        self::atomicReplace($tmp, $target);
        $this->index[$pageKey] = strtolower($sha256);
    }

    /**
     * @return array{payload: string, compressed: bool, raw_size: int, sha256: string}|null
     */
    public function get(string $pageKey): ?array
    {
        LocalRamSlab::validatePageKey($pageKey);
        if ($this->key === '') {
            return null;
        }
        $path = $this->filePath($pageKey);
        if (!is_file($path)) {
            return null;
        }

        $blob = @file_get_contents($path);
        $nonceLen = SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_NPUBBYTES;
        if (!is_string($blob) || strlen($blob) <= $nonceLen) {
            return null;
        }
        $nonce = substr($blob, 0, $nonceLen);
        $cipher = substr($blob, $nonceLen);
        $plaintext = sodium_crypto_aead_xchacha20poly1305_ietf_decrypt($cipher, $pageKey, $nonce, $this->key);
        if (!is_string($plaintext) || strlen($plaintext) < 69) {
            throw new RuntimeException('Encrypted spill authentication failed.');
        }

        /** @var array{flag: int, raw: int} $unpacked */
        $unpacked = unpack('Cflag/Nraw', substr($plaintext, 0, 5));
        $sha = substr($plaintext, 5, 64);
        $payload = substr($plaintext, 69);
        PageCodec::zeroize($plaintext);

        return [
            'payload' => $payload,
            'compressed' => $unpacked['flag'] === 1,
            'raw_size' => $unpacked['raw'],
            'sha256' => $sha,
        ];
    }

    public function has(string $pageKey): bool
    {
        LocalRamSlab::validatePageKey($pageKey);

        return $this->key !== '' && is_file($this->filePath($pageKey));
    }

    public function delete(string $pageKey): void
    {
        LocalRamSlab::validatePageKey($pageKey);
        unset($this->index[$pageKey]);
        $path = $this->filePath($pageKey);
        if (is_file($path)) {
            @unlink($path);
        }
    }

    public function zeroizeAll(): int
    {
        $removed = 0;
        foreach (glob($this->rootPath . DIRECTORY_SEPARATOR . '*.rspill') ?: [] as $file) {
            if (@unlink($file)) {
                $removed++;
            }
        }
        $this->index = [];
        PageCodec::zeroize($this->key);

        return $removed;
    }

    public function close(): void
    {
        $this->zeroizeAll();
    }

    private function filePath(string $pageKey): string
    {
        return $this->rootPath . DIRECTORY_SEPARATOR . hash('sha256', $pageKey) . '.rspill';
    }

    private static function atomicReplace(string $src, string $dst): void
    {
        if (PHP_OS_FAMILY !== 'Windows') {
            if (!@rename($src, $dst)) {
                throw new RuntimeException('Unable to move encrypted spill file.');
            }

            return;
        }
        $bak = null;
        if (file_exists($dst)) {
            $bak = $dst . '.bak-' . bin2hex(random_bytes(3));
            @rename($dst, $bak);
        }
        if (!@rename($src, $dst)) {
            if ($bak !== null && file_exists($bak)) {
                @rename($bak, $dst);
            }
            throw new RuntimeException('Unable to replace encrypted spill file on Windows.');
        }
        if ($bak !== null && file_exists($bak)) {
            @unlink($bak);
        }
    }
}
