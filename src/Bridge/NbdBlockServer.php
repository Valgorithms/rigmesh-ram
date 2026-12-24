<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Ram\Bridge;

use React\EventLoop\Loop;
use React\EventLoop\LoopInterface;
use React\Promise\PromiseInterface;
use React\Socket\ConnectionInterface;
use React\Socket\SocketServer;
use RuntimeException;
use Throwable;
use Valgorithms\Rigmesh\Ram\VirtualRamPool;

use function React\Promise\resolve;

/**
 * Loopback-only fixed-newstyle NBD (Network Block Device) server backed by a VirtualRamPool region.
 * Lets Linux nbd-client attach pooled remote RAM as a block/swap device without custom kernel modules.
 */
final class NbdBlockServer
{
    private const string NBD_MAGIC = 'NBDMAGIC';
    private const string IHAVEOPT = 'IHAVEOPT';
    private const int REPLY_MAGIC = 0x0003E889045565A9;
    private const int REQ_MAGIC = 0x25609513;
    private const int TRANS_REPLY_MAGIC = 0x67446698;

    private const int HANDSHAKE_FIXED_NEWSTYLE = 1;
    private const int HANDSHAKE_NO_ZEROES = 2;

    private const int OPT_EXPORT_NAME = 1;
    private const int OPT_ABORT = 2;
    private const int OPT_LIST = 3;
    private const int OPT_INFO = 6;
    private const int OPT_GO = 7;

    private const int REP_ACK = 1;
    private const int REP_SERVER = 2;
    private const int REP_INFO = 3;
    private const int REP_ERR_UNSUP = 0x80000001;
    private const int REP_ERR_UNKNOWN = 0x80000006;

    private const int INFO_EXPORT = 0;

    private const int FLAG_HAS_FLAGS = 1;
    private const int FLAG_SEND_FLUSH = 4;
    private const int FLAG_SEND_TRIM = 32;
    private const int FLAG_SEND_WRITE_ZEROES = 64;

    private const int CMD_READ = 0;
    private const int CMD_WRITE = 1;
    private const int CMD_DISC = 2;
    private const int CMD_FLUSH = 3;
    private const int CMD_TRIM = 4;
    private const int CMD_WRITE_ZEROES = 6;

    private readonly LoopInterface $loop;
    private ?SocketServer $server = null;

    public function __construct(
        private readonly VirtualRamPool $pool,
        private readonly string $regionId,
        private readonly string $exportName = 'rigmesh-ram0',
        ?LoopInterface $loop = null,
    ) {
        $this->loop = $loop ?? Loop::get();
    }

    public function listen(string $uri = '127.0.0.1:0'): string
    {
        self::assertLoopbackUri($uri);
        if ($this->pool->regionInfo($this->regionId) === null) {
            throw new RuntimeException("NBD export region '{$this->regionId}' does not exist.");
        }

        $server = new SocketServer($uri, [], $this->loop);
        $server->on('connection', function (ConnectionInterface $conn): void {
            $this->handleConnection($conn);
        });
        $this->server = $server;

        return (string) $server->getAddress();
    }

    public function address(): ?string
    {
        return $this->server !== null ? (string) $this->server->getAddress() : null;
    }

    public function close(): void
    {
        if ($this->server !== null) {
            $this->server->close();
            $this->server = null;
        }
    }

    private function handleConnection(ConnectionInterface $conn): void
    {
        $phase = 'flags'; // flags -> options -> transmission
        $clientFlags = 0;
        $buffer = '';
        $txChain = resolve(null);

        // Fixed-newstyle server greeting (18 bytes)
        $conn->write(self::NBD_MAGIC . self::IHAVEOPT . pack('n', self::HANDSHAKE_FIXED_NEWSTYLE | self::HANDSHAKE_NO_ZEROES));

        $conn->on('data', function (string $chunk) use ($conn, &$phase, &$clientFlags, &$buffer, &$txChain): void {
            $buffer .= $chunk;

            while (true) {
                if ($phase === 'flags') {
                    if (strlen($buffer) < 4) {
                        return;
                    }
                    /** @var array{1: int} $f */
                    $f = unpack('N', substr($buffer, 0, 4));
                    $clientFlags = $f[1];
                    $buffer = substr($buffer, 4);
                    $phase = 'options';
                    continue;
                }

                if ($phase === 'options') {
                    if (strlen($buffer) < 16) {
                        return;
                    }
                    $magic = substr($buffer, 0, 8);
                    if ($magic !== self::IHAVEOPT) {
                        $conn->close();

                        return;
                    }
                    /** @var array{opt: int, len: int} $hdr */
                    $hdr = unpack('Nopt/Nlen', substr($buffer, 8, 8));
                    $frameLen = 16 + $hdr['len'];
                    if (strlen($buffer) < $frameLen) {
                        return;
                    }
                    $optData = substr($buffer, 16, $hdr['len']);
                    $buffer = substr($buffer, $frameLen);

                    $region = $this->pool->regionInfo($this->regionId);
                    $size = $region !== null ? (int) $region['size_bytes'] : 0;
                    $txFlags = self::FLAG_HAS_FLAGS | self::FLAG_SEND_FLUSH | self::FLAG_SEND_TRIM | self::FLAG_SEND_WRITE_ZEROES;

                    if ($hdr['opt'] === self::OPT_LIST) {
                        $conn->write(self::optionReply(self::OPT_LIST, self::REP_SERVER, pack('N', strlen($this->exportName)) . $this->exportName));
                        $conn->write(self::optionReply(self::OPT_LIST, self::REP_ACK, ''));
                    } elseif ($hdr['opt'] === self::OPT_EXPORT_NAME) {
                        if ($optData !== '' && $optData !== $this->exportName) {
                            $conn->close();

                            return;
                        }
                        $reply = pack('Jn', $size, $txFlags);
                        if (($clientFlags & self::HANDSHAKE_NO_ZEROES) === 0) {
                            $reply .= str_repeat("\0", 124);
                        }
                        $conn->write($reply);
                        $phase = 'transmission';
                    } elseif ($hdr['opt'] === self::OPT_INFO || $hdr['opt'] === self::OPT_GO) {
                        $name = '';
                        if (strlen($optData) >= 4) {
                            /** @var array{1: int} $nl */
                            $nl = unpack('N', substr($optData, 0, 4));
                            $name = substr($optData, 4, $nl[1]);
                        }
                        if ($name !== '' && $name !== $this->exportName) {
                            $conn->write(self::optionReply($hdr['opt'], self::REP_ERR_UNKNOWN, 'unknown export'));
                        } else {
                            $infoPayload = pack('nJn', self::INFO_EXPORT, $size, $txFlags);
                            $conn->write(self::optionReply($hdr['opt'], self::REP_INFO, $infoPayload));
                            $conn->write(self::optionReply($hdr['opt'], self::REP_ACK, ''));
                            if ($hdr['opt'] === self::OPT_GO) {
                                $phase = 'transmission';
                            }
                        }
                    } elseif ($hdr['opt'] === self::OPT_ABORT) {
                        $conn->write(self::optionReply(self::OPT_ABORT, self::REP_ACK, ''));
                        $conn->end();

                        return;
                    } else {
                        $conn->write(self::optionReply($hdr['opt'], self::REP_ERR_UNSUP, 'unsupported option'));
                    }
                    continue;
                }

                // Transmission phase
                if (strlen($buffer) < 28) {
                    return;
                }
                /** @var array{magic: int, flags: int, type: int, handle: string, offset: int, len: int} $req */
                $req = unpack('Nmagic/nflags/ntype/a8handle/Joffset/Nlen', substr($buffer, 0, 28));
                if ($req['magic'] !== self::REQ_MAGIC) {
                    $conn->close();

                    return;
                }
                $payloadLen = $req['type'] === self::CMD_WRITE ? $req['len'] : 0;
                $totalLen = 28 + $payloadLen;
                if (strlen($buffer) < $totalLen) {
                    return;
                }
                $payload = $payloadLen > 0 ? substr($buffer, 28, $payloadLen) : '';
                $buffer = substr($buffer, $totalLen);

                if ($req['type'] === self::CMD_DISC) {
                    $txChain->then(static function () use ($conn): void {
                        $conn->end();
                    });

                    return;
                }

                $txChain = $txChain->then(function () use ($conn, $req, $payload): PromiseInterface {
                    try {
                        if ($req['type'] === self::CMD_READ) {
                            return $this->pool->readRange($this->regionId, $req['offset'], $req['len'])->then(
                                static function (string $bytes) use ($conn, $req): void {
                                    $conn->write(pack('NNa8', self::TRANS_REPLY_MAGIC, 0, $req['handle']) . $bytes);
                                },
                                static function (Throwable $_) use ($conn, $req): void {
                                    $conn->write(pack('NNa8', self::TRANS_REPLY_MAGIC, 5, $req['handle']));
                                }
                            );
                        }
                        if ($req['type'] === self::CMD_WRITE) {
                            return $this->pool->writeRange($this->regionId, $req['offset'], $payload)->then(
                                static function () use ($conn, $req): void {
                                    $conn->write(pack('NNa8', self::TRANS_REPLY_MAGIC, 0, $req['handle']));
                                },
                                static function (Throwable $_) use ($conn, $req): void {
                                    $conn->write(pack('NNa8', self::TRANS_REPLY_MAGIC, 5, $req['handle']));
                                }
                            );
                        }
                        if ($req['type'] === self::CMD_TRIM || $req['type'] === self::CMD_WRITE_ZEROES) {
                            if ($req['len'] === 0) {
                                $conn->write(pack('NNa8', self::TRANS_REPLY_MAGIC, 0, $req['handle']));

                                return resolve(null);
                            }

                            return $this->pool->writeRange($this->regionId, $req['offset'], str_repeat("\0", $req['len']))->then(
                                static function () use ($conn, $req): void {
                                    $conn->write(pack('NNa8', self::TRANS_REPLY_MAGIC, 0, $req['handle']));
                                },
                                static function (Throwable $_) use ($conn, $req): void {
                                    $conn->write(pack('NNa8', self::TRANS_REPLY_MAGIC, 5, $req['handle']));
                                }
                            );
                        }
                        if ($req['type'] === self::CMD_FLUSH) {
                            $conn->write(pack('NNa8', self::TRANS_REPLY_MAGIC, 0, $req['handle']));

                            return resolve(null);
                        }
                        $conn->write(pack('NNa8', self::TRANS_REPLY_MAGIC, 22, $req['handle'])); // EINVAL

                        return resolve(null);
                    } catch (Throwable) {
                        $conn->write(pack('NNa8', self::TRANS_REPLY_MAGIC, 5, $req['handle']));

                        return resolve(null);
                    }
                });
            }
        });
    }

    private static function optionReply(int $option, int $replyType, string $data): string
    {
        return pack('JNNN', self::REPLY_MAGIC, $option, $replyType, strlen($data)) . $data;
    }

    public static function assertLoopbackUri(string $uri): void
    {
        $stripped = preg_replace('/^tcp:\/\//i', '', $uri) ?? $uri;
        if (str_starts_with($stripped, '127.0.0.1:') || str_starts_with($stripped, '[::1]:')) {
            return;
        }
        throw new RuntimeException('Block bridge must bind strictly to loopback (127.0.0.1 or [::1]).');
    }
}
