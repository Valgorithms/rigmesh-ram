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
 * Loopback-only RFC 7143 iSCSI target server backed by a VirtualRamPool region.
 * Lets Windows's built-in Microsoft iSCSI Initiator attach pooled remote RAM without unsigned kernel drivers.
 */
final class IscsiBlockServer
{
    public const int BLOCK_SIZE = 512;

    private const int OP_NOP_OUT = 0x00;
    private const int OP_SCSI_CMD = 0x01;
    private const int OP_LOGIN_REQ = 0x03;
    private const int OP_TEXT_REQ = 0x04;
    private const int OP_SCSI_DATA_OUT = 0x05;
    private const int OP_LOGOUT_REQ = 0x06;

    private const int OP_NOP_IN = 0x20;
    private const int OP_SCSI_RESP = 0x21;
    private const int OP_LOGIN_RESP = 0x23;
    private const int OP_TEXT_RESP = 0x24;
    private const int OP_SCSI_DATA_IN = 0x25;
    private const int OP_LOGOUT_RESP = 0x26;
    private const int OP_R2T = 0x31;

    private const int MAX_RECV_DATA_SEG = 65_536;

    private readonly LoopInterface $loop;
    private ?SocketServer $server = null;
    private int $nextTsih = 1;

    public function __construct(
        private readonly VirtualRamPool $pool,
        private readonly string $regionId,
        private readonly string $targetIqn = 'iqn.2026-12.com.valgorithms:rigmesh-ram0',
        ?LoopInterface $loop = null,
    ) {
        $this->loop = $loop ?? Loop::get();
    }

    public function listen(string $uri = '127.0.0.1:0'): string
    {
        NbdBlockServer::assertLoopbackUri($uri);
        if ($this->pool->regionInfo($this->regionId) === null) {
            throw new RuntimeException("iSCSI target region '{$this->regionId}' does not exist.");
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
        $buffer = '';
        $statSn = 1;
        $expCmdSn = 1;
        $tsih = 0;
        $chain = resolve(null);

        /**
         * Pending R2T write commands keyed by Target Transfer Tag (TTT).
         * @var array<int, array{itt: int, offset: int, expected: int, buf: string, lun: string}>
         */
        $pendingWrites = [];
        $nextTtt = 1;

        $conn->on('data', function (string $chunk) use ($conn, &$buffer, &$statSn, &$expCmdSn, &$tsih, &$chain, &$pendingWrites, &$nextTtt): void {
            $buffer .= $chunk;

            while (strlen($buffer) >= 48) {
                $bhs = substr($buffer, 0, 48);
                $opcode = ord($bhs[0]) & 0x3F;
                $flags = ord($bhs[1]);
                $ahsWords = ord($bhs[4]);
                $dataLen = (ord($bhs[5]) << 16) | (ord($bhs[6]) << 8) | ord($bhs[7]);
                $ahsBytes = $ahsWords * 4;
                $paddedDataLen = ($dataLen + 3) & ~3;
                $totalPduLen = 48 + $ahsBytes + $paddedDataLen;

                if (strlen($buffer) < $totalPduLen) {
                    return;
                }

                $data = $dataLen > 0 ? substr($buffer, 48 + $ahsBytes, $dataLen) : '';
                $buffer = substr($buffer, $totalPduLen);

                $lun = substr($bhs, 8, 8);
                /** @var array{1: int} $ittArr */
                $ittArr = unpack('N', substr($bhs, 16, 4));
                $itt = $ittArr[1];
                /** @var array{1: int} $cmdSnArr */
                $cmdSnArr = unpack('N', substr($bhs, 24, 4));
                $cmdSn = $cmdSnArr[1];
                if ($cmdSn >= $expCmdSn && $opcode !== self::OP_SCSI_DATA_OUT) {
                    $expCmdSn = $cmdSn + 1;
                }

                if ($opcode === self::OP_LOGIN_REQ) {
                    $isid = substr($bhs, 8, 6);
                    $transit = ($flags & 0x80) !== 0;
                    $csg = ($flags >> 2) & 0x03;
                    $nsg = $flags & 0x03;
                    $kv = self::parseKv($data);
                    $respKv = [];
                    if ($csg === 0) {
                        $respKv['TargetPortalGroupTag'] = '1';
                        $respKv['AuthMethod'] = 'None';
                    } else {
                        $respKv['HeaderDigest'] = 'None';
                        $respKv['DataDigest'] = 'None';
                        $respKv['MaxRecvDataSegmentLength'] = (string) self::MAX_RECV_DATA_SEG;
                        $respKv['ImmediateData'] = 'Yes';
                        $respKv['InitialR2T'] = 'No';
                        $respKv['FirstBurstLength'] = (string) self::MAX_RECV_DATA_SEG;
                        $respKv['MaxBurstLength'] = '262144';
                        $respKv['DataPDUInOrder'] = 'Yes';
                        $respKv['DataSequenceInOrder'] = 'Yes';
                        $respKv['ErrorRecoveryLevel'] = '0';
                        $respKv['MaxConnections'] = '1';
                        $respKv['DefaultTime2Wait'] = '2';
                        $respKv['DefaultTime2Retain'] = '0';
                        $respKv['MaxOutstandingR2T'] = '1';
                    }
                    if ($transit && $nsg === 3 && $tsih === 0) {
                        $tsih = $this->nextTsih++;
                    }
                    $respFlags = ($transit ? 0x80 : 0x00) | ($csg << 2) | $nsg;
                    $respData = isset($kv['SessionType']) && $kv['SessionType'] === 'Discovery' && $csg === 1
                        ? self::encodeKv(['HeaderDigest' => 'None', 'DataDigest' => 'None', 'MaxRecvDataSegmentLength' => (string) self::MAX_RECV_DATA_SEG])
                        : self::encodeKv($respKv);
                    $respBhs = self::makeBhs(
                        opcode: self::OP_LOGIN_RESP,
                        flags: $respFlags,
                        dataLen: strlen($respData),
                        lunOrIsid: $isid . pack('n', $tsih),
                        itt: $itt,
                        statSn: $statSn++,
                        expCmdSn: $expCmdSn,
                        maxCmdSn: $expCmdSn + 16,
                    );
                    $conn->write(self::padPdu($respBhs, $respData));
                    continue;
                }

                if ($opcode === self::OP_TEXT_REQ) {
                    $kv = self::parseKv($data);
                    $addr = (string) ($this->address() ?? '127.0.0.1:3260');
                    $hostPort = preg_replace('/^tcp:\/\//i', '', $addr) ?? '127.0.0.1:3260';
                    $respData = '';
                    if (($kv['SendTargets'] ?? '') === 'All' || ($kv['SendTargets'] ?? '') === $this->targetIqn) {
                        $respData = "TargetName={$this->targetIqn}\0TargetAddress={$hostPort},1\0";
                    }
                    $respBhs = self::makeBhs(
                        opcode: self::OP_TEXT_RESP,
                        flags: 0x80,
                        dataLen: strlen($respData),
                        lunOrIsid: $lun,
                        itt: $itt,
                        ttt: 0xFFFFFFFF,
                        statSn: $statSn++,
                        expCmdSn: $expCmdSn,
                        maxCmdSn: $expCmdSn + 16,
                    );
                    $conn->write(self::padPdu($respBhs, $respData));
                    continue;
                }

                if ($opcode === self::OP_NOP_OUT) {
                    $respBhs = self::makeBhs(
                        opcode: self::OP_NOP_IN,
                        flags: 0x80,
                        dataLen: 0,
                        lunOrIsid: $lun,
                        itt: $itt,
                        ttt: 0xFFFFFFFF,
                        statSn: $statSn++,
                        expCmdSn: $expCmdSn,
                        maxCmdSn: $expCmdSn + 16,
                    );
                    $conn->write($respBhs);
                    continue;
                }

                if ($opcode === self::OP_LOGOUT_REQ) {
                    $respBhs = self::makeBhs(
                        opcode: self::OP_LOGOUT_RESP,
                        flags: 0x80,
                        dataLen: 0,
                        lunOrIsid: str_repeat("\0", 8),
                        itt: $itt,
                        statSn: $statSn++,
                        expCmdSn: $expCmdSn,
                        maxCmdSn: $expCmdSn + 16,
                    );
                    $conn->end($respBhs);

                    return;
                }

                if ($opcode === self::OP_SCSI_DATA_OUT) {
                    /** @var array{ttt: int, bufOff: int} $extra */
                    $extra = unpack('Nttt/N_r/N_d/NbufOff', substr($bhs, 20, 16));
                    $ttt = $extra['ttt'];
                    if (!isset($pendingWrites[$ttt])) {
                        continue;
                    }
                    $pendingWrites[$ttt]['buf'] .= $data;
                    if (strlen($pendingWrites[$ttt]['buf']) >= $pendingWrites[$ttt]['expected']) {
                        $pw = $pendingWrites[$ttt];
                        unset($pendingWrites[$ttt]);
                        $chain = $chain->then(function () use ($conn, $pw, &$statSn, &$expCmdSn): PromiseInterface {
                            return $this->pool->writeRange($this->regionId, $pw['offset'], substr($pw['buf'], 0, $pw['expected']))->then(
                                static function () use ($conn, $pw, &$statSn, &$expCmdSn): void {
                                    $resp = self::makeScsiResponse($pw['itt'], 0x00, $statSn++, $expCmdSn, $expCmdSn + 16);
                                    $conn->write($resp);
                                },
                                static function (Throwable $_) use ($conn, $pw, &$statSn, &$expCmdSn): void {
                                    $resp = self::makeScsiResponse($pw['itt'], 0x02, $statSn++, $expCmdSn, $expCmdSn + 16);
                                    $conn->write($resp);
                                }
                            );
                        });
                    }
                    continue;
                }

                if ($opcode === self::OP_SCSI_CMD) {
                    /** @var array{1: int} $expLenArr */
                    $expLenArr = unpack('N', substr($bhs, 20, 4));
                    $expectedTransferLen = $expLenArr[1];
                    $cdb = substr($bhs, 32, 16);
                    $scsiOp = ord($cdb[0]);

                    $chain = $chain->then(function () use ($conn, $scsiOp, $cdb, $lun, $itt, $data, $expectedTransferLen, &$statSn, &$expCmdSn, &$pendingWrites, &$nextTtt): PromiseInterface {
                        return $this->handleScsiCommand(
                            conn: $conn,
                            scsiOp: $scsiOp,
                            cdb: $cdb,
                            lun: $lun,
                            itt: $itt,
                            immediateData: $data,
                            expectedTransferLen: $expectedTransferLen,
                            statSn: $statSn,
                            expCmdSn: $expCmdSn,
                            pendingWrites: $pendingWrites,
                            nextTtt: $nextTtt,
                        );
                    });
                }
            }
        });
    }

    /**
     * @param array<int, array{itt: int, offset: int, expected: int, buf: string, lun: string}> $pendingWrites
     * @return PromiseInterface<null>
     */
    private function handleScsiCommand(
        ConnectionInterface $conn,
        int $scsiOp,
        string $cdb,
        string $lun,
        int $itt,
        string $immediateData,
        int $expectedTransferLen,
        int &$statSn,
        int &$expCmdSn,
        array &$pendingWrites,
        int &$nextTtt,
    ): PromiseInterface {
        $region = $this->pool->regionInfo($this->regionId);
        $sizeBytes = $region !== null ? (int) $region['size_bytes'] : 0;
        $totalBlocks = intdiv($sizeBytes, self::BLOCK_SIZE);
        $lastLba = max(0, $totalBlocks - 1);

        // TEST UNIT READY / SYNCHRONIZE CACHE(10)
        if ($scsiOp === 0x00 || $scsiOp === 0x35) {
            $conn->write(self::makeScsiResponse($itt, 0x00, $statSn++, $expCmdSn, $expCmdSn + 16));

            return resolve(null);
        }

        // REPORT LUNS
        if ($scsiOp === 0xA0) {
            $payload = pack('NN', 8, 0) . str_repeat("\0", 8);
            $conn->write(self::makeDataIn($itt, $payload, $statSn++, $expCmdSn, $expCmdSn + 16));

            return resolve(null);
        }

        // INQUIRY
        if ($scsiOp === 0x12) {
            $evpd = (ord($cdb[1]) & 0x01) !== 0;
            $pageCode = ord($cdb[2]);
            if (!$evpd) {
                $inq = str_repeat("\0", 36);
                $inq[0] = "\x00"; // Direct-access block device
                $inq[2] = "\x05"; // SPC-3
                $inq[3] = "\x02"; // Response data format 2
                $inq[4] = chr(31);
                $inq = substr_replace($inq, 'RIGMESH ', 8, 8);
                $inq = substr_replace($inq, 'VIRTUAL RAM     ', 16, 16);
                $inq = substr_replace($inq, '0001', 32, 4);
                $conn->write(self::makeDataIn($itt, $inq, $statSn++, $expCmdSn, $expCmdSn + 16));
            } elseif ($pageCode === 0x00) {
                $vpd = "\x00\x00\x00\x03\x00\x80\x83";
                $conn->write(self::makeDataIn($itt, $vpd, $statSn++, $expCmdSn, $expCmdSn + 16));
            } elseif ($pageCode === 0x80) {
                $serial = substr(str_pad($this->regionId, 16, ' '), 0, 16);
                $vpd = "\x00\x80\x00\x10" . $serial;
                $conn->write(self::makeDataIn($itt, $vpd, $statSn++, $expCmdSn, $expCmdSn + 16));
            } else {
                $idBytes = $this->targetIqn;
                $desc = pack('CCCC', 0x03, 0x08, 0x00, strlen($idBytes)) . $idBytes;
                $vpd = pack('CCn', 0x00, 0x83, strlen($desc)) . $desc;
                $conn->write(self::makeDataIn($itt, $vpd, $statSn++, $expCmdSn, $expCmdSn + 16));
            }

            return resolve(null);
        }

        // READ CAPACITY(10)
        if ($scsiOp === 0x25) {
            $payload = pack('NN', min(0xFFFFFFFF, $lastLba), self::BLOCK_SIZE);
            $conn->write(self::makeDataIn($itt, $payload, $statSn++, $expCmdSn, $expCmdSn + 16));

            return resolve(null);
        }

        // READ CAPACITY(16) (SERVICE ACTION IN 0x9E / 0x10)
        if ($scsiOp === 0x9E && (ord($cdb[1]) & 0x1F) === 0x10) {
            $payload = pack('JN', $lastLba, self::BLOCK_SIZE) . str_repeat("\0", 20);
            $conn->write(self::makeDataIn($itt, $payload, $statSn++, $expCmdSn, $expCmdSn + 16));

            return resolve(null);
        }

        // MODE SENSE(6)
        if ($scsiOp === 0x1A) {
            $payload = "\x03\x00\x00\x00";
            $conn->write(self::makeDataIn($itt, $payload, $statSn++, $expCmdSn, $expCmdSn + 16));

            return resolve(null);
        }

        // READ(10) / READ(16)
        if ($scsiOp === 0x28 || $scsiOp === 0x88) {
            if ($scsiOp === 0x28) {
                /** @var array{lba: int, blocks: int} $p */
                $p = unpack('Nlba', substr($cdb, 2, 4));
                /** @var array{1: int} $bc */
                $bc = unpack('n', substr($cdb, 7, 2));
                $lba = $p['lba'];
                $blocks = $bc[1];
            } else {
                /** @var array{lba: int, blocks: int} $p */
                $p = unpack('Jlba/Nblocks', substr($cdb, 2, 12));
                $lba = $p['lba'];
                $blocks = $p['blocks'];
            }
            $offset = $lba * self::BLOCK_SIZE;
            $len = $blocks * self::BLOCK_SIZE;

            return $this->pool->readRange($this->regionId, $offset, $len)->then(
                static function (string $bytes) use ($conn, $itt, &$statSn, &$expCmdSn): null {
                    $conn->write(self::makeDataIn($itt, $bytes, $statSn++, $expCmdSn, $expCmdSn + 16));

                    return null;
                },
                static function (Throwable $_) use ($conn, $itt, &$statSn, &$expCmdSn): null {
                    $conn->write(self::makeScsiResponse($itt, 0x02, $statSn++, $expCmdSn, $expCmdSn + 16));

                    return null;
                }
            );
        }

        // WRITE(10) / WRITE(16)
        if ($scsiOp === 0x2A || $scsiOp === 0x8A) {
            if ($scsiOp === 0x2A) {
                /** @var array{lba: int} $p */
                $p = unpack('Nlba', substr($cdb, 2, 4));
                /** @var array{1: int} $bc */
                $bc = unpack('n', substr($cdb, 7, 2));
                $lba = $p['lba'];
                $blocks = $bc[1];
            } else {
                /** @var array{lba: int, blocks: int} $p */
                $p = unpack('Jlba/Nblocks', substr($cdb, 2, 12));
                $lba = $p['lba'];
                $blocks = $p['blocks'];
            }
            $offset = $lba * self::BLOCK_SIZE;
            $totalWriteLen = max($expectedTransferLen, $blocks * self::BLOCK_SIZE);
            if ($totalWriteLen === 0) {
                $conn->write(self::makeScsiResponse($itt, 0x00, $statSn++, $expCmdSn, $expCmdSn + 16));

                return resolve(null);
            }

            if (strlen($immediateData) >= $totalWriteLen) {
                return $this->pool->writeRange($this->regionId, $offset, substr($immediateData, 0, $totalWriteLen))->then(
                    static function () use ($conn, $itt, &$statSn, &$expCmdSn): null {
                        $conn->write(self::makeScsiResponse($itt, 0x00, $statSn++, $expCmdSn, $expCmdSn + 16));

                        return null;
                    },
                    static function (Throwable $_) use ($conn, $itt, &$statSn, &$expCmdSn): null {
                        $conn->write(self::makeScsiResponse($itt, 0x02, $statSn++, $expCmdSn, $expCmdSn + 16));

                        return null;
                    }
                );
            }

            $ttt = $nextTtt++;
            $received = strlen($immediateData);
            $pendingWrites[$ttt] = [
                'itt' => $itt,
                'offset' => $offset,
                'expected' => $totalWriteLen,
                'buf' => $immediateData,
                'lun' => $lun,
            ];
            $r2t = self::makeBhs(
                opcode: self::OP_R2T,
                flags: 0x80,
                dataLen: 0,
                lunOrIsid: $lun,
                itt: $itt,
                ttt: $ttt,
                statSn: $statSn++,
                expCmdSn: $expCmdSn,
                maxCmdSn: $expCmdSn + 16,
                r2tSn: 0,
                bufferOffset: $received,
                desiredTransferLen: $totalWriteLen - $received,
            );
            $conn->write($r2t);

            return resolve(null);
        }

        // Unsupported SCSI opcode: CHECK CONDITION
        $conn->write(self::makeScsiResponse($itt, 0x02, $statSn++, $expCmdSn, $expCmdSn + 16));

        return resolve(null);
    }

    private static function makeBhs(
        int $opcode,
        int $flags,
        int $dataLen,
        string $lunOrIsid,
        int $itt,
        int $ttt = 0xFFFFFFFF,
        int $statSn = 1,
        int $expCmdSn = 1,
        int $maxCmdSn = 17,
        int $r2tSn = 0,
        int $bufferOffset = 0,
        int $desiredTransferLen = 0,
        int $status = 0,
    ): string {
        $lenBytes = chr(($dataLen >> 16) & 0xFF) . chr(($dataLen >> 8) & 0xFF) . chr($dataLen & 0xFF);
        $bhs = chr($opcode) . chr($flags) . chr(0) . chr($status) . chr(0) . $lenBytes;
        $bhs .= str_pad(substr($lunOrIsid, 0, 8), 8, "\0");
        $bhs .= pack('NNNNNNN', $itt, $ttt, $statSn, $expCmdSn, $maxCmdSn, $r2tSn, $bufferOffset);
        $bhs .= pack('N', $desiredTransferLen);

        return substr(str_pad($bhs, 48, "\0"), 0, 48);
    }

    private static function makeDataIn(int $itt, string $payload, int $statSn, int $expCmdSn, int $maxCmdSn): string
    {
        $bhs = self::makeBhs(
            opcode: self::OP_SCSI_DATA_IN,
            flags: 0x81, // F | S (final PDU carrying GOOD status)
            dataLen: strlen($payload),
            lunOrIsid: str_repeat("\0", 8),
            itt: $itt,
            ttt: 0xFFFFFFFF,
            statSn: $statSn,
            expCmdSn: $expCmdSn,
            maxCmdSn: $maxCmdSn,
            status: 0x00,
        );

        return self::padPdu($bhs, $payload);
    }

    private static function makeScsiResponse(int $itt, int $status, int $statSn, int $expCmdSn, int $maxCmdSn): string
    {
        return self::makeBhs(
            opcode: self::OP_SCSI_RESP,
            flags: 0x80,
            dataLen: 0,
            lunOrIsid: str_repeat("\0", 8),
            itt: $itt,
            ttt: 0xFFFFFFFF,
            statSn: $statSn,
            expCmdSn: $expCmdSn,
            maxCmdSn: $maxCmdSn,
            status: $status,
        );
    }

    private static function padPdu(string $bhs, string $data): string
    {
        $pad = (4 - (strlen($data) % 4)) % 4;

        return $bhs . $data . ($pad > 0 ? str_repeat("\0", $pad) : '');
    }

    /**
     * @return array<string, string>
     */
    private static function parseKv(string $data): array
    {
        $out = [];
        foreach (explode("\0", $data) as $pair) {
            if ($pair === '' || !str_contains($pair, '=')) {
                continue;
            }
            [$k, $v] = explode('=', $pair, 2);
            $out[$k] = $v;
        }

        return $out;
    }

    /**
     * @param array<string, string> $kv
     */
    private static function encodeKv(array $kv): string
    {
        $out = '';
        foreach ($kv as $k => $v) {
            $out .= "{$k}={$v}\0";
        }

        return $out;
    }
}
