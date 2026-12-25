<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Ram\Cache;

use InvalidArgumentException;
use Psr\SimpleCache\InvalidArgumentException as PsrInvalidArgumentException;

/**
 * Raised when a cache key violates ReactPHP or PSR-16 key constraints.
 */
final class InvalidCacheKeyException extends InvalidArgumentException implements PsrInvalidArgumentException
{
}
