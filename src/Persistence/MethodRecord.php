<?php declare(strict_types=1);
/**
 * MuckiAdmin2FA
 *
 * @category   SW6 Plugin
 * @package    MuckiAdmin2FA
 * @copyright  Copyright (c) 2026 by Muckiware
 * @license    MIT
 * @author     Muckiware
 *
 */
namespace MuckiAdmin2FA\Persistence;

/**
 * Row of a second factor method. The secret is an already encrypted blob.
 */
final readonly class MethodRecord
{
    public function __construct(
        public string $id,
        public string $userId,
        public string $type,
        public ?string $name,
        public string $secret,
        public ?\DateTimeImmutable $confirmedAt,
        public ?int $lastUsedStep,
        public ?\DateTimeImmutable $lastUsedAt,
        public \DateTimeImmutable $createdAt,
    ) {
    }
}
