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
namespace MuckiAdmin2FA\Management;

/**
 * The few user columns the management layer needs.
 */
final readonly class UserInfo
{
    public function __construct(
        public string $id,
        public string $username,
        public ?string $email,
        public bool $admin,
    ) {
    }

    /**
     * Label shown in the authenticator app.
     */
    public function label(): string
    {
        return $this->username !== '' ? $this->username : (string) $this->email;
    }
}
