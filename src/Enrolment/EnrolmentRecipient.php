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
namespace MuckiAdmin2FA\Enrolment;

/**
 * Administration user who receives the enrolment notification.
 */
final readonly class EnrolmentRecipient
{
    public function __construct(
        public ?string $email,
        public string $firstName,
        public string $lastName,
        public string $username,
        public ?string $localeCode,
    ) {
    }

    public function displayName(): string
    {
        $name = trim($this->firstName . ' ' . $this->lastName);

        return $name !== '' ? $name : $this->username;
    }
}
