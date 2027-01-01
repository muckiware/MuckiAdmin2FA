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
 * Data of the notification mail that comes from the database (seam for unit tests).
 */
interface EnrolmentMailSource
{
    public function recipient(string $userId): ?EnrolmentRecipient;

    /**
     * Translation of the mail template for the admin locale of the user (e.g. "de-DE"); falls back to the
     * system default language. null if the template type is missing.
     */
    public function template(?string $localeCode): ?EnrolmentMailTemplate;
}
