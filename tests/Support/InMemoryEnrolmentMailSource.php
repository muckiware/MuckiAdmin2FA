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
namespace MuckiAdmin2FA\tests\Support;

use MuckiAdmin2FA\Enrolment\EnrolmentMailSource;
use MuckiAdmin2FA\Enrolment\EnrolmentMailTemplate;
use MuckiAdmin2FA\Enrolment\EnrolmentRecipient;

/**
 * Fixed recipient/template per test; records the locale codes the template was requested for.
 */
final class InMemoryEnrolmentMailSource implements EnrolmentMailSource
{
    /** @var array<string, EnrolmentRecipient> */
    public array $recipients = [];

    public ?EnrolmentMailTemplate $template = null;

    /** @var list<string|null> */
    public array $requestedLocales = [];

    public function recipient(string $userId): ?EnrolmentRecipient
    {
        return $this->recipients[$userId] ?? null;
    }

    public function template(?string $localeCode): ?EnrolmentMailTemplate
    {
        $this->requestedLocales[] = $localeCode;

        return $this->template;
    }
}
