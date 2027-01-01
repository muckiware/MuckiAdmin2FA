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
 * One translation of the mail template mucki_admin_2fa.method_enrolled (Twig sources, rendered by the core).
 */
final readonly class EnrolmentMailTemplate
{
    public function __construct(
        public string $subject,
        public string $contentHtml,
        public string $contentPlain,
        public ?string $senderName,
    ) {
    }
}
