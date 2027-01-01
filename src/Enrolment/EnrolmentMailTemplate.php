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
 * One translation of a mail template of this plugin (Twig sources): mucki_admin_2fa.method_enrolled (rendered by the
 * core MailService) or mucki_admin_2fa.email_code (rendered by CodeMailer).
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
