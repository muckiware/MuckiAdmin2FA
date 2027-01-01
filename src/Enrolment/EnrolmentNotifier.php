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

use MuckiAdmin2FA\Audit\AuditEvent;
use MuckiAdmin2FA\Audit\AuditLogger;
use MuckiAdmin2FA\Migration\Migration1798801260EnrolmentMailTemplate;
use MuckiAdmin2FA\Persistence\MethodRecord;
use MuckiAdmin2FA\Persistence\MethodStorage;
use MuckiAdmin2FA\Service\Settings;
use Shopware\Core\Content\Mail\Service\AbstractMailService;
use Shopware\Core\Framework\Context;

/**
 * Writes the audit log line of a newly confirmed method and mails the user (template
 * mucki_admin_2fa.method_enrolled, sent directly, no flow). Reads everything from the stored method row, so the
 * mail shows exactly what the audit columns hold. Never throws: a broken mail must not break a login or setup.
 * Logs never contain secrets, codes or the e-mail address; a failure is logged with the exception class only.
 */
final readonly class EnrolmentNotifier implements EnrolmentNotification
{
    public const MAIL_TEMPLATE_TYPE = Migration1798801260EnrolmentMailTemplate::MAIL_TEMPLATE_TYPE;

    public function __construct(
        private MethodStorage $methods,
        private EnrolmentMailSource $source,
        private AbstractMailService $mailService,
        private Settings $settings,
        private AuditLogger $audit,
    ) {
    }

    public function notify(string $userId, string $methodId): void
    {
        try {
            $method = $this->methods->find($userId, $methodId);
            if ($method === null || $method->confirmedAt === null) {
                return;
            }
            $this->audit->log(AuditEvent::MethodEnrolled, [
                'user' => $userId,
                'method' => $method->type,
                'via' => (string) $method->confirmedVia,
                'ip' => (string) $method->confirmedIp,
            ]);
            if ($this->settings->isEnrolmentNotificationEnabled()) {
                $this->sendMail($userId, $method);
            }
        } catch (\Throwable $e) {
            $this->failed($userId, $e::class);
        }
    }

    private function sendMail(string $userId, MethodRecord $method): void
    {
        $recipient = $this->source->recipient($userId);
        if ($recipient === null || $recipient->email === null || trim($recipient->email) === '') {
            $this->audit->log(AuditEvent::EnrolmentMailSkipped, ['user' => $userId, 'reason' => 'no_email']);

            return;
        }
        $template = $this->source->template($recipient->localeCode);
        if ($template === null) {
            $this->failed($userId, 'no_template');

            return;
        }

        $sent = $this->mailService->send(
            $this->mailData($recipient, $template),
            Context::createDefaultContext(),
            $this->templateData($recipient, $method)
        );
        if ($sent === null) {
            $this->failed($userId, 'not_sent');

            return;
        }
        $this->audit->log(AuditEvent::EnrolmentMailSent, ['user' => $userId]);
    }

    /**
     * salesChannelId and senderName must be present as keys: the 6.6 MailService reads both without isset.
     * Without a sales channel no header/footer is added; the sender address is core.basicInformation.email
     * (the core resolves it).
     *
     * @return array<string, mixed>
     */
    private function mailData(EnrolmentRecipient $recipient, EnrolmentMailTemplate $template): array
    {
        $shopName = trim($this->settings->getShopName());

        return [
            'recipients' => [trim((string) $recipient->email) => $recipient->displayName()],
            'senderName' => $shopName !== '' ? $shopName : ($template->senderName ?? ''),
            'salesChannelId' => null,
            'subject' => $template->subject,
            'contentHtml' => $template->contentHtml,
            'contentPlain' => $template->contentPlain,
        ];
    }

    /**
     * Every variable is always set (the core renders with strict variables). The HTML part is rendered with
     * autoescape "html" by the core, the plain part without escaping. "sensitive" keeps the personal data out of
     * the core mail error log (6.7 MailLogData::isSensitive; 6.6 ignores the key).
     *
     * @return array<string, string|true>
     */
    private function templateData(EnrolmentRecipient $recipient, MethodRecord $method): array
    {
        $at = ($method->confirmedAt ?? new \DateTimeImmutable())->setTimezone(new \DateTimeZone('UTC'));

        return [
            'eventName' => self::MAIL_TEMPLATE_TYPE,
            'firstName' => $recipient->firstName,
            'lastName' => $recipient->lastName,
            'username' => $recipient->username,
            'methodType' => $method->type,
            'methodName' => (string) $method->name,
            'enrolledAt' => $at->format(\DATE_ATOM),
            'enrolledAtUtc' => $at->format('Y-m-d H:i:s'),
            'ip' => (string) $method->confirmedIp,
            'userAgent' => (string) $method->confirmedUserAgent,
            'via' => (string) $method->confirmedVia,
            'sensitive' => true,
        ];
    }

    private function failed(string $userId, string $reason): void
    {
        $this->audit->log(AuditEvent::EnrolmentMailFailed, ['user' => $userId, 'reason' => $reason]);
    }
}
