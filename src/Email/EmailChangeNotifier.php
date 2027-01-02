<?php declare(strict_types=1);
/**
 * MuckiAdmin2FA
 *
 * @category   SW6 Plugin
 * @package    MuckiAdmin2FA
 * @copyright  Copyright (c) 2027 by Muckiware
 * @license    MIT
 * @author     Muckiware
 *
 */
namespace MuckiAdmin2FA\Email;

use MuckiAdmin2FA\Audit\AuditEvent;
use MuckiAdmin2FA\Audit\AuditLogger;
use MuckiAdmin2FA\Enrolment\EnrolmentMailSource;
use MuckiAdmin2FA\Enrolment\EnrolmentMailTemplate;
use MuckiAdmin2FA\Enrolment\EnrolmentRecipient;
use MuckiAdmin2FA\Enrolment\PluginMailData;
use MuckiAdmin2FA\Migration\Migration1798887660EmailMailTemplates;
use MuckiAdmin2FA\Service\Clock;
use MuckiAdmin2FA\Service\Settings;
use Shopware\Core\Content\Mail\Service\AbstractMailService;
use Shopware\Core\Framework\Context;

/**
 * Best-effort notice after the address of a user with a usable e-mail method changed: logs
 * email_method_invalidated and mails the OLD address (template mucki_admin_2fa.email_changed, user's admin locale,
 * core MailService, async is fine). The method row is not touched, UsableMethods derives the invalidity. Never
 * throws; logs contain the user id and at most an exception class, never an address.
 */
final readonly class EmailChangeNotifier
{
    public const MAIL_TEMPLATE_TYPE = Migration1798887660EmailMailTemplates::EMAIL_CHANGED_TYPE;

    public function __construct(
        private EnrolmentMailSource $source,
        private AbstractMailService $mailService,
        private Settings $settings,
        private AuditLogger $audit,
        private Clock $clock,
    ) {
    }

    public function notify(string $userId, string $oldEmail): void
    {
        try {
            $this->audit->log(AuditEvent::EmailMethodInvalidated, ['user' => $userId, 'reason' => 'address_changed']);
            if (trim($oldEmail) === '') {
                return;
            }
            $this->sendMail($userId, $oldEmail);
        } catch (\Throwable $e) {
            $this->failed($userId, $e::class);
        }
    }

    private function sendMail(string $userId, string $oldEmail): void
    {
        $recipient = $this->source->recipient($userId);
        if ($recipient === null) {
            $this->failed($userId, 'no_user');

            return;
        }
        $template = $this->source->template($recipient->localeCode, self::MAIL_TEMPLATE_TYPE);
        if ($template === null) {
            $this->failed($userId, 'no_template');

            return;
        }

        $shopName = $this->settings->getShopName();
        $sent = $this->mailService->send(
            PluginMailData::build($oldEmail, $recipient->displayName(), $template, $shopName),
            Context::createDefaultContext(),
            $this->templateData($recipient, $template, $shopName)
        );
        if ($sent === null) {
            $this->failed($userId, 'not_sent');
        }
    }

    /**
     * Every variable is always set (the core renders with strict variables); deliberately without the new address.
     * "sensitive" keeps the personal data out of the core mail error log (6.7; 6.6 ignores the key).
     *
     * @return array<string, string|true>
     */
    private function templateData(EnrolmentRecipient $recipient, EnrolmentMailTemplate $template, string $shop): array
    {
        return [
            'eventName' => self::MAIL_TEMPLATE_TYPE,
            'firstName' => $recipient->firstName,
            'lastName' => $recipient->lastName,
            'username' => $recipient->username,
            'changedAtUtc' => $this->clock->now()->setTimezone(new \DateTimeZone('UTC'))->format('Y-m-d H:i:s'),
            'shopName' => PluginMailData::senderName($template, $shop),
            'sensitive' => true,
        ];
    }

    private function failed(string $userId, string $reason): void
    {
        $this->audit->log(AuditEvent::EmailChangeMailFailed, ['user' => $userId, 'reason' => $reason]);
    }
}
