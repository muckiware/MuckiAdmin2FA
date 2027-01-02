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
namespace MuckiAdmin2FA\Email;

use MuckiAdmin2FA\Audit\AuditEvent;
use MuckiAdmin2FA\Audit\AuditLogger;
use MuckiAdmin2FA\Enrolment\EnrolmentMailSource;
use MuckiAdmin2FA\Enrolment\EnrolmentMailTemplate;
use MuckiAdmin2FA\Enrolment\EnrolmentRecipient;
use MuckiAdmin2FA\Migration\Migration1798887660EmailMailTemplates;
use MuckiAdmin2FA\Service\Settings;
use Shopware\Core\Framework\Adapter\Twig\StringTemplateRenderer;
use Shopware\Core\Framework\Context;
use Shopware\Core\System\SystemConfig\SystemConfigService;
use Symfony\Component\Mime\Address;

/**
 * Renders the login code mail (template mucki_admin_2fa.email_code in the user's admin locale) and hands it
 * synchronously to the mail transport, bypassing the core MailService/MailSender and their message bus. Mirrors what
 * the core does there: the delivery switches (disableDelivery, staging), the sender (basicInformation.email, else
 * mailerSettings.senderAddress) and the renderer (HTML part autoescaped, plain part not, strict variables). Never a
 * BCC to core.mailerSettings.deliveryAddress: it would receive valid login codes. Never throws; logs only the user id
 * and a reason or exception class, never the code or the address. A successful send is logged by the caller.
 */
final readonly class CodeMailer
{
    public const MAIL_TEMPLATE_TYPE = Migration1798887660EmailMailTemplates::EMAIL_CODE_TYPE;
    private const DISABLE_DELIVERY = 'core.mailerSettings.disableDelivery';
    private const STAGING = 'core.staging';

    public function __construct(
        private CodeTransport $transport,
        private EnrolmentMailSource $source,
        private StringTemplateRenderer $renderer,
        private SystemConfigService $config,
        private Settings $settings,
        private AuditLogger $audit,
    ) {
    }

    public function send(string $userId, string $code, int $validMinutes): CodeMailResult
    {
        try {
            $reason = $this->disabledReason();
            if ($reason !== null) {
                $this->audit->log(AuditEvent::EmailDeliveryDisabled, ['user' => $userId, 'reason' => $reason]);

                return CodeMailResult::Disabled;
            }

            return $this->sendToRecipient($userId, $code, $validMinutes);
        } catch (\Throwable $e) {
            return $this->failed($userId, $e::class, CodeMailResult::Failed);
        }
    }

    private function sendToRecipient(string $userId, string $code, int $validMinutes): CodeMailResult
    {
        $recipient = $this->source->recipient($userId);
        if ($recipient === null || trim((string) $recipient->email) === '') {
            return $this->failed($userId, 'no_recipient', CodeMailResult::NoRecipient);
        }
        $template = $this->source->template($recipient->localeCode, self::MAIL_TEMPLATE_TYPE);
        if ($template === null) {
            return $this->failed($userId, 'no_template', CodeMailResult::NoTemplate);
        }
        $sender = $this->senderAddress();
        if ($sender === null) {
            return $this->failed($userId, 'no_sender', CodeMailResult::Failed);
        }

        $this->transport->send($this->build($recipient, $template, $sender, [
            'code' => $code,
            'validMinutes' => $validMinutes,
        ]));

        return CodeMailResult::Sent;
    }

    /**
     * @param array{code: string, validMinutes: int} $values
     */
    private function build(
        EnrolmentRecipient $recipient,
        EnrolmentMailTemplate $template,
        string $sender,
        array $values,
    ): TwoFactorCodeEmail {
        $senderName = $this->senderName($template);
        $data = [
            'firstName' => $recipient->firstName,
            'lastName' => $recipient->lastName,
            'username' => $recipient->username,
            'code' => $values['code'],
            'validMinutes' => $values['validMinutes'],
            'shopName' => $senderName,
        ];
        $context = Context::createDefaultContext();

        return (new TwoFactorCodeEmail())
            ->from(new Address($sender, $senderName))
            ->to(new Address(trim((string) $recipient->email), $recipient->displayName()))
            ->subject($this->renderer->render($template->subject, $data, $context, false))
            ->html($this->renderer->render($template->contentHtml, $data, $context, true))
            ->text($this->renderer->render($template->contentPlain, $data, $context, false));
    }

    /**
     * 6.7 MailSender honours core.staging only with the container parameter disable_delivery_in_staging_mode; here
     * staging always disables code mails (both versions), the conservative choice.
     */
    private function disabledReason(): ?string
    {
        if ((bool) $this->config->get(self::DISABLE_DELIVERY)) {
            return 'disable_delivery';
        }

        return (bool) $this->config->get(self::STAGING) ? 'staging' : null;
    }

    private function senderAddress(): ?string
    {
        foreach (['core.basicInformation.email', 'core.mailerSettings.senderAddress'] as $key) {
            $value = $this->config->get($key);
            if (is_string($value) && trim($value) !== '') {
                return trim($value);
            }
        }

        return null;
    }

    /**
     * Shop name (also the shopName template variable); falls back to the sender name of the template.
     */
    private function senderName(EnrolmentMailTemplate $template): string
    {
        $shopName = $this->settings->getShopName();

        return $shopName !== '' ? $shopName : trim((string) $template->senderName);
    }

    private function failed(string $userId, string $reason, CodeMailResult $result): CodeMailResult
    {
        $this->audit->log(AuditEvent::EmailCodeFailed, ['user' => $userId, 'reason' => $reason]);

        return $result;
    }
}
