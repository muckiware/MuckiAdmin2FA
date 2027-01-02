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
namespace MuckiAdmin2FA\Enrolment;

/**
 * Data array for the core AbstractMailService::send of the plugin's notices (enrolment, address change).
 */
final class PluginMailData
{
    private function __construct()
    {
    }

    /**
     * salesChannelId and senderName must be present as keys: the 6.6 MailService reads both without isset.
     * Without a sales channel no header/footer is added; the sender address is core.basicInformation.email
     * (the core resolves it). Sender name: the shop name, otherwise the template's sender name.
     *
     * @return array<string, mixed>
     */
    public static function build(
        string $address,
        string $name,
        EnrolmentMailTemplate $template,
        string $shopName,
    ): array {
        return [
            'recipients' => [trim($address) => $name],
            'senderName' => self::senderName($template, $shopName),
            'salesChannelId' => null,
            'subject' => $template->subject,
            'contentHtml' => $template->contentHtml,
            'contentPlain' => $template->contentPlain,
        ];
    }

    public static function senderName(EnrolmentMailTemplate $template, string $shopName): string
    {
        $shopName = trim($shopName);

        return $shopName !== '' ? $shopName : ($template->senderName ?? '');
    }
}
