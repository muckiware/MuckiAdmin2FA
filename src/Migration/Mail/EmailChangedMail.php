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
namespace MuckiAdmin2FA\Migration\Mail;

/**
 * Texts of the notice that the account's e-mail address changed and the e-mail method was switched off
 * (Migration1798887660EmailMailTemplates). Twig variables: firstName, lastName, username, changedAtUtc, shopName.
 * Deliberately without the new address (the mail goes to the old one). HTML part autoescaped, plain part not; no
 * block tags at line ends. Frozen with the migration.
 */
final class EmailChangedMail
{
    public const SENDER_NAME = 'Shopware Administration';

    private const TEXTS = [
        'de' => [
            'typeName' => 'Mucki Admin 2FA: E-Mail-Adresse geändert',
            'description' => 'Hinweis an einen Administrationsbenutzer, dass seine E-Mail-Adresse geändert und die '
                . 'Zwei-Faktor-Methode „Code per E-Mail“ deaktiviert wurde',
            'subject' => 'Die E-Mail-Adresse Deines Administrationskontos wurde geändert',
            'greeting' => 'Hallo {{ firstName }} {{ lastName }},',
            'intro' => 'die E-Mail-Adresse Deines Administrationskontos „{{ username }}“ bei {{ shopName }} '
                . 'wurde am {{ changedAtUtc }} UTC geändert.',
            'disabled' => 'Die Zwei-Faktor-Methode „Code per E-Mail“ wurde deshalb deaktiviert und muss mit der '
                . 'neuen Adresse neu eingerichtet werden.',
            'warningTitle' => 'Warst Du das nicht?',
            'warning' => 'Wende Dich sofort an Deinen Administrator.',
        ],
        'en' => [
            'typeName' => 'Mucki Admin 2FA: E-mail address changed',
            'description' => 'Notice to an administration user that their e-mail address was changed and the '
                . 'two-factor method "code by e-mail" was disabled',
            'subject' => 'The e-mail address of your administration account was changed',
            'greeting' => 'Hello {{ firstName }} {{ lastName }},',
            'intro' => 'the e-mail address of your administration account "{{ username }}" at {{ shopName }} was '
                . 'changed on {{ changedAtUtc }} UTC.',
            'disabled' => 'The two-factor method "code by e-mail" was therefore disabled and has to be set up again '
                . 'with the new address.',
            'warningTitle' => 'This wasn\'t you?',
            'warning' => 'Contact your administrator immediately.',
        ],
    ];

    /**
     * @return array{typeName: string, subject: string, description: string, contentHtml: string, contentPlain: string}
     */
    public static function get(string $language): array
    {
        $text = self::TEXTS[$language] ?? self::TEXTS['en'];

        return [
            'typeName' => $text['typeName'],
            'subject' => $text['subject'],
            'description' => $text['description'],
            'contentHtml' => self::html($text),
            'contentPlain' => self::plain($text),
        ];
    }

    /**
     * @param array<string, string> $text
     */
    private static function html(array $text): string
    {
        return '<div style="font-family:arial; font-size:12px;">' . "\n"
            . '<p>' . $text['greeting'] . '</p>' . "\n"
            . '<p>' . $text['intro'] . '</p>' . "\n"
            . '<p>' . $text['disabled'] . '</p>' . "\n"
            . '<p><strong>' . $text['warningTitle'] . '</strong><br/>' . "\n" . $text['warning'] . '</p>' . "\n"
            . '</div>';
    }

    /**
     * @param array<string, string> $text
     */
    private static function plain(array $text): string
    {
        return $text['greeting'] . "\n\n" . $text['intro'] . "\n\n" . $text['disabled'] . "\n\n"
            . $text['warningTitle'] . "\n" . $text['warning'] . "\n";
    }
}
