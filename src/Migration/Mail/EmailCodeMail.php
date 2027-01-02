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
 * Texts of the login code mail (Migration1798887660EmailMailTemplates). Twig variables are exactly those of
 * CodeMailer: firstName, lastName, username, code, validMinutes, shopName. CodeMailer renders the HTML part with
 * autoescape "html" (no explicit filter needed) and the plain part and subject without escaping. No block tags at
 * line ends (Twig drops the newline after "%}"). Frozen with the migration: later text changes need their own
 * migration.
 */
final class EmailCodeMail
{
    public const SENDER_NAME = 'Shopware Administration';

    private const TEXTS = [
        'de' => [
            'typeName' => 'Mucki Admin 2FA: Anmeldecode per E-Mail',
            'description' => 'Code für die Zwei-Faktor-Anmeldung eines Administrationsbenutzers '
                . '(wird sofort versendet)',
            'subject' => 'Dein Anmeldecode für {{ shopName }}',
            'greeting' => 'Hallo {{ firstName }} {{ lastName }},',
            'intro' => 'Dein Anmeldecode für die Administration von {{ shopName }} '
                . '(Konto „{{ username }}“) lautet:',
            'validity' => 'Der Code ist gültig für {{ validMinutes }} Minuten und kann nur einmal verwendet werden.',
            'warningTitle' => 'Du hast keinen Code angefordert?',
            'warning' => 'Dann kennt jemand Dein Passwort. Ändere es sofort und informiere Deinen Administrator.',
        ],
        'en' => [
            'typeName' => 'Mucki Admin 2FA: Sign-in code by e-mail',
            'description' => 'Two-factor sign-in code for an administration user (sent immediately)',
            'subject' => 'Your sign-in code for {{ shopName }}',
            'greeting' => 'Hello {{ firstName }} {{ lastName }},',
            'intro' => 'your sign-in code for the administration of {{ shopName }} (account "{{ username }}") is:',
            'validity' => 'The code is valid for {{ validMinutes }} minutes and can be used only once.',
            'warningTitle' => 'You did not request a code?',
            'warning' => 'Then someone knows your password. Change it immediately and inform your administrator.',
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
            . '<p style="font-family:monospace; font-size:28px; font-weight:bold; letter-spacing:6px;">'
            . '{{ code }}</p>' . "\n"
            . '<p>' . $text['validity'] . '</p>' . "\n"
            . '<p><strong>' . $text['warningTitle'] . '</strong><br/>' . "\n" . $text['warning'] . '</p>' . "\n"
            . '</div>';
    }

    /**
     * @param array<string, string> $text
     */
    private static function plain(array $text): string
    {
        return $text['greeting'] . "\n\n" . $text['intro'] . "\n\n" . '    {{ code }}' . "\n\n"
            . $text['validity'] . "\n\n" . $text['warningTitle'] . "\n" . $text['warning'] . "\n";
    }
}
