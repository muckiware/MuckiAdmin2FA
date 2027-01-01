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
 * Texts of the enrolment notification (Migration1798801260EnrolmentMailTemplate). Twig variables are the template
 * data of EnrolmentNotifier: firstName, lastName, username, methodType, methodName, enrolledAt, enrolledAtUtc, ip,
 * userAgent, via. The core renders the HTML part with autoescape "html" (6.6 and 6.7), so values are escaped
 * there without an explicit filter; the plain part is not escaped. No block tags at line ends: Twig drops the
 * newline after "%}", which would glue two lines of the plain part together. Frozen with the migration: later text changes
 * need their own migration.
 */
final class EnrolmentMail
{
    public const SENDER_NAME = 'Shopware Administration';

    private const TEXTS = [
        'de' => [
            'typeName' => 'Mucki Admin 2FA: Neue Zwei-Faktor-Methode eingerichtet',
            'description' => 'Benachrichtigung an einen Administrationsbenutzer, wenn für sein Konto eine Zwei-Faktor-Methode eingerichtet wurde',
            'subject' => 'Neue Zwei-Faktor-Methode für Dein Administrationskonto',
            'greeting' => 'Hallo {{ firstName }} {{ lastName }},',
            'intro' => 'für Dein Administrationskonto „{{ username }}“ wurde eine neue Methode für die Zwei-Faktor-Authentifizierung eingerichtet.',
            'method' => 'Methode',
            'enrolledAt' => 'Eingerichtet am',
            'via' => 'Eingerichtet über',
            'ip' => 'IP-Adresse',
            'userAgent' => 'Browser',
            'methods' => "{'totp': 'Authenticator-App (TOTP)'}",
            'vias' => "{'login_setup': 'Einrichtung bei der Anmeldung', 'profile': 'Profil'}",
            'warningTitle' => 'Warst Du das nicht?',
            'warning' => 'Dann wende Dich sofort an Deinen Administrator und ändere Dein Passwort. Jemand, der Dein Passwort kennt, könnte sonst mit dieser Methode auf Dein Konto zugreifen.',
        ],
        'en' => [
            'typeName' => 'Mucki Admin 2FA: New two-factor method set up',
            'description' => 'Notification to an administration user when a two-factor method was set up for their account',
            'subject' => 'New two-factor method for your administration account',
            'greeting' => 'Hello {{ firstName }} {{ lastName }},',
            'intro' => 'a new two-factor authentication method was set up for your administration account "{{ username }}".',
            'method' => 'Method',
            'enrolledAt' => 'Set up at',
            'via' => 'Set up via',
            'ip' => 'IP address',
            'userAgent' => 'Browser',
            'methods' => "{'totp': 'Authenticator app (TOTP)'}",
            'vias' => "{'login_setup': 'Setup during login', 'profile': 'Profile'}",
            'warningTitle' => 'This wasn\'t you?',
            'warning' => 'Contact your administrator immediately and change your password. Otherwise someone who knows your password could use this method to access your account.',
        ],
    ];

    /**
     * @param 'de'|'en'|string $language
     *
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
        $rows = '';
        foreach (self::facts($text) as $label => $value) {
            $rows .= '<tr><td style="padding:2px 12px 2px 0;vertical-align:top;"><strong>' . $label . '</strong></td><td>' . $value . '</td></tr>' . "\n";
        }

        return '<div style="font-family:arial; font-size:12px;">' . "\n"
            . '<p>' . $text['greeting'] . '</p>' . "\n"
            . '<p>' . $text['intro'] . '</p>' . "\n"
            . '<table style="font-family:arial; font-size:12px;">' . "\n" . $rows . '</table>' . "\n"
            . '<p><strong>' . $text['warningTitle'] . '</strong><br/>' . "\n" . $text['warning'] . '</p>' . "\n"
            . '</div>';
    }

    /**
     * @param array<string, string> $text
     */
    private static function plain(array $text): string
    {
        $lines = '';
        foreach (self::facts($text) as $label => $value) {
            $lines .= $label . ': ' . $value . "\n";
        }

        return $text['greeting'] . "\n\n" . $text['intro'] . "\n\n" . $lines . "\n"
            . $text['warningTitle'] . "\n" . $text['warning'] . "\n";
    }

    /**
     * @param array<string, string> $text
     *
     * @return array<string, string>
     */
    private static function facts(array $text): array
    {
        return [
            $text['method'] => '{{ ' . $text['methods'] . '[methodType]|default(methodType) }}{{ methodName ? \' (\' ~ methodName ~ \')\' : \'\' }}',
            $text['enrolledAt'] => '{{ enrolledAtUtc }} UTC',
            $text['via'] => '{{ ' . $text['vias'] . '[via]|default(via) }}',
            $text['ip'] => "{{ ip ?: '-' }}",
            $text['userAgent'] => "{{ userAgent ?: '-' }}",
        ];
    }
}
