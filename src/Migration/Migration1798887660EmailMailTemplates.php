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
namespace MuckiAdmin2FA\Migration;

use Doctrine\DBAL\Connection;
use MuckiAdmin2FA\Migration\Mail\EmailChangedMail;
use MuckiAdmin2FA\Migration\Mail\EmailCodeMail;
use Shopware\Core\Defaults;
use Shopware\Core\Framework\Migration\MigrationStep;
use Shopware\Core\Framework\Uuid\Uuid;

/**
 * Mail template types mucki_admin_2fa.email_code (login code, sent by CodeMailer) and mucki_admin_2fa.email_changed
 * (address changed, e-mail method disabled), each with a system default template translated for every language
 * (locale de-* German, all others English). Same approach as Migration1798801260EnrolmentMailTemplate: plain SQL,
 * created once, existing rows are never changed (a template edited by the shop owner stays as it is).
 */
final class Migration1798887660EmailMailTemplates extends MigrationStep
{
    public const EMAIL_CODE_TYPE = 'mucki_admin_2fa.email_code';
    public const EMAIL_CHANGED_TYPE = 'mucki_admin_2fa.email_changed';

    /** type => class with get(language) and SENDER_NAME */
    private const TEXTS = [
        self::EMAIL_CODE_TYPE => EmailCodeMail::class,
        self::EMAIL_CHANGED_TYPE => EmailChangedMail::class,
    ];

    public function getCreationTimestamp(): int
    {
        return 1798887660;
    }

    public function update(Connection $connection): void
    {
        $languages = $this->languagesByText($connection);
        foreach (self::TEXTS as $type => $texts) {
            $typeId = $this->ensureType($connection, $type, $texts, $languages);
            $this->ensureTemplate($connection, $typeId, $texts, $languages);
        }
    }

    public function updateDestructive(Connection $connection): void
    {
    }

    /**
     * @param class-string<EmailCodeMail|EmailChangedMail> $texts
     * @param array<string, string> $languages language id (bytes) => 'de'|'en'
     */
    private function ensureType(Connection $connection, string $type, string $texts, array $languages): string
    {
        $typeId = $connection->fetchOne(
            'SELECT `id` FROM `mail_template_type` WHERE `technical_name` = :name',
            ['name' => $type]
        );
        if (!is_string($typeId)) {
            $typeId = Uuid::randomBytes();
            $connection->insert('mail_template_type', [
                'id' => $typeId,
                'technical_name' => $type,
                'available_entities' => '[]',
                'created_at' => $this->now(),
            ]);
        }

        foreach ($languages as $languageId => $text) {
            if ($this->translationExists($connection, 'mail_template_type', $typeId, $languageId)) {
                continue;
            }
            $connection->insert('mail_template_type_translation', [
                'mail_template_type_id' => $typeId,
                'language_id' => $languageId,
                'name' => $texts::get($text)['typeName'],
                'created_at' => $this->now(),
            ]);
        }

        return $typeId;
    }

    /**
     * @param class-string<EmailCodeMail|EmailChangedMail> $texts
     * @param array<string, string> $languages
     */
    private function ensureTemplate(Connection $connection, string $typeId, string $texts, array $languages): void
    {
        $templateId = $connection->fetchOne(
            'SELECT `id` FROM `mail_template` WHERE `mail_template_type_id` = :typeId
             ORDER BY `system_default` DESC, `created_at` ASC LIMIT 1',
            ['typeId' => $typeId]
        );
        if (!is_string($templateId)) {
            $templateId = Uuid::randomBytes();
            $connection->insert('mail_template', [
                'id' => $templateId,
                'mail_template_type_id' => $typeId,
                'system_default' => 1,
                'created_at' => $this->now(),
            ]);
        }

        foreach ($languages as $languageId => $text) {
            if ($this->translationExists($connection, 'mail_template', $templateId, $languageId)) {
                continue;
            }
            $mail = $texts::get($text);
            $connection->insert('mail_template_translation', [
                'mail_template_id' => $templateId,
                'language_id' => $languageId,
                'sender_name' => $texts::SENDER_NAME,
                'subject' => $mail['subject'],
                'description' => $mail['description'],
                'content_html' => $mail['contentHtml'],
                'content_plain' => $mail['contentPlain'],
                'created_at' => $this->now(),
            ]);
        }
    }

    /**
     * @return array<string, string> language id (bytes) => 'de'|'en'
     */
    private function languagesByText(Connection $connection): array
    {
        $rows = $connection->fetchAllAssociative(
            'SELECT `language`.`id`, `locale`.`code` FROM `language`
             LEFT JOIN `locale` ON `locale`.`id` = `language`.`locale_id`'
        );
        $languages = [];
        foreach ($rows as $row) {
            $languages[(string) $row['id']] = str_starts_with(strtolower((string) $row['code']), 'de') ? 'de' : 'en';
        }
        $languages[Uuid::fromHexToBytes(Defaults::LANGUAGE_SYSTEM)] ??= 'en';

        return $languages;
    }

    /**
     * @param 'mail_template'|'mail_template_type' $entity
     */
    private function translationExists(Connection $connection, string $entity, string $id, string $languageId): bool
    {
        return $connection->fetchOne(
            'SELECT 1 FROM `' . $entity . '_translation`
             WHERE `' . $entity . '_id` = :id AND `language_id` = :languageId',
            ['id' => $id, 'languageId' => $languageId]
        ) !== false;
    }

    private function now(): string
    {
        return (new \DateTime())->format(Defaults::STORAGE_DATE_TIME_FORMAT);
    }
}
