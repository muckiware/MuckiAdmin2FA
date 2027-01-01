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
use MuckiAdmin2FA\Migration\Mail\EnrolmentMail;
use Shopware\Core\Defaults;
use Shopware\Core\Framework\Migration\MigrationStep;
use Shopware\Core\Framework\Uuid\Uuid;

/**
 * Mail template type mucki_admin_2fa.method_enrolled and its system default template, translated for every
 * language (locale de-* German, all others English). Created once: existing rows are never changed, so a template
 * edited by the shop owner stays as it is. Plain SQL like MuckiFacilityPlugin (CreateMailTemplateTrait is not
 * available in every 6.6). Sent directly by EnrolmentNotifier, there is no flow.
 */
final class Migration1798801260EnrolmentMailTemplate extends MigrationStep
{
    public const MAIL_TEMPLATE_TYPE = 'mucki_admin_2fa.method_enrolled';

    public function getCreationTimestamp(): int
    {
        return 1798801260;
    }

    public function update(Connection $connection): void
    {
        $languages = $this->languagesByText($connection);
        $typeId = $this->ensureType($connection, $languages);
        $this->ensureTemplate($connection, $typeId, $languages);
    }

    public function updateDestructive(Connection $connection): void
    {
    }

    /**
     * @param array<string, string> $languages language id (bytes) => 'de'|'en'
     */
    private function ensureType(Connection $connection, array $languages): string
    {
        $typeId = $connection->fetchOne(
            'SELECT `id` FROM `mail_template_type` WHERE `technical_name` = :name',
            ['name' => self::MAIL_TEMPLATE_TYPE]
        );
        if (!is_string($typeId)) {
            $typeId = Uuid::randomBytes();
            $connection->insert('mail_template_type', [
                'id' => $typeId,
                'technical_name' => self::MAIL_TEMPLATE_TYPE,
                'available_entities' => '[]',
                'created_at' => $this->now(),
            ]);
        }

        foreach ($languages as $languageId => $text) {
            if ($this->translationExists($connection, 'mail_template_type_translation', 'mail_template_type_id', $typeId, $languageId)) {
                continue;
            }
            $connection->insert('mail_template_type_translation', [
                'mail_template_type_id' => $typeId,
                'language_id' => $languageId,
                'name' => EnrolmentMail::get($text)['typeName'],
                'created_at' => $this->now(),
            ]);
        }

        return $typeId;
    }

    /**
     * @param array<string, string> $languages
     */
    private function ensureTemplate(Connection $connection, string $typeId, array $languages): void
    {
        $templateId = $connection->fetchOne(
            'SELECT `id` FROM `mail_template` WHERE `mail_template_type_id` = :typeId ORDER BY `system_default` DESC, `created_at` ASC LIMIT 1',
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
            if ($this->translationExists($connection, 'mail_template_translation', 'mail_template_id', $templateId, $languageId)) {
                continue;
            }
            $mail = EnrolmentMail::get($text);
            $connection->insert('mail_template_translation', [
                'mail_template_id' => $templateId,
                'language_id' => $languageId,
                'sender_name' => EnrolmentMail::SENDER_NAME,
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
            'SELECT `language`.`id`, `locale`.`code` FROM `language` LEFT JOIN `locale` ON `locale`.`id` = `language`.`locale_id`'
        );
        $languages = [];
        foreach ($rows as $row) {
            $languages[(string) $row['id']] = str_starts_with(strtolower((string) $row['code']), 'de') ? 'de' : 'en';
        }
        $languages[Uuid::fromHexToBytes(Defaults::LANGUAGE_SYSTEM)] ??= 'en';

        return $languages;
    }

    private function translationExists(Connection $connection, string $table, string $column, string $id, string $languageId): bool
    {
        return $connection->fetchOne(
            'SELECT 1 FROM `' . $table . '` WHERE `' . $column . '` = :id AND `language_id` = :languageId',
            ['id' => $id, 'languageId' => $languageId]
        ) !== false;
    }

    private function now(): string
    {
        return (new \DateTime())->format(Defaults::STORAGE_DATE_TIME_FORMAT);
    }
}
