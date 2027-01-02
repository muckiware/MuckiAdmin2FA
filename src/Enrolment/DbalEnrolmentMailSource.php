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

use Doctrine\DBAL\Connection;
use MuckiAdmin2FA\Migration\Migration1798801260EnrolmentMailTemplate as MailTemplate;
use Shopware\Core\Defaults;
use Shopware\Core\Framework\Uuid\Uuid;

/**
 * Plain DBAL reads for the plugin's mails (enrolment, e-mail code): the user (with the code of their admin locale)
 * and the template translation of a mail template type. Language: the one with exactly the user's locale,
 * otherwise one with the same language part ("de-AT" → a "de-*" language), otherwise the system default language.
 */
final readonly class DbalEnrolmentMailSource implements EnrolmentMailSource
{
    public function __construct(private Connection $connection)
    {
    }

    public function recipient(string $userId): ?EnrolmentRecipient
    {
        $row = $this->connection->fetchAssociative(
            'SELECT `user`.`email`, `user`.`first_name`, `user`.`last_name`, `user`.`username`, `locale`.`code` AS locale_code
             FROM `user` LEFT JOIN `locale` ON `locale`.`id` = `user`.`locale_id` WHERE `user`.`id` = :id',
            ['id' => Uuid::fromHexToBytes($userId)]
        );
        if ($row === false) {
            return null;
        }

        return new EnrolmentRecipient(
            $row['email'] === null ? null : (string) $row['email'],
            (string) $row['first_name'],
            (string) $row['last_name'],
            (string) $row['username'],
            $row['locale_code'] === null ? null : (string) $row['locale_code'],
        );
    }

    public function template(
        ?string $localeCode,
        string $typeName = MailTemplate::MAIL_TEMPLATE_TYPE,
    ): ?EnrolmentMailTemplate {
        $templateId = $this->connection->fetchOne(
            'SELECT `mail_template`.`id` FROM `mail_template`
             JOIN `mail_template_type` ON `mail_template_type`.`id` = `mail_template`.`mail_template_type_id`
             WHERE `mail_template_type`.`technical_name` = :name
             ORDER BY `mail_template`.`system_default` DESC, `mail_template`.`created_at` ASC LIMIT 1',
            ['name' => $typeName]
        );
        if (!is_string($templateId)) {
            return null;
        }

        foreach ($this->languageCandidates($localeCode) as $languageId) {
            $template = $this->translation($templateId, $languageId);
            if ($template !== null) {
                return $template;
            }
        }

        return null;
    }

    /**
     * @return list<string> language ids (bytes), best match first
     */
    private function languageCandidates(?string $localeCode): array
    {
        $candidates = [];
        if ($localeCode !== null && $localeCode !== '') {
            $prefix = strtolower(explode('-', $localeCode)[0]);
            $rows = $this->connection->fetchAllAssociative(
                'SELECT `language`.`id`, `locale`.`code` FROM `language` JOIN `locale` ON `locale`.`id` = `language`.`locale_id`
                 WHERE `locale`.`code` = :code OR `locale`.`code` LIKE :prefix
                 ORDER BY `locale`.`code` = :code DESC, `language`.`created_at` ASC',
                ['code' => $localeCode, 'prefix' => $prefix . '-%']
            );
            foreach ($rows as $row) {
                $candidates[] = (string) $row['id'];
            }
        }
        $candidates[] = Uuid::fromHexToBytes(Defaults::LANGUAGE_SYSTEM);

        return array_values(array_unique($candidates));
    }

    private function translation(string $templateId, string $languageId): ?EnrolmentMailTemplate
    {
        $row = $this->connection->fetchAssociative(
            'SELECT `subject`, `content_html`, `content_plain`, `sender_name` FROM `mail_template_translation`
             WHERE `mail_template_id` = :id AND `language_id` = :languageId',
            ['id' => $templateId, 'languageId' => $languageId]
        );
        if ($row === false || (string) $row['subject'] === '' || (string) $row['content_plain'] === '' || (string) $row['content_html'] === '') {
            return null;
        }

        return new EnrolmentMailTemplate(
            (string) $row['subject'],
            (string) $row['content_html'],
            (string) $row['content_plain'],
            $row['sender_name'] === null ? null : (string) $row['sender_name'],
        );
    }
}
