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
namespace MuckiAdmin2FA;

use Doctrine\DBAL\Connection;
use MuckiAdmin2FA\Migration\Migration1798714800CreateTables;
use MuckiAdmin2FA\Migration\Migration1798801260EnrolmentMailTemplate;
use MuckiAdmin2FA\Migration\Migration1798887660EmailMailTemplates;
use MuckiAdmin2FA\Migration\Migration1798974000Passkey;
use Shopware\Core\Framework\Plugin;
use Shopware\Core\Framework\Plugin\Context\UninstallContext;

/**
 * Add dependencies from composer
 */
if (file_exists(dirname(__DIR__) . '/vendor/autoload.php')) {
    require_once dirname(__DIR__) . '/vendor/autoload.php';
}

class MuckiAdmin2FA extends Plugin
{
    public function uninstall(UninstallContext $uninstallContext): void
    {
        parent::uninstall($uninstallContext);

        if ($uninstallContext->keepUserData()) {
            return;
        }

        /** @var Connection $connection */
        $connection = $this->container->get(Connection::class);
        $this->removeMailTemplates($connection);
        foreach ([...Migration1798974000Passkey::TABLES, ...Migration1798714800CreateTables::TABLES] as $table) {
            $connection->executeStatement('DROP TABLE IF EXISTS `' . $table . '`');
        }
    }

    /**
     * Templates (with translations, FK cascade) before their type; the template type FK is SET NULL.
     */
    private function removeMailTemplates(Connection $connection): void
    {
        $names = [
            Migration1798801260EnrolmentMailTemplate::MAIL_TEMPLATE_TYPE,
            Migration1798887660EmailMailTemplates::EMAIL_CODE_TYPE,
            Migration1798887660EmailMailTemplates::EMAIL_CHANGED_TYPE,
        ];
        foreach ($names as $name) {
            $connection->executeStatement(
                'DELETE `mail_template` FROM `mail_template`
                 JOIN `mail_template_type` ON `mail_template_type`.`id` = `mail_template`.`mail_template_type_id`
                 WHERE `mail_template_type`.`technical_name` = :name',
                ['name' => $name]
            );
            $connection->executeStatement(
                'DELETE FROM `mail_template_type` WHERE `technical_name` = :name',
                ['name' => $name]
            );
        }
    }
}
