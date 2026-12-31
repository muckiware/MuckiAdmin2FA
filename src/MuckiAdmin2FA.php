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
        foreach (Migration1798714800CreateTables::TABLES as $table) {
            $connection->executeStatement('DROP TABLE IF EXISTS `' . $table . '`');
        }
    }
}
