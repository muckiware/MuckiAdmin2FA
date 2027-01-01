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
namespace MuckiAdmin2FA\tests;

use PHPUnit\Framework\TestCase;
use Shopware\Core\Framework\Plugin;
use Shopware\Core\Framework\Test\TestCaseBase\KernelTestBehaviour;

use MuckiAdmin2FA\MuckiAdmin2FA;

/**
 * Integration test, listed only in phpunit.xml (standard run).
 */
class MuckiAdmin2FATest extends TestCase
{
    use KernelTestBehaviour;

    public function testPluginClassExtendsShopwarePlugin(): void
    {
        static::assertInstanceOf(Plugin::class, new MuckiAdmin2FA(true, dirname(__DIR__)));
    }

    public function testPluginIsActive(): void
    {
        $plugins = $this->getContainer()->get('kernel')->getPluginLoader()->getPluginInstances()->getActives();
        $names = array_map(static fn (Plugin $plugin): string => $plugin->getName(), $plugins);

        static::assertContains('MuckiAdmin2FA', $names);
    }
}
