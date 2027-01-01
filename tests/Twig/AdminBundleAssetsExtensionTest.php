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
namespace MuckiAdmin2FA\tests\Twig;

use PHPUnit\Framework\TestCase;
use Symfony\Component\Asset\PackageInterface;
use Symfony\Component\Filesystem\Filesystem;
use Symfony\Component\HttpKernel\Bundle\BundleInterface;
use Symfony\Component\HttpKernel\KernelInterface;

use MuckiAdmin2FA\Twig\AdminBundleAssetsExtension;

class AdminBundleAssetsExtensionTest extends TestCase
{
    private const BASE = 'https://shop.test';

    private string $root;

    private Filesystem $filesystem;

    protected function setUp(): void
    {
        $this->filesystem = new Filesystem();
        $this->root = sys_get_temp_dir() . '/mucki-admin2fa-assets-' . bin2hex(random_bytes(6));
        $this->filesystem->mkdir($this->root . '/plugin');
    }

    protected function tearDown(): void
    {
        $this->filesystem->remove($this->root);
    }

    public function testRegistersTheLoginAssetsFunction(): void
    {
        $names = array_map(
            static fn ($function): string => $function->getName(),
            $this->extension(true)->getFunctions()
        );

        static::assertSame(['mucki_admin_2fa_login_assets'], $names);
    }

    public function testNothingBuiltGivesNoAssets(): void
    {
        static::assertSame(['mode' => 'none', 'js' => [], 'css' => []], $this->extension(true)->loginAssets());
    }

    public function testViteEntrypointsGiveAssetUrls(): void
    {
        $this->writePlugin('.vite/entrypoints.json', (string) json_encode([
            'base' => '/bundles/muckiadmin2fa/administration/',
            'entryPoints' => [
                'mucki-admin2-f-a' => [
                    'css' => ['/bundles/muckiadmin2fa/administration/assets/mucki-admin2-f-a-X1.css'],
                    'dynamic' => [],
                    'js' => ['/bundles/muckiadmin2fa/administration/assets/mucki-admin2-f-a-X1.js'],
                    'legacy' => false,
                    'preload' => [],
                ],
            ],
        ]));
        // A webpack artefact next to it must not win on a Vite administration.
        $this->writePlugin('js/mucki-admin2-f-a.js', '');

        static::assertSame([
            'mode' => 'vite',
            'js' => [self::BASE . '/bundles/muckiadmin2fa/administration/assets/mucki-admin2-f-a-X1.js'],
            'css' => [self::BASE . '/bundles/muckiadmin2fa/administration/assets/mucki-admin2-f-a-X1.css'],
        ], $this->extension(true)->loginAssets());
    }

    public function testBrokenEntrypointsGiveNoAssets(): void
    {
        $this->writePlugin('.vite/entrypoints.json', '{not json');

        static::assertSame(['mode' => 'none', 'js' => [], 'css' => []], $this->extension(true)->loginAssets());
    }

    public function testEntrypointsWithoutStringsAreIgnored(): void
    {
        $this->writePlugin('.vite/entrypoints.json', (string) json_encode([
            'entryPoints' => ['mucki-admin2-f-a' => ['js' => [['nested']], 'css' => 'not-a-list']],
        ]));

        static::assertSame(['mode' => 'none', 'js' => [], 'css' => []], $this->extension(true)->loginAssets());
    }

    public function testWebpackAdministrationUsesTheWebpackBundle(): void
    {
        // 6.6 with ADMIN_VITE off: webpack, even when a Vite build of the plugin lies next to it.
        $this->writePlugin('.vite/entrypoints.json', (string) json_encode([
            'entryPoints' => ['mucki-admin2-f-a' => ['js' => ['/bundles/muckiadmin2fa/administration/assets/x.js']]],
        ]));
        $this->writePlugin('js/mucki-admin2-f-a.js', '');
        $this->writePlugin('css/mucki-admin2-f-a.css', '');

        static::assertSame([
            'mode' => 'webpack',
            'js' => [self::BASE . '/bundles/muckiadmin2fa/administration/js/mucki-admin2-f-a.js'],
            'css' => [self::BASE . '/bundles/muckiadmin2fa/administration/css/mucki-admin2-f-a.css'],
        ], $this->extension(false)->loginAssets());
    }

    public function testWebpackAdministrationWithoutBuildGivesNoAssets(): void
    {
        static::assertSame(['mode' => 'none', 'js' => [], 'css' => []], $this->extension(false)->loginAssets());
    }

    /**
     * @return iterable<string, array{bool, bool, bool}>
     */
    public static function featureFlagProvider(): iterable
    {
        // [ADMIN_VITE registered (6.6), ADMIN_VITE active, expected Vite]
        yield '6.6, flag off' => [true, false, false];
        yield '6.6, flag on' => [true, true, true];
        yield '6.7/master, flag unknown' => [false, false, true];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('featureFlagProvider')]
    public function testCoreTemplateDecisionFollowsTheFeatureFlag(bool $registered, bool $active, bool $expected): void
    {
        static::assertSame($expected, AdminBundleAssetsExtension::viteByFeatureFlag($registered, $active));
    }

    public function testViteDecisionThrowingGivesNoAssets(): void
    {
        $this->writePlugin('js/mucki-admin2-f-a.js', '');
        $extension = new AdminBundleAssetsExtension(
            $this->kernel(),
            $this->package(),
            static fn (): bool => throw new \RuntimeException('feature registry broken')
        );

        static::assertSame(['mode' => 'none', 'js' => [], 'css' => []], $extension->loginAssets());
    }

    public function testMissingBundleNeverThrows(): void
    {
        $kernel = $this->createMock(KernelInterface::class);
        $kernel->method('getBundle')->willThrowException(new \InvalidArgumentException('no bundle'));

        $extension = new AdminBundleAssetsExtension($kernel, $this->package(), static fn (): bool => true);

        static::assertSame(['mode' => 'none', 'js' => [], 'css' => []], $extension->loginAssets());
    }

    private function writePlugin(string $relative, string $content): void
    {
        $this->filesystem->dumpFile($this->root . '/plugin/Resources/public/administration/' . $relative, $content);
    }

    private function extension(bool $coreUsesVite): AdminBundleAssetsExtension
    {
        return new AdminBundleAssetsExtension($this->kernel(), $this->package(), static fn (): bool => $coreUsesVite);
    }

    private function kernel(): KernelInterface
    {
        $bundles = ['MuckiAdmin2FA' => $this->bundle('MuckiAdmin2FA', $this->root . '/plugin')];
        $kernel = $this->createMock(KernelInterface::class);
        $kernel->method('getBundle')->willReturnCallback(
            static fn (string $name): BundleInterface => $bundles[$name] ?? throw new \InvalidArgumentException($name)
        );

        return $kernel;
    }

    private function bundle(string $name, string $path): BundleInterface
    {
        $bundle = $this->createMock(BundleInterface::class);
        $bundle->method('getName')->willReturn($name);
        $bundle->method('getPath')->willReturn($path);

        return $bundle;
    }

    private function package(): PackageInterface
    {
        $package = $this->createMock(PackageInterface::class);
        $package->method('getUrl')->willReturnCallback(
            static fn (string $path): string => self::BASE . ($path === '' ? '' : '/' . ltrim($path, '/'))
        );

        return $package;
    }
}
