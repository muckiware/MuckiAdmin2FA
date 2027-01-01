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
namespace MuckiAdmin2FA\Twig;

use Shopware\Core\Framework\Feature;
use Symfony\Component\Asset\PackageInterface;
use Symfony\Component\HttpKernel\KernelInterface;
use Symfony\Component\Serializer\NameConverter\CamelCaseToSnakeCaseNameConverter;
use Twig\Extension\AbstractExtension;
use Twig\TwigFunction;

/**
 * URLs of this plugin's administration bundle for the login page loader
 * (views/administration/index.html.twig). Shopware does not load plugin bundles on the login page.
 *
 * - Vite administration (6.7, muckiware/master, 6.6 with ADMIN_VITE): entry files from the plugin's
 *   .vite/entrypoints.json, prefixed with the asset package URL like the core does.
 * - Webpack administration (6.6): js/<technical-name>.js (and css/<technical-name>.css).
 * Which one runs is decided like the core template of the running version: 6.6 renders the Vite entry only
 * with {% if feature('ADMIN_VITE') %}, 6.7/master always (the flag is not registered there).
 *
 * Never throws: without a build the login page renders exactly as without the plugin.
 *
 * @phpstan-type LoginAssets array{mode: 'vite'|'webpack'|'none', js: list<string>, css: list<string>}
 */
final class AdminBundleAssetsExtension extends AbstractExtension
{
    private const PLUGIN_BUNDLE = 'MuckiAdmin2FA';
    private const PUBLIC_DIR = '/Resources/public/administration/';
    private const ENTRYPOINTS = '.vite/entrypoints.json';
    private const NONE = ['mode' => 'none', 'js' => [], 'css' => []];
    private const ADMIN_VITE_FLAG = 'ADMIN_VITE';

    /**
     * @var \Closure(): bool
     */
    private readonly \Closure $coreUsesVite;

    /**
     * @param (\Closure(): bool)|null $coreUsesVite decision seam for tests; default: the core template's rule
     */
    public function __construct(
        private readonly KernelInterface $kernel,
        private readonly PackageInterface $assetPackage,
        ?\Closure $coreUsesVite = null,
    ) {
        $this->coreUsesVite = $coreUsesVite ?? static fn (): bool => self::viteByFeatureFlag(
            Feature::has(self::ADMIN_VITE_FLAG),
            Feature::has(self::ADMIN_VITE_FLAG) && Feature::isActive(self::ADMIN_VITE_FLAG)
        );
    }

    /**
     * 6.6 registers ADMIN_VITE and its template uses Vite only when the flag is active; 6.7/master have no
     * such flag and always use Vite.
     */
    public static function viteByFeatureFlag(bool $flagRegistered, bool $flagActive): bool
    {
        return !$flagRegistered || $flagActive;
    }

    public function getFunctions(): array
    {
        return [new TwigFunction('mucki_admin_2fa_login_assets', $this->loginAssets(...))];
    }

    /**
     * @return LoginAssets
     */
    public function loginAssets(): array
    {
        try {
            $assets = ($this->coreUsesVite)() ? $this->viteAssets() : $this->webpackAssets();
        } catch (\Throwable) {
            return self::NONE;
        }

        return $assets['js'] === [] ? self::NONE : $assets;
    }

    /**
     * @return LoginAssets
     */
    private function viteAssets(): array
    {
        $file = $this->pluginPath() . self::PUBLIC_DIR . self::ENTRYPOINTS;
        if (!is_file($file)) {
            return self::NONE;
        }

        $content = json_decode((string) file_get_contents($file), true, 512, \JSON_THROW_ON_ERROR);
        $entry = is_array($content) ? ($content['entryPoints'][$this->technicalName()] ?? null) : null;
        if (!is_array($entry)) {
            return self::NONE;
        }

        // Same composition as the core's ViteFileAccessorDecorator: asset base URL + entry path.
        $base = $this->assetPackage->getUrl('');

        return [
            'mode' => 'vite',
            'js' => $this->prefixed($base, $entry['js'] ?? []),
            'css' => $this->prefixed($base, $entry['css'] ?? []),
        ];
    }

    /**
     * @return LoginAssets
     */
    private function webpackAssets(): array
    {
        $technicalName = $this->technicalName();
        $js = $this->webpackFile(sprintf('js/%s.js', $technicalName));
        if ($js === []) {
            return self::NONE;
        }

        return ['mode' => 'webpack', 'js' => $js, 'css' => $this->webpackFile(sprintf('css/%s.css', $technicalName))];
    }

    /**
     * @return list<string>
     */
    private function webpackFile(string $relative): array
    {
        if (!is_file($this->pluginPath() . self::PUBLIC_DIR . $relative)) {
            return [];
        }

        // Same URL as 6.6 InfoController::getBundles(): bundles/<lowercase bundle name>/administration/...
        return [$this->assetPackage->getUrl(sprintf('bundles/%s/administration/%s', $this->assetDirectory(), $relative))];
    }

    /**
     * @return list<string>
     */
    private function prefixed(string $base, mixed $entries): array
    {
        if (!is_array($entries)) {
            return [];
        }

        $urls = [];
        foreach ($entries as $entry) {
            if (is_string($entry) && $entry !== '') {
                $urls[] = $base . $entry;
            }
        }

        return $urls;
    }

    private function pluginPath(): string
    {
        return $this->kernel->getBundle(self::PLUGIN_BUNDLE)->getPath();
    }

    /**
     * Like Shopware\Core\Framework\Bundle::getContainerPrefix() with dashes: "mucki-admin2-f-a".
     */
    private function technicalName(): string
    {
        return str_replace('_', '-', (new CamelCaseToSnakeCaseNameConverter())->normalize(self::PLUGIN_BUNDLE));
    }

    private function assetDirectory(): string
    {
        return (string) preg_replace('/bundle$/', '', mb_strtolower(self::PLUGIN_BUNDLE));
    }
}
