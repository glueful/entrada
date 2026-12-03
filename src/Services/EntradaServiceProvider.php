<?php

declare(strict_types=1);

namespace Glueful\Extensions\Entrada\Services;

use Glueful\Bootstrap\ApplicationContext;
use Glueful\Extensions\ServiceProvider;
use Glueful\Extensions\Entrada\Providers\GoogleAuthProvider;
use Glueful\Extensions\Entrada\Providers\FacebookAuthProvider;
use Glueful\Extensions\Entrada\Providers\GithubAuthProvider;
use Glueful\Extensions\Entrada\Providers\AppleAuthProvider;
use Glueful\Extensions\Entrada\Controllers\SocialAuthController;
use Glueful\Extensions\Entrada\Controllers\SocialAccountController;
use Glueful\Auth\AuthBootstrap;
use Glueful\Auth\TokenManager;

class EntradaServiceProvider extends ServiceProvider
{
    private static ?string $cachedVersion = null;

    /**
     * Read the extension version from composer.json (cached)
     */
    public static function composerVersion(): string
    {
        if (self::$cachedVersion === null) {
            $path = __DIR__ . '/../../composer.json';
            $raw = file_get_contents($path);
            $composer = is_string($raw) ? json_decode($raw, true) : null;
            $composer = is_array($composer) ? $composer : [];
            $extra = is_array($composer['extra'] ?? null) ? $composer['extra'] : [];
            $glueful = is_array($extra['glueful'] ?? null) ? $extra['glueful'] : [];
            // Canonical version lives under extra.glueful.version (library package, no top-level
            // "version" key); fall back to a top-level key then a sentinel.
            $version = $glueful['version'] ?? $composer['version'] ?? '0.0.0';
            self::$cachedVersion = is_string($version) ? $version : '0.0.0';
        }

        return self::$cachedVersion;
    }

    public static function services(): array
    {
        return [
            GoogleAuthProvider::class => ['class' => GoogleAuthProvider::class, 'shared' => true, 'autowire' => true],
            FacebookAuthProvider::class => [
                'class' => FacebookAuthProvider::class, 'shared' => true, 'autowire' => true,
            ],
            GithubAuthProvider::class => ['class' => GithubAuthProvider::class, 'shared' => true, 'autowire' => true],
            AppleAuthProvider::class => ['class' => AppleAuthProvider::class, 'shared' => true, 'autowire' => true],
            SocialAuthController::class => [
                'class' => SocialAuthController::class,
                'shared' => true,
                'arguments' => [
                    '@' . GoogleAuthProvider::class,
                    '@' . FacebookAuthProvider::class,
                    '@' . GithubAuthProvider::class,
                    '@' . AppleAuthProvider::class,
                    '@' . TokenManager::class,
                ],
            ],
            SocialAccountController::class => [
                'class' => SocialAccountController::class, 'shared' => true, 'autowire' => true,
            ],
        ];
    }

    /**
     * The route switches src/routes.php registers behind: `config key => default`, matching
     * config/sauth.php. `sauth.routes.enabled` gates every route; each `sauth.routes.providers.*`
     * gates one provider's /auth/social/<name>* routes. Switches (not `if (config(...))` around
     * loadRoutesFrom()) put each value in the cached route table's signature, so flipping one
     * rebuilds the table instead of serving stale routes.
     *
     * @var array<string, bool>
     */
    public const ROUTE_SWITCHES = [
        'sauth.routes.enabled' => true,
        'sauth.routes.providers.google' => true,
        'sauth.routes.providers.facebook' => true,
        'sauth.routes.providers.github' => true,
        'sauth.routes.providers.apple' => true,
    ];

    public function register(ApplicationContext $context): void
    {
        // Merge default configuration under the 'sauth' key
        $this->mergeConfig('sauth', require __DIR__ . '/../../config/sauth.php');
        foreach (self::ROUTE_SWITCHES as $key => $default) {
            $this->declareRouteSwitch($key, $default);
        }
    }

    public function boot(ApplicationContext $context): void
    {
        // Register social auth providers with the core Auth manager
        try {
            $authManager = app($context, AuthBootstrap::class)->getManager();
            $config = config($context, 'sauth', []);
            $enabled = $config['enabled_providers'] ?? [
                GoogleAuthProvider::PROVIDER,
                FacebookAuthProvider::PROVIDER,
                GithubAuthProvider::PROVIDER,
                AppleAuthProvider::PROVIDER,
            ];

            $map = [
                GoogleAuthProvider::PROVIDER => GoogleAuthProvider::class,
                FacebookAuthProvider::PROVIDER => FacebookAuthProvider::class,
                GithubAuthProvider::PROVIDER => GithubAuthProvider::class,
                AppleAuthProvider::PROVIDER => AppleAuthProvider::class,
            ];

            foreach ($enabled as $name) {
                if (!isset($map[$name])) {
                    continue;
                }
                try {
                    $provider = $this->app->get($map[$name]);
                    $authManager->registerProvider($name, $provider);
                } catch (\Throwable $e) {
                    error_log("Entrada: Failed to register {$name} provider: " . $e->getMessage());
                }
            }
        } catch (\Throwable $e) {
            // AuthBootstrap not available or another initialization issue
            error_log('Entrada: Auth initialization error: ' . $e->getMessage());
        }

        // Load routes. The file gates itself on the ROUTE_SWITCHES above.
        $this->loadRoutesFrom(__DIR__ . '/../routes.php');

        // Register extension metadata for CLI and diagnostics
        try {
            $this->app->get(\Glueful\Extensions\ExtensionManager::class)->registerMeta(self::class, [
                'slug' => 'entrada',
                'name' => 'Entrada',
                'version' => self::composerVersion(),
                'description' => 'Social Login & SSO for Glueful (OAuth/OIDC)',
            ]);
        } catch (\Throwable $e) {
            error_log('[Entrada] Failed to register extension metadata: ' . $e->getMessage());
        }
    }
}
