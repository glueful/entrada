<?php

declare(strict_types=1);

namespace Glueful\Extensions\Entrada\Tests;

use Glueful\Bootstrap\ApplicationContext;
use Glueful\Extensions\Entrada\Services\EntradaServiceProvider;
use Glueful\Routing\Router;
use Glueful\Routing\RouteSwitches;
use PHPUnit\Framework\TestCase;
use Psr\Container\ContainerInterface;

/**
 * Entrada's routes sit behind framework route switches: `sauth.routes.enabled` for the whole file
 * and `sauth.routes.providers.<name>` per social provider. Each value is part of the cached route
 * table's signature, so turning one off in `.env` removes its routes instead of leaving them live
 * under the route cache.
 */
final class EntradaRouteSwitchTest extends TestCase
{
    private const MASTER = 'sauth.routes.enabled';

    /** @var array<string, list<string>> provider => its /auth/social routes */
    private const PROVIDER_ROUTES = [
        'google' => ['GET /auth/social/google', 'GET /auth/social/google/callback', 'POST /auth/social/google'],
        'facebook' => [
            'GET /auth/social/facebook',
            'GET /auth/social/facebook/callback',
            'POST /auth/social/facebook',
        ],
        'github' => ['GET /auth/social/github', 'GET /auth/social/github/callback', 'POST /auth/social/github'],
        'apple' => ['GET /auth/social/apple', 'POST /auth/social/apple', 'POST /auth/social/apple/callback'],
    ];

    private const ACCOUNT_ROUTES = ['DELETE /user/social-accounts/{uuid}', 'GET /user/social-accounts'];

    public function testEveryRouteRegistersByDefault(): void
    {
        [$routes, $context] = $this->load([]);

        $expected = array_merge(self::ACCOUNT_ROUTES, ...array_values(self::PROVIDER_ROUTES));
        sort($expected);
        self::assertSame($expected, $routes);
        $inputs = $context->routeSignatureInputs();
        foreach (array_keys(EntradaServiceProvider::ROUTE_SWITCHES) as $key) {
            self::assertSame('1', $inputs[RouteSwitches::SIGNATURE_PREFIX . $key] ?? null, $key);
        }
    }

    public function testSwitchingOffRemovesEveryRoute(): void
    {
        [$routes, $context] = $this->load([self::MASTER => false]);

        self::assertSame([], $routes);
        self::assertSame(
            '0',
            $context->routeSignatureInputs()[RouteSwitches::SIGNATURE_PREFIX . self::MASTER] ?? null
        );
    }

    /**
     * @dataProvider providerNames
     */
    public function testSwitchingOffOneProviderRemovesOnlyItsRoutes(string $provider): void
    {
        $key = 'sauth.routes.providers.' . $provider;
        [$routes, $context] = $this->load([$key => false]);

        $expected = self::ACCOUNT_ROUTES;
        foreach (self::PROVIDER_ROUTES as $name => $providerRoutes) {
            if ($name !== $provider) {
                $expected = array_merge($expected, $providerRoutes);
            }
        }
        sort($expected);
        self::assertSame($expected, $routes);
        self::assertSame('0', $context->routeSignatureInputs()[RouteSwitches::SIGNATURE_PREFIX . $key] ?? null);
    }

    /**
     * @return array<string, array{0: string}>
     */
    public static function providerNames(): array
    {
        $names = [];
        foreach (array_keys(self::PROVIDER_ROUTES) as $name) {
            $names[$name] = [$name];
        }

        return $names;
    }

    public function testTheProviderDeclaresTheSwitchesWithTheConfigDefaults(): void
    {
        $sauth = require __DIR__ . '/../config/sauth.php';

        $expected = [self::MASTER => (bool) $sauth['routes']['enabled']];
        foreach ($sauth['routes']['providers'] as $name => $enabled) {
            $expected['sauth.routes.providers.' . $name] = (bool) $enabled;
        }
        self::assertSame($expected, EntradaServiceProvider::ROUTE_SWITCHES);
        self::assertSame(array_keys(self::PROVIDER_ROUTES), array_keys($sauth['routes']['providers']));
    }

    /**
     * @param array<string, bool> $overrides
     * @return array{0: list<string>, 1: ApplicationContext} sorted "METHOD /path" routes
     */
    private function load(array $overrides): array
    {
        $context = new ApplicationContext(basePath: sys_get_temp_dir(), environment: 'testing');
        foreach ($overrides as $key => $value) {
            $context->overrideConfig($key, $value);
        }
        $switches = RouteSwitches::forContext($context);
        foreach (EntradaServiceProvider::ROUTE_SWITCHES as $key => $default) {
            $switches->declare($key, $default);
        }
        // Only the route switches: no ApplicationContext binding keeps the route cache off.
        $container = new class ($switches) implements ContainerInterface {
            public function __construct(private RouteSwitches $switches)
            {
            }

            public function get(string $id): mixed
            {
                if ($id === RouteSwitches::class) {
                    return $this->switches;
                }

                throw new \RuntimeException("Unknown service: {$id}");
            }

            public function has(string $id): bool
            {
                return $id === RouteSwitches::class;
            }
        };

        $router = new Router($container);
        (static function (Router $router, string $path): void {
            require $path;
        })($router, dirname(__DIR__) . '/src/routes.php');

        $routes = array_map(
            static fn (array $route): string => $route['method'] . ' ' . $route['path'],
            $router->getAllRoutes()
        );
        sort($routes);

        return [$routes, $context];
    }
}
