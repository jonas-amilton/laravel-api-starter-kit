<?php

namespace App\Providers;

use App\Auth\FamilyBlacklist;
use Dedoc\Scramble\Scramble;
use Dedoc\Scramble\Support\Generator\OpenApi;
use Dedoc\Scramble\Support\Generator\SecurityScheme;
use Illuminate\Cache\RateLimiting\Limit;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Gate;
use Illuminate\Support\Facades\RateLimiter;
use Illuminate\Support\ServiceProvider;
use PHPOpenSourceSaver\JWTAuth\Blacklist;
use PHPOpenSourceSaver\JWTAuth\Http\Parser\AuthHeaders;
use PHPOpenSourceSaver\JWTAuth\Http\Parser\Cookies;

class AppServiceProvider extends ServiceProvider
{
    /**
     * Register any application services.
     */
    public function register(): void
    {
        $this->app->extend('tymon.jwt.blacklist', function (Blacklist $blacklist, $app): FamilyBlacklist {
            $instance = new FamilyBlacklist($app['tymon.jwt.provider.storage']);

            return $instance
                ->setGracePeriod((int) config('jwt.blacklist_grace_period', 0))
                ->setRefreshTTL((int) config('jwt.refresh_ttl', 20160));
        });
    }

    /**
     * Bootstrap any application services.
     */
    public function boot(): void
    {
        RateLimiter::for('auth-register', static fn (Request $request): Limit => Limit::perMinute(10)->by('ip:'.$request->ip()));
        RateLimiter::for('auth-refresh', static fn (Request $request): Limit => Limit::perMinute(10)->by('ip:'.$request->ip()));
        RateLimiter::for('auth-login', static function (Request $request): array {
            $limits = [Limit::perMinute(10)->by('ip:'.$request->ip())];
            $email = $request->input('email');

            if (is_string($email) && ($normalized = mb_strtolower(trim($email))) !== '') {
                $limits[] = Limit::perMinute(10)->by('email:'.$normalized);
            }

            return $limits;
        });

        app('tymon.jwt.parser')->setChain([
            new AuthHeaders,
            (new Cookies((bool) config('jwt.decrypt_cookies', false)))
                ->setKey((string) config('jwt.cookie_key_name', 'token')),
        ]);

        Scramble::configure()
            ->expose(
                ui: '/docs',
                document: '/docs.json',
            )
            ->withDocumentTransformers(function (OpenApi $openApi): void {
                $openApi
                    ->secure(
                        SecurityScheme::apiKey('cookie', (string) config('jwt.cookie_key_name', 'token'))
                            ->as('cookieAuth')
                            ->setDescription('JWT stored in HttpOnly cookie.')
                    )
                    ->secure(
                        SecurityScheme::http('bearer', 'JWT')
                            ->as('bearerAuth')
                    );
            });

        Gate::define('viewApiDocs', function ($user = null): bool {
            return app()->environment(['local', 'staging']);
        });
    }
}
