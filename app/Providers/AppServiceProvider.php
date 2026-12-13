<?php

namespace App\Providers;

use Dedoc\Scramble\Scramble;
use Dedoc\Scramble\Support\Generator\OpenApi;
use Dedoc\Scramble\Support\Generator\SecurityScheme;
use Illuminate\Support\Facades\Gate;
use Illuminate\Support\ServiceProvider;
use PHPOpenSourceSaver\JWTAuth\Http\Parser\AuthHeaders;
use PHPOpenSourceSaver\JWTAuth\Http\Parser\Cookies;

class AppServiceProvider extends ServiceProvider
{
    /**
     * Register any application services.
     */
    public function register(): void
    {
        //
    }

    /**
     * Bootstrap any application services.
     */
    public function boot(): void
    {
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
