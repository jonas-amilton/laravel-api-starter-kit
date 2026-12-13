<?php

use App\Http\Middleware\VerifyOrigin;
use Illuminate\Auth\AuthenticationException;
use Illuminate\Contracts\Cache\LockTimeoutException;
use Illuminate\Database\Eloquent\ModelNotFoundException;
use Illuminate\Foundation\Application;
use Illuminate\Foundation\Configuration\Exceptions;
use Illuminate\Foundation\Configuration\Middleware;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Route;
use PHPOpenSourceSaver\JWTAuth\Exceptions\JWTException;
use Symfony\Component\HttpKernel\Exception\AccessDeniedHttpException;
use Symfony\Component\HttpKernel\Exception\NotFoundHttpException;

return Application::configure(basePath: dirname(__DIR__))
    ->withRouting(
        api: __DIR__.'/../routes/api.php',
        commands: __DIR__.'/../routes/console.php',
        health: '/up',
        then: function (): void {
            $handler = static function (): JsonResponse {
                return response()->json([
                    'name' => config('app.name', 'Laravel Api Starter Kit'),
                    'version' => config('scramble.info.version', '1.0.0'),
                    'status' => 'ok',
                    'current_version' => 'v1',
                    'base_url' => url('/api/v1'),
                    'docs' => url('/docs'),
                ]);
            };

            Route::match(['get', 'head'], '/', $handler);
            Route::match(['get', 'head'], '/api', $handler);
        },
    )
    ->withMiddleware(function (Middleware $middleware): void {
        $middleware->redirectGuestsTo(fn () => null);
        $middleware->api(prepend: [
            VerifyOrigin::class,
        ]);

        // Uncomment when CACHE_STORE=redis to use Laravel's atomic Redis throttling.
        // $middleware->throttleWithRedis();
    })
    ->withExceptions(function (Exceptions $exceptions): void {
        $exceptions->shouldRenderJsonWhen(fn (): bool => true);
        $exceptions->dontReport([JWTException::class]);

        $exceptions->render(function (NotFoundHttpException $e, Request $request): JsonResponse {
            $message = $e->getPrevious() instanceof ModelNotFoundException
                ? 'Resource not found.'
                : 'Route not found.';

            return response()->json(['message' => $message], 404);
        });

        $exceptions->render(function (AuthenticationException $e, Request $request): JsonResponse {
            return response()->json(['message' => $e->getMessage() ?: 'Unauthenticated.'], 401);
        });

        $exceptions->render(function (JWTException $e, Request $request): JsonResponse {
            return response()->json(['message' => 'Token invalid, expired, or missing.'], 401);
        });

        $exceptions->render(function (LockTimeoutException $e, Request $request): JsonResponse {
            return response()->json(['message' => 'Session is busy. Try again.'], 409)
                ->header('Retry-After', '1');
        });

        $exceptions->render(function (AccessDeniedHttpException $e, Request $request): JsonResponse {
            return response()->json(['message' => 'Forbidden.'], 403);
        });
    })->create();
