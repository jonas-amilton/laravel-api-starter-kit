<?php

use Illuminate\Foundation\Application;
use Illuminate\Foundation\Configuration\Exceptions;
use Illuminate\Foundation\Configuration\Middleware;
use Illuminate\Http\Request;
use Illuminate\Auth\AuthenticationException;
use PHPOpenSourceSaver\JWTAuth\Exceptions\JWTException;
use Symfony\Component\HttpKernel\Exception\NotFoundHttpException;
use Illuminate\Support\Facades\Route;
use Illuminate\Http\JsonResponse;

return Application::configure(basePath: dirname(__DIR__))
    ->withRouting(
        api: __DIR__ . '/../routes/api.php',
        commands: __DIR__ . '/../routes/console.php',
        health: '/up',
        then: function (): void {
            $handler = static function (): JsonResponse {
                return response()->json([
                    'name' => config('app.name', 'Laravel Api Starter Kit'),
                    'version' => config('api.version', '1.0.0'),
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
        //
    })
    ->withExceptions(function (Exceptions $exceptions): void {
        $exceptions->shouldRenderJsonWhen(fn() => true);

        $exceptions->render(function (NotFoundHttpException $e, Request $request) {
            return response()->json(['message' => 'Route not found.'], 404);
        });

        $exceptions->render(function (AuthenticationException $e, Request $request) {
            return response()->json(['message' => $e->getMessage() ?: 'Not authenticated.'], 401);
        });

        $exceptions->render(function (JWTException $e, Request $request) {
            return response()->json(['message' => 'Token invalid, expired, or missing.'], 401);
        });
    })->create();
