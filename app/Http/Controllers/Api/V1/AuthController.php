<?php

namespace App\Http\Controllers\Api\V1;

use App\Http\Controllers\Controller;
use App\Http\Requests\Auth\LoginRequest;
use App\Http\Requests\Auth\RegisterRequest;
use App\Http\Resources\UserResource;
use App\Services\AuthService;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Cookie;

class AuthController extends Controller
{
    public function __construct(private readonly AuthService $authService) {}

    public function register(RegisterRequest $request): JsonResponse
    {
        $result = $this->authService->register($request->validated());

        return response()
            ->json(['user' => new UserResource($result['user'])], 201)
            ->withCookie($this->tokenCookie($result['token']));
    }

    public function login(LoginRequest $request): JsonResponse
    {
        $result = $this->authService->login($request->validated());

        return response()
            ->json(['user' => new UserResource($result['user'])])
            ->withCookie($this->tokenCookie($result['token']));
    }

    public function me(Request $request): JsonResponse
    {
        return response()->json([
            'user' => new UserResource($request->user()),
        ]);
    }

    public function refresh(): JsonResponse
    {
        $token = $this->authService->refresh();

        return response()
            ->json(['message' => 'Token refreshed successfully.'])
            ->withCookie($this->tokenCookie($token));
    }

    public function logout(): JsonResponse
    {
        $this->authService->logout();

        return response()
            ->json(['message' => 'Session ended successfully.'])
            ->withCookie(cookie()->forget((string) config('jwt.cookie_key_name', 'token')));
    }

    private function tokenCookie(string $token): Cookie
    {
        // Cookie lives for the refresh window; the JWT expires after jwt.ttl.
        return cookie(
            name: (string) config('jwt.cookie_key_name', 'token'),
            value: $token,
            minutes: (int) config('jwt.refresh_ttl', 20160),
            httpOnly: true,
        );
    }
}
