<?php

namespace App\Services;

use App\Models\User;
use Illuminate\Auth\AuthenticationException;
use Illuminate\Contracts\Auth\Factory as AuthFactory;
use PHPOpenSourceSaver\JWTAuth\JWTAuth;
use PHPOpenSourceSaver\JWTAuth\JWTGuard;

class AuthService
{
    private JWTGuard $guard;

    public function __construct(
        AuthFactory $auth,
        private readonly JWTAuth $jwtAuth,
    ) {
        /** @var JWTGuard $guard */
        $guard = $auth->guard('api');
        $this->guard = $guard;
    }

    public function register(array $data): array
    {
        $user = User::create([
            'name' => $data['name'],
            'email' => $data['email'],
            'password' => $data['password'],
        ]);

        $token = $this->jwtAuth->fromUser($user);

        return [
            'user' => $user,
            'token' => $this->formatToken($token),
        ];
    }

    public function login(array $credentials): array
    {
        $token = $this->guard->attempt($credentials);

        if (! $token) {
            throw new AuthenticationException('Invalid credentials.');
        }

        return [
            'user' => $this->guard->user(),
            'token' => $this->formatToken($token),
        ];
    }

    public function refresh(): array
    {
        $newToken = $this->jwtAuth->parseToken()->refresh();

        return $this->formatToken($newToken);
    }

    public function logout(): void
    {
        $this->guard->logout(true);
    }

    /**
     * @return array{access_token: string, token_type: string, expires_in: int}
     */
    private function formatToken(string $token): array
    {
        $ttlMinutes = (int) config('jwt.ttl', 60);

        return [
            'access_token' => $token,
            'token_type' => 'Bearer',
            'expires_in' => $ttlMinutes * 60,
        ];
    }
}