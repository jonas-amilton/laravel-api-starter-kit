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

        return [
            'user' => $user,
            'token' => $this->jwtAuth->fromUser($user),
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
            'token' => $token,
        ];
    }

    public function refresh(): string
    {
        return $this->jwtAuth->parseToken()->refresh();
    }

    public function logout(): void
    {
        $manager = $this->jwtAuth->manager();
        $manager->setRefreshFlow();

        try {
            $this->guard->logout(true);
        } finally {
            $manager->setRefreshFlow(false);
        }
    }
}