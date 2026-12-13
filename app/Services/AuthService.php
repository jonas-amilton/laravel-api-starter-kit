<?php

namespace App\Services;

use App\Auth\FamilyBlacklist;
use App\Models\User;
use Illuminate\Auth\AuthenticationException;
use Illuminate\Contracts\Auth\Factory as AuthFactory;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Hash;
use PHPOpenSourceSaver\JWTAuth\Exceptions\JWTException;
use PHPOpenSourceSaver\JWTAuth\Exceptions\TokenBlacklistedException;
use PHPOpenSourceSaver\JWTAuth\JWTAuth;
use PHPOpenSourceSaver\JWTAuth\JWTGuard;
use PHPOpenSourceSaver\JWTAuth\Payload;
use PHPOpenSourceSaver\JWTAuth\Token;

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
        return DB::transaction(function () use ($data): array {
            $user = User::create([
                'name' => $data['name'],
                'email' => $data['email'],
                'password' => $data['password'],
            ]);

            return [
                'user' => $user,
                'token' => $this->jwtAuth->fromUser($user),
            ];
        });
    }

    public function login(array $credentials): array
    {
        $token = $this->guard->attempt($credentials);

        if (! $token) {
            if ($this->guard->getLastAttempted() === null) {
                Hash::make($credentials['password']);
            }

            throw new AuthenticationException('Invalid credentials.');
        }

        return [
            'user' => $this->guard->user(),
            'token' => $token,
        ];
    }

    public function refresh(): string
    {
        $token = $this->jwtAuth->parseToken()->getToken();
        $payload = $this->decodeForRefresh($token);
        $sid = $payload->get('sid');

        return Cache::lock($this->lockKey($payload), 5)->block(5, function () use ($sid): string {
            try {
                return $this->jwtAuth->refresh();
            } catch (TokenBlacklistedException $e) {
                $blacklist = $this->jwtAuth->blacklist();

                if (is_string($sid) && $sid !== '' && $blacklist instanceof FamilyBlacklist) {
                    $blacklist->revokeFamily($sid);
                }

                throw $e;
            }
        });
    }

    public function logout(): void
    {
        $token = $this->jwtAuth->getToken();

        if (! $token) {
            $this->guard->logout(true);

            return;
        }

        try {
            $payload = $this->decodeForRefresh($token);
        } catch (JWTException) {
            $this->guard->logout(true);

            return;
        }

        Cache::lock($this->lockKey($payload), 5)->block(5, function () use ($token): void {
            $manager = $this->jwtAuth->manager();
            $manager->setRefreshFlow();

            try {
                $this->guard->setToken($token)->logout(true);
            } finally {
                $manager->setRefreshFlow(false);
            }
        });
    }

    private function decodeForRefresh(Token $token): Payload
    {
        $manager = $this->jwtAuth->manager();
        $manager->setRefreshFlow();

        try {
            return $manager->decode($token, false);
        } finally {
            $manager->setRefreshFlow(false);
        }
    }

    private function lockKey(Payload $payload): string
    {
        $sid = $payload->get('sid');

        return is_string($sid) && $sid !== ''
            ? 'jwt:lock:sid:'.$sid
            : 'jwt:lock:jti:'.$payload->get('jti');
    }
}
