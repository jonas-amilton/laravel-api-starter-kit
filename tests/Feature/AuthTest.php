<?php

namespace Tests\Feature;

use App\Models\User;
use Illuminate\Auth\Access\AuthorizationException;
use Illuminate\Contracts\Cache\LockTimeoutException;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Facades\Route;
use PHPOpenSourceSaver\JWTAuth\Facades\JWTAuth;
use Tests\TestCase;

class AuthTest extends TestCase
{
    use RefreshDatabase;

    private function resetAuthState(): void
    {
        $this->flushHeaders();
        $this->defaultCookies = [];
        $this->unencryptedCookies = [];
        $this->app['auth']->forgetGuards();
        $this->app->forgetScopedInstances();
        JWTAuth::unsetToken();
    }

    public function test_user_can_register_and_receive_auth_cookie(): void
    {
        $response = $this->postJson('/api/v1/auth/register', [
            'name' => 'Jonas Silva',
            'email' => '  Jonas@Example.COM ',
            'password' => 'password123',
            'password_confirmation' => 'password123',
        ]);

        $response->assertCreated()
            ->assertJsonStructure([
                'user' => ['id', 'name', 'email', 'created_at'],
            ]);

        $this->assertArrayNotHasKey('access_token', $response->json());

        $cookie = $response->getCookie('token', false);

        $this->assertNotNull($cookie);
        $this->assertNotEmpty($cookie->getValue());
        $this->assertTrue($cookie->isHttpOnly());
        $this->assertSame('lax', $cookie->getSameSite());

        $this->assertDatabaseHas('users', ['email' => 'jonas@example.com']);
    }

    public function test_user_can_login_with_normalized_email_and_access_protected_route_with_cookie(): void
    {
        User::factory()->create([
            'email' => 'jonas@example.com',
            'password' => 'password123',
        ]);

        $login = $this->postJson('/api/v1/auth/login', [
            'email' => '  JONAS@Example.com ',
            'password' => 'password123',
        ]);

        $login->assertOk();
        $this->assertArrayNotHasKey('access_token', $login->json());

        $cookie = $login->getCookie('token', false);

        $this->assertNotNull($cookie);
        $this->assertTrue($cookie->isHttpOnly());

        $this->resetAuthState();

        $this->withCredentials()
            ->withUnencryptedCookie('token', $cookie->getValue())
            ->getJson('/api/v1/auth/me')
            ->assertOk()
            ->assertJsonPath('user.email', 'jonas@example.com');
    }

    public function test_parser_accepts_bearer_header_and_rejects_query_or_body_tokens(): void
    {
        $user = User::factory()->create();
        $token = JWTAuth::fromUser($user);
        $this->resetAuthState();

        $this->withToken($token)
            ->getJson('/api/v1/auth/me')
            ->assertOk()
            ->assertJsonPath('user.email', $user->email);

        $this->resetAuthState();

        $this->getJson("/api/v1/auth/me?token={$token}")
            ->assertUnauthorized();

        $this->resetAuthState();

        $this->postJson('/api/v1/auth/refresh', ['token' => $token])
            ->assertUnauthorized();
    }

    public function test_login_fails_with_invalid_credentials(): void
    {
        User::factory()->create([
            'email' => 'jonas@example.com',
            'password' => 'password123',
        ]);

        $this->postJson('/api/v1/auth/login', [
            'email' => 'jonas@example.com',
            'password' => 'wrong-password',
        ])
            ->assertUnauthorized()
            ->assertExactJson(['message' => 'Invalid credentials.']);
    }

    public function test_user_can_refresh_token_and_old_token_is_blacklisted(): void
    {
        $user = User::factory()->create();
        $oldToken = JWTAuth::fromUser($user);
        JWTAuth::blacklist()->setGracePeriod(0);
        $this->resetAuthState();

        $refresh = $this->withCredentials()
            ->withUnencryptedCookie('token', $oldToken)
            ->postJson('/api/v1/auth/refresh');

        $refresh->assertOk();

        $cookie = $refresh->getCookie('token', false);

        $this->assertNotNull($cookie);
        $this->assertTrue($cookie->isHttpOnly());
        $this->assertNotSame($oldToken, $cookie->getValue());

        $this->resetAuthState();

        $this->withCredentials()
            ->withUnencryptedCookie('token', $oldToken)
            ->getJson('/api/v1/auth/me')
            ->assertUnauthorized();

        $this->resetAuthState();

        $this->withCredentials()
            ->withUnencryptedCookie('token', $cookie->getValue())
            ->getJson('/api/v1/auth/me')
            ->assertOk();
    }

    public function test_user_can_logout_and_token_is_invalidated(): void
    {
        $user = User::factory()->create();
        $token = JWTAuth::fromUser($user);
        $this->resetAuthState();

        $logout = $this->withCredentials()
            ->withUnencryptedCookie('token', $token)
            ->postJson('/api/v1/auth/logout');

        $logout->assertOk();

        $cookie = $logout->getCookie('token', false);

        $this->assertNotNull($cookie);
        $this->assertTrue($cookie->isCleared());

        $this->resetAuthState();

        $this->withCredentials()
            ->withUnencryptedCookie('token', $token)
            ->getJson('/api/v1/auth/me')
            ->assertUnauthorized();

        $this->resetAuthState();

        $this->withCredentials()
            ->withUnencryptedCookie('token', $token)
            ->postJson('/api/v1/auth/refresh')
            ->assertUnauthorized();
    }

    public function test_logout_clears_cookie_without_token_and_blacklists_expired_token(): void
    {
        $withoutToken = $this->postJson('/api/v1/auth/logout');

        $withoutToken->assertOk();
        $clearedCookie = $withoutToken->getCookie('token', false);
        $this->assertNotNull($clearedCookie);
        $this->assertTrue($clearedCookie->isCleared());

        $user = User::factory()->create();
        $token = JWTAuth::fromUser($user);
        $this->resetAuthState();

        $this->travel(65)->minutes();

        $expiredLogout = $this->withCredentials()
            ->withUnencryptedCookie('token', $token)
            ->postJson('/api/v1/auth/logout');

        $expiredLogout->assertOk();
        $expiredCookie = $expiredLogout->getCookie('token', false);
        $this->assertNotNull($expiredCookie);
        $this->assertTrue($expiredCookie->isCleared());

        $this->resetAuthState();

        $this->withCredentials()
            ->withUnencryptedCookie('token', $token)
            ->postJson('/api/v1/auth/refresh')
            ->assertUnauthorized();
    }

    public function test_exception_handlers_return_expected_json_responses(): void
    {
        Route::middleware('api')->group(function (): void {
            Route::get('/api/v1/_test/missing-model/{user}', fn (User $user) => response()->json($user));
            Route::get('/api/v1/_test/forbidden', function () {
                throw new AuthorizationException;
            });
            Route::get('/api/v1/_test/lock-timeout', function () {
                throw new LockTimeoutException;
            });
        });

        $this->getJson('/api/v1/non-existent-route')
            ->assertNotFound()
            ->assertExactJson(['message' => 'Route not found.']);

        $this->getJson('/api/v1/_test/missing-model/999999')
            ->assertNotFound()
            ->assertExactJson(['message' => 'Resource not found.']);

        $this->getJson('/api/v1/auth/me')
            ->assertUnauthorized()
            ->assertExactJson(['message' => 'Unauthenticated.']);

        $this->get('/api/v1/auth/me')
            ->assertUnauthorized()
            ->assertExactJson(['message' => 'Unauthenticated.']);

        $this->get('/api/v1/auth/me')
            ->assertUnauthorized()
            ->assertExactJson(['message' => 'Unauthenticated.']);

        $this->postJson('/api/v1/auth/refresh')
            ->assertUnauthorized()
            ->assertExactJson(['message' => 'Token invalid, expired, or missing.']);

        $this->getJson('/api/v1/_test/forbidden')
            ->assertForbidden()
            ->assertExactJson(['message' => 'Forbidden.']);

        $this->getJson('/api/v1/_test/lock-timeout')
            ->assertStatus(409)
            ->assertHeader('Retry-After', '1')
            ->assertExactJson(['message' => 'Session is busy. Try again.']);
    }

    public function test_cors_headers_allow_credentials_for_configured_origin(): void
    {
        $this->withHeaders(['Origin' => 'http://localhost:5173'])
            ->getJson('/api/v1/auth/me')
            ->assertUnauthorized()
            ->assertHeader('Access-Control-Allow-Origin', 'http://localhost:5173')
            ->assertHeader('Access-Control-Allow-Credentials', 'true');
    }

    public function test_the_application_returns_a_successful_response(): void
    {
        $this->get('/')
            ->assertOk()
            ->assertJson([
                'status' => 'ok',
                'current_version' => 'v1',
                'base_url' => url('/api/v1'),
                'docs' => url('/docs'),
            ]);

        $this->get('/api')
            ->assertOk()
            ->assertJson([
                'status' => 'ok',
                'current_version' => 'v1',
                'base_url' => url('/api/v1'),
                'docs' => url('/docs'),
            ]);
    }

    public function test_verify_origin_blocks_untrusted_origins_and_allows_trusted_ones(): void
    {
        $this->withHeaders(['Origin' => 'https://evil.com'])
            ->postJson('/api/v1/auth/login', [
                'email' => 'jonas@example.com',
                'password' => 'password123',
            ])
            ->assertForbidden()
            ->assertExactJson(['message' => 'Forbidden.']);

        $user = User::factory()->create();
        $token = JWTAuth::fromUser($user);
        $this->resetAuthState();

        $this->withCredentials()
            ->withUnencryptedCookie('token', $token)
            ->withHeaders(['Origin' => 'https://evil.com'])
            ->postJson('/api/v1/auth/logout')
            ->assertForbidden()
            ->assertExactJson(['message' => 'Forbidden.']);

        $this->resetAuthState();

        $this->withCredentials()
            ->withUnencryptedCookie('token', $token)
            ->getJson('/api/v1/auth/me')
            ->assertOk();

        $this->resetAuthState();

        $this->withCredentials()
            ->withUnencryptedCookie('token', $token)
            ->withHeaders(['Origin' => 'null'])
            ->postJson('/api/v1/auth/refresh')
            ->assertForbidden();

        $this->resetAuthState();

        $this->withCredentials()
            ->withUnencryptedCookie('token', $token)
            ->withHeaders(['Referer' => 'https://evil.com/page'])
            ->postJson('/api/v1/auth/logout')
            ->assertForbidden();

        $this->resetAuthState();

        $this->withCredentials()
            ->withUnencryptedCookie('token', $token)
            ->withHeaders(['Sec-Fetch-Site' => 'cross-site'])
            ->postJson('/api/v1/auth/logout')
            ->assertForbidden();

        $this->resetAuthState();

        $this->withCredentials()
            ->withUnencryptedCookie('token', $token)
            ->withHeaders(['Origin' => 'http://localhost:5173'])
            ->postJson('/api/v1/auth/logout')
            ->assertOk();

        $this->resetAuthState();

        $secondToken = JWTAuth::fromUser($user);

        $this->withCredentials()
            ->withUnencryptedCookie('token', $secondToken)
            ->withHeaders(['Origin' => rtrim(url('/'), '/')])
            ->postJson('/api/v1/auth/logout')
            ->assertOk();

        config(['cors.allowed_origins_patterns' => ['#^https://[a-z0-9-]+\.preview\.example\.com$#']]);

        $this->resetAuthState();
        $patternToken = JWTAuth::fromUser($user);

        $this->withCredentials()
            ->withUnencryptedCookie('token', $patternToken)
            ->withHeaders(['Origin' => 'https://app.preview.example.com'])
            ->postJson('/api/v1/auth/logout')
            ->assertOk();

        $this->resetAuthState();
        $otherPatternToken = JWTAuth::fromUser($user);

        $this->withCredentials()
            ->withUnencryptedCookie('token', $otherPatternToken)
            ->withHeaders(['Origin' => 'https://app.preview.example.com.evil.com'])
            ->postJson('/api/v1/auth/logout')
            ->assertForbidden();
    }

    public function test_auth_rate_limits_cannot_be_bypassed_with_self_registered_jwt_and_limit_per_email(): void
    {
        $attacker = User::factory()->create();
        $attackerToken = JWTAuth::fromUser($attacker);

        for ($i = 1; $i <= 10; $i++) {
            $this->resetAuthState();
            $this->withServerVariables(['REMOTE_ADDR' => '10.1.0.1'])
                ->postJson('/api/v1/auth/login', [
                    'email' => "attempt{$i}@example.com",
                    'password' => 'wrong-password',
                ])
                ->assertUnauthorized();
        }

        $this->resetAuthState();
        $this->withServerVariables(['REMOTE_ADDR' => '10.1.0.1'])
            ->postJson('/api/v1/auth/login', [
                'email' => 'attempt11@example.com',
                'password' => 'wrong-password',
            ])
            ->assertTooManyRequests();

        $this->resetAuthState();
        $this->withServerVariables(['REMOTE_ADDR' => '10.1.0.1'])
            ->withToken($attackerToken)
            ->postJson('/api/v1/auth/login', [
                'email' => 'attempt12@example.com',
                'password' => 'wrong-password',
            ])
            ->assertTooManyRequests();

        $this->resetAuthState();
        $this->withServerVariables(['REMOTE_ADDR' => '10.1.0.1'])
            ->withCredentials()
            ->withUnencryptedCookie('token', $attackerToken)
            ->postJson('/api/v1/auth/login', [
                'email' => 'attempt13@example.com',
                'password' => 'wrong-password',
            ])
            ->assertTooManyRequests();

        for ($i = 1; $i <= 10; $i++) {
            $this->resetAuthState();
            $this->withServerVariables(['REMOTE_ADDR' => "10.2.0.{$i}"])
                ->postJson('/api/v1/auth/login', [
                    'email' => 'victim@example.com',
                    'password' => 'wrong-password',
                ])
                ->assertUnauthorized();
        }

        $this->resetAuthState();
        $this->withServerVariables(['REMOTE_ADDR' => '10.2.0.11'])
            ->postJson('/api/v1/auth/login', [
                'email' => '  VICTIM@Example.com ',
                'password' => 'wrong-password',
            ])
            ->assertTooManyRequests();

        $registeredToken = null;

        for ($i = 1; $i <= 10; $i++) {
            $this->resetAuthState();
            $register = $this->withServerVariables(['REMOTE_ADDR' => '10.3.0.1'])
                ->postJson('/api/v1/auth/register', [
                    'name' => "User {$i}",
                    'email' => "reg{$i}@example.com",
                    'password' => 'password123',
                    'password_confirmation' => 'password123',
                ])
                ->assertCreated();

            $registeredToken = $register->getCookie('token', false)?->getValue();
        }

        $this->resetAuthState();
        $this->withServerVariables(['REMOTE_ADDR' => '10.3.0.1'])
            ->withToken((string) $registeredToken)
            ->postJson('/api/v1/auth/register', [
                'name' => 'User 11',
                'email' => 'reg11@example.com',
                'password' => 'password123',
                'password_confirmation' => 'password123',
            ])
            ->assertTooManyRequests();
    }

    public function test_refresh_reuse_and_ancestor_logout_revoke_entire_token_family_only(): void
    {
        $user = User::factory()->create();
        $t0 = JWTAuth::fromUser($user);
        $tOther = JWTAuth::fromUser($user);
        $this->resetAuthState();

        $refresh = $this->withCredentials()
            ->withUnencryptedCookie('token', $t0)
            ->postJson('/api/v1/auth/refresh')
            ->assertOk();

        $t1 = (string) $refresh->getCookie('token', false)?->getValue();
        $this->assertNotSame('', $t1);

        $this->resetAuthState();
        $this->withCredentials()
            ->withUnencryptedCookie('token', $t1)
            ->getJson('/api/v1/auth/me')
            ->assertOk();

        // A parallel refresh with the old token inside the grace period must
        // not revoke the family and log the session out.
        $this->resetAuthState();
        $parallel = $this->withCredentials()
            ->withUnencryptedCookie('token', $t0)
            ->postJson('/api/v1/auth/refresh')
            ->assertOk();

        $tParallel = (string) $parallel->getCookie('token', false)?->getValue();
        $this->assertNotSame('', $tParallel);

        $this->resetAuthState();
        $this->withCredentials()
            ->withUnencryptedCookie('token', $t1)
            ->getJson('/api/v1/auth/me')
            ->assertOk();

        $this->travel(11)->seconds();

        $this->resetAuthState();
        $this->withCredentials()
            ->withUnencryptedCookie('token', $t1)
            ->getJson('/api/v1/auth/me')
            ->assertOk();

        $this->resetAuthState();
        $this->withCredentials()
            ->withUnencryptedCookie('token', $t0)
            ->postJson('/api/v1/auth/refresh')
            ->assertUnauthorized();

        $this->resetAuthState();
        $this->withCredentials()
            ->withUnencryptedCookie('token', $t1)
            ->getJson('/api/v1/auth/me')
            ->assertUnauthorized();

        $this->resetAuthState();
        $this->withCredentials()
            ->withUnencryptedCookie('token', $tParallel)
            ->getJson('/api/v1/auth/me')
            ->assertUnauthorized();

        $this->resetAuthState();
        $this->withCredentials()
            ->withUnencryptedCookie('token', $t1)
            ->postJson('/api/v1/auth/refresh')
            ->assertUnauthorized();

        $this->resetAuthState();
        $this->withToken($tOther)
            ->getJson('/api/v1/auth/me')
            ->assertOk();

        $t2 = JWTAuth::fromUser($user);
        $this->resetAuthState();

        $refresh2 = $this->withToken($t2)
            ->postJson('/api/v1/auth/refresh')
            ->assertOk();

        $t3 = (string) $refresh2->getCookie('token', false)?->getValue();

        $this->resetAuthState();
        $this->withToken($t2)
            ->postJson('/api/v1/auth/logout')
            ->assertOk();

        $this->resetAuthState();
        $this->withCredentials()
            ->withUnencryptedCookie('token', $t3)
            ->getJson('/api/v1/auth/me')
            ->assertUnauthorized();

        $this->resetAuthState();
        $this->withCredentials()
            ->withUnencryptedCookie('token', $t3)
            ->postJson('/api/v1/auth/refresh')
            ->assertUnauthorized();

        $this->resetAuthState();
        $this->withToken($tOther)
            ->getJson('/api/v1/auth/me')
            ->assertOk();
    }

    public function test_production_defaults_enable_secure_cookie_and_empty_cors_origins(): void
    {
        $keys = ['APP_ENV', 'SESSION_SECURE_COOKIE', 'CORS_ALLOWED_ORIGINS'];
        $backup = [];

        foreach ($keys as $key) {
            $backup[$key] = [
                'getenv' => getenv($key),
                'has_env' => array_key_exists($key, $_ENV),
                'env' => $_ENV[$key] ?? null,
                'has_server' => array_key_exists($key, $_SERVER),
                'server' => $_SERVER[$key] ?? null,
            ];
        }

        try {
            putenv('APP_ENV=production');
            $_ENV['APP_ENV'] = 'production';
            $_SERVER['APP_ENV'] = 'production';

            foreach (['SESSION_SECURE_COOKIE', 'CORS_ALLOWED_ORIGINS'] as $unsetKey) {
                putenv($unsetKey);
                unset($_ENV[$unsetKey], $_SERVER[$unsetKey]);
            }

            $sessionConfig = require base_path('config/session.php');
            $corsConfig = require base_path('config/cors.php');

            $this->assertTrue($sessionConfig['secure']);
            $this->assertSame([], $corsConfig['allowed_origins']);
        } finally {
            foreach ($keys as $key) {
                $original = $backup[$key];

                if ($original['getenv'] === false) {
                    putenv($key);
                } else {
                    putenv("{$key}={$original['getenv']}");
                }

                if ($original['has_env']) {
                    $_ENV[$key] = $original['env'];
                } else {
                    unset($_ENV[$key]);
                }

                if ($original['has_server']) {
                    $_SERVER[$key] = $original['server'];
                } else {
                    unset($_SERVER[$key]);
                }
            }
        }
    }

    public function test_login_fails_with_invalid_credentials_for_nonexistent_user(): void
    {
        $this->postJson('/api/v1/auth/login', [
            'email' => 'missing@example.com',
            'password' => 'wrong-password',
        ])
            ->assertUnauthorized()
            ->assertExactJson(['message' => 'Invalid credentials.']);
    }
}
