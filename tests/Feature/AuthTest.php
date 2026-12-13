<?php

namespace Tests\Feature;

use App\Models\User;
use Illuminate\Auth\Access\AuthorizationException;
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
}
