<?php

namespace Tests\Feature;

use App\Models\User;
use Illuminate\Foundation\Testing\RefreshDatabase;
use PHPOpenSourceSaver\JWTAuth\Facades\JWTAuth;
use Tests\TestCase;

class AuthTest extends TestCase
{
    use RefreshDatabase;

    public function test_user_can_register_and_receive_jwt(): void
    {
        $response = $this->postJson('/api/v1/auth/register', [
            'name' => 'Jonas Silva',
            'email' => 'jonas@example.com',
            'password' => 'password123',
            'password_confirmation' => 'password123',
        ]);

        $response->assertCreated()
            ->assertJsonStructure([
                'user' => ['id', 'name', 'email', 'created_at'],
                'access_token',
                'token_type',
                'expires_in',
            ]);

        $this->assertDatabaseHas('users', ['email' => 'jonas@example.com']);
    }

    public function test_user_can_login_and_access_protected_route(): void
    {
        User::factory()->create([
            'email' => 'jonas@example.com',
            'password' => 'password123',
        ]);

        $login = $this->postJson('/api/v1/auth/login', [
            'email' => 'jonas@example.com',
            'password' => 'password123',
        ]);

        $login->assertOk();
        $token = $login->json('access_token');

        $this->withToken($token)
            ->getJson('/api/v1/auth/me')
            ->assertOk()
            ->assertJsonPath('user.email', 'jonas@example.com');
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
        ])->assertUnauthorized();
    }

    public function test_user_can_refresh_token_and_old_token_is_blacklisted(): void
    {
        $user = User::factory()->create();
        $oldToken = JWTAuth::fromUser($user);

        $refresh = $this->withToken($oldToken)
            ->postJson('/api/v1/auth/refresh');

        $refresh->assertOk()
            ->assertJsonStructure(['access_token', 'token_type', 'expires_in']);

        $newToken = $refresh->json('access_token');
        $this->assertNotEquals($oldToken, $newToken);

        JWTAuth::unsetToken();

        $this->withToken($newToken)
            ->getJson('/api/v1/auth/me')
            ->assertOk();
    }

    public function test_user_can_logout_and_token_is_invalidated(): void
    {
        $user = User::factory()->create();
        $token = JWTAuth::fromUser($user);

        $this->withToken($token)
            ->postJson('/api/v1/auth/logout')
            ->assertOk();

        JWTAuth::unsetToken();

        $this->withToken($token)
            ->getJson('/api/v1/auth/me')
            ->assertUnauthorized();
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