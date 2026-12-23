<?php

namespace Tests\Feature;

use BWH\AuthManager\Models\ApiPersonalToken;
use BWH\AuthManager\Models\User;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;
use PHPUnit\Framework\Attributes\Group;
use Tests\TestCase;

/** SQLite has no ON UPDATE, so only this lane can see an expiry that moves when a row is touched. */
#[Group('mariadb')]
final class ApiExpiryMariaDbTest extends TestCase
{
    public function test_touching_an_api_row_never_moves_its_expiry(): void
    {
        $this->assertSame('auth_manager_ci', DB::connection()->getDatabaseName());
        $this->artisan('migrate:fresh')->assertSuccessful();

        $moving = DB::select("select table_name as t, column_name as c from information_schema.columns
            where table_schema = database() and table_name like 'api\\_%' and extra like '%on update%'");
        $this->assertSame([], array_map(static fn (object $column): string => "{$column->t}.{$column->c}", $moving));

        $user = User::factory()->make(['email' => 'synthetic@example.test']);
        $user->save();
        $token = new ApiPersonalToken;
        $token->forceFill([
            'user_id' => $user->id, 'name' => 'Synthetic', 'api' => 'records', 'resource' => 'https://records.example.test/api',
            'scopes' => ['records:read'], 'token_hash' => hash('sha256', Str::random()), 'credential_version' => 0,
            'recovery_epoch' => 0, 'expires_at' => now()->addDays(30)->startOfSecond(),
        ])->save();
        $before = $token->fresh()->expires_at;
        ApiPersonalToken::whereKey($token->id)->update(['last_used_at' => now()]);
        $this->assertEquals($before, $token->fresh()->expires_at);
        $this->assertTrue($before->isAfter(now()->addDays(29)));
    }
}
