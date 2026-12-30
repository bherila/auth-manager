<?php

namespace Tests\Feature;

use BWH\Auth\Models\TwoFactorAttempt;
use BWH\AuthManager\Models\User;
use Illuminate\Database\UniqueConstraintViolationException;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Mail;
use Illuminate\Support\Facades\Schema;
use RuntimeException;
use Tests\TestCase;

/**
 * One address, one account, apart from capitalization, on every database. Tests run on SQLite,
 * which compares `users.email` by bytes, so each assertion here would fail on the plain column.
 */
class EmailKeyTest extends TestCase
{
    use RefreshDatabase;

    private const MIGRATION = 'migrations/2026_12_14_000000_add_users_email_key.php';

    public function test_saving_an_account_keeps_its_key_and_hides_it(): void
    {
        $user = User::factory()->create(['email' => '  Person@Example.test ']);

        $this->assertSame('person@example.test', DB::table('users')->where('id', $user->id)->value('email_key'));
        $this->assertArrayNotHasKey('email_key', $user->fresh()->toArray());

        $user->update(['email' => 'Renamed@Example.test']);
        $this->assertSame('renamed@example.test', DB::table('users')->where('id', $user->id)->value('email_key'));
    }

    public function test_a_second_account_for_the_same_address_in_another_case_is_refused_by_the_database(): void
    {
        User::factory()->create(['email' => 'person@example.test']);

        $this->expectException(UniqueConstraintViolationException::class);
        User::factory()->create(['email' => 'PERSON@example.test']);
    }

    public function test_a_deleted_account_still_holds_its_address(): void
    {
        User::factory()->create(['email' => 'person@example.test'])->delete();

        $this->expectException(UniqueConstraintViolationException::class);
        User::factory()->create(['email' => 'Person@Example.test']);
    }

    public function test_an_administrator_cannot_create_or_move_an_account_onto_another_case_of_a_taken_address(): void
    {
        Mail::fake();
        $admin = User::factory()->create(['user_role' => 'admin']);
        $existing = User::factory()->create(['email' => 'person@example.test']);
        $other = User::factory()->create(['email' => 'other@example.test']);

        $this->recentlySignedIn($admin)->postJson('/api/admin/users', [
            'name' => 'New Person', 'email' => 'Person@Example.test',
            'password' => 'long-temporary-password', 'password_confirmation' => 'long-temporary-password',
            'enabled' => true, 'client_ids' => [],
        ])->assertUnprocessable()->assertJsonValidationErrors('email');

        $this->recentlySignedIn($admin)->patchJson("/api/admin/users/{$other->id}/email", ['email' => 'PERSON@example.test'])
            ->assertUnprocessable()->assertJsonValidationErrors('email');
        $this->assertSame('other@example.test', $other->fresh()->email);

        // An account may change the capitalization of its own address.
        $this->recentlySignedIn($admin)->patchJson("/api/admin/users/{$existing->id}/email", ['email' => 'Person@Example.test'])
            ->assertOk();
        $this->assertSame('Person@Example.test', $existing->fresh()->email);
    }

    public function test_a_password_sign_in_typed_in_another_case_reaches_the_one_account(): void
    {
        config(['auth-manager.sign_in.code_only' => false, 'auth-manager.sign_in.code_after_password' => false, 'auth-manager.sign_in.trusted_devices' => false]);
        $user = User::factory()->create(['email' => 'person@example.test', 'password' => Hash::make('synthetic-password-value')]);

        $this->post('/login', ['email' => 'Person@EXAMPLE.test', 'password' => 'synthetic-password-value'])->assertRedirect();

        $this->assertAuthenticatedAs($user);
    }

    public function test_an_emailed_code_requested_in_another_case_goes_to_the_one_account(): void
    {
        $user = User::factory()->create(['email' => 'person@example.test']);

        $token = $this->postJson('/login/email-code', ['email' => 'PERSON@example.test'])->assertOk()->json('attempt_token');

        $this->assertSame($user->id, (int) TwoFactorAttempt::query()->where('token', TwoFactorAttempt::tokenIndex($token))->value('user_id'));
    }

    public function test_an_account_written_without_a_key_is_found_by_its_address_and_repaired_on_save(): void
    {
        $user = User::factory()->create(['email' => 'person@example.test']);
        // As the previous release writes it while this release's migration runs.
        DB::table('users')->where('id', $user->id)->update(['email_key' => null]);

        $this->assertTrue(User::query()->whereEmailKey('Person@Example.test')->whereKey($user->id)->exists());

        $user->fresh()->update(['name' => 'Saved Again']);
        $this->assertSame('person@example.test', DB::table('users')->where('id', $user->id)->value('email_key'));
    }

    public function test_a_key_left_stale_by_the_previous_release_finds_the_account_at_its_current_address_only(): void
    {
        $user = User::factory()->create(['email' => 'former@example.test', 'password' => Hash::make('synthetic-password-value')]);
        // The previous release changes the address without knowing the key.
        DB::table('users')->where('id', $user->id)->update(['email' => 'current@example.test']);

        // Before anything saves the account again.
        $this->assertNull(User::firstHoldingEmail(User::query(), 'former@example.test'));
        $this->assertSame($user->id, User::firstHoldingEmail(User::query(), 'Current@Example.test')?->id);
        $token = $this->postJson('/login/email-code', ['email' => 'CURRENT@example.test'])->json('attempt_token');
        $this->assertSame($user->id, (int) TwoFactorAttempt::query()->where('token', TwoFactorAttempt::tokenIndex($token))->value('user_id'));
        config(['auth-manager.sign_in.code_only' => false, 'auth-manager.sign_in.code_after_password' => false, 'auth-manager.sign_in.trusted_devices' => false]);
        $this->post('/login', ['email' => 'former@example.test', 'password' => 'synthetic-password-value']);
        $this->assertGuest();
        $this->post('/login', ['email' => 'Current@example.test', 'password' => 'synthetic-password-value']);
        $this->assertAuthenticatedAs($user);

        // The former address stays taken until the key is repaired, as the unique index holds it.
        $this->assertTrue(User::query()->whereEmailKey('former@example.test')->exists());
        $user->fresh()->update(['name' => 'Saved Again']);
        $this->assertFalse(User::query()->whereEmailKey('former@example.test')->exists());
    }

    public function test_current_key_lookup_needs_only_the_indexed_query(): void
    {
        $user = User::factory()->create(['email' => 'ÉLAN@example.test']);
        DB::enableQueryLog();
        try {
            $this->assertSame($user->id, User::firstHoldingEmail(User::query(), 'élan@example.test')?->id);
            $queries = DB::getQueryLog();
            $this->assertCount(1, $queries);
            $this->assertStringContainsString('email_key', $queries[0]['query']);
            $this->assertStringNotContainsString('auth_manager_email_key(', $queries[0]['query']);
        } finally {
            DB::disableQueryLog();
            DB::flushQueryLog();
        }
    }

    public function test_unicode_and_whitespace_match_before_a_missing_or_stale_key_is_repaired(): void
    {
        $user = User::factory()->create(['email' => 'previous@example.test']);
        foreach ([null, 'previous@example.test'] as $key) {
            DB::table('users')->where('id', $user->id)->update(['email' => "\tÉLAN@Example.test ", 'email_key' => $key]);

            $this->assertSame($user->id, User::firstHoldingEmail(User::query(), 'élan@example.test')?->id);
            $this->assertTrue(User::query()->whereEmailKey('élan@example.test')->exists());
            $this->assertNull(User::firstHoldingEmail(User::query(), 'previous@example.test'));
            $this->assertNull(User::firstHoldingEmail(User::query(), 'elan@example.test'));
        }
    }

    public function test_the_key_alone_decides_a_keyed_account_whatever_the_database_lower_cases(): void
    {
        Mail::fake();
        // SQLite's lower() leaves non-ASCII letters alone; the stored address is kept as entered.
        $accented = User::factory()->create(['email' => 'ÉLAN@example.test']);
        $padded = User::factory()->create(['email' => '  Padded@Example.test ']);

        $this->assertSame($accented->id, User::firstHoldingEmail(User::query(), 'élan@example.test')?->id);
        $this->assertSame($padded->id, User::firstHoldingEmail(User::query(), 'padded@example.test')?->id);

        $admin = User::factory()->create(['user_role' => 'admin']);
        foreach (['élan@example.test', 'padded@example.test'] as $taken) {
            $this->actingAs($admin)->postJson('/api/admin/users', [
                'name' => 'New Person', 'email' => $taken,
                'password' => 'long-temporary-password', 'password_confirmation' => 'long-temporary-password',
                'enabled' => true, 'client_ids' => [],
            ])->assertUnprocessable()->assertJsonValidationErrors('email');
        }
    }

    public function test_the_migration_keys_every_account(): void
    {
        $first = User::factory()->create(['email' => 'First@Example.test']);
        $second = User::factory()->create(['email' => 'second@example.test']);
        $second->delete();
        $migration = require database_path(self::MIGRATION);
        $migration->down();
        $this->assertFalse(Schema::hasColumn('users', 'email_key'));

        $migration->up();

        $this->assertSame('first@example.test', DB::table('users')->where('id', $first->id)->value('email_key'));
        $this->assertSame('second@example.test', DB::table('users')->where('id', $second->id)->value('email_key'));
    }

    public function test_the_migration_refuses_accounts_that_already_share_an_address_naming_ids_only(): void
    {
        $first = User::factory()->create(['email' => 'person@example.test']);
        $second = User::factory()->create(['email' => 'second@example.test']);
        User::factory()->create(['email' => 'unrelated@example.test']);
        $migration = require database_path(self::MIGRATION);
        $migration->down();
        // As SQLite and PostgreSQL allowed before this migration: the same address in another case.
        DB::table('users')->where('id', $second->id)->update(['email' => 'Person@Example.test']);

        try {
            $migration->up();
            $this->fail('The migration must refuse accounts that share an address.');
        } catch (RuntimeException $e) {
            $this->assertStringContainsString("accounts {$first->id}, {$second->id}", $e->getMessage());
            $this->assertStringContainsString('give all but one account in each group another address', $e->getMessage());
            $this->assertStringNotContainsStringIgnoringCase('example.test', $e->getMessage());
        }

        // Nothing changed: an administrator resolves the pair and runs it again.
        $this->assertFalse(Schema::hasColumn('users', 'email_key'));
        DB::table('users')->where('id', $second->id)->update(['email' => 'second@example.test']);
        $migration->up();
        $this->assertTrue(Schema::hasColumn('users', 'email_key'));
    }
}
