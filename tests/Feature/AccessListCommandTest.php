<?php

namespace Tests\Feature;

use BWH\Auth\Models\AuthAuditLog;
use BWH\AuthManager\Models\AccessGroup;
use BWH\AuthManager\Models\ApplicationAccessEntry;
use BWH\AuthManager\Models\RegisteredApplication;
use BWH\AuthManager\Models\User;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Facades\Artisan;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;
use PHPUnit\Framework\Attributes\DataProvider;
use Tests\TestCase;

class AccessListCommandTest extends TestCase
{
    use RefreshDatabase;

    private const COMMAND = 'auth-manager:access-lists';

    private string $client;

    protected function setUp(): void
    {
        parent::setUp();
        $app = RegisteredApplication::query()->create([
            'key' => 'example', 'name' => 'Example', 'launch_url' => 'https://app.example.test', 'enabled' => true,
        ]);
        $app->forceFill(['access_list_enabled_at' => now()])->save();
        $this->client = (string) Str::uuid();
        DB::table('oauth_clients')->insert([
            'id' => $this->client, 'name' => 'Example', 'secret' => null,
            'redirect_uris' => json_encode(['https://app.example.test/callback']),
            'grant_types' => json_encode(['authorization_code']), 'revoked' => false,
            'created_at' => now(), 'updated_at' => now(),
        ]);
        DB::table('registered_application_clients')->insert(['registered_application_id' => $app->id, 'oauth_client_id' => $this->client]);
    }

    public function test_person_preview_apply_and_remove_are_audited_only_when_the_entry_changes(): void
    {
        $user = User::factory()->create(['email' => 'person@example.test']);
        $person = ['--person' => $user->email, '--verb' => 'manage'];
        $put = ['action' => 'put', 'application' => 'example', '--effect' => 'allow'] + $person;
        $this->assertSame(0, Artisan::call(self::COMMAND, $put + ['--json' => true]));
        $this->assertSame([
            'application' => 'example', 'principal' => 'person:'.$user->id, 'verb' => 'manage',
            'previous' => null, 'effect' => 'allow', 'status' => 'preview',
        ], json_decode(Artisan::output(), true, flags: JSON_THROW_ON_ERROR));
        $this->assertDatabaseCount('application_access_entries', 0);
        $this->assertDatabaseMissing('auth_audit_log', ['event' => 'access_list_entry_set']);

        $this->artisan(self::COMMAND, $put + ['--apply' => true])->expectsOutputToContain('applied')->assertSuccessful()->run();
        $this->artisan(self::COMMAND, $put + ['--apply' => true])->expectsOutputToContain('unchanged')->assertSuccessful()->run();
        $entry = ApplicationAccessEntry::query()->sole();
        $this->assertSame('manage', $entry->verb);
        $this->assertSame($user->id, $entry->subject);
        $this->assertNull($entry->created_by);
        $audit = AuthAuditLog::query()->where('event', 'access_list_entry_set')->sole();
        $this->assertSame('console', $audit->auth_method);
        $this->assertNull($audit->acting_user_id);
        $this->assertSame('example', $audit->metadata['registered_application_key']);
        $this->assertSame($entry->id, $audit->metadata['entry']['id']);
        $this->assertDatabaseCount('oauth_client_grants', 0);

        $remove = ['action' => 'remove', 'application' => 'example', '--person' => (string) $user->id, '--verb' => 'manage'];
        $this->artisan(self::COMMAND, $remove)->expectsOutputToContain('preview')->assertSuccessful()->run();
        $this->assertDatabaseCount('application_access_entries', 1);
        $this->artisan(self::COMMAND, $remove + ['--apply' => true])->expectsOutputToContain('applied')->assertSuccessful()->run();
        $this->artisan(self::COMMAND, $remove + ['--apply' => true])->expectsOutputToContain('unchanged')->assertSuccessful()->run();
        $this->assertDatabaseCount('application_access_entries', 0);
        $removed = AuthAuditLog::query()->where('event', 'access_list_entry_removed')->sole();
        $this->assertSame('console', $removed->auth_method);
        $this->assertSame($entry->id, $removed->metadata['entry']['id']);
    }

    public function test_group_and_builtin_changes_materialize_access_and_respect_denies(): void
    {
        $person = User::factory()->create();
        $group = AccessGroup::query()->create(['name' => 'Staff']);
        DB::table('access_group_members')->insert(['access_group_id' => $group->id, 'subject' => $person->id, 'created_at' => now(), 'updated_at' => now()]);
        $grant = ['subject' => $person->id, 'oauth_client_id' => $this->client];
        $base = ['application' => 'example', '--apply' => true];
        $put = ['action' => 'put'] + $base;
        $remove = ['action' => 'remove'] + $base;
        $this->artisan(self::COMMAND, $put + ['--builtin' => 'all_users', '--effect' => 'allow'])->assertSuccessful()->run();
        $this->assertDatabaseHas('oauth_client_grants', $grant);
        $this->artisan(self::COMMAND, $put + ['--group' => 'Staff', '--effect' => 'deny'])->assertSuccessful()->run();
        $this->assertDatabaseMissing('oauth_client_grants', $grant);
        $this->artisan(self::COMMAND, $remove + ['--group' => (string) $group->id])->assertSuccessful()->run();
        $this->assertDatabaseHas('oauth_client_grants', $grant);
        $this->artisan(self::COMMAND, $remove + ['--builtin' => 'all_users'])->assertSuccessful()->run();
        $this->assertDatabaseMissing('oauth_client_grants', $grant);
    }

    public function test_invite_replacement_leaves_sign_in_alone(): void
    {
        $person = User::factory()->create();
        $base = ['action' => 'put', 'application' => 'example', '--person' => (string) $person->id, '--apply' => true];
        $this->artisan(self::COMMAND, $base + ['--effect' => 'allow'])->assertSuccessful()->run();
        foreach (['allow', 'deny'] as $effect) {
            $this->artisan(self::COMMAND, $base + ['--verb' => 'invite', '--effect' => $effect])->assertSuccessful()->run();
        }
        $this->assertDatabaseCount('application_access_entries', 2);
        $this->assertDatabaseHas('application_access_entries', ['verb' => 'invite', 'subject' => $person->id, 'effect' => 'deny']);
        $this->assertDatabaseHas('oauth_client_grants', ['subject' => $person->id, 'oauth_client_id' => $this->client]);
    }

    public static function invalidOptions(): array
    {
        return [
            [['--builtin' => 'everyone', '--verb' => 'manage'], 'Administration is given'],
            [['--builtin' => 'all_users', '--verb' => 'directory'], 'Administration is given'],
            [['--builtin' => 'everyone', '--verb' => 'invite'], 'Only people with an account'],
            [['--builtin' => 'all_users', '--effect' => 'deny'], 'never denied'],
            [['--builtin' => 'group'], 'Use everyone'],
            [['--builtin' => 'administrators', '--verb' => 'mistake'], 'Unknown verb'],
            [['--group' => 'Missing'], 'unambiguous group'],
            [['--person' => 'absent@example.test'], 'one existing person'],
            [['--person' => 'someone', '--group' => 'Staff'], 'exactly one'],
            [[], 'exactly one'],
            [['--builtin' => 'everyone', '--effect' => ''], 'specify --effect'],
            [['action' => 'remove', '--builtin' => 'everyone'], 'takes no --effect'],
        ];
    }

    #[DataProvider('invalidOptions')]
    public function test_invalid_combinations_are_refused_in_preview_and_on_apply(array $options, string $message): void
    {
        $params = $options + ['action' => 'put', 'application' => 'example', '--effect' => 'allow'];
        $this->artisan(self::COMMAND, $params)->expectsOutputToContain($message)->assertExitCode(2)->run();
        $this->assertSame(2, Artisan::call(self::COMMAND, $params + ['--apply' => true, '--json' => true]));
        $this->assertStringContainsString($message, json_decode(Artisan::output(), true, flags: JSON_THROW_ON_ERROR)['error']);
        $this->assertDatabaseCount('application_access_entries', 0);
        $this->assertDatabaseMissing('auth_audit_log', ['event' => 'access_list_entry_set']);
    }

    public function test_a_numeric_group_name_cannot_silently_select_a_different_group_by_id(): void
    {
        $group = AccessGroup::query()->create(['name' => 'Staff']);
        AccessGroup::query()->create(['name' => (string) $group->id]);
        $this->artisan(self::COMMAND, ['action' => 'put', 'application' => 'example', '--group' => (string) $group->id,
            '--effect' => 'allow', '--apply' => true])->expectsOutputToContain('unambiguous group')->assertExitCode(2)->run();
        $this->assertDatabaseCount('application_access_entries', 0);
    }
}
