<?php

namespace Tests\Feature;

use BWH\AuthManager\Models\AccessInvitation;
use BWH\AuthManager\Models\ApplicationInviteAllowance;
use BWH\AuthManager\Models\ApplicationInviteCode;
use BWH\AuthManager\Models\RegisteredApplication;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\DirectoryCopy\DirectoryArchive;
use BWH\AuthManager\Services\DirectoryCopy\DirectoryTransfer;
use Illuminate\Foundation\Testing\RefreshDatabaseState;
use Illuminate\Support\Str;
use Laravel\Passport\ClientRepository;
use Tests\TestCase;

/** Invitations sent before payers were recorded, in the database and in an older archive. */
class InvitePayerMigrationTest extends TestCase
{
    private const MIGRATION = 'migrations/2026_12_28_000000_record_who_paid_for_an_invite.php';

    protected function setUp(): void
    {
        parent::setUp();
        // Schema changes commit on MariaDB, so no transaction can undo them for the next test.
        $this->artisan('migrate:fresh')->assertSuccessful();
    }

    protected function tearDown(): void
    {
        RefreshDatabaseState::$migrated = false;
        parent::tearDown();
    }

    public function test_open_invitations_record_the_inviter_whose_allowance_was_spent(): void
    {
        [$application, $client] = $this->application();
        $limited = User::factory()->create(['user_role' => 'user']);
        $unlimited = User::factory()->create(['user_role' => 'user']);
        $administrator = User::factory()->create(['user_role' => 'admin']);
        $until = now()->addMonth()->startOfSecond();
        foreach ([$limited, $administrator] as $person) {
            ApplicationInviteAllowance::query()->create(['registered_application_id' => $application->id, 'subject' => $person->id, 'remaining' => 2, 'expires_at' => $until]);
        }
        $open = $this->invitation($limited, $client);
        $accepted = $this->invitation($limited, $client, ['accepted_at' => now()]);
        $revoked = $this->invitation($limited, $client, ['revoked_at' => now()]);
        $free = $this->invitation($unlimited, $client);
        $fromPages = $this->invitation($administrator, null);
        $throughApplication = $this->invitation($administrator, $client);
        $elsewhere = $this->invitation($limited, $client, ['application' => 'other-app']);
        $migration = require database_path(self::MIGRATION);
        $migration->down();

        $migration->up();

        $this->assertSame($limited->id, $open->fresh()->allowance_subject);
        $this->assertTrue($until->equalTo($open->fresh()->allowance_expires_at));
        $this->assertSame($administrator->id, $throughApplication->fresh()->allowance_subject);
        foreach ([$accepted, $revoked, $free, $fromPages, $elsewhere] as $unpaid) {
            $this->assertNull($unpaid->fresh()->allowance_subject);
        }
        $this->assertFalse($application->fresh()->return_expired_invites);
        $this->assertNull($application->fresh()->invitation_days);
    }

    public function test_a_version_9_archive_reads_with_the_defaults_and_nothing_to_give_back(): void
    {
        [$application, $client] = $this->application();
        $person = User::factory()->create();
        $this->invitation($person, $client);
        ApplicationInviteCode::query()->create(['registered_application_id' => $application->id, 'code_hash' => hash('sha256', 'synthetic'), 'hint' => 'SYNT', 'max_uses' => 1, 'uses' => 0]);
        config(['app.url' => 'https://id.example.test', 'bherila-auth.passkeys.rp_id' => 'example.test']);
        $current = app(DirectoryTransfer::class)->snapshot();
        $older = $current;
        foreach ([
            'registered_applications' => ['invitation_days', 'return_expired_invites'],
            'access_invitations' => ['allowance_subject', 'allowance_expires_at', 'allowance_settled_at'],
            'application_invite_codes' => ['personal', 'allowance_subject', 'allowance_expires_at', 'allowance_settled_at'],
        ] as $table => $columns) {
            $this->assertCount(1, $older['tables'][$table]);
            $older['tables'][$table][0] = array_diff_key($older['tables'][$table][0], array_flip($columns));
        }
        $bytes = json_encode($older, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES);

        $read = DirectoryArchive::decode(json_encode(['format' => DirectoryArchive::FORMAT, 'version' => 9, 'sha256' => hash('sha256', $bytes), 'payload' => base64_encode($bytes)], JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES));

        $this->assertSame($current['tables'], $read['payload']['tables'], 'Every column is in its place, with its default.');
    }

    /** @return array{RegisteredApplication, string} */
    private function application(): array
    {
        $client = app(ClientRepository::class)->createAuthorizationCodeGrantClient('Synthetic Application', ['https://app.example.test/auth/callback']);

        return [RegisteredApplication::query()->create(['key' => 'synthetic-app', 'name' => 'Synthetic Application', 'launch_url' => 'https://app.example.test', 'enabled' => true])->fresh(), (string) $client->id];
    }

    /** @param  array<string, mixed>  $with */
    private function invitation(User $inviter, ?string $client, array $with = []): AccessInvitation
    {
        $email = Str::lower(Str::random(12)).'@example.test';

        return AccessInvitation::query()->create([
            'application' => 'synthetic-app', 'requesting_client_id' => $client, 'email' => $email, 'email_normalized' => $email,
            'token_hash' => hash('sha256', $email), 'inviter_id' => $inviter->id, 'inviter_credential_version' => 1,
            'access' => ['application_admin' => false, 'workspaces' => []], 'expires_at' => now()->addWeek(), ...$with,
        ]);
    }
}
