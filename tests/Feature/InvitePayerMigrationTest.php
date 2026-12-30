<?php

namespace Tests\Feature;

use BWH\AuthManager\Models\AccessInvitation;
use BWH\AuthManager\Models\ApplicationAccessEntry;
use BWH\AuthManager\Models\ApplicationInviteAllowance;
use BWH\AuthManager\Models\ApplicationInviteCode;
use BWH\AuthManager\Models\RegisteredApplication;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\AccessLists\ApplicationAccessLists;
use BWH\AuthManager\Services\AccessLists\InviteAuthority;
use BWH\AuthManager\Services\DirectoryCopy\DirectoryArchive;
use BWH\AuthManager\Services\DirectoryCopy\DirectoryTransfer;
use Illuminate\Foundation\Testing\RefreshDatabaseState;
use Illuminate\Support\Facades\Schema;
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

    public function test_the_migration_reverses_and_runs_again(): void
    {
        $migration = require database_path(self::MIGRATION);
        $migration->down();
        $this->assertFalse(Schema::hasColumn('access_invitations', 'allowance_subject'));
        $migration->up();

        $this->assertTrue(Schema::hasColumns('access_invitations', ['allowance_subject', 'allowance_expires_at', 'allowance_settled_at']));
        $this->assertTrue(Schema::hasColumns('registered_applications', ['invitation_days', 'return_expired_invites']));
    }

    public function test_what_the_previous_release_sent_is_given_back_as_it_would_have_been(): void
    {
        [$application, $client] = $this->application();
        app(ApplicationAccessLists::class)->put($application, ApplicationAccessEntry::PRINCIPAL_ALL_USERS, ApplicationAccessEntry::EFFECT_ALLOW,
            ApplicationAccessEntry::SOURCE_ADMINISTRATOR, verb: ApplicationAccessEntry::VERB_INVITE);
        $member = User::factory()->create(['user_role' => 'user']);
        $administrator = User::factory()->create(['user_role' => 'admin']);
        foreach ([$member, $administrator] as $person) {
            ApplicationInviteAllowance::query()->create(['registered_application_id' => $application->id, 'subject' => $person->id, 'remaining' => 2]);
        }
        $remaining = static fn (User $person): int => (int) ApplicationInviteAllowance::query()->where('subject', $person->id)->value('remaining');
        $invites = app(InviteAuthority::class);

        $sent = $this->invitation($member, $client);
        $this->assertTrue($invites->settle($sent, $application));
        $this->assertFalse($invites->settle($sent->fresh(), $application), 'Once.');
        $this->assertFalse($invites->settle($this->invitation($administrator, null), $application), 'Sent from the provider pages, for free.');
        $this->assertTrue($invites->settle($this->invitation($administrator, $client), $application));

        $this->assertSame([3, 3], [$remaining($member), $remaining($administrator)]);
    }

    public function test_a_version_9_archive_reads_with_the_defaults_and_no_payers(): void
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
            'application_invite_codes' => ['personal', 'generated', 'allowance_subject', 'allowance_expires_at', 'allowance_settled_at'],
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
