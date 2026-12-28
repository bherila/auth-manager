<?php

namespace Tests\Feature;

use BWH\AuthManager\Models\AccessGroup;
use BWH\AuthManager\Models\AccessInvitation;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\DirectoryCopy\DirectoryArchive;
use BWH\AuthManager\Services\DirectoryCopy\DirectoryTransfer;
use Illuminate\Foundation\Testing\RefreshDatabaseState;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use InvalidArgumentException;
use Tests\TestCase;

/** The groups an invitation gives, in the schema and in directory archives. */
class InvitationGroupsMigrationTest extends TestCase
{
    private const MIGRATION = 'migrations/2027_01_02_000000_add_groups_to_access_invitations.php';

    private const COLUMNS = ['access_group_ids', 'groups_chosen_by', 'groups_chooser_credential_version', 'groups_outcome'];

    protected function setUp(): void
    {
        parent::setUp();
        // Schema changes commit on MariaDB, so no transaction can undo them for the next test.
        $this->artisan('migrate:fresh')->assertSuccessful();
        config(['app.url' => 'https://id.example.test', 'bherila-auth.passkeys.rp_id' => 'example.test']);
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
        foreach (self::COLUMNS as $column) {
            $this->assertFalse(Schema::hasColumn('access_invitations', $column));
        }
        $migration->up();
        $this->assertTrue(Schema::hasColumns('access_invitations', self::COLUMNS));
    }

    public function test_an_archive_carries_the_groups_and_an_older_one_has_none(): void
    {
        $invitation = $this->invitation();
        $snapshot = app(DirectoryTransfer::class)->snapshot();
        $older = $snapshot;
        $older['tables']['access_invitations'][0] = array_diff_key($older['tables']['access_invitations'][0], array_flip(self::COLUMNS));
        $bytes = json_encode($older, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES);
        $read = DirectoryArchive::decode(json_encode(['format' => DirectoryArchive::FORMAT, 'version' => 12, 'sha256' => hash('sha256', $bytes), 'payload' => base64_encode($bytes)], JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES));
        $expected = $snapshot['tables']['access_invitations'][0];
        foreach (self::COLUMNS as $column) {
            $expected[$column] = null;
        }
        $this->assertSame([$expected], $read['payload']['tables']['access_invitations'], 'Every column is in its place.');

        $archive = DirectoryArchive::decode(DirectoryArchive::encode($snapshot));
        $this->artisan('migrate:fresh')->assertSuccessful();
        app(DirectoryTransfer::class)->import($archive['checksum'], $archive['payload'], true);

        $copied = AccessInvitation::query()->sole();
        $this->assertSame($invitation->only(self::COLUMNS), $copied->only(self::COLUMNS));
    }

    public function test_an_archive_that_would_let_a_later_group_take_the_person_is_refused(): void
    {
        $this->invitation();
        $snapshot = app(DirectoryTransfer::class)->snapshot();
        $floor = $snapshot['sequence_floors']['access_groups'];
        $this->artisan('migrate:fresh')->assertSuccessful();
        foreach ([['access_group_ids', json_encode([$floor])], ['access_group_ids', '["1"]'], ['access_group_ids', '{"a":1}'], ['groups_outcome', '["joined"]'], ['groups_chooser_credential_version', 'x']] as [$column, $value]) {
            $invalid = $snapshot;
            $invalid['tables']['access_invitations'][0][$column] = base64_encode($value);
            $archive = DirectoryArchive::decode(DirectoryArchive::encode($invalid));
            try {
                app(DirectoryTransfer::class)->import($archive['checksum'], $archive['payload'], true);
                $this->fail("{$column} {$value} was imported.");
            } catch (InvalidArgumentException $refusal) {
                $this->assertStringContainsString('invalid access groups on an invitation', $refusal->getMessage());
            }
        }
        $this->assertSame(0, DB::table('access_invitations')->count());
    }

    private function invitation(): AccessInvitation
    {
        $admin = User::factory()->create(['user_role' => 'admin']);
        $groups = [AccessGroup::query()->create(['name' => 'Synthetic Staff']), AccessGroup::query()->create(['name' => 'Synthetic Deleted'])];
        $groups[1]->delete();

        return AccessInvitation::query()->create([
            'application' => 'synthetic-app', 'email' => 'person@example.test', 'email_normalized' => 'person@example.test',
            'token_hash' => hash('sha256', 'synthetic'), 'inviter_id' => $admin->id, 'inviter_credential_version' => 1,
            'access' => ['application_admin' => false, 'workspaces' => []], 'expires_at' => now()->addWeek(),
            'access_group_ids' => [$groups[0]->id, $groups[1]->id], 'groups_chosen_by' => $admin->id, 'groups_chooser_credential_version' => 1,
            'groups_outcome' => [['id' => $groups[0]->id, 'outcome' => 'joined'], ['id' => $groups[1]->id, 'outcome' => 'group_deleted']],
        ])->fresh();
    }
}
