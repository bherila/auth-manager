<?php

namespace Tests\Feature;

use BWH\AuthManager\Console\ProviderSchedule;
use BWH\AuthManager\Services\RecoveryHighWater;
use Illuminate\Console\Scheduling\Schedule;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Carbon;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\File;
use Illuminate\Support\Facades\Storage;
use Illuminate\Support\Str;
use PHPUnit\Framework\Attributes\DataProvider;
use Tests\TestCase;

class PruneAuditLogTest extends TestCase
{
    use RefreshDatabase;

    private const COMMAND = 'auth-manager:prune-audit-log';

    private string $directory;

    protected function setUp(): void
    {
        parent::setUp();
        $this->directory = sys_get_temp_dir().'/synthetic-audit-prune-'.Str::uuid();
        Storage::fake('audit-export');
        config([
            'bherila-auth.audit.retention_days' => '30',
            'auth-manager.recovery.epoch' => 1,
            'auth-manager.recovery.high_water_guard' => true,
            'auth-manager.recovery.high_water_path' => $this->directory.'/high-water.json',
            'auth-manager.recovery.audit_export.disk' => null,
            'auth-manager.recovery.audit_export.prefix' => 'audit',
            'auth-manager.recovery.audit_export.batch_size' => 5000,
            'auth-manager.recovery.audit_export.state_path' => $this->directory.'/state.json',
        ]);
    }

    protected function tearDown(): void
    {
        File::deleteDirectory($this->directory);
        parent::tearDown();
    }

    public function test_it_deletes_only_events_past_the_retention_period(): void
    {
        $this->audit(31);
        $kept = [$this->audit(29), $this->audit(0)];

        $this->artisan(self::COMMAND)->expectsOutputToContain('Deleted 1 audit rows')->assertExitCode(0);

        $this->assertSame($kept, $this->ids());
    }

    public function test_the_newest_event_stays_so_recovery_does_not_see_a_rollback(): void
    {
        $this->audit(60);
        $newest = $this->audit(50);
        $this->assertTrue(app(RecoveryHighWater::class)->current());

        $this->artisan(self::COMMAND)->assertExitCode(0);

        $this->assertSame([$newest], $this->ids());
        $this->assertTrue(app(RecoveryHighWater::class)->current());
    }

    public function test_events_the_off_box_copy_lacks_stay_and_the_export_continues(): void
    {
        config(['auth-manager.recovery.audit_export.disk' => 'audit-export']);
        $this->audit(60);
        $lastExported = $this->audit(59);

        // Nothing is exported yet, so nothing may go.
        $this->artisan(self::COMMAND)->expectsOutputToContain('Deleted 0 audit rows')->assertExitCode(0);

        $this->artisan('auth-manager:audit-export')->assertExitCode(0);
        $waiting = [$this->audit(58), $this->audit(57)];
        $this->artisan(self::COMMAND)->expectsOutputToContain('Deleted 1 audit rows')->assertExitCode(0);
        $this->assertSame([$lastExported, ...$waiting], $this->ids());

        $this->artisan('auth-manager:audit-export')->expectsOutputToContain('Exported 2 audit rows')->assertExitCode(0);
    }

    public function test_a_rolled_back_database_is_not_pruned(): void
    {
        config(['auth-manager.recovery.audit_export.disk' => 'audit-export']);
        $kept = [$this->audit(60), $this->audit(59)];
        $lost = $this->audit(58);
        $this->artisan('auth-manager:audit-export')->assertExitCode(0);
        DB::table('auth_audit_log')->where('id', $lost)->delete();

        $this->artisan(self::COMMAND)->expectsOutputToContain('No audit row was deleted')->assertExitCode(1);

        $this->assertSame($kept, $this->ids());
    }

    public function test_a_rollback_only_the_high_water_guard_noticed_stops_the_deletion_until_the_epoch_is_raised(): void
    {
        config(['auth-manager.recovery.audit_export.disk' => 'audit-export']);
        $kept = [$this->audit(60), $this->audit(59)];
        $this->artisan('auth-manager:audit-export')->assertExitCode(0);
        // Seen by the guard but not exported yet, then lost: the last exported row is still there.
        $lost = $this->audit(58);
        $this->assertTrue(app(RecoveryHighWater::class)->current());
        DB::table('auth_audit_log')->where('id', $lost)->delete();

        $this->artisan(self::COMMAND)->expectsOutputToContain('No audit row was deleted')->assertExitCode(1);
        $this->assertSame($kept, $this->ids());

        config(['auth-manager.recovery.epoch' => 2]);
        $this->artisan(self::COMMAND)->expectsOutputToContain('Deleted 1 audit rows')->assertExitCode(0);
    }

    public function test_an_unreadable_off_box_copy_stops_the_deletion(): void
    {
        config(['auth-manager.recovery.audit_export.disk' => 'synthetic-missing-disk']);
        $kept = [$this->audit(60), $this->audit(59)];

        $this->artisan(self::COMMAND)->expectsOutputToContain('No audit row was deleted')->assertExitCode(1);

        $this->assertSame($kept, $this->ids());
    }

    /** @return array<string, array{mixed, string}> */
    public static function valuesThatKeepEverything(): array
    {
        $refused = 'nothing was deleted';

        return [
            'unset' => [null, 'every audit row is kept'],
            'blank' => ['', $refused],
            'zero' => ['0', $refused],
            'negative' => ['-30', $refused],
            'with a unit' => ['30 days', $refused],
            'true' => [true, $refused],
        ];
    }

    #[DataProvider('valuesThatKeepEverything')]
    public function test_without_a_whole_number_of_days_nothing_is_deleted(mixed $value, string $message): void
    {
        config(['bherila-auth.audit.retention_days' => $value]);
        $kept = [$this->audit(3650), $this->audit(1)];

        $this->artisan(self::COMMAND)->expectsOutputToContain($message)->assertExitCode(0);

        $this->assertSame($kept, $this->ids());
    }

    public function test_it_is_scheduled_daily_without_overlapping(): void
    {
        $schedule = new Schedule;
        ProviderSchedule::define($schedule);
        $event = collect($schedule->events())->first(static fn ($event): bool => str_contains((string) $event->command, self::COMMAND));

        $this->assertNotNull($event);
        $this->assertSame('0 0 * * *', $event->expression);
        $this->assertTrue($event->withoutOverlapping);
    }

    private function audit(int $daysAgo): int
    {
        $at = Carbon::now()->subDays($daysAgo)->subMinutes(10);

        return (int) DB::table('auth_audit_log')->insertGetId(['event' => 'synthetic_event', 'succeeded' => true, 'created_at' => $at, 'updated_at' => $at]);
    }

    /** @return list<int> */
    private function ids(): array
    {
        return DB::table('auth_audit_log')->orderBy('id')->pluck('id')->map(static fn (mixed $id): int => (int) $id)->all();
    }
}
