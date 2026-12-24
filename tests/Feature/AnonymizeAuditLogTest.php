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

class AnonymizeAuditLogTest extends TestCase
{
    use RefreshDatabase;

    private const COMMAND = 'auth-manager:anonymize-audit-log';

    private string $directory;

    protected function setUp(): void
    {
        parent::setUp();
        $this->directory = sys_get_temp_dir().'/synthetic-audit-anonymize-'.Str::uuid();
        Storage::fake('audit-export');
        config([
            'bherila-auth.audit.anonymize_after_days' => '30',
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

    public function test_it_strips_personal_details_from_old_events_and_keeps_the_events(): void
    {
        $old = $this->audit(31);
        $recent = $this->audit(29);

        $this->artisan(self::COMMAND)->expectsOutputToContain('Anonymized 1 audit rows')->assertExitCode(0);

        $row = DB::table('auth_audit_log')->find($old);
        foreach (['email', 'ip_address', 'user_agent', 'session_id'] as $column) {
            $this->assertNull($row->{$column}, $column);
        }
        $this->assertSame(['kept' => 'detail'], json_decode($row->metadata, true));
        $this->assertSame('synthetic_event', $row->event);
        $this->assertSame('Synthetic reason.', $row->reason);
        $this->assertSame([$recent], $this->identified());

        $this->artisan(self::COMMAND)->expectsOutputToContain('Anonymized 0 audit rows')->assertExitCode(0);
    }

    public function test_only_events_the_off_box_copy_holds_are_stripped_and_the_export_continues(): void
    {
        config(['auth-manager.recovery.audit_export.disk' => 'audit-export']);
        $this->audit(60);
        $lastExported = $this->audit(59);

        // Nothing is exported yet, so nothing may be stripped.
        $this->artisan(self::COMMAND)->expectsOutputToContain('Anonymized 0 audit rows')->assertExitCode(0);

        $this->artisan('auth-manager:audit-export')->assertExitCode(0);
        $waiting = $this->audit(58);
        $this->artisan(self::COMMAND)->expectsOutputToContain('Anonymized 1 audit rows')->assertExitCode(0);
        $this->assertSame([$lastExported, $waiting], $this->identified());

        $this->artisan('auth-manager:audit-export')->expectsOutputToContain('Exported 1 audit rows')->assertExitCode(0);
        $this->artisan(self::COMMAND)->expectsOutputToContain('Anonymized 1 audit rows')->assertExitCode(0);
        $this->assertSame([$waiting], $this->identified());
    }

    public function test_a_rolled_back_database_is_left_alone(): void
    {
        $kept = [$this->audit(60), $this->audit(59)];
        $lost = $this->audit(58);
        $this->assertTrue(app(RecoveryHighWater::class)->current());
        DB::table('auth_audit_log')->where('id', $lost)->delete();

        $this->artisan(self::COMMAND)->expectsOutputToContain('No audit row was anonymized')->assertExitCode(1);

        $this->assertSame($kept, $this->identified());
    }

    public function test_an_unreadable_off_box_copy_stops_it(): void
    {
        config(['auth-manager.recovery.audit_export.disk' => 'synthetic-missing-disk']);
        $kept = [$this->audit(60), $this->audit(59)];

        $this->artisan(self::COMMAND)->expectsOutputToContain('No audit row was anonymized')->assertExitCode(1);

        $this->assertSame($kept, $this->identified());
    }

    /** @return array<string, array{mixed, string}> */
    public static function valuesThatStripNothing(): array
    {
        return [
            'unset' => [null, 'every audit row keeps its details'],
            'blank' => ['', 'nothing was anonymized'],
            'zero' => ['0', 'nothing was anonymized'],
        ];
    }

    #[DataProvider('valuesThatStripNothing')]
    public function test_without_a_whole_number_of_days_nothing_is_stripped(mixed $value, string $message): void
    {
        config(['bherila-auth.audit.anonymize_after_days' => $value]);
        $kept = [$this->audit(3650)];

        $this->artisan(self::COMMAND)->expectsOutputToContain($message)->assertExitCode(0);

        $this->assertSame($kept, $this->identified());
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

        return (int) DB::table('auth_audit_log')->insertGetId([
            'event' => 'synthetic_event',
            'succeeded' => true,
            'reason' => 'Synthetic reason.',
            'email' => 'person@example.test',
            'ip_address' => inet_pton('192.0.2.10'),
            'user_agent' => 'SyntheticBrowser/1.0',
            'session_id' => 'synthetic-session-identifier',
            'metadata' => json_encode(['attempt_ip_address' => '192.0.2.11', 'kept' => 'detail']),
            'created_at' => $at,
            'updated_at' => $at,
        ]);
    }

    /** @return list<int> the rows that still name an address */
    private function identified(): array
    {
        return DB::table('auth_audit_log')->whereNotNull('email')->orderBy('id')->pluck('id')->map(static fn (mixed $id): int => (int) $id)->all();
    }
}
