<?php

namespace Tests\Feature;

use BWH\Auth\Models\AuthAuditLog;
use BWH\AuthManager\Models\User;
use Carbon\CarbonImmutable;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Testing\TestResponse;
use Tests\TestCase;

/** Provider administrators browse, search and export the audit log; nobody else reads it. */
class AuditLogBrowserTest extends TestCase
{
    use RefreshDatabase;

    private User $admin;

    private User $person;

    protected function setUp(): void
    {
        parent::setUp();
        $this->withoutVite();
        CarbonImmutable::setTestNow('2026-06-15 12:00:00');
        $this->admin = User::factory()->create(['user_role' => 'admin', 'name' => 'Admin Example', 'email' => 'admin@example.test']);
        $this->person = User::factory()->create(['user_role' => 'user', 'name' => 'Pat Example', 'email' => 'pat@example.test']);
    }

    protected function tearDown(): void
    {
        CarbonImmutable::setTestNow();
        parent::tearDown();
    }

    public function test_only_provider_administrators_read_the_log(): void
    {
        $this->getJson('/api/admin/audit-log')->assertUnauthorized();
        $this->actingAs($this->person)->getJson('/api/admin/audit-log')->assertForbidden();
        $this->actingAs($this->person)->get('/api/admin/audit-log/export')->assertForbidden();
        $this->actingAs($this->person)->get('/admin/audit-log')->assertForbidden();
        $this->actingAs($this->admin)->get('/admin/audit-log')->assertOk()->assertHeader('Cache-Control', 'no-store, private');
    }

    public function test_filters_narrow_the_events_and_the_session_id_is_never_returned(): void
    {
        $signIn = $this->event('login_succeeded', ['user_id' => $this->person->id, 'session_id' => 'session-one', 'ip_address' => '198.51.100.7']);
        $failed = $this->event('login_failed', ['email' => 'pat@example.test', 'succeeded' => false, 'reason' => 'bad_password', 'ip_address' => '203.0.113.9']);
        $admin = $this->event('access_list_entry_changed', ['user_id' => $this->person->id, 'acting_user_id' => $this->admin->id, 'auth_method' => 'admin', 'session_id' => 'session-two']);
        $sameSession = $this->event('logged_out', ['user_id' => $this->person->id, 'session_id' => 'session-one']);
        $this->event('login_succeeded', ['created_at' => '2026-05-01 10:00:00']);

        $all = $this->search([])->json('events');
        $this->assertSame([$sameSession, $admin, $failed, $signIn], array_column($all, 'id'));
        $this->assertStringNotContainsString('session-one', json_encode($all));
        $this->assertSame($all[0]['session'], $all[3]['session']);
        $this->assertSame('Admin Example', $all[1]['actor']['name']);

        $this->assertSame([$admin], $this->ids(['category' => 'access']));
        $token = $this->event('api_token_created', ['user_id' => $this->person->id]);
        $pruned = $this->event('dynamic_client_pruned', ['user_id' => $this->person->id]);
        $this->assertSame([$pruned, $token, $admin], $this->ids(['category' => 'access']));
        AuthAuditLog::whereKey([$token, $pruned])->delete();
        $this->assertSame([$failed], $this->ids(['outcome' => 'failed']));
        $this->assertSame([$failed], $this->ids(['q' => '203.0.113.9']));
        $this->assertSame([$sameSession, $admin, $failed, $signIn], $this->ids(['q' => 'pat example']));
        $this->assertSame([$failed], $this->ids(['q' => 'BAD_pass']));
        $this->assertSame([], $this->ids(['q' => '%']));
        $this->assertSame([$admin], $this->ids(['subject' => $this->admin->id]));
        $this->assertSame([$sameSession, $signIn], $this->ids(['session_of' => $signIn]));
        $this->assertSame([], $this->ids(['session_of' => $failed]));
        $this->assertCount(5, $this->ids(['from' => '2026-05-01']));
    }

    public function test_a_name_search_finds_events_of_every_matching_person(): void
    {
        // More matching people than any fixed cap: the newest event belongs to the last one.
        $people = User::factory()->count(205)->sequence(fn ($sequence) => ['name' => 'Sam Sample '.$sequence->index, 'email' => 'person'.$sequence->index.'@example.test'])->create();
        $last = $people->last();
        $event = $this->event('logged_out', ['user_id' => $last->id]);
        $typed = $this->event('login_failed', ['email' => $last->email, 'succeeded' => false]);
        $this->event('logged_out', ['user_id' => $this->person->id]);

        $this->assertSame([$typed, $event], $this->ids(['q' => 'sam sample']));
        $this->assertSame([$typed, $event], $this->ids(['q' => 'Sam Sample 204']));
    }

    public function test_pages_follow_a_cursor(): void
    {
        $ids = [];
        foreach (range(1, 5) as $i) {
            $ids[] = $this->event('login_succeeded', ['user_id' => $this->person->id]);
        }
        $first = $this->search(['limit' => 2]);
        $this->assertSame([$ids[4], $ids[3]], array_column($first->json('events'), 'id'));
        $second = $this->search(['limit' => 2, 'before' => $first->json('next_before')]);
        $this->assertSame([$ids[2], $ids[1]], array_column($second->json('events'), 'id'));
        $last = $this->search(['limit' => 2, 'before' => $second->json('next_before')]);
        $this->assertSame([$ids[0]], array_column($last->json('events'), 'id'));
        $this->assertNull($last->json('next_before'));
    }

    public function test_a_search_is_bounded(): void
    {
        $this->actingAs($this->admin)->getJson('/api/admin/audit-log?from=2025-01-01&to=2026-06-15')->assertUnprocessable()->assertJsonValidationErrors('from');
        $this->actingAs($this->admin)->getJson('/api/admin/audit-log?from=2026-06-10&to=2026-06-01')->assertUnprocessable()->assertJsonValidationErrors('from');
        $this->actingAs($this->admin)->getJson('/api/admin/audit-log?category=everything')->assertUnprocessable();
        $this->actingAs($this->admin)->getJson('/api/admin/audit-log?limit=1000')->assertUnprocessable();
        $this->actingAs($this->admin)->getJson('/api/admin/audit-log?q='.str_repeat('a', 201))->assertUnprocessable();
    }

    public function test_the_export_is_csv_that_a_spreadsheet_reads_as_text(): void
    {
        $this->event('login_failed', ['email' => '=HYPERLINK("https://example.test")', 'succeeded' => false, 'reason' => '+1', 'user_agent' => '@agent']);
        $this->event('login_succeeded', ['user_id' => $this->person->id, 'session_id' => 'session-one']);

        $response = $this->actingAs($this->admin)->get('/api/admin/audit-log/export?from=2026-06-15&to=2026-06-15')->assertOk();
        $this->assertStringContainsString('text/csv', (string) $response->headers->get('Content-Type'));
        $this->assertStringContainsString('audit-log-2026-06-15-to-2026-06-15.csv', (string) $response->headers->get('Content-Disposition'));
        $csv = $response->streamedContent();
        $rows = array_map(static fn (string $line): array => str_getcsv($line, escape: ''), array_filter(explode("\n", trim($csv))));

        $this->assertSame('id', $rows[0][0]);
        $this->assertCount(3, $rows);
        $this->assertSame('Pat Example', $rows[1][9]);
        $this->assertSame("'=HYPERLINK(\"https://example.test\")", $rows[2][10]);
        $this->assertSame("'+1", $rows[2][6]);
        $this->assertSame("'@agent", $rows[2][14]);
        $this->assertStringNotContainsString('session-one', $csv);
    }

    /** @param array<string, mixed> $attributes */
    private function event(string $event, array $attributes = []): int
    {
        $row = new AuthAuditLog;
        $row->forceFill([
            'event' => $event,
            'succeeded' => true,
            'is_suspicious' => false,
            'auth_method' => 'password',
            ...array_diff_key($attributes, ['created_at' => true]),
        ]);
        $row->created_at = $attributes['created_at'] ?? CarbonImmutable::now();
        $row->save();

        return (int) $row->id;
    }

    /** @param array<string, mixed> $query */
    private function search(array $query): TestResponse
    {
        return $this->actingAs($this->admin)->getJson('/api/admin/audit-log?'.http_build_query($query))->assertOk()->assertHeader('Cache-Control', 'no-store, private');
    }

    /**
     * @param  array<string, mixed>  $query
     * @return list<int>
     */
    private function ids(array $query): array
    {
        return array_column($this->search($query)->json('events'), 'id');
    }
}
