<?php

namespace Tests\Feature;

use BWH\AuthManager\Models\ApplicationAccessEntry;
use BWH\AuthManager\Models\RegisteredApplication;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\OAuthClientGrantService;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;
use Tests\TestCase;

/** What decides one person's access to each application, as their page in the directory shows it. */
class PersonApplicationsApiTest extends TestCase
{
    use RefreshDatabase;

    private User $admin;

    protected function setUp(): void
    {
        parent::setUp();
        $this->admin = User::factory()->create(['user_role' => 'admin', 'name' => 'Admin Example']);
    }

    public function test_only_provider_administrators_read_a_person_s_applications(): void
    {
        $this->application();
        $person = User::factory()->create(['user_role' => 'user']);

        $this->getJson("/api/admin/users/{$person->id}/applications")->assertUnauthorized();
        $this->actingAs($person)->getJson("/api/admin/users/{$person->id}/applications")->assertForbidden();
    }

    public function test_a_person_s_applications_say_what_decides_their_access(): void
    {
        [$listed, $listedClient] = $this->application('listed');
        [, $grantedClient] = $this->application('granted');
        [$grouped, $groupedClient] = $this->application('grouped');
        $person = User::factory()->create(['user_role' => 'user']);
        app(OAuthClientGrantService::class)->grant((string) $person->id, $grantedClient);
        $group = (int) $this->actingAs($this->admin)->postJson('/api/admin/groups', ['name' => 'Staff', 'description' => null])->assertCreated()->json('group.id');
        $this->actingAs($this->admin)->putJson("/api/admin/groups/{$group}/members/{$person->id}")->assertOk();
        $this->actingAs($this->admin)->putJson("/api/admin/applications/{$grouped->key}/access/entries", ['principal' => 'group', 'group_id' => $group, 'effect' => 'allow'])->assertOk();
        $this->actingAs($this->admin)->putJson("/api/admin/applications/{$listed->key}/access/entries", ['principal' => 'all_users', 'effect' => 'allow'])->assertOk();
        $this->actingAs($this->admin)->putJson("/api/admin/applications/{$listed->key}/access/entries", ['principal' => 'person', 'subject' => $person->id, 'effect' => 'deny'])->assertOk();

        $applications = $this->applications($person);

        $this->assertSame(['key', 'name', 'enabled', 'allowed', 'deciding', 'own', 'invite', 'administration'], array_keys($applications['listed']));
        $this->assertFalse($applications['listed']['allowed']);
        $this->assertSame([], $applications['listed']['administration']);
        $this->assertSame(['deny'], array_column($applications['listed']['deciding'], 'effect'));
        $this->assertSame('deny', $applications['listed']['own']['effect']);
        $this->assertTrue($applications['granted']['allowed']);
        $this->assertSame(['person'], array_column($applications['granted']['deciding'], 'principal'));
        $this->assertSame('allow', $applications['granted']['own']['effect']);
        $this->assertTrue($applications['grouped']['allowed']);
        $this->assertSame([['principal' => 'group', 'label' => 'Staff']], array_map(
            static fn (array $entry): array => ['principal' => $entry['principal'], 'label' => $entry['label']], $applications['grouped']['deciding']));
        $this->assertNull($applications['grouped']['own']);
        $this->assertTrue($this->allows($person, $groupedClient));
        $this->assertTrue($this->allows($person, $grantedClient));
        $this->assertFalse($this->allows($person, $listedClient));
    }

    public function test_own_follows_the_person_entry_set_and_removed_through_the_application_s_list(): void
    {
        [$application, $clientId] = $this->application('listed');
        $person = User::factory()->create(['user_role' => 'user', 'name' => 'Listed Person']);
        $this->assertNull($this->applications($person)['listed']['own']);
        $this->assertFalse($this->applications($person)['listed']['allowed']);

        $this->actingAs($this->admin)->putJson("/api/admin/applications/{$application->key}/access/entries", ['principal' => 'person', 'subject' => $person->id, 'effect' => 'allow'])->assertOk();

        $own = $this->applications($person)['listed']['own'];
        $this->assertSame(['principal' => 'person', 'subject' => (string) $person->id, 'effect' => 'allow', 'source' => 'administrator', 'label' => 'Listed Person', 'created_by' => (string) $this->admin->id],
            array_intersect_key($own, array_flip(['principal', 'subject', 'effect', 'source', 'label', 'created_by'])));
        $this->assertTrue($this->applications($person)['listed']['allowed']);
        $this->assertTrue($this->allows($person, $clientId));

        $this->actingAs($this->admin)->putJson("/api/admin/applications/{$application->key}/access/entries", ['principal' => 'person', 'subject' => $person->id, 'effect' => 'deny'])->assertOk();

        $this->assertSame('deny', $this->applications($person)['listed']['own']['effect']);
        $this->assertFalse($this->applications($person)['listed']['allowed']);
        $this->assertFalse($this->allows($person, $clientId));

        $entry = ApplicationAccessEntry::query()->where('principal_key', 'person:'.$person->id)->firstOrFail();
        $this->actingAs($this->admin)->deleteJson("/api/admin/applications/{$application->key}/access/entries/{$entry->id}")->assertOk();

        $this->assertNull($this->applications($person)['listed']['own']);
        $this->assertFalse($this->applications($person)['listed']['allowed']);
        $this->assertSame(0, ApplicationAccessEntry::query()->count());
    }

    /** @return array<string, array<string, mixed>> the person's applications, keyed by application key */
    private function applications(User $person): array
    {
        return collect($this->actingAs($this->admin)->getJson("/api/admin/users/{$person->id}/applications")
            ->assertOk()
            ->assertHeader('Cache-Control', 'no-store, private')
            ->assertJsonPath('subject', (string) $person->id)
            ->json('applications'))->keyBy('key')->all();
    }

    /** @return array{0: RegisteredApplication, 1: string} */
    private function application(?string $key = null): array
    {
        $application = RegisteredApplication::query()->create([
            'key' => $key ?? 'example-'.Str::lower(Str::random(6)),
            'name' => 'Example Application',
            'launch_url' => 'https://app.example.test',
            'enabled' => true,
        ]);
        $application->forceFill(['access_list_enabled_at' => now()])->save();
        $clientId = (string) Str::uuid();
        DB::table('oauth_clients')->insert([
            'id' => $clientId, 'name' => 'Example Application', 'secret' => null,
            'redirect_uris' => json_encode(['https://app.example.test/oauth/callback']),
            'grant_types' => json_encode(['authorization_code', 'refresh_token']),
            'revoked' => false, 'created_at' => now(), 'updated_at' => now(),
        ]);
        DB::table('registered_application_clients')->insert(['registered_application_id' => $application->id, 'oauth_client_id' => $clientId]);

        return [$application, $clientId];
    }

    private function allows(User $user, string $clientId): bool
    {
        return app(OAuthClientGrantService::class)->allows((string) $user->id, $clientId);
    }
}
