<?php

namespace Tests\Feature;

use BWH\AuthManager\Models\AccessGroup;
use BWH\AuthManager\Models\ApplicationAccessEntry;
use BWH\AuthManager\Models\RegisteredApplication;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\AccessGroupService;
use BWH\AuthManager\Services\OAuthClientGrantService;
use Illuminate\Support\Facades\DB;
use Laravel\Passport\ClientRepository;
use PHPUnit\Framework\Attributes\Group;
use Tests\TestCase;

/**
 * Under repeatable read, a transaction that took its snapshot (for example an email check before
 * creating an account) and only then locks a default group must still grant the applications
 * whose access lists allow the group now, not as its snapshot saw them. Real second connection;
 * runs only against the isolated MariaDB CI service.
 */
#[Group('mariadb')]
class DefaultAccessMariaDbTest extends TestCase
{
    public function test_joining_after_an_older_snapshot_grants_the_groups_current_applications(): void
    {
        $this->assertSame('auth_manager_ci', DB::connection()->getDatabaseName());
        $this->assertContains(DB::connection()->getDriverName(), ['mysql', 'mariadb']);
        $this->artisan('migrate:fresh')->assertSuccessful();
        $clients = app(ClientRepository::class);
        $removed = (string) $clients->createAuthorizationCodeGrantClient('Removed Application', ['https://removed.example.test/callback'])->getKey();
        $added = (string) $clients->createAuthorizationCodeGrantClient('Added Application', ['https://added.example.test/callback'])->getKey();
        $removedApplication = $this->register('removed-application', 'Removed Application', $removed);
        $addedApplication = $this->register('added-application', 'Added Application', $added);
        $group = AccessGroup::query()->create(['name' => 'Everyone', 'auto_join' => true]);
        DB::table('application_access_entries')->insert($this->groupAllow($removedApplication, (int) $group->id));

        $default = config('database.default');
        config(['database.connections.default_access_other' => config("database.connections.{$default}")]);
        $other = DB::connection('default_access_other');

        DB::beginTransaction();
        try {
            // The creating transaction's first consistent read fixes its snapshot.
            $this->assertSame(1, DB::table('application_access_entries')->where('access_group_id', $group->id)->count());

            // Another administrator moves the group from one application's list to the other's and commits.
            $other->table('application_access_entries')->where('access_group_id', $group->id)->delete();
            $other->table('application_access_entries')->insert($this->groupAllow($addedApplication, (int) $group->id));

            $person = User::factory()->create();
            app(AccessGroupService::class)->joinDefaultGroups($person, AccessGroupService::JOINED_BY_APPLICATION_REGISTRATION);
            DB::commit();
        } catch (\Throwable $failure) {
            DB::rollBack();
            throw $failure;
        } finally {
            $other->disconnect();
        }

        $grants = app(OAuthClientGrantService::class);
        $this->assertTrue($grants->allows((string) $person->id, $added));
        $this->assertFalse($grants->allows((string) $person->id, $removed));
    }

    private function register(string $key, string $name, string $clientId): RegisteredApplication
    {
        $application = RegisteredApplication::query()->create(['key' => $key, 'name' => $name, 'launch_url' => "https://{$key}.example.test", 'enabled' => true]);
        $application->forceFill(['access_list_enabled_at' => now()])->save();
        DB::table('registered_application_clients')->insert(['registered_application_id' => $application->id, 'oauth_client_id' => $clientId]);

        return $application;
    }

    /** @return array<string, mixed> an allow entry for the group on the application's access list */
    private function groupAllow(RegisteredApplication $application, int $groupId): array
    {
        return [
            'registered_application_id' => $application->id,
            'verb' => ApplicationAccessEntry::VERB_ACCESS,
            'principal' => ApplicationAccessEntry::PRINCIPAL_GROUP,
            'principal_key' => ApplicationAccessEntry::keyFor(ApplicationAccessEntry::PRINCIPAL_GROUP, $groupId),
            'access_group_id' => $groupId,
            'effect' => ApplicationAccessEntry::EFFECT_ALLOW,
            'source' => ApplicationAccessEntry::SOURCE_ADMINISTRATOR,
            'created_at' => now(),
            'updated_at' => now(),
        ];
    }
}
