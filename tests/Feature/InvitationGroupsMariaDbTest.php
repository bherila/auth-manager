<?php

namespace Tests\Feature;

use BWH\AuthManager\Http\Middleware\EnsureCredentialVersion;
use BWH\AuthManager\Models\AccessGroup;
use BWH\AuthManager\Models\AccessInvitation;
use BWH\AuthManager\Models\PassportClient;
use BWH\AuthManager\Models\RegisteredApplication;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\Invitations\AccessInvitationService;
use BWH\AuthManager\Services\Invitations\InvitationGroups;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;
use Illuminate\Validation\ValidationException;
use PHPUnit\Framework\Attributes\Group;
use Tests\TestCase;

/** Accepting and editing at the same moment, on real competing connections. */
#[Group('mariadb')]
class InvitationGroupsMariaDbTest extends TestCase
{
    public function test_accepting_while_the_groups_change_gives_the_old_groups_or_the_new_never_both_or_a_lost_edit(): void
    {
        $this->assertSame('auth_manager_ci', DB::connection()->getDatabaseName());
        $this->assertTrue(function_exists('pcntl_fork'), 'The MariaDB CI lane requires pcntl for its concurrency test.');
        $this->artisan('migrate:fresh')->assertSuccessful();
        $client = PassportClient::create(['id' => (string) Str::uuid(), 'name' => 'Synthetic', 'secret' => 'example-secret',
            'grant_types' => ['authorization_code'], 'redirect_uris' => ['https://app.example.test/callback'], 'revoked' => false]);
        RegisteredApplication::create(['key' => 'synthetic-app', 'name' => 'Synthetic', 'launch_url' => 'https://app.example.test', 'enabled' => true])
            ->clients()->attach($client->id);
        $admin = User::factory()->create(['user_role' => 'admin']);
        $old = (int) AccessGroup::query()->create(['name' => 'Synthetic Old'])->id;
        $new = (int) AccessGroup::query()->create(['name' => 'Synthetic New'])->id;

        for ($round = 0; $round < 6; $round++) {
            $email = "person{$round}@example.test";
            $token = Str::random(43);
            $invitation = AccessInvitation::query()->create([
                'application' => 'synthetic-app', 'email' => $email, 'email_normalized' => $email, 'token_hash' => AccessInvitation::hashToken($token),
                'pending_key' => AccessInvitation::pendingKey('synthetic-app', $email), 'inviter_id' => $admin->id, 'inviter_credential_version' => (int) $admin->credential_version,
                'access' => ['application_admin' => false, 'workspaces' => []], 'expires_at' => now()->addDay(), 'link_handed_over' => false,
                'access_group_ids' => [$old], 'groups_chosen_by' => $admin->id, 'groups_chooser_credential_version' => (int) $admin->credential_version,
            ])->fresh();
            $results = $this->race([
                'accept' => static function () use ($invitation, $token): string {
                    app(AccessInvitationService::class)->accept(Request::create('/synthetic', 'POST'), $invitation, AccessInvitation::hashToken($token), null,
                        ['name' => 'Example Person', 'password' => 'a-new-password-example']);

                    return 'accepted';
                },
                'edit' => static function () use ($invitation, $admin, $new): string {
                    $request = Request::create('/synthetic', 'PUT');
                    $request->setLaravelSession(app('session')->driver('array'));
                    $request->session()->put(EnsureCredentialVersion::SESSION_KEY, (int) $admin->credential_version);
                    try {
                        app(InvitationGroups::class)->change($request, $admin, $invitation, [$new], $invitation->revision('groups'));
                    } catch (ValidationException) {
                        return 'refused';
                    }

                    return 'changed';
                },
            ]);

            $this->assertSame('accepted', $results['accept']);
            $this->assertContains($results['edit'], ['changed', 'refused']);
            $expected = $results['edit'] === 'changed' ? $new : $old;
            $accepted = $invitation->fresh();
            $this->assertSame([$expected], $accepted->groupIds());
            $this->assertSame([['id' => $expected, 'outcome' => 'joined']], $accepted->groups_outcome);
            $this->assertSame([$expected], DB::table('access_group_members')->where('subject', $accepted->accepted_user_id)->pluck('access_group_id')->map(intval(...))->all());
        }
    }

    /**
     * Run each in a process with its own connection, released together.
     *
     * @param  array<string, callable(): string>  $actions
     * @return array<string, string>
     */
    private function race(array $actions): array
    {
        // Fork with no live inherited PDO socket, then connect independently in each worker.
        DB::disconnect();
        $workers = [];
        foreach ($actions as $name => $action) {
            $pair = stream_socket_pair(STREAM_PF_UNIX, STREAM_SOCK_STREAM, STREAM_IPPROTO_IP);
            $this->assertNotFalse($pair);
            $pid = pcntl_fork();
            $this->assertNotSame(-1, $pid);
            if ($pid === 0) {
                fclose($pair[0]);
                fread($pair[1], 1);
                try {
                    DB::reconnect();
                    fwrite($pair[1], $action());
                } catch (\Throwable $failure) {
                    fwrite($pair[1], 'unexpected:'.$failure::class);
                }
                fclose($pair[1]);
                exit(0);
            }
            fclose($pair[1]);
            stream_set_timeout($pair[0], 20);
            $workers[$name] = [$pid, $pair[0]];
        }
        foreach ($workers as [, $socket]) {
            fwrite($socket, 'G');
        }
        $results = [];
        foreach ($workers as $name => [$pid, $socket]) {
            $results[$name] = (string) stream_get_contents($socket);
            fclose($socket);
            pcntl_waitpid($pid, $status);
        }
        DB::reconnect();

        return $results;
    }
}
