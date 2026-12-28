<?php

namespace Tests\Feature;

use BWH\AuthManager\Http\Middleware\EnsureCredentialVersion;
use BWH\AuthManager\Http\Middleware\RequireRecentPasskeyAuthentication;
use BWH\AuthManager\Models\AccessInvitation;
use BWH\AuthManager\Models\ApplicationAccessEntry;
use BWH\AuthManager\Models\IdentityMerge;
use BWH\AuthManager\Models\IdentityProvider;
use BWH\AuthManager\Models\IdentityTombstone;
use BWH\AuthManager\Models\LinkedIdentity;
use BWH\AuthManager\Models\PassportClient;
use BWH\AuthManager\Models\RegisteredApplication;
use BWH\AuthManager\Models\SignInRule;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\AccessLists\ApplicationAccessLists;
use BWH\AuthManager\Services\Federation\FederationPolicy;
use BWH\AuthManager\Services\Federation\LinkedIdentities;
use BWH\AuthManager\Services\IdentityMergeFeed;
use BWH\AuthManager\Services\IdentityMerges;
use BWH\AuthManager\Services\IdentityRetirement;
use BWH\AuthManager\Services\IdentityTombstonePurger;
use BWH\AuthManager\Services\Invitations\AccessInvitationService;
use BWH\AuthManager\Services\Invitations\InvitationUnavailable;
use BWH\AuthManager\Services\ProviderAdministrators;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Hash;
use Illuminate\Testing\TestResponse;
use Laravel\Passport\ClientRepository;
use PHPUnit\Framework\Attributes\DataProvider;
use Tests\TestCase;

class IdentityMergeTest extends TestCase
{
    use RefreshDatabase;

    /** @return array<string, array{string, string, ?string}> */
    public static function mailboxes(): array
    {
        return [
            'dots' => ['Jo.Example.Person', 'Gmail.com', 'joexampleperson'],
            'googlemail' => ['joexampleperson', 'googlemail.com', 'joexampleperson'],
            'a tag stays separate' => ['jo.example+a.b', 'gmail.com', 'joexample+a.b'],
            'other providers' => ['jo.example', 'example.test', null],
            'a lookalike domain' => ['jo.example', 'notgmail.com', null],
            'no name' => ['...', 'gmail.com', null],
        ];
    }

    #[DataProvider('mailboxes')]
    public function test_only_gmail_spellings_share_a_mailbox(string $name, string $domain, ?string $expected): void
    {
        $this->assertSame($expected === null ? null : $this->gmail($expected), User::mailboxKey("{$name}@{$domain}"));
    }

    public function test_another_spelling_of_a_mailbox_signs_in_to_the_one_account_and_cannot_make_a_second(): void
    {
        $person = $this->person($this->gmail('jo.example.person'), ['password' => Hash::make('correct horse battery')]);
        $this->assertTrue(User::reachedBy(User::query(), $this->gmail('joexampleperson'))?->is($person));

        $this->asAdmin()->postJson('/api/admin/users', [
            'name' => 'Second', 'email' => $this->gmail('joexampleperson'), 'password' => 'another long password',
            'password_confirmation' => 'another long password', 'enabled' => true, 'client_ids' => [],
        ])->assertStatus(422)->assertJsonValidationErrors('email');
        $this->assertSame(2, User::query()->count());
    }

    public function test_a_shared_mailbox_never_picks_between_two_accounts(): void
    {
        $first = $this->person($this->gmail('jo.example'));
        $this->person($this->gmail('joe.xample'));

        $this->assertNull(User::reachedBy(User::query(), $this->gmail('joexample')));
        $this->assertTrue(User::reachedBy(User::query(), $this->gmail('jo.example'))?->is($first));
    }

    public function test_merging_moves_access_ends_the_other_account_and_keeps_its_address_and_subject(): void
    {
        [$kept, $merged] = [$this->person('kept@example.test'), $this->person('old@example.test')];
        $client = $this->client('Example App');
        DB::table('oauth_client_grants')->insert(['subject' => $merged->id, 'oauth_client_id' => $client->id, 'created_at' => now(), 'updated_at' => now()]);
        DB::table('sessions')->insert(['id' => 's', 'user_id' => $merged->id, 'payload' => '', 'last_activity' => 1]);

        $this->merge($kept, $merged)->assertCreated()->assertJsonPath('merge.expected_application_count', 1);

        $merged->refresh();
        $this->assertFalse($merged->canLogin());
        $this->assertFalse($merged->trashed());
        $this->assertSame(1, $merged->credential_version);
        $this->assertDatabaseMissing('sessions', ['id' => 's']);
        $this->assertDatabaseHas('oauth_client_grants', ['subject' => $kept->id, 'oauth_client_id' => $client->id]);
        $this->assertDatabaseMissing('oauth_client_grants', ['subject' => $merged->id]);
        $this->assertTrue(User::reachedBy(User::query(), 'OLD@example.test')?->is($kept));
        // A deletion tombstone would make applications delete the person's records.
        $this->assertSame(0, IdentityTombstone::query()->count());
        $this->assertDatabaseHas('auth_audit_log', ['event' => IdentityMerges::EVENT_MERGED, 'user_id' => $kept->id]);
    }

    public function test_a_deny_on_either_account_wins(): void
    {
        [$kept, $merged] = [$this->person('kept@example.test'), $this->person('old@example.test')];
        $lists = app(ApplicationAccessLists::class);
        $effects = [];
        foreach (['first' => ['allow', 'deny'], 'second' => ['deny', 'allow'], 'third' => [null, 'allow']] as $key => [$own, $other]) {
            $application = $this->application($key);
            foreach ([[$kept, $own], [$merged, $other]] as [$person, $effect]) {
                if ($effect !== null) {
                    $lists->put($application, ApplicationAccessEntry::PRINCIPAL_PERSON, $effect, ApplicationAccessEntry::SOURCE_ADMINISTRATOR, subject: $person->id);
                }
            }
            $effects[$key] = $application;
        }

        $this->merge($kept, $merged)->assertCreated();

        $this->assertFalse($lists->allows($kept, $effects['first']));
        $this->assertFalse($lists->allows($kept, $effects['second']));
        $this->assertTrue($lists->allows($kept, $effects['third']));
        $this->assertDatabaseMissing('application_access_entries', ['subject' => $merged->id]);
    }

    public function test_it_refuses_accounts_that_must_not_be_merged_away(): void
    {
        $kept = $this->person('kept@example.test');
        $disabled = $this->person('disabled@example.test', ['disabled_at' => now()]);
        $admin = $this->person('admin2@example.test', ['user_role' => 'admin']);

        foreach ([$kept, $disabled, $admin] as $other) {
            $this->merge($kept, $other)->assertStatus(422)->assertJsonValidationErrors('user');
        }
        $this->assertSame(0, IdentityMerge::query()->count());
    }

    public function test_it_refuses_a_stale_page_and_a_person_who_is_not_an_administrator(): void
    {
        [$kept, $merged] = [$this->person('kept@example.test'), $this->person('old@example.test')];
        $this->merge($kept, $merged, str_repeat('0', 64))->assertConflict();
        $this->actingAs($kept)->postJson("/api/admin/users/{$kept->id}/merges", [])->assertForbidden();
        $this->assertSame(0, IdentityMerge::query()->count());
    }

    public function test_a_merged_account_is_no_longer_managed_and_leaves_with_the_kept_one(): void
    {
        [$kept, $merged] = [$this->person('kept@example.test'), $this->person('old@example.test')];
        $this->client('Example App');
        $this->merge($kept, $merged)->assertCreated();

        $this->asAdmin()->postJson("/api/admin/users/{$merged->id}/enable")->assertConflict();
        $this->asAdmin()->deleteJson("/api/admin/users/{$merged->id}")->assertConflict();
        $this->asAdmin()->deleteJson("/api/admin/users/{$kept->id}")->assertStatus(202);

        $this->assertEqualsCanonicalizing([$kept->providerSubject(), $merged->providerSubject()], IdentityTombstone::query()->pluck('provider_subject')->all());
        $this->assertSame(0, IdentityMerge::query()->count());
    }

    public function test_applications_read_and_confirm_only_their_own_merges(): void
    {
        [$kept, $merged] = [$this->person('kept@example.test'), $this->person('old@example.test')];
        $first = $this->client('First');
        $second = $this->client('Second');
        $this->merge($kept, $merged)->assertCreated();
        $later = $this->client('Registered later');
        $id = IdentityMerge::query()->sole()->public_id;

        $this->feed($first)->assertOk()->assertJsonPath('contract_version', 1)->assertJsonPath('has_more', false)
            ->assertJsonPath('data.0.id', $id)->assertJsonPath('data.0.subject', $merged->providerSubject())
            ->assertJsonPath('data.0.into_subject', $kept->providerSubject())->assertDontSee('example.test');
        $this->withBasicAuth($later->id, $later->plainSecret)->putJson("/api/reconciliation/identity-merges/{$id}/acknowledgement")->assertNotFound();
        $this->withBasicAuth($first->id, $first->plainSecret)->putJson("/api/reconciliation/identity-merges/{$id}/acknowledgement")->assertOk()->assertJsonPath('acknowledgement.merge_id', $id);
        $this->feed($first)->assertJsonCount(0, 'data');
        $this->feed($second)->assertJsonCount(1, 'data');
        $this->getJson('/api/reconciliation/identity-merges', ['Authorization' => 'Basic '.base64_encode('no:no')])->assertUnauthorized();
    }

    public function test_a_chain_of_merges_leads_to_the_account_kept_last(): void
    {
        [$first, $second, $third] = [$this->person('one@example.test'), $this->person('two@example.test'), $this->person('three@example.test')];
        $this->merge($second, $first)->assertCreated();
        $this->merge($third, $second)->assertCreated();

        $this->assertTrue(User::reachedBy(User::query(), 'one@example.test')?->is($third));
        $this->assertSame([$first->providerSubject(), $second->providerSubject()], app(IdentityMergeFeed::class)->formerSubjects($third));
        $this->assertSame([$third->providerSubject()], IdentityMerge::query()->distinct()->pluck('into_subject')->all());
    }

    public function test_the_old_address_signs_in_to_the_kept_account_with_its_password_only(): void
    {
        $kept = $this->person('kept@example.test', ['password' => Hash::make('kept account password')]);
        $merged = $this->person('old@example.test', ['password' => Hash::make('old account password')]);
        $this->merge($kept, $merged)->assertCreated();
        $guard = Auth::createUserProvider(config('auth.guards.web.provider'));

        $found = $guard->retrieveByCredentials(['email' => 'old@example.test', 'password' => 'x']);
        $this->assertTrue($found?->is($kept));
        $this->assertTrue($guard->validateCredentials($found, ['password' => 'kept account password']));
        $this->assertFalse($guard->validateCredentials($found, ['password' => 'old account password']));
    }

    public function test_every_spelling_of_a_merged_mailbox_leads_to_the_kept_account(): void
    {
        [$kept, $merged] = [$this->person('kept@example.test'), $this->person($this->gmail('jo.example'))];
        $this->merge($kept, $merged)->assertCreated();

        $this->assertTrue(User::reachedBy(User::query(), $this->gmail('joexample'))?->is($kept));
        $this->assertSame([$kept->id], User::mailboxHolders(User::query(), $this->gmail('joexample')));
        $this->person($this->gmail('joe.xample'));
        $this->assertNull(User::reachedBy(User::query(), $this->gmail('joexample')));
    }

    public function test_purging_the_kept_account_first_leaves_no_reference_to_it(): void
    {
        [$kept, $merged] = [$this->person('kept@example.test'), $this->person('old@example.test')];
        $this->client('Example App');
        $this->merge($kept, $merged)->assertCreated();
        DB::transaction(fn () => app(IdentityRetirement::class)->retire(User::query()->lockForUpdate()->findOrFail($kept->id)));
        $tombstone = IdentityTombstone::query()->where('subject', (string) $kept->id)->sole();
        DB::table('identity_tombstone_clients')->where('identity_tombstone_id', $tombstone->id)->update(['acknowledged_at' => now()]);

        app(IdentityTombstonePurger::class)->purgeEligible();

        $this->assertNull(User::withTrashed()->find($kept->id));
        $this->assertNull(User::withTrashed()->findOrFail($merged->id)->getAttribute('merged_into_id'));
    }

    public function test_no_sign_in_method_of_the_merged_account_opens_the_kept_one(): void
    {
        [$kept, $merged] = [$this->person('kept@example.test', ['user_role' => 'admin']), $this->person('old@example.test')];
        $link = $this->link($merged, 'upstream', 'upstream-old');
        $own = $this->link($kept, 'upstream', 'upstream-kept');
        $other = $this->link($merged, 'second', 'upstream-old');
        $this->asAdmin()->postJson("/api/admin/users/{$kept->id}/merges/preview", ['email' => 'old@example.test'])
            ->assertOk()->assertJsonPath('linked_identities', 2);

        $this->merge($kept, $merged)->assertCreated();

        $links = app(LinkedIdentities::class);
        foreach ([$link, $other] as $retired) {
            $this->assertNull($links->resolve($retired->issuer, $retired->upstream_subject));
            $this->assertSame([null, 'account_merged'], [$retired->refresh()->user_id, $retired->retired_reason]);
        }
        $this->assertTrue($links->resolve($own->issuer, $own->upstream_subject)?->is($kept));
        $this->assertFalse(LinkedIdentity::query()->active()->where('user_id', $kept->id)->whereKeyNot($own->id)->exists());
    }

    public function test_it_never_takes_someone_out_of_their_organizations_required_sign_in(): void
    {
        [$kept, $merged] = [$this->person('kept@example.test'), $this->person('worker@corp.example.test')];
        config(['auth-manager.federation.enabled' => true]);
        $link = $this->link($merged, 'corp', 'upstream-worker');
        $rule = SignInRule::query()->create(['identity_provider_id' => $link->identity_provider_id, 'enabled' => true, 'mode' => 'required',
            'upstream_prompt' => 'confirm', 'fallback_mode' => 'never', 'fallback_methods' => [], 'refresh_window_days' => 7]);
        DB::table('sign_in_rule_domains')->insert(['sign_in_rule_id' => $rule->id, 'domain' => 'corp.example.test']);

        $this->assertNotNull(app(FederationPolicy::class)->required($merged));
        $this->merge($kept, $merged)->assertStatus(422)->assertJsonValidationErrors('user');
        $this->assertNull(app(IdentityMerges::class)->refusal($merged, $kept));
    }

    public function test_an_invitation_to_the_old_address_belongs_to_the_kept_account(): void
    {
        [$kept, $merged] = [$this->person('kept@example.test'), $this->person('old@example.test')];
        $this->merge($kept, $merged)->assertCreated();
        $invitations = app(AccessInvitationService::class);

        $this->assertTrue($invitations->accountFor(new AccessInvitation(['email_normalized' => 'old@example.test']))?->is($kept));
        $this->assertNull($invitations->accountFor(new AccessInvitation(['email_normalized' => 'nobody@example.test'])));
    }

    public function test_an_invitation_to_a_mailbox_two_accounts_share_never_makes_a_third(): void
    {
        [$first, $second] = [$this->person($this->gmail('jo.example')), $this->person($this->gmail('joe.xample'))];
        $invitations = app(AccessInvitationService::class);
        $invitation = new AccessInvitation(['email_normalized' => $this->gmail('joexample')]);
        try {
            $invitations->accountFor($invitation);
            $this->fail('Expected an ambiguous account.');
        } catch (InvitationUnavailable $unavailable) {
            $this->assertSame('ambiguous_account', $unavailable->getMessage());
        }

        $this->merge($first, $second)->assertCreated();
        $this->assertTrue($invitations->accountFor($invitation)?->is($first));
    }

    public function test_the_preview_names_applications_both_accounts_have_used(): void
    {
        [$kept, $merged] = [$this->person('kept@example.test'), $this->person('old@example.test')];
        foreach (['listed' => [$kept, $merged], 'open' => [$kept, $merged], 'one' => [$merged]] as $key => $people) {
            $application = $this->application($key);
            $client = DB::table('registered_application_clients')->where('registered_application_id', $application->id)->value('oauth_client_id');
            foreach ($people as $person) {
                $key === 'open'
                    ? DB::table('oauth_client_grants')->insert(['subject' => $person->id, 'oauth_client_id' => $client, 'created_at' => now(), 'updated_at' => now()])
                    : DB::table('application_admissions')->insert(['registered_application_id' => $application->id, 'subject' => $person->id,
                        'source' => 'migration', 'admitted_at' => now(), 'created_at' => now(), 'updated_at' => now()]);
            }
        }

        $this->asAdmin()->postJson("/api/admin/users/{$kept->id}/merges/preview", ['email' => 'OLD@example.test'])->assertOk()
            ->assertJsonPath('refusal', null)->assertJsonPath('account.id', $merged->id)->assertJsonPath('shared_applications', ['Listed', 'Open']);
        $this->asAdmin()->postJson("/api/admin/users/{$kept->id}/merges/preview", ['email' => 'nobody@example.test'])->assertNotFound();
    }

    private function link(User $person, string $provider, string $subject): LinkedIdentity
    {
        $issuer = "https://{$provider}.example.test";
        $row = IdentityProvider::query()->firstWhere('key', $provider) ?? (new IdentityProvider)->forceFill([
            'key' => $provider, 'display_name' => $provider, 'type' => 'auth_manager', 'issuer' => $issuer, 'client_id' => 'client', 'enabled' => true,
        ]);
        $row->save();

        $link = (new LinkedIdentity)->forceFill(['user_id' => $person->id, 'identity_provider_id' => $row->id, 'issuer' => $issuer,
            'upstream_subject' => $subject, 'linked_by' => LinkedIdentity::LINKED_BY_ADMIN, 'linked_at' => now(),
            'verification_source' => LinkedIdentity::VERIFIED_BY_ADMINISTRATOR]);
        $link->save();

        return $link;
    }

    private function person(string $email, array $attributes = []): User
    {
        return User::factory()->create(['email' => $email, 'user_role' => 'user', ...$attributes]);
    }

    private ?User $admin = null;

    private function asAdmin(): static
    {
        $this->admin ??= $this->person('admin@example.test', ['user_role' => 'admin']);

        $this->admin->refresh();

        return $this->actingAs($this->admin)->withSession([
            EnsureCredentialVersion::SESSION_KEY => (int) $this->admin->credential_version,
            RequireRecentPasskeyAuthentication::SESSION_KEY => ['user_id' => (string) $this->admin->id, 'authenticated_at' => now()->timestamp],
        ]);
    }

    private function merge(User $kept, User $merged, ?string $revision = null): TestResponse
    {
        $revisions = app(ProviderAdministrators::class);

        return $this->asAdmin()->postJson("/api/admin/users/{$kept->id}/merges", [
            'merge_user_id' => $merged->id,
            'expected_revision' => $revision ?? $revisions->revision($kept->fresh()),
            'merge_revision' => $revisions->revision($merged->fresh()),
        ]);
    }

    private function client(string $name): PassportClient
    {
        $client = app(ClientRepository::class)->createAuthorizationCodeGrantClient($name, ['https://app.example.test/callback'], true);
        assert($client instanceof PassportClient);

        return $client;
    }

    private function gmail(string $name): string
    {
        return "{$name}@gmail.com";
    }

    private function application(string $key): RegisteredApplication
    {
        $application = RegisteredApplication::query()->create(['key' => $key, 'name' => ucfirst($key), 'launch_url' => "https://{$key}.example.test", 'enabled' => true]);
        DB::table('registered_application_clients')->insert(['registered_application_id' => $application->id, 'oauth_client_id' => $this->client($key)->id]);

        return $application;
    }

    private function feed(PassportClient $client): TestResponse
    {
        return $this->withBasicAuth($client->id, $client->plainSecret)->getJson('/api/reconciliation/identity-merges');
    }
}
