<?php

namespace Tests\Feature;

use BWH\Auth\Models\AuthAuditLog;
use BWH\AuthManager\Http\Middleware\EnsureCredentialVersion;
use BWH\AuthManager\Http\Middleware\RequireRecentPasskeyAuthentication;
use BWH\AuthManager\Models\EmergencyAccessDesignation;
use BWH\AuthManager\Models\IdentityProvider;
use BWH\AuthManager\Models\SignInRule;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\Federation\FederationAudit;
use BWH\AuthManager\Services\Federation\FederationLimits;
use BWH\AuthManager\Services\Federation\SignInRules;
use BWH\AuthManager\Support\FreshSignIn;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Mail;
use Illuminate\Support\Facades\Route;
use Tests\TestCase;

/**
 * Administering identity providers and sign-in rules (docs/federation.md). Issue #228, phase 1:
 * A9, A10, A12, A13, A14, A16, A17 and A30, and gotchas G43 and G45. Synthetic data only.
 */
class FederationAdminTest extends TestCase
{
    use RefreshDatabase;

    private const ISSUER = 'https://family-id.example.test';

    private const SECRET = 'synthetic-upstream-client-secret-marker';

    protected function setUp(): void
    {
        parent::setUp();
        config([
            'auth-manager.federation.enabled' => true,
            'auth-manager.federation.allowed_issuers' => [],
            'auth-manager.federation.client_secrets' => ['family-upstream' => self::SECRET],
        ]);
    }

    public function test_a9_with_federation_disabled_the_screens_are_read_only_and_writes_answer_404(): void
    {
        $admin = User::factory()->create(['user_role' => 'admin']);
        $this->recent($admin)->postJson('/api/admin/federation/providers', $this->provider())->assertCreated();
        $this->recent($admin)->postJson('/api/admin/federation/rules', $this->rule())->assertCreated();

        config(['auth-manager.federation.enabled' => false]);
        $this->recent($admin)->getJson('/api/admin/federation')->assertOk()
            ->assertJsonPath('deployment.enabled', false)
            ->assertJsonPath('providers.0.key', 'family')
            ->assertJsonPath('rules.0.applies_to', ['family.example.test']);
        $this->recent($admin)->postJson('/api/admin/federation/providers', $this->provider(['key' => 'other', 'issuer' => 'https://other-id.example.test']))->assertNotFound();
        $this->recent($admin)->patchJson('/api/admin/federation/providers/family', ['display_name' => 'Changed'])->assertNotFound();
        $this->recent($admin)->deleteJson('/api/admin/federation/providers/family')->assertNotFound();
        $rule = SignInRule::query()->sole();
        $this->recent($admin)->postJson('/api/admin/federation/rules', $this->rule(['applies_to' => ['other.example.test']]))->assertNotFound();
        $this->recent($admin)->patchJson("/api/admin/federation/rules/{$rule->id}", ['enabled' => false])->assertNotFound();
        $this->recent($admin)->deleteJson("/api/admin/federation/rules/{$rule->id}")->assertNotFound();
        $this->assertSame('Family instance', IdentityProvider::query()->sole()->display_name);
        $this->assertNull(app(SignInRules::class)->forEmail('person@family.example.test'));
    }

    public function test_a9_federation_is_off_by_default(): void
    {
        $this->refreshApplication();
        $this->assertFalse(config('auth-manager.federation.enabled'));
        $this->assertSame([], config('auth-manager.federation.allowed_issuers'));
        $this->assertSame([], config('auth-manager.federation.client_secrets'));
        $this->assertFalse(app(FederationLimits::class)->enabled());
    }

    public function test_a9_g17_the_sign_in_page_discloses_no_provider_issuer_domain_or_rule(): void
    {
        $admin = User::factory()->create(['user_role' => 'admin']);
        $before = $this->withoutVite()->get('/login')->assertOk()->getContent();
        $this->recent($admin)->postJson('/api/admin/federation/providers', $this->provider())->assertCreated();
        $this->recent($admin)->postJson('/api/admin/federation/rules', $this->rule())->assertCreated();

        $this->flushSession();
        Auth::forgetGuards();
        $page = (string) $this->withoutVite()->get('/login')->assertOk()->getContent();
        foreach (['Family instance', 'family-id.example.test', 'family.example.test', 'synthetic-client', 'family-upstream'] as $needle) {
            $this->assertStringNotContainsString($needle, $page);
        }
        // With a rule enabled the form routes as you type (FederatedSignInTest, A20); with the rule
        // disabled it is today's page again: only the per-request token differs.
        $this->assertStringContainsString('data-route-url=', $page);
        SignInRule::query()->update(['enabled' => false]);
        $page = (string) $this->withoutVite()->get('/login')->assertOk()->getContent();
        $strip = static fn (string $html): string => (string) preg_replace('/(name="csrf-token" content="|name="_token" value=")[^"]*"/', '$1"', $html);
        $this->assertSame($strip((string) $before), $strip($page));
    }

    public function test_only_active_provider_administrators_reach_the_screens(): void
    {
        $this->getJson('/api/admin/federation')->assertUnauthorized();
        $this->recent(User::factory()->create())->getJson('/api/admin/federation')->assertForbidden();
        $this->recent(User::factory()->create())->postJson('/api/admin/federation/providers', $this->provider())->assertForbidden();
        $this->assertSame(0, IdentityProvider::query()->count());
    }

    public function test_a10_an_issuer_outside_the_deployment_allowlist_is_refused_when_one_is_set(): void
    {
        $admin = User::factory()->create(['user_role' => 'admin']);
        config(['auth-manager.federation.allowed_issuers' => ['https://permitted-id.example.test']]);
        $this->recent($admin)->postJson('/api/admin/federation/providers', $this->provider())
            ->assertUnprocessable()->assertJsonValidationErrors('issuer');
        // Exact comparison: a trailing slash or different case is not the permitted issuer.
        foreach (['https://permitted-id.example.test/', 'https://PERMITTED-id.example.test', 'https://permitted-id.example.test/sub'] as $near) {
            $this->recent($admin)->postJson('/api/admin/federation/providers', $this->provider(['issuer' => $near]))
                ->assertUnprocessable()->assertJsonValidationErrors('issuer');
        }
        $this->recent($admin)->postJson('/api/admin/federation/providers', $this->provider(['issuer' => 'https://permitted-id.example.test']))->assertCreated();
        // An update cannot leave the allowlist either.
        $this->recent($admin)->patchJson('/api/admin/federation/providers/family', ['issuer' => self::ISSUER])
            ->assertUnprocessable()->assertJsonValidationErrors('issuer');
        $this->assertSame('https://permitted-id.example.test', IdentityProvider::query()->sole()->issuer);
    }

    public function test_an_issuer_must_be_an_exact_https_url(): void
    {
        $admin = User::factory()->create(['user_role' => 'admin']);
        foreach (['http://family-id.example.test', 'https://family-id.example.test/', 'https://family-id.example.test?x=1', 'https://user:pass@family-id.example.test', 'family-id.example.test'] as $issuer) {
            $this->recent($admin)->postJson('/api/admin/federation/providers', $this->provider(['issuer' => $issuer]))
                ->assertUnprocessable()->assertJsonValidationErrors('issuer');
        }
        $this->assertSame(0, IdentityProvider::query()->count());
    }

    public function test_a17_a_provider_whose_issuer_is_this_provider_is_refused(): void
    {
        $admin = User::factory()->create(['user_role' => 'admin']);
        config(['auth-manager.issuer' => 'https://id.example.test']);
        foreach (['https://id.example.test', 'https://ID.example.test', 'https://id.example.test:443'] as $issuer) {
            $this->recent($admin)->postJson('/api/admin/federation/providers', $this->provider(['issuer' => $issuer]))
                ->assertUnprocessable()->assertJsonValidationErrors('issuer');
        }
        $this->assertSame(0, IdentityProvider::query()->count());
    }

    public function test_two_providers_cannot_share_a_key_or_an_issuer(): void
    {
        $admin = User::factory()->create(['user_role' => 'admin']);
        $this->recent($admin)->postJson('/api/admin/federation/providers', $this->provider())->assertCreated();
        $this->recent($admin)->postJson('/api/admin/federation/providers', $this->provider(['issuer' => 'https://other-id.example.test']))
            ->assertUnprocessable()->assertJsonValidationErrors('key');
        $this->recent($admin)->postJson('/api/admin/federation/providers', $this->provider(['key' => 'other']))
            ->assertUnprocessable()->assertJsonValidationErrors('issuer');
        $this->recent($admin)->patchJson('/api/admin/federation/providers/family', ['key' => 'renamed'])->assertUnprocessable();
        $this->recent($admin)->patchJson('/api/admin/federation/providers/family', ['type' => 'oidc'])->assertUnprocessable();
    }

    public function test_a12_provider_and_rule_changes_require_recent_authentication(): void
    {
        $admin = User::factory()->create(['user_role' => 'admin']);
        $stale = fn () => $this->actingAs($admin)->withSession([
            EnsureCredentialVersion::SESSION_KEY => (int) $admin->credential_version,
            RequireRecentPasskeyAuthentication::SESSION_KEY => ['user_id' => (string) $admin->id, 'authenticated_at' => now()->subSeconds(FreshSignIn::seconds() + 1)->timestamp],
        ]);
        $stale()->postJson('/api/admin/federation/providers', $this->provider())->assertForbidden();
        $this->assertSame(0, IdentityProvider::query()->count());

        $this->recent($admin)->postJson('/api/admin/federation/providers', $this->provider())->assertCreated();
        $this->recent($admin)->postJson('/api/admin/federation/rules', $this->rule())->assertCreated();
        $rule = SignInRule::query()->sole();
        $stale()->patchJson('/api/admin/federation/providers/family', ['display_name' => 'Changed'])->assertForbidden();
        $stale()->postJson('/api/admin/federation/rules', $this->rule(['applies_to' => ['other.example.test']]))->assertForbidden();
        $stale()->patchJson("/api/admin/federation/rules/{$rule->id}", ['enabled' => false])->assertForbidden();
        $stale()->deleteJson("/api/admin/federation/rules/{$rule->id}")->assertForbidden();
        $stale()->deleteJson('/api/admin/federation/providers/family')->assertForbidden();
        $this->assertSame('Family instance', IdentityProvider::query()->sole()->display_name);
        $this->assertTrue(SignInRule::query()->sole()->enabled);
    }

    public function test_a13_g45_secrets_are_references_resolved_only_from_deployment_configuration(): void
    {
        $admin = User::factory()->create(['user_role' => 'admin']);
        foreach (['APP_KEY', 'app-key', 'env:APP_KEY', '${APP_KEY}', 'file:/etc/hosts', '/etc/hosts', '../secret', 'unknown-reference', self::SECRET] as $reference) {
            $this->recent($admin)->postJson('/api/admin/federation/providers', $this->provider(['client_secret_reference' => $reference]))
                ->assertUnprocessable()->assertJsonValidationErrors('client_secret_reference');
        }
        $limits = app(FederationLimits::class);
        foreach (['APP_KEY', 'app-key', 'env:APP_KEY', 'file:/etc/hosts'] as $reference) {
            $this->assertNull($limits->resolveSecret($reference));
        }
        $this->assertSame(self::SECRET, $limits->resolveSecret('family-upstream'));

        $created = $this->recent($admin)->postJson('/api/admin/federation/providers', $this->provider())->assertCreated();
        $created->assertJsonPath('provider.client_secret_reference', 'family-upstream')->assertJsonPath('provider.client_secret_configured', true);
        $this->recent($admin)->postJson('/api/admin/federation/rules', $this->rule())->assertCreated();
        $this->recent($admin)->patchJson('/api/admin/federation/providers/family', ['display_name' => 'Renamed'])->assertOk();
        $this->recent($admin)->patchJson('/api/admin/federation/providers/family', ['client_secret_reference' => null])->assertOk()
            ->assertJsonPath('provider.client_secret_configured', false);
        $page = $this->recent($admin)->getJson('/api/admin/federation')->assertOk();

        // No response, page or audit row carries the value: only the reference.
        foreach ([$created->getContent(), $page->getContent(), json_encode(AuthAuditLog::query()->get()->toArray()), json_encode(DB::table('identity_providers')->get())] as $haystack) {
            $this->assertStringNotContainsString(self::SECRET, (string) $haystack);
        }
        $this->assertSame(['family-upstream'], $page->json('deployment.secret_references'));
    }

    public function test_a14_every_provider_and_rule_change_is_audited_with_actor_target_and_changed_field_names(): void
    {
        $admin = User::factory()->create(['user_role' => 'admin']);
        $this->recent($admin)->postJson('/api/admin/federation/providers', $this->provider())->assertCreated();
        $this->recent($admin)->patchJson('/api/admin/federation/providers/family', ['display_name' => 'Renamed', 'enabled' => false, 'client_id' => 'family-client'])->assertOk();
        // An unchanged value records nothing.
        $this->recent($admin)->patchJson('/api/admin/federation/providers/family', ['display_name' => 'Renamed'])->assertOk();
        $rule = $this->recent($admin)->postJson('/api/admin/federation/rules', $this->rule())->assertCreated()->json('rule.id');
        $this->recent($admin)->patchJson("/api/admin/federation/rules/{$rule}", ['applies_to' => ['family.example.test', 'eu.family.example.test'], 'upstream_prompt' => 'redirect'])->assertOk();
        $this->recent($admin)->deleteJson("/api/admin/federation/rules/{$rule}")->assertNoContent();
        $this->recent($admin)->deleteJson('/api/admin/federation/providers/family')->assertNoContent();

        $rows = AuthAuditLog::query()->orderBy('id')->get();
        $this->assertSame([
            FederationAudit::EVENT_PROVIDER_CREATED, FederationAudit::EVENT_PROVIDER_UPDATED, FederationAudit::EVENT_RULE_CREATED,
            FederationAudit::EVENT_RULE_UPDATED, FederationAudit::EVENT_RULE_DELETED, FederationAudit::EVENT_PROVIDER_DELETED,
        ], $rows->pluck('event')->all());
        $this->assertSame(array_fill(0, 6, $admin->id), $rows->pluck('acting_user_id')->all());
        $this->assertSame(['display_name', 'client_id', 'enabled'], $rows[1]->metadata['changed_fields']);
        $this->assertSame('family', $rows[1]->metadata['identity_provider_key']);
        $this->assertSame(self::ISSUER, $rows[1]->metadata['issuer']);
        $this->assertSame(['upstream_prompt', 'applies_to'], $rows[3]->metadata['changed_fields']);
        $this->assertSame($rule, $rows[3]->metadata['sign_in_rule_id']);
        $this->assertSame(['family.example.test', 'eu.family.example.test'], $rows[3]->metadata['domains']);
    }

    public function test_a16_two_rules_claiming_one_domain_or_alias_are_refused_at_save(): void
    {
        $admin = User::factory()->create(['user_role' => 'admin']);
        $this->recent($admin)->postJson('/api/admin/federation/providers', $this->provider())->assertCreated();
        $first = $this->recent($admin)->postJson('/api/admin/federation/rules', $this->rule(['applies_to' => ['family.example.test', 'eu.family.example.test', 'Person@Mail.Example.test']]))
            ->assertCreated()->json('rule.id');
        foreach ([['Family.Example.Test.'], ['eu.family.example.test'], ['other.example.test', 'EU.family.example.test'], ['person@mail.example.test']] as $claim) {
            $this->recent($admin)->postJson('/api/admin/federation/rules', $this->rule(['applies_to' => $claim]))
                ->assertUnprocessable()->assertJsonValidationErrors('applies_to');
        }
        $second = $this->recent($admin)->postJson('/api/admin/federation/rules', $this->rule(['applies_to' => ['other.example.test']]))->assertCreated()->json('rule.id');
        $this->recent($admin)->patchJson("/api/admin/federation/rules/{$second}", ['applies_to' => ['other.example.test', 'family.example.test']])
            ->assertUnprocessable()->assertJsonValidationErrors('applies_to');
        // One address at a domain another rule claims is no conflict, nor is the reverse.
        $this->recent($admin)->patchJson("/api/admin/federation/rules/{$second}", ['applies_to' => ['mail.example.test', 'person@family.example.test']])->assertOk();
        // A rule may rearrange its own.
        $this->recent($admin)->patchJson("/api/admin/federation/rules/{$first}", ['applies_to' => ['eu.family.example.test', 'family.example.test']])
            ->assertOk()->assertJsonPath('rule.applies_to', ['eu.family.example.test', 'family.example.test']);
        $this->assertSame(4, DB::table('sign_in_rule_domains')->count());
    }

    public function test_rules_resolve_by_exact_normalized_domain_while_enabled(): void
    {
        $admin = User::factory()->create(['user_role' => 'admin']);
        $this->recent($admin)->postJson('/api/admin/federation/providers', $this->provider())->assertCreated();
        $this->recent($admin)->postJson('/api/admin/federation/rules', $this->rule(['applies_to' => ['Bücher.Example.Test', 'eu.family.example.test']]))
            ->assertCreated()->assertJsonPath('rule.applies_to.0', 'xn--bcher-kva.example.test');
        $rules = app(SignInRules::class);
        $this->assertNotNull($rules->forEmail('person@xn--bcher-kva.example.test.'));
        $this->assertNotNull($rules->forEmail('person+tag@EU.family.example.test'));
        $this->assertNull($rules->forEmail('person@family.example.test'));
        $this->assertNull($rules->forEmail('person@us.eu.family.example.test'));

        SignInRule::query()->update(['enabled' => false]);
        $this->assertNull($rules->forEmail('person@xn--bcher-kva.example.test'));
    }

    public function test_an_address_rule_wins_over_its_domain_and_covers_no_other_address(): void
    {
        $admin = User::factory()->create(['user_role' => 'admin']);
        $this->recent($admin)->postJson('/api/admin/federation/providers', $this->provider())->assertCreated();
        $domain = $this->recent($admin)->postJson('/api/admin/federation/rules', $this->rule(['applies_to' => ['mail.example.test']]))->assertCreated()->json('rule.id');
        $address = $this->recent($admin)->postJson('/api/admin/federation/rules', $this->rule(['applies_to' => ['family.example.test', ' Alex.Doe@Mail.Example.test ']]))
            ->assertCreated()->assertJsonPath('rule.applies_to', ['family.example.test', 'alex.doe@mail.example.test'])->json('rule.id');
        $rules = app(SignInRules::class);

        $this->assertSame(['rule' => $address, 'entry' => 'alex.doe@mail.example.test'], $this->matched($rules, 'ALEX.DOE@mail.example.test.'));
        foreach (['alexdoe@mail.example.test', 'alex.doe+tag@mail.example.test', 'sam@mail.example.test'] as $other) {
            $this->assertSame(['rule' => $domain, 'entry' => 'mail.example.test'], $this->matched($rules, $other), $other);
        }
        $this->assertNull($rules->match('alex.doe@sub.mail.example.test'));

        // A disabled address rule leaves the address to its domain's rule; with neither, it is local.
        SignInRule::query()->whereKey($address)->update(['enabled' => false]);
        $this->assertSame($domain, $this->matched($rules, 'alex.doe@mail.example.test')['rule']);
        SignInRule::query()->whereKey($domain)->update(['enabled' => false]);
        $this->assertNull($rules->match('alex.doe@mail.example.test'));
    }

    public function test_the_directory_hint_follows_an_address_rule_before_its_domain(): void
    {
        $admin = User::factory()->create(['user_role' => 'admin']);
        $this->recent($admin)->postJson('/api/admin/federation/providers', $this->provider())->assertCreated();
        $domain = $this->recent($admin)->postJson('/api/admin/federation/rules', $this->rule(['applies_to' => ['mail.example.test']]))->assertCreated()->json('rule.id');
        $address = $this->recent($admin)->postJson('/api/admin/federation/rules', $this->rule(['applies_to' => ['alex@mail.example.test']]))->assertCreated()->json('rule.id');
        $people = ['Alex@mail.example.test', 'sam@mail.example.test', 'kim@elsewhere.example.test'];
        $rules = app(SignInRules::class);

        $this->assertSame([], $rules->requiredAmong($people));
        SignInRule::query()->whereKey($address)->update(['mode' => SignInRule::MODE_REQUIRED]);
        $this->assertSame(['Alex@mail.example.test'], $rules->requiredAmong($people));
        SignInRule::query()->whereKey($address)->update(['mode' => 'preferred']);
        SignInRule::query()->whereKey($domain)->update(['mode' => SignInRule::MODE_REQUIRED]);
        $this->assertSame(['sam@mail.example.test'], $rules->requiredAmong($people));
        SignInRule::query()->whereKey($address)->update(['enabled' => false]);
        $this->assertSame(['Alex@mail.example.test', 'sam@mail.example.test'], $rules->requiredAmong($people));
    }

    public function test_what_a_rule_applies_to_is_validated_and_the_former_fields_are_refused(): void
    {
        $admin = User::factory()->create(['user_role' => 'admin']);
        $this->recent($admin)->postJson('/api/admin/federation/providers', $this->provider())->assertCreated();
        foreach ([[], ['not a domain'], ['person@localhost'], ['pérson@mail.example.test'], ['a@mail.example.test', 'A@mail.example.test'],
            array_map(static fn (int $n): string => "n{$n}.example.test", range(0, SignInRule::MAX_ENTRIES))] as $entries) {
            $this->recent($admin)->postJson('/api/admin/federation/rules', $this->rule(['applies_to' => $entries]))
                ->assertUnprocessable()->assertJsonValidationErrors('applies_to');
        }
        // A page from an earlier release is told, never half applied.
        $rule = $this->recent($admin)->postJson('/api/admin/federation/rules', $this->rule())->assertCreated()->json('rule.id');
        $this->recent($admin)->patchJson("/api/admin/federation/rules/{$rule}", ['aliases' => ['eu.family.example.test'], 'enabled' => false])
            ->assertUnprocessable()->assertJsonValidationErrors('aliases');
        $this->assertTrue(SignInRule::query()->findOrFail($rule)->enabled);
        // The same entries in another order change nothing.
        $this->recent($admin)->patchJson("/api/admin/federation/rules/{$rule}", ['applies_to' => ['b.example.test', 'a.example.test']])->assertOk();
        $revision = SignInRule::query()->findOrFail($rule)->revision;
        $this->recent($admin)->patchJson("/api/admin/federation/rules/{$rule}", ['applies_to' => ['a.example.test', 'b.example.test']])->assertOk();
        $this->assertSame($revision, SignInRule::query()->findOrFail($rule)->revision);
    }

    /** @return array{rule: int, entry: string}|null */
    private function matched(SignInRules $rules, string $email): ?array
    {
        $match = $rules->match($email);

        return $match === null ? null : ['rule' => (int) $match['rule']->getKey(), 'entry' => $match['entry']];
    }

    public function test_rule_policy_is_validated_at_save(): void
    {
        $admin = User::factory()->create(['user_role' => 'admin']);
        $this->recent($admin)->postJson('/api/admin/federation/providers', $this->provider())->assertCreated();
        $this->recent($admin)->postJson('/api/admin/federation/rules', $this->rule(['refresh_window_days' => 91]))
            ->assertUnprocessable()->assertJsonValidationErrors('refresh_window_days');
        $this->recent($admin)->postJson('/api/admin/federation/rules', $this->rule(['fallback_mode' => 'never', 'fallback_methods' => ['passkey']]))
            ->assertUnprocessable()->assertJsonValidationErrors('fallback_methods');
        $this->recent($admin)->postJson('/api/admin/federation/rules', $this->rule(['fallback_mode' => 'provider_disabled', 'fallback_methods' => []]))
            ->assertUnprocessable()->assertJsonValidationErrors('fallback_methods');
        $this->recent($admin)->postJson('/api/admin/federation/rules', $this->rule(['fallback_methods' => ['password']]))
            ->assertUnprocessable()->assertJsonValidationErrors('fallback_methods.0');
        $this->recent($admin)->postJson('/api/admin/federation/rules', $this->rule(['provider' => 'missing']))
            ->assertUnprocessable()->assertJsonValidationErrors('provider');
        // Automatic linking is off for the deployment: a forged field is refused, not ignored.
        $this->recent($admin)->postJson('/api/admin/federation/rules', $this->rule(['automatic_linking' => true]))
            ->assertUnprocessable()->assertJsonValidationErrors('automatic_linking');
        $this->assertSame(0, SignInRule::query()->count());

        $this->recent($admin)->postJson('/api/admin/federation/rules', $this->rule(['fallback_mode' => 'provider_disabled', 'fallback_methods' => ['email_code', 'passkey']]))
            ->assertCreated()->assertJsonPath('rule.refresh_window_days', 7)->assertJsonPath('rule.fallback_methods', ['email_code', 'passkey']);
    }

    public function test_a_required_rule_needs_an_emergency_administrator_and_then_still_fails_closed_until_test_sign_in_exists(): void
    {
        $admin = User::factory()->create(['user_role' => 'admin']);
        $this->recent($admin)->postJson('/api/admin/federation/providers', $this->provider())->assertCreated();
        $this->recent($admin)->postJson('/api/admin/federation/rules', $this->rule(['mode' => 'required']))
            ->assertUnprocessable()->assertJsonValidationErrors(['mode' => 'emergency-access']);
        $this->recent($admin)->postJson('/api/admin/federation/rules', $this->rule(['mode' => 'required', 'fallback_mode' => 'always', 'fallback_methods' => ['email_code', 'passkey']]))
            ->assertUnprocessable()->assertJsonValidationErrors('fallback_methods');

        EmergencyAccessDesignation::query()->create(['user_id' => $admin->id, 'designated_by' => $admin->id, 'designated_at' => now()]);
        $this->recent($admin)->postJson('/api/admin/federation/rules', $this->rule(['mode' => 'required']))
            ->assertUnprocessable()->assertJsonValidationErrors(['mode' => 'test sign-in']);
        $rule = $this->recent($admin)->postJson('/api/admin/federation/rules', $this->rule())->assertCreated()->json('rule.id');
        $this->recent($admin)->patchJson("/api/admin/federation/rules/{$rule}", ['mode' => 'required'])
            ->assertUnprocessable()->assertJsonValidationErrors(['mode' => 'test sign-in']);
        $this->assertSame(0, SignInRule::query()->where('mode', 'required')->count());
    }

    public function test_a_provider_in_use_by_a_rule_cannot_be_deleted(): void
    {
        $admin = User::factory()->create(['user_role' => 'admin']);
        $this->recent($admin)->postJson('/api/admin/federation/providers', $this->provider())->assertCreated();
        $rule = $this->recent($admin)->postJson('/api/admin/federation/rules', $this->rule())->assertCreated()->json('rule.id');
        $this->recent($admin)->deleteJson('/api/admin/federation/providers/family')->assertUnprocessable()->assertJsonValidationErrors('provider');
        $this->recent($admin)->deleteJson("/api/admin/federation/rules/{$rule}")->assertNoContent();
        $this->recent($admin)->deleteJson('/api/admin/federation/providers/family')->assertNoContent();
        $this->assertSame(0, DB::table('sign_in_rule_domains')->count());
    }

    public function test_a30_every_new_write_route_has_its_own_prefixed_throttle_bucket(): void
    {
        $buckets = [];
        foreach (Route::getRoutes()->getRoutes() as $route) {
            $uri = $route->uri();
            if (! preg_match('#^api/admin/(federation|users/\{user\}/(linked-identities|emergency-access))#', $uri)) {
                continue;
            }
            if (array_intersect($route->methods(), ['POST', 'PUT', 'PATCH', 'DELETE']) === []) {
                continue;
            }
            $throttles = array_values(array_filter($route->gatherMiddleware(), static fn (mixed $middleware): bool => is_string($middleware) && str_starts_with($middleware, 'throttle:')));
            // The administrator API's default write budget, and one of the route's own.
            $this->assertContains('throttle:auth-manager.admin-writes', $throttles, $uri);
            $throttles = array_values(array_diff($throttles, ['throttle:auth-manager.admin-writes']));
            $this->assertCount(1, $throttles, "{$uri} has no throttle");
            $parts = explode(',', substr($throttles[0], strlen('throttle:')));
            $this->assertCount(3, $parts, "{$uri} needs a prefixed bucket");
            $buckets[] = $parts[2];
        }
        $this->assertCount(16, $buckets);
        $this->assertSame($buckets, array_values(array_unique($buckets)));
    }

    public function test_a_write_beyond_its_bucket_is_throttled(): void
    {
        $admin = User::factory()->create(['user_role' => 'admin']);
        foreach (range(1, 20) as $attempt) {
            $this->recent($admin)->patchJson('/api/admin/federation/providers/missing', ['display_name' => 'x'])->assertNotFound();
        }
        $this->recent($admin)->patchJson('/api/admin/federation/providers/missing', ['display_name' => 'x'])->assertTooManyRequests();
        // Another route keeps its own budget.
        $this->recent($admin)->deleteJson('/api/admin/federation/providers/missing')->assertNotFound();
    }

    /**
     * @param  array<string, mixed>  $overrides
     * @return array<string, mixed>
     */
    private function provider(array $overrides = []): array
    {
        return [
            'key' => 'family', 'display_name' => 'Family instance', 'type' => 'auth_manager', 'issuer' => self::ISSUER,
            'client_id' => 'synthetic-client', 'client_secret_reference' => 'family-upstream', 'enabled' => true,
            'callback_issuer_policy' => 'required', ...$overrides,
        ];
    }

    /**
     * @param  array<string, mixed>  $overrides
     * @return array<string, mixed>
     */
    private function rule(array $overrides = []): array
    {
        return [
            'provider' => 'family', 'applies_to' => ['family.example.test'], 'enabled' => true, 'mode' => 'preferred',
            'upstream_prompt' => 'confirm', 'fallback_mode' => 'never', 'fallback_methods' => [], ...$overrides,
        ];
    }

    private function recent(User $actor): static
    {
        return $this->actingAs($actor)->withSession([
            EnsureCredentialVersion::SESSION_KEY => (int) $actor->credential_version,
            RequireRecentPasskeyAuthentication::SESSION_KEY => ['user_id' => (string) $actor->id, 'authenticated_at' => now()->timestamp],
        ]);
    }

    public function test_an_issuer_on_a_private_address_needs_the_deployment_allowlist(): void
    {
        $admin = User::factory()->create(['user_role' => 'admin']);
        $private = ['https://localhost', 'https://id.localhost', 'https://127.0.0.1', 'https://10.0.0.5', 'https://192.168.1.4:8443',
            'https://100.64.0.1', 'https://169.254.169.254', 'https://[::1]', 'https://[fd00::1]', 'https://[::ffff:10.0.0.5]'];
        foreach ($private as $issuer) {
            $this->recent($admin)->postJson('/api/admin/federation/providers', $this->provider(['issuer' => $issuer]))
                ->assertUnprocessable()->assertJsonPath('errors.issuer.0', FederationLimits::PRIVATE_ADDRESS);
        }
        $this->assertDatabaseCount('identity_providers', 0);

        config(['auth-manager.federation.allowed_issuers' => ['https://10.0.0.5']]);
        $this->recent($admin)->postJson('/api/admin/federation/providers', $this->provider(['issuer' => 'https://10.0.0.5']))->assertCreated();
    }

    public function test_disabling_a_provider_alerts_the_security_recipients(): void
    {
        config(['auth-manager.security_alerts.recipients' => ['security@example.test'], 'mail.default' => 'array']);
        $admin = User::factory()->create(['user_role' => 'admin']);
        $this->recent($admin)->postJson('/api/admin/federation/providers', $this->provider(['key' => 'family', 'enabled' => true]))->assertCreated();
        $messages = fn (): array => array_map(static fn ($sent): string => $sent->getEnvelope()->getRecipients()[0]->getAddress().' '.$sent->getOriginalMessage()->getSubject(),
            Mail::mailer('array')->getSymfonyTransport()->messages()->all());

        $this->recent($admin)->patchJson('/api/admin/federation/providers/family', ['enabled' => false])->assertOk();
        $this->assertSame(['security@example.test Identity provider disabled'], $messages());
        $this->recent($admin)->patchJson('/api/admin/federation/providers/family', ['enabled' => true])->assertOk();
        $this->assertCount(1, $messages());
    }
}
