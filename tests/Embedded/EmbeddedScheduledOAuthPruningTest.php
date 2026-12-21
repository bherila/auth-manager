<?php

namespace Tests\Embedded;

use BWH\AuthManager\Embedded\EmbeddedContext;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;
use Laravel\Passport\Passport;
use Tests\Concerns\RunsProviderSchedule;

/** On a host's scheduler, the OAuth clean-up works on the provider's tables. */
final class EmbeddedScheduledOAuthPruningTest extends EmbeddedTestCase
{
    use RunsProviderSchedule;

    public function test_the_hosts_scheduler_prunes_the_providers_clients_and_tokens(): void
    {
        [$user, $client] = $this->grantedClient(Str::random(24));
        app(EmbeddedContext::class)->run(function () use ($user, $client): void {
            Passport::client()->newQuery()->forceCreate([
                'id' => (string) Str::uuid(), 'name' => 'Synthetic agent', 'grant_types' => ['authorization_code'],
                'redirect_uris' => ['http://127.0.0.1/callback'], 'revoked' => false, 'dynamically_registered_at' => now()->subDays(31),
            ]);
            DB::table('oauth_access_tokens')->insert([
                'id' => Str::random(80), 'user_id' => $user->getKey(), 'client_id' => $client->getKey(), 'scopes' => '[]',
                'revoked' => true, 'created_at' => now(), 'updated_at' => now(), 'expires_at' => now()->addMinute(),
            ]);
        });

        $this->runScheduled('auth-manager:prune-dynamic-clients');
        $this->runScheduled('auth-manager:purge-tokens');

        app(EmbeddedContext::class)->run(function () use ($client): void {
            $this->assertSame([(string) $client->getKey()], Passport::client()->newQuery()->pluck('id')->all());
            $this->assertSame(0, DB::table('oauth_access_tokens')->count());
        });
    }
}
