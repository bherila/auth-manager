<?php

namespace Tests\Feature;

use BWH\AuthManager\Models\IdentityProvider;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\Federation\LinkedIdentities;
use Illuminate\Database\UniqueConstraintViolationException;
use Illuminate\Support\Facades\DB;
use PHPUnit\Framework\Attributes\Group;
use Tests\TestCase;

/**
 * What SQLite can't stand in for: MariaDB's default collation compares case-insensitively, so
 * issuers and upstream subjects must be `ascii_bin` for issue #228's A1 (values
 * differing only in letter case are distinct). Runs only in the MariaDB lane (phpunit.mariadb.xml).
 */
#[Group('mariadb')]
class LinkedIdentitiesMariaDbTest extends TestCase
{
    protected function setUp(): void
    {
        parent::setUp();

        $this->assertContains(DB::connection()->getDriverName(), ['mysql', 'mariadb']);
        $this->assertSame('auth_manager_ci', DB::connection()->getDatabaseName());
        $this->artisan('migrate:fresh')->assertSuccessful();
    }

    public function test_a1_upstream_subjects_are_unique_byte_for_byte(): void
    {
        $provider = new IdentityProvider;
        $provider->forceFill(['key' => 'family', 'display_name' => 'Family instance', 'type' => 'auth_manager', 'issuer' => 'https://family-id.example.test',
            'client_id' => 'synthetic-client', 'enabled' => true, 'callback_issuer_policy' => 'required'])->save();
        [$first, $second, $third] = User::factory()->count(3)->create()->all();
        $this->row($first, $provider, 'SyntheticSubject1');
        $this->row($second, $provider, 'syntheticsubject1');
        $this->assertSame(2, DB::table('linked_identities')->count());
        $this->assertTrue(app(LinkedIdentities::class)->resolve('https://family-id.example.test', 'syntheticsubject1')?->is($second));
        $this->assertNull(app(LinkedIdentities::class)->resolve('https://FAMILY-id.example.test', 'syntheticsubject1'));

        $this->expectException(UniqueConstraintViolationException::class);
        $this->row($third, $provider, 'SyntheticSubject1');
    }

    public function test_provider_issuers_compare_byte_for_byte(): void
    {
        foreach (['https://family-id.example.test', 'https://Family-id.example.test'] as $index => $issuer) {
            DB::table('identity_providers')->insert(['key' => "provider-{$index}", 'display_name' => 'Synthetic', 'type' => 'auth_manager',
                'issuer' => $issuer, 'client_id' => 'synthetic-client', 'created_at' => now(), 'updated_at' => now()]);
        }
        $this->assertSame(2, DB::table('identity_providers')->count());
        $this->assertSame(1, DB::table('identity_providers')->where('issuer', 'https://family-id.example.test')->count());
    }

    private function row(User $user, IdentityProvider $provider, string $subject): void
    {
        DB::table('linked_identities')->insert([
            'user_id' => $user->id, 'identity_provider_id' => $provider->id, 'issuer' => $provider->issuer, 'upstream_subject' => $subject,
            'linked_by' => 'admin', 'linked_at' => now(), 'verification_source' => 'administrator', 'created_at' => now(), 'updated_at' => now(),
        ]);
    }
}
