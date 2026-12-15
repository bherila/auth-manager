<?php

namespace Tests\Feature;

use BWH\AuthManager\Models\IdentityProvider;
use BWH\AuthManager\Models\LinkedIdentity;
use BWH\AuthManager\Models\SignInRule;
use BWH\AuthManager\Models\User;
use Illuminate\Support\Facades\DB;

trait RequiresFederatedSignIn
{
    /** @return array{IdentityProvider, SignInRule, LinkedIdentity} */
    private function requireFederation(User $person): array
    {
        config([
            'auth-manager.federation.enabled' => true,
            'auth-manager.federation.client_secrets' => ['family' => 'synthetic'],
            'auth-manager.federation.website_recovery' => true,
            'auth-manager.sign_in.code_only' => true,
            'auth-manager.sign_in.code_after_password' => false,
            'auth-manager.sign_in.password_reset' => true,
        ]);
        $provider = IdentityProvider::create([
            'key' => 'family', 'display_name' => 'Family', 'type' => 'auth_manager', 'issuer' => 'https://family.example.test',
            'client_id' => 'example', 'client_secret_reference' => 'family', 'enabled' => true, 'callback_issuer_policy' => 'required',
        ])->refresh();
        $rule = SignInRule::create([
            'identity_provider_id' => $provider->id, 'enabled' => true, 'mode' => 'required', 'upstream_prompt' => 'confirm',
            'fallback_mode' => 'provider_disabled', 'fallback_methods' => ['passkey', 'email_code'], 'refresh_window_days' => 7,
        ])->refresh();
        DB::table('sign_in_rule_domains')->insert(['sign_in_rule_id' => $rule->id, 'domain' => explode('@', $person->email)[1], 'alias' => false]);
        $link = LinkedIdentity::forceCreate(['user_id' => $person->id, 'identity_provider_id' => $provider->id,
            'issuer' => $provider->issuer, 'upstream_subject' => 'example-subject', 'linked_by' => 'admin', 'linked_at' => now(), 'verification_source' => 'administrator']);

        return [$provider, $rule, $link];
    }
}
