<?php

namespace BWH\AuthManager\Services\Federation;

use BWH\Auth\OAuth\OAuthIdentity;
use BWH\AuthManager\Mail\AutomaticLinkNoticeMail;
use BWH\AuthManager\Models\IdentityProvider;
use BWH\AuthManager\Models\LinkedIdentity;
use BWH\AuthManager\Models\OutboundMailMessage;
use BWH\AuthManager\Models\SignInRule;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\Federation\ProviderTypes\ProviderType;
use BWH\AuthManager\Services\Mail\OutboundMail;
use BWH\AuthManager\Services\ProviderAdministrators;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\UniqueConstraintViolationException;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Throwable;

/**
 * Linking an upstream identity at its first sign-in to the account that holds its address
 * (docs/federation.md, "Automatic linking"). Off by default: the deployment has to allow it and the
 * rule that covers the address has to opt in, which is an administrator's approval in advance.
 *
 * This is the only place an address chooses an account, so every condition is read under the
 * directory lock. When one does not hold nothing changes, and the person links the identity
 * themselves as before.
 */
final class AutomaticLinking
{
    public function __construct(
        private readonly FederationLimits $limits,
        private readonly SignInRules $rules,
        private readonly ProviderAdministrators $administrators,
        private readonly EmergencyAccessGuard $emergencyAccess,
        private readonly FederationAudit $audit,
        private readonly OutboundMail $mail,
    ) {}

    /**
     * The new link, or null when a condition does not hold. The caller has validated the identity,
     * including {@see ProviderType::refuse()}, which proves it belongs to the configured organization.
     */
    public function link(Request $request, IdentityProvider $provider, ProviderType $type, OAuthIdentity $identity): ?LinkedIdentity
    {
        // Signing in through an existing link does not need the upstream's proof of the address; this does.
        if (! $this->limits->automaticLinkingAllowed() || ! $type->linksAutomatically() || ! $type->emailVerifiedFrom($identity)) {
            return null;
        }
        $subject = $type->subjectFrom($identity);
        try {
            $linked = DB::transaction(fn (): ?array => $this->linkLocked($request, $provider, $subject, $identity->email), 3);
        } catch (UniqueConstraintViolationException) {
            return null;
        }
        if ($linked === null) {
            return null;
        }
        [$link, $user] = $linked;
        $this->notify($user, $provider);

        return $link;
    }

    /** @return array{LinkedIdentity, User}|null */
    private function linkLocked(Request $request, IdentityProvider $provider, string $subject, string $email): ?array
    {
        // The order every rule, provider, designation, administrator and address change takes.
        $users = $this->administrators->lockDirectory();
        $locked = IdentityProvider::query()->whereKey($provider->getKey())->lockForUpdate()->first();
        if (! $locked instanceof IdentityProvider || ! $locked->enabled || ! hash_equals($locked->issuer, $provider->issuer)
            || (int) $locked->revision !== (int) $provider->revision) {
            return null;
        }
        // The rule that covers this address opted in, not merely the one the sign-in started from.
        $rule = $this->rules->forEmail($email);
        if (! $rule instanceof SignInRule || ! $rule->automatic_linking || $rule->identity_provider_id !== (int) $locked->getKey()) {
            return null;
        }
        $holders = $users->filter(static fn (User $user): bool => ! $user->trashed() && User::emailKey((string) $user->email) === User::emailKey($email));
        $user = $holders->first();
        if ($holders->count() !== 1 || ! $user instanceof User || ! $this->eligible($user)) {
            return null;
        }
        // The first link, on both sides. A retired one counts: whoever is given an address, or an
        // identity, after someone else is never mistaken for them.
        $issuer = $locked->issuer;
        $linkedBefore = LinkedIdentity::query()
            ->where(static fn (Builder $query) => $query->where('user_id', $user->getKey())->orWhere('former_user_id', $user->getKey()))
            ->where(static fn (Builder $query) => $query->where('identity_provider_id', $locked->getKey())->orWhere('issuer', $issuer))
            ->exists();
        if ($linkedBefore || LinkedIdentity::query()->where('issuer', $issuer)->where('upstream_subject', $subject)->exists()) {
            return null;
        }

        $link = new LinkedIdentity;
        $link->forceFill([
            'user_id' => $user->getKey(),
            'identity_provider_id' => $locked->getKey(),
            'issuer' => $issuer,
            'upstream_subject' => $subject,
            'linked_by' => LinkedIdentity::LINKED_BY_AUTO,
            'linked_at' => now(),
            'verification_source' => LinkedIdentity::VERIFIED_BY_UPSTREAM_SIGN_IN,
            'verified_email' => $email,
        ])->save();
        $this->audit->link($request, $user, $user, FederationAudit::EVENT_IDENTITY_LINKED, $link, [
            'rebound_retired_pair' => false,
            'sign_in_rule_id' => (int) $rule->getKey(),
        ]);

        return [$link, $user];
    }

    /**
     * An account whose own address is proven here and still receives mail, that no administrator
     * authority hangs on.
     */
    private function eligible(User $user): bool
    {
        return $user->canLogin() && ! $user->isTestLogin()
            && $user->email_verified_at !== null && $user->email_bounced_at === null
            && ! $user->hasRole('admin') && ! $this->emergencyAccess->isDesignated($user);
    }

    /** Tell the owner. A failure is reported; the link stands and is in the audit log. */
    private function notify(User $user, IdentityProvider $provider): void
    {
        try {
            $this->mail->send(OutboundMailMessage::KIND_AUTOMATIC_LINK_NOTICE, (string) $user->email,
                new AutomaticLinkNoticeMail($provider->display_name, now()->utc()->toImmutable()), user: $user);
        } catch (Throwable $failure) {
            report($failure);
        }
    }
}
