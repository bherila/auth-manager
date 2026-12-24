<?php

namespace BWH\AuthManager\Services;

use BWH\AuthManager\Models\User;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\URL;

/**
 * Records that a person proved they receive mail at their account's current address, and
 * forgets proof that no longer applies.
 *
 * Proof is bound to the address it was made for. A secret mailed to an address proves only
 * that address: a code or reset link sent before an administrator changed the address must
 * neither finish nor prove the new one, so {@see self::forgetAddress()} withdraws them, and
 * {@see self::proveCurrentAddress()} writes only while the account still has the address the
 * caller loaded.
 *
 * A confirmation link ({@see self::link()}) carries no stored secret. It is signed over the
 * account and a hash of the exact address it was mailed to, so it opens only while the account
 * still has that address: after a change it proves neither the new address nor any other
 * account's. It proves nothing but the address, and expires after {@see self::LINK_DAYS} days.
 *
 * An administrator may also vouch for the address ({@see self::vouch()}) or ask for it to be
 * confirmed again ({@see self::requireAgain()}). Neither is evidence that mail arrives, so neither
 * touches `email_bounced_at` or `email_proven_at`.
 *
 * The identity response reports `email_verified: true` while `email_verified_at` is set, and
 * omits the claim otherwise.
 */
final class EmailProof
{
    /** How long a mailed confirmation link opens. */
    public const LINK_DAYS = 7;

    public const LINK_ROUTE = 'auth-manager.email-proof';

    /**
     * A secret mailed to `$user->email` was presented. Mark that address proven, unless the
     * account's address has changed since `$user` was loaded or it is already proven, and clear
     * any bounce flag on it either way: mail just reached it.
     */
    public function proveCurrentAddress(User $user): void
    {
        $email = (string) $user->email;
        if ($email === '') {
            return;
        }

        User::query()
            ->whereKey($user->getKey())
            ->where('email', $email)
            ->whereNull('email_verified_at')
            ->update(['email_verified_at' => now()]);

        // Separately, so an address proven long ago and flagged since (a password-reset mail can
        // hard-bounce on a verified address) is cleared too. The first proof keeps its timestamp;
        // `email_proven_at` keeps the latest, so a bounce report arriving late about a message
        // sent before this moment cannot flag the address again (MailFeedback).
        User::query()
            ->whereKey($user->getKey())
            ->where('email', $email)
            ->update(['email_bounced_at' => null, 'email_proven_at' => now()]);
    }

    /**
     * The account is leaving `$formerEmail`. Withdraw every outstanding code and reset link
     * mailed there. Call inside the transaction that changes the address.
     */
    public function forgetAddress(User $user, string $formerEmail): void
    {
        DB::table(config('bherila-auth.two_factor.table', 'auth_two_factor_attempts'))->where('user_id', $user->getKey())->delete();
        DB::table('password_reset_tokens')->where('email', $formerEmail)->delete();
    }

    /**
     * An administrator says the account's current address is this person's. Reported as verified
     * like a proven one; the audit entry tells them apart. False when it already was.
     */
    public function vouch(User $user): bool
    {
        // Not through save(), which reads a new `email_verified_at` as proof that mail arrives.
        return User::query()->whereKey($user->getKey())->where('email', $user->email)
            ->whereNull('email_verified_at')->update(['email_verified_at' => now()]) === 1;
    }

    /**
     * The address has to be confirmed again: the claim ends, and so do the confirmation links
     * already mailed. False when it was not confirmed.
     */
    public function requireAgain(User $user): bool
    {
        if (User::query()->whereKey($user->getKey())->whereNotNull('email_verified_at')->update(['email_verified_at' => null]) !== 1) {
            return false;
        }
        // Links hold no stored state, so the time is kept for as long as one could still open.
        Cache::put(self::earliestLinkKey((string) $user->getKey()), now()->getTimestamp(), now()->addDays(self::LINK_DAYS));

        return true;
    }

    /**
     * A link that proves the account's current address when opened from the mail sent there.
     * Signed over the path alone, so a proxy that reports another scheme or host cannot break it.
     */
    public function link(User $user): string
    {
        return url(URL::temporarySignedRoute(self::LINK_ROUTE, now()->addDays(self::LINK_DAYS), [
            'user' => $user->getKey(),
            'address' => self::addressHash((string) $user->email),
        ], absolute: false));
    }

    /**
     * The account a confirmation link names, loaded with the address the link was mailed to, or
     * null when the link is forged, expired, or names an account that no longer has that address.
     * Pass the result to {@see self::proveCurrentAddress()}, whose conditional write then binds
     * proof to the mailed address even if it changes in between.
     */
    public function accountForLink(Request $request, string $userId): ?User
    {
        $address = $request->query('address');
        if (! is_string($address) || ! $request->hasValidRelativeSignature()) {
            return null;
        }

        $user = User::query()->find($userId);
        if (! $user instanceof User || (string) $user->email === ''
            || ! hash_equals(self::addressHash((string) $user->email), $address)) {
            return null;
        }
        // Mailed before an administrator asked for a new confirmation. The signature covers `expires`.
        $mailedAt = (int) $request->query('expires') - self::LINK_DAYS * 86400;
        if ($mailedAt < (int) Cache::get(self::earliestLinkKey((string) $user->getKey()), 0)) {
            return null;
        }

        return $user;
    }

    private static function earliestLinkKey(string $userId): string
    {
        return 'auth-manager:email-proof:earliest:'.$userId;
    }

    /** Keyed, so the link and any log that records it never carry a guessable hash of the address. */
    private static function addressHash(string $email): string
    {
        return hash_hmac('sha256', 'email-proof|'.$email, (string) config('app.key'));
    }
}
