<?php

namespace BWH\AuthManager\Console\Commands;

use BWH\AuthManager\Models\IdentityProvider;
use BWH\AuthManager\Services\Federation\ProviderTypes\ProviderTypes;
use Carbon\CarbonImmutable;
use Illuminate\Console\Command;
use Illuminate\Support\Facades\Mail;
use Throwable;

/**
 * Email the security contacts before an upstream client secret expires (docs/federation.md,
 * "Microsoft Entra ID"). Once expired, nobody can sign in through that provider.
 *
 * It keeps no record of what it sent: it is scheduled daily and mails on the days in {@see DAYS}.
 * The federation page shows the same warning all the time.
 */
class WarnFederationSecretExpiry extends Command
{
    /** Days left when a mail goes out. */
    private const array DAYS = [30, 14, 7, 3, 1, 0];

    protected $signature = 'auth-manager:federation-secret-expiry';

    protected $description = 'Email the security contacts about identity provider client secrets that expire soon';

    public function handle(ProviderTypes $types): int
    {
        $today = CarbonImmutable::now('UTC')->startOfDay();
        $warned = 0;
        foreach (IdentityProvider::query()->where('enabled', true)->orderBy('key')->get() as $provider) {
            $date = $types->secretExpiresOn($provider);
            $days = $date === null ? null : (int) $today->diffInDays(CarbonImmutable::parse($date, 'UTC'), false);
            if (! in_array($days, self::DAYS, true)) {
                continue;
            }
            // A command runs in the installation's language, which is what operators read.
            $values = ['provider' => $provider->key, 'date' => CarbonImmutable::parse($date, 'UTC')->locale(app()->getLocale())->isoFormat('ll')];
            $subject = $days === 0
                ? __('Identity provider secret expires today')
                : trans_choice('Identity provider secret expires in :count day|Identity provider secret expires in :count days', $days);
            $body = ($days === 0
                ? __('The client secret of identity provider :provider expires today (:date). After that nobody can sign in through it.', $values)
                : trans_choice('The client secret of identity provider :provider expires in :count day (:date). After that nobody can sign in through it.|The client secret of identity provider :provider expires in :count days (:date). After that nobody can sign in through it.', $days, $values))
                .' '.__('Create a new secret at the provider, update the deployment, then set the new date on the federation page.');
            foreach (config('auth-manager.security_alerts.recipients', []) as $recipient) {
                try {
                    Mail::raw($body, static fn ($message) => $message->to($recipient)->subject($subject));
                } catch (Throwable $exception) {
                    report($exception);
                }
            }
            $warned++;
        }
        $this->components->info("{$warned} expiring client ".($warned === 1 ? 'secret' : 'secrets').'.');

        return self::SUCCESS;
    }
}
