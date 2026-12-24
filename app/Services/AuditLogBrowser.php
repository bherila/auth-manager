<?php

namespace BWH\AuthManager\Services;

use BWH\Auth\Models\AuthAuditLog;
use BWH\AuthManager\Models\User;
use Carbon\CarbonImmutable;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Support\Collection;

/**
 * Read-only search over the provider's audit log for its administrators (docs/audit-log.md).
 * Session identifiers are never returned: an event names its session only by a short digest,
 * and "same session" is asked by event id.
 */
final class AuditLogBrowser
{
    /** Event name prefixes, by the category the page filters on. */
    public const CATEGORIES = [
        'sign_in' => ['login_', 'logged_out', 'two_factor_', 'passkey_', 'password_', 'self_password_', 'sign_in_link', 'oauth_', 'suspicious_sign_in', 'linked_identity_', 'test_login_'],
        'access' => ['access_list_', 'access_group_', 'directory_client_', 'application_sign_up', 'api_', 'dynamic_client_', 'minimum_sign_in_stopped'],
        'invitations' => ['invite_', 'invitation_', 'access_invitation'],
        'directory' => ['directory_user_', 'directory_name_', 'directory_email_', 'directory_password_', 'directory_passkeys_', 'directory_recovery_', 'identity_', 'local_identity_', 'emergency_access_'],
        'administration' => ['provider_administrator_', 'user_roles_', 'impersonation_', 'application_icon_', 'application_registered', 'application_registration_', 'minimum_sign_in_set', 'sign_in_rule_', 'federation_connection_'],
        'mail' => ['outbound_mail_'],
    ];

    public const OUTCOMES = ['any', 'failed', 'suspicious'];

    /**
     * @param  array{q?: ?string, category?: ?string, outcome?: ?string, from: CarbonImmutable, to: CarbonImmutable, subject?: ?int, session_of?: ?int}  $filters
     * @return Builder<AuthAuditLog>
     */
    public function query(array $filters): Builder
    {
        $query = AuthAuditLog::query()
            ->where('created_at', '>=', $filters['from']->startOfDay())
            ->where('created_at', '<', $filters['to']->addDay()->startOfDay());

        if (($category = $filters['category'] ?? null) !== null && isset(self::CATEGORIES[$category])) {
            $query->where(function (Builder $where) use ($category): void {
                foreach (self::CATEGORIES[$category] as $prefix) {
                    $where->orWhere('event', 'like', $prefix.'%');
                }
            });
        }
        match ($filters['outcome'] ?? 'any') {
            'failed' => $query->where(fn (Builder $where) => $where->where('succeeded', false)->orWhere('is_suspicious', true)),
            'suspicious' => $query->where('is_suspicious', true),
            default => null,
        };
        if (($subject = $filters['subject'] ?? null) !== null) {
            $query->where(fn (Builder $where) => $where->where('user_id', $subject)->orWhere('acting_user_id', $subject));
        }
        if (($eventId = $filters['session_of'] ?? null) !== null) {
            $session = AuthAuditLog::query()->whereKey($eventId)->value('session_id');
            $session === null ? $query->whereRaw('1 = 0') : $query->where('session_id', $session);
        }
        $search = trim((string) ($filters['q'] ?? ''));
        if ($search !== '') {
            $binary = filter_var($search, FILTER_VALIDATE_IP) !== false ? inet_pton($search) : false;
            if ($binary !== false) {
                $query->where('ip_address', $binary);
            } else {
                // '!' escapes on every engine; a backslash would need doubling on MySQL only.
                $like = '%'.str_replace(['!', '%', '_'], ['!!', '!%', '!_'], mb_strtolower($search)).'%';
                // Matched in the database, however many people match: pagination applies to the
                // events alone.
                $people = fn (string $column) => User::withTrashed()->select($column)
                    ->where(fn (Builder $where) => $where->whereRaw('lower(name) like ? escape \'!\'', [$like])->orWhereRaw('lower(email) like ? escape \'!\'', [$like]));
                $query->where(function (Builder $where) use ($like, $people): void {
                    $where->whereRaw('lower(event) like ? escape \'!\'', [$like])
                        ->orWhereRaw('lower(email) like ? escape \'!\'', [$like])
                        ->orWhereRaw('lower(reason) like ? escape \'!\'', [$like])
                        ->orWhereIn('user_id', $people('id'))
                        ->orWhereIn('acting_user_id', $people('id'))
                        // A failed sign-in names the person only by the address that was typed.
                        ->orWhereIn('email', $people('email')->whereNotNull('email'));
                });
            }
        }

        return $query;
    }

    /**
     * @param  Collection<int, AuthAuditLog>  $events
     * @return list<array<string, mixed>>
     */
    public function present(Collection $events): array
    {
        $ids = $events->pluck('user_id')->merge($events->pluck('acting_user_id'))->filter()->unique()->values()->all();
        $people = User::withTrashed()->whereKey($ids)->get(['id', 'name', 'email', 'deleted_at'])->keyBy('id');
        $person = static function (mixed $id) use ($people): ?array {
            $user = $id === null ? null : $people->get((int) $id);

            return $user === null ? ($id === null ? null : ['id' => (int) $id, 'name' => null, 'email' => null, 'deleted' => true])
                : ['id' => (int) $user->id, 'name' => $user->name, 'email' => $user->email, 'deleted' => $user->trashed()];
        };

        return $events->map(fn (AuthAuditLog $event): array => [
            'id' => (int) $event->id,
            'created_at' => $event->created_at?->toIso8601String(),
            'event' => $event->event,
            'category' => self::category((string) $event->event),
            'succeeded' => (bool) $event->succeeded,
            'suspicious' => (bool) $event->is_suspicious,
            'reason' => $event->reason,
            'auth_method' => $event->auth_method,
            'email' => $event->email,
            'user' => $person($event->user_id),
            'actor' => $person($event->acting_user_id),
            'ip_address' => $event->ip_address,
            'user_agent' => $event->user_agent === null ? null : mb_substr((string) $event->user_agent, 0, 300),
            'session' => $event->session_id === null ? null : substr(hash('sha256', (string) $event->session_id), 0, 10),
            'metadata' => $event->metadata,
        ])->values()->all();
    }

    public static function category(string $event): ?string
    {
        foreach (self::CATEGORIES as $category => $prefixes) {
            foreach ($prefixes as $prefix) {
                if (str_starts_with($event, $prefix)) {
                    return $category;
                }
            }
        }

        return null;
    }
}
