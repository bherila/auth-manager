<?php

namespace BWH\AuthManager\Services\InvitationAgent;

use BWH\AuthManager\Models\RegisteredApplication;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\AccessLists\InviteAuthority;
use BWH\AuthManager\Support\Mount;

final class Operations
{
    public const CATALOG = [
        'tree' => '{offset?: nonnegative integer} returns members (id, label, parent, source, admitted) and next_offset, 100 per page. Historical admissions, not current access.',
        'history' => '{} latest 50 invitation IDs, dates and statuses. No recipient addresses.',
        'permission' => '{member: integer from tree} returns provider invite decision and allowance. If in_force is false, the application determines permission.',
        'manage' => '{} relative path to signed-in application management. Never changes access.',
    ];

    private ?array $report = null;

    public function __construct(private readonly RegisteredApplication $application) {}

    public function call(string $name, array $args): array
    {
        abort_unless(isset(self::CATALOG[$name]), 422);
        if ($name === 'manage') {
            abort_if($args !== [], 422);

            return ['path' => Mount::path('/admin/applications').'?app='.rawurlencode($this->application->key)];
        }
        $this->report ??= app(InvitationReport::class)->read($this->application);
        if ($name === 'history') {
            abort_if($args !== [], 422);

            return $this->report['history']->all();
        }
        $people = $this->report['members'];
        if ($name === 'tree') {
            $offset = $args['offset'] ?? 0;
            abort_if(array_diff_key($args, ['offset' => true]) || ! is_int($offset) || $offset < 0 || $offset > 10000, 422);

            return ['members' => $people->slice($offset, 100)->values()->all(), 'next_offset' => $people->count() > $offset + 100 ? $offset + 100 : null];
        }
        abort_unless(array_keys($args) === ['member'] && is_int($args['member']) && $people->containsStrict('id', $args['member']), 422);
        $decision = app(InviteAuthority::class)->explain(User::findOrFail($args['member']), $this->application);

        return ['in_force' => $decision['in_force'], 'allowed' => $decision['in_force'] ? $decision['allowed'] : null,
            'allowance' => $decision['allowance'], 'error' => $decision['error']];
    }
}
