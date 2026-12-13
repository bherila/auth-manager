<?php

namespace BWH\AuthManager\Models;

use BWH\AuthManager\Services\Federation\EmailDomains;
use Illuminate\Database\Eloquent\Model;

/**
 * One domain a sign-in rule claims: its own (`alias` false) or an explicit alias. Stored in the
 * normalized form {@see EmailDomains::normalizeDomain()} gives,
 * and unique across every rule.
 *
 * @property int $id
 * @property int $sign_in_rule_id
 * @property string $domain
 * @property bool $alias
 */
class SignInRuleDomain extends Model
{
    public $timestamps = false;

    protected $fillable = ['sign_in_rule_id', 'domain', 'alias'];

    /** @return array<string, string> */
    protected function casts(): array
    {
        return ['alias' => 'boolean', 'sign_in_rule_id' => 'integer'];
    }
}
