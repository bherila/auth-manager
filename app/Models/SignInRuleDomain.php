<?php

namespace BWH\AuthManager\Models;

use BWH\AuthManager\Services\Federation\EmailDomains;
use Illuminate\Database\Eloquent\Model;

/**
 * One entry a sign-in rule claims: a whole domain or, with an `@`, one address. Stored in the
 * normalized form {@see EmailDomains::normalizeEntry()} gives, and unique across every rule. The
 * first entry has `alias` false, which orders the list and is what earlier releases expect.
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
