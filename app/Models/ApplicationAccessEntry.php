<?php

namespace BWH\AuthManager\Models;

use BWH\AuthManager\Services\AccessLists\ApplicationAccessLists;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsTo;

/**
 * One entry of an application's access list (docs/application-access-lists.md): Authenticated Users, a
 * group or a person is allowed or denied a verb on a registered application. Written only
 * through {@see ApplicationAccessLists}, which keeps `oauth_client_grants` in line with it.
 *
 * @property int $id
 * @property int $registered_application_id
 * @property string $verb
 * @property string $principal
 * @property string $principal_key
 * @property int|null $access_group_id
 * @property int|null $subject
 * @property string $effect
 * @property string $source
 * @property string|null $source_id
 * @property int|null $created_by
 */
class ApplicationAccessEntry extends Model
{
    /** Sign in to the application and receive tokens for it. */
    public const VERB_ACCESS = 'access';

    /** Invite people to the application, through the provider or the application's own invitations. */
    public const VERB_INVITE = 'invite';

    /**
     * Delegated administration (docs/application-access-ui.md): read the application's access pages.
     * Like every administration verb, it lets the provider ask the application; the application
     * still decides what the actor may see and change.
     */
    public const VERB_VIEW = 'view';

    /** Delegated administration: read and change people's access there. Includes view. */
    public const VERB_MANAGE = 'manage';

    /**
     * Delegated administration: browse the people who can sign in when choosing whom to give
     * access. Needs manage. Separate because it lists people across every workspace.
     */
    public const VERB_DIRECTORY = 'directory';

    /**
     * Delegated administration: invite people from the access pages, with application roles
     * applied when they accept. Needs manage. Separate because an invitation can create an account.
     */
    public const VERB_INVITE_ROLES = 'invite_roles';

    /** Change ordinary sign-in grants for this application only. */
    public const VERB_MANAGE_SIGN_IN = 'manage_sign_in';

    /** An administrator makes this group available to sign-in managers. Grants nothing to its members. */
    public const VERB_OFFER_GROUP = 'offer_group';

    /** The verbs that delegate administration of the application rather than use of it. */
    public const ADMINISTRATION_VERBS = [self::VERB_VIEW, self::VERB_MANAGE, self::VERB_DIRECTORY, self::VERB_INVITE_ROLES, self::VERB_MANAGE_SIGN_IN];

    public const VERBS = [self::VERB_ACCESS, self::VERB_INVITE, ...self::ADMINISTRATION_VERBS, self::VERB_OFFER_GROUP];

    /**
     * Built in: every account, and people who have none yet. Allowing it opens sign-up through
     * the application (docs/application-access-lists.md).
     */
    public const PRINCIPAL_EVERYONE = 'everyone';

    /** Built in: every account except test logins. */
    public const PRINCIPAL_ALL_USERS = 'all_users';

    /** Built in: every account holding the provider `admin` role, as it holds it now. */
    public const PRINCIPAL_ADMINISTRATORS = 'administrators';

    public const PRINCIPAL_GROUP = 'group';

    public const PRINCIPAL_PERSON = 'person';

    public const PRINCIPALS = [self::PRINCIPAL_EVERYONE, self::PRINCIPAL_ALL_USERS, self::PRINCIPAL_ADMINISTRATORS, self::PRINCIPAL_GROUP, self::PRINCIPAL_PERSON];

    /** Principals the provider defines, whose membership no administrator edits. */
    public const BUILT_IN_PRINCIPALS = [self::PRINCIPAL_EVERYONE, self::PRINCIPAL_ALL_USERS, self::PRINCIPAL_ADMINISTRATORS];

    /**
     * Principals that can only be allowed: a deny would override every other entry and keep
     * every account out.
     */
    public const ALLOW_ONLY_PRINCIPALS = [self::PRINCIPAL_EVERYONE, self::PRINCIPAL_ALL_USERS];

    public const EFFECT_ALLOW = 'allow';

    public const EFFECT_DENY = 'deny';

    public const EFFECTS = [self::EFFECT_ALLOW, self::EFFECT_DENY];

    public const SOURCE_ADMINISTRATOR = 'administrator';

    public const SOURCE_SIGN_IN_MANAGER = 'sign_in_manager';

    public const SOURCE_INVITATION = 'invitation';

    public const SOURCE_REGISTRATION = 'registration';

    public const SOURCE_IMPORT = 'import';

    public const SOURCE_MIGRATION = 'migration';

    public const SOURCE_TEST_LOGIN = 'test_login';

    /** Joined with an invite code; `source_id` is the code's id. */
    public const SOURCE_CODE = 'code';

    public const SOURCES = [
        self::SOURCE_ADMINISTRATOR,
        self::SOURCE_SIGN_IN_MANAGER,
        self::SOURCE_INVITATION,
        self::SOURCE_REGISTRATION,
        self::SOURCE_IMPORT,
        self::SOURCE_MIGRATION,
        self::SOURCE_TEST_LOGIN,
        self::SOURCE_CODE,
    ];

    protected $fillable = [
        'registered_application_id',
        'verb',
        'principal',
        'principal_key',
        'access_group_id',
        'subject',
        'effect',
        'source',
        'source_id',
        'created_by',
    ];

    /**
     * Whether an entry may name this principal for this verb. Everyone never invites: an inviter
     * has an account. Everyone and Authenticated Users never administer: administration is given
     * to named people and groups, or deliberately to provider administrators.
     */
    public static function principalMayHold(string $principal, string $verb, ?string $effect = null): bool
    {
        if ($verb === self::VERB_OFFER_GROUP) {
            return $principal === self::PRINCIPAL_GROUP && $effect !== self::EFFECT_DENY;
        }
        if (in_array($verb, self::ADMINISTRATION_VERBS, true)) {
            return ! in_array($principal, [self::PRINCIPAL_EVERYONE, self::PRINCIPAL_ALL_USERS], true);
        }

        return ! ($verb === self::VERB_INVITE && $principal === self::PRINCIPAL_EVERYONE);
    }

    public static function keyFor(string $principal, ?int $groupId = null, ?int $subject = null): string
    {
        return match ($principal) {
            self::PRINCIPAL_EVERYONE => 'everyone',
            self::PRINCIPAL_ALL_USERS => 'all',
            self::PRINCIPAL_ADMINISTRATORS => 'administrators',
            self::PRINCIPAL_GROUP => 'group:'.$groupId,
            self::PRINCIPAL_PERSON => 'person:'.$subject,
        };
    }

    /** @return array<string, string> */
    protected function casts(): array
    {
        return [
            'registered_application_id' => 'integer',
            'access_group_id' => 'integer',
            'subject' => 'integer',
            'created_by' => 'integer',
        ];
    }

    /** @return BelongsTo<AccessGroup, $this> */
    public function group(): BelongsTo
    {
        return $this->belongsTo(AccessGroup::class, 'access_group_id');
    }

    /** @return BelongsTo<User, $this> */
    public function person(): BelongsTo
    {
        return $this->belongsTo(User::class, 'subject')->withTrashed();
    }
}
