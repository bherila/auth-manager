<?php

namespace Tests\Unit;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * An index, unique constraint or foreign key name a provider migration spells out is passed
 * through ProviderSchema::name() (or resolved with existingIndex()/existingForeignKey() when
 * dropped), so that embedded it carries the provider's table prefix. SQLite index names and
 * MySQL foreign key names are database-wide, shared with the host. EmbeddedIndexNamesTest
 * checks the indexes a real SQLite migration creates; this catches foreign key names too.
 *
 * The names Laravel generates cannot be read from the source. EmbeddedIndexNamesTest records
 * every name a fresh embedded install asks for, behind the default prefix with `prefix_indexes`,
 * and fails on one longer than MySQL's 64 characters: spell that one out as
 * ProviderSchema::generated('<the generated name>'), which keeps it unchanged standalone.
 */
class MigrationIndexNamesTest extends TestCase
{
    /** @var array<string, string> what each pattern finds => the pattern */
    private const PATTERNS = [
        'a name after the columns' => "/->(?:index|unique|primary|fullText|spatialIndex|foreign)\\(\\s*(?:\\[[^\\]]*\\]|'[^']*'|\"[^\"]*\")\\s*,\\s*['\"]/",
        'a column modifier name' => "/\\)\\s*->(?:index|unique|primary|fullText|spatialIndex)\\(\\s*['\"]/",
        'a named foreign key' => "/indexName:\\s*['\"]|->constrained\\(\\s*(?:'[^']*'|null)\\s*,\\s*(?:'[^']*'|null)\\s*,\\s*['\"]/",
        'a drop or rename by name' => "/->(?:dropIndex|dropUnique|dropPrimary|dropForeign|dropFullText|dropSpatialIndex|renameIndex)\\(\\s*['\"]/",
    ];

    public function test_every_explicit_name_in_a_migration_carries_the_provider_prefix(): void
    {
        $migrations = glob(dirname(__DIR__, 2).'/database/migrations/*.php');
        $this->assertNotEmpty($migrations);

        $found = [];
        foreach ($migrations as $migration) {
            // The whole file, so a call whose arguments span lines is caught too.
            $source = (string) file_get_contents($migration);
            foreach (self::PATTERNS as $kind => $pattern) {
                preg_match_all($pattern, $source, $matches, PREG_OFFSET_CAPTURE);
                foreach ($matches[0] as [$match, $offset]) {
                    $line = substr_count($source, "\n", 0, $offset) + 1;
                    $found[] = basename($migration).":{$line} ({$kind}): ".preg_replace('/\s+/', ' ', trim($match));
                }
            }
        }

        $this->assertSame([], $found, 'Wrap explicit index, unique and foreign key names in ProviderSchema::name().');
    }

    /** @return array<string, array{string}> */
    public static function unprefixedNames(): array
    {
        return [
            'second argument' => ["\$table->unique(['guard', 'user_id'], 'provider_remembered_logins_guard_user');"],
            'column modifier' => ["\$table->char('code_hash', 64)->unique('app_invite_codes_hash_unique');"],
            'named foreign key' => ["->constrained('users', indexName: 'outbound_mail_user_fk')->cascadeOnDelete();"],
            'positional foreign key' => ["->constrained('users', 'id', 'outbound_mail_user_fk');"],
            'drop' => ["\$table->dropIndex('users_user_role_index');"],
            'rename' => ["\$table->renameIndex('old_name', 'new_name');"],
            'arguments over several lines' => ["\$table->unique(\n    ['identity_tombstone_id', 'oauth_client_id'],\n    'identity_tombstone_client_unique',\n);"],
        ];
    }

    /** The guard itself: each form it must catch, and the forms it must leave alone. */
    #[DataProvider('unprefixedNames')]
    public function test_the_patterns_catch_an_unprefixed_name(string $line): void
    {
        $this->assertTrue($this->namesExplicitly($line));
    }

    public function test_the_patterns_allow_columns_generated_names_and_wrapped_names(): void
    {
        foreach ([
            "\$table->index('expires_at');",
            "\$table->unique(['guard', 'user_id']);",
            "\$table->timestamp('expires_at')->index();",
            "\$table->foreignId('user_id')->constrained()->cascadeOnDelete();",
            "\$table->foreignId('user_id')->constrained('users')->nullOnDelete();",
            "\$table->unique(['guard', 'user_id'], ProviderSchema::name('provider_remembered_logins_guard_user'));",
            "\$table->char('code_hash', 64)->unique(ProviderSchema::name('app_invite_codes_hash_unique'));",
            "->constrained('users', indexName: ProviderSchema::name('outbound_mail_user_fk'));",
            "\$table->dropIndex(ProviderSchema::existingIndex(\$table->getTable(), 'users_user_role_index'));",
            "\$table->dropIndex(['user_role']);",
        ] as $line) {
            $this->assertFalse($this->namesExplicitly($line), $line);
        }
    }

    private function namesExplicitly(string $line): bool
    {
        foreach (self::PATTERNS as $pattern) {
            if (preg_match($pattern, $line) === 1) {
                return true;
            }
        }

        return false;
    }
}
