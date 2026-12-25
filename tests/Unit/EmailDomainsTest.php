<?php

namespace Tests\Unit;

use BWH\AuthManager\Services\Federation\DomainRouting;
use BWH\AuthManager\Services\Federation\EmailDomains;
use InvalidArgumentException;
use PHPUnit\Framework\Attributes\DataProvider;
use Tests\TestCase;

/**
 * Domain matching for sign-in rules (docs/federation.md, "Matching"): issue #228, A15 and
 * A16 (unit), and gotchas G3 and G4. Synthetic `example.test` domains only.
 */
class EmailDomainsTest extends TestCase
{
    /** The rule table every case below routes against: normalized domain => rule id. */
    private const TABLE = [
        'staff.example.test' => 1,
        'family.example.test' => 2,
        'xn--bcher-kva.example.test' => 3,
        'eu.staff.example.test' => 1,
        'alex@mail.example.test' => 4,
        'alex@staff.example.test' => 5,
    ];

    /** @return array<string, array{string, int|null}> */
    public static function addresses(): array
    {
        return [
            'exact' => ['person@staff.example.test', 1],
            'mixed case' => ['person@Staff.Example.test', 1],
            'trailing dot' => ['person@staff.example.test.', 1],
            'full-width letters' => ['person@ｓｔａｆｆ.example.test', 1],
            'ideographic full stops' => ['person@staff。example。test', 1],
            'internationalized, Unicode form' => ['person@bücher.example.test', 3],
            'internationalized, punycode form' => ['person@xn--bcher-kva.example.test', 3],
            'internationalized, upper-case punycode' => ['person@XN--BCHER-KVA.EXAMPLE.test', 3],
            'subdomain listed too' => ['person@eu.staff.example.test', 1],
            'subdomain not listed' => ['person@us.staff.example.test', null],
            'parent domain' => ['person@example.test', null],
            'Turkish dotless i' => ['person@stafı.example.test', null],
            'Turkish dotted capital I' => ['person@İstaff.example.test', null],
            'Cyrillic homoglyph' => ['person@staff.exаmple.test', null],
            'suffix that only looks alike' => ['person@staff.example.test.evil.test', null],
            'two trailing dots' => ['person@staff.example.test..', null],
            'empty label' => ['person@staff..example.test', null],
            'underscore' => ['person@sta_ff.example.test', null],
            'no domain' => ['person@', null],
            'no address' => ['staff.example.test', null],
            'an address by itself' => ['Alex@Mail.example.test.', 4],
            'another address at its domain' => ['sam@mail.example.test', null],
            'the same address with a tag' => ['alex+tag@mail.example.test', null],
            'the same address with a dot' => ['al.ex@mail.example.test', null],
            'the same address at a subdomain' => ['alex@eu.mail.example.test', null],
            'a look-alike of the address' => ['аlex@mail.example.test', null],
            'an address over its domain' => ['alex@staff.example.test', 5],
            'plus-addressed' => ['person+tag@staff.example.test', 1],
        ];
    }

    #[DataProvider('addresses')]
    public function test_an_address_matches_its_exact_rule_or_nothing(string $email, ?int $rule): void
    {
        $entry = DomainRouting::match($email, array_keys(self::TABLE));
        $this->assertSame($rule, $entry === null ? null : self::TABLE[$entry]);
    }

    public function test_a15_case_trailing_dot_and_punycode_resolve_to_the_same_rule(): void
    {
        foreach (['Staff.Example.Test', 'staff.example.test.', 'STAFF.EXAMPLE.TEST.'] as $domain) {
            $this->assertSame('staff.example.test', EmailDomains::normalizeDomain($domain));
        }
        $this->assertSame(EmailDomains::normalizeDomain('bücher.example.test'), EmailDomains::normalizeDomain('xn--bcher-kva.example.test'));
    }

    public function test_plus_addressing_and_dots_are_never_collapsed(): void
    {
        $this->assertSame('a+x@staff.example.test', EmailDomains::normalizeAddress(' A+x@Staff.Example.test. '));
        $this->assertNotSame(EmailDomains::normalizeAddress('a@staff.example.test'), EmailDomains::normalizeAddress('a+x@staff.example.test'));
        $this->assertNotSame(EmailDomains::normalizeAddress('a.b@staff.example.test'), EmailDomains::normalizeAddress('ab@staff.example.test'));
        $this->assertNull(EmailDomains::normalizeAddress('a@staff..example.test'));
    }

    /** @return array<string, array{string}> */
    public static function invalidDomains(): array
    {
        return [
            'empty' => [''], 'single label' => ['localhost'], 'IP address' => ['127.0.0.1'], 'space' => ['staff example.test'],
            'leading hyphen' => ['-staff.example.test'], 'invalid punycode' => ['xn--zz.example.test'], 'at sign' => ['a@example.test'],
            'path' => ['example.test/path'], 'port' => ['example.test:443'], 'label over 63' => [str_repeat('a', 64).'.example.test'],
            'over 253' => [implode('.', array_fill(0, 64, 'abc')).'.test'],
        ];
    }

    #[DataProvider('invalidDomains')]
    public function test_an_invalid_domain_normalizes_to_nothing(string $domain): void
    {
        $this->assertNull(EmailDomains::normalizeDomain($domain));
    }

    public function test_a16_claims_are_normalized_and_a_domain_held_by_another_rule_conflicts(): void
    {
        $claims = DomainRouting::claims(['Family.Example.Test.', '@EU.family.example.test', 'Alex+Tag@Family.example.test']);
        $this->assertSame(['family.example.test', 'eu.family.example.test', 'alex+tag@family.example.test'], $claims);

        // A rule's own domains never conflict with themselves; another rule's always do.
        $this->assertSame([], DomainRouting::conflicts($claims, self::TABLE, ownRule: 2));
        $this->assertSame(['family.example.test'], DomainRouting::conflicts($claims, self::TABLE, ownRule: 1));
        $this->assertSame(['family.example.test'], DomainRouting::conflicts($claims, self::TABLE));
        $this->assertSame(['xn--bcher-kva.example.test'], DomainRouting::conflicts(DomainRouting::claims(['bücher.example.test']), self::TABLE));
    }

    public function test_a16_a_rule_cannot_claim_one_domain_twice_or_an_invalid_one(): void
    {
        foreach ([[], ['staff.example.test', 'Staff.Example.Test.'], ['bücher.example.test', 'xn--bcher-kva.example.test'], ['staff.example.test', 'not a domain'], ['localhost'],
            ['a@staff.example.test', 'A@staff.example.test'], ['a b@staff.example.test'], ['a@b@staff.example.test'], ['é@staff.example.test'], [str_repeat('a', 65).'@staff.example.test']] as $entries) {
            try {
                DomainRouting::claims($entries);
                $this->fail('Accepted '.implode(', ', $entries));
            } catch (InvalidArgumentException) {
                $this->addToAssertionCount(1);
            }
        }
    }
}
