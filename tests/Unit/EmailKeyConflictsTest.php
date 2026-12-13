<?php

namespace Tests\Unit;

use BWH\AuthManager\Models\User;
use BWH\AuthManager\Support\EmailKeyConflicts;
use PHPUnit\Framework\TestCase;

class EmailKeyConflictsTest extends TestCase
{
    public function test_the_key_is_the_trimmed_lower_cased_address(): void
    {
        $this->assertSame('person@example.test', User::emailKey(" Person@EXAMPLE.test\t"));
        $this->assertSame('élan@example.test', User::emailKey('ÉLAN@example.test'));
    }

    public function test_only_accounts_sharing_a_key_are_reported_in_id_order(): void
    {
        $rows = [
            (object) ['id' => 9, 'email' => 'b@example.test'],
            (object) ['id' => 3, 'email' => 'A@example.test'],
            (object) ['id' => 4, 'email' => 'c@example.test'],
            (object) ['id' => 2, 'email' => ' a@EXAMPLE.test'],
            (object) ['id' => 5, 'email' => 'B@example.test'],
            (object) ['id' => 7, 'email' => 'a@example.test'],
        ];

        $groups = EmailKeyConflicts::among($rows);

        $this->assertSame([[2, 3, 7], [5, 9]], $groups);
        $this->assertSame('accounts 2, 3, 7; accounts 5, 9', EmailKeyConflicts::describe($groups));
        $this->assertSame([], EmailKeyConflicts::among([(object) ['id' => 1, 'email' => 'a@example.test'], (object) ['id' => 2, 'email' => 'b@example.test']]));
    }
}
