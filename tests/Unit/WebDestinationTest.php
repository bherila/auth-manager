<?php

namespace Tests\Unit;

use BWH\AuthManager\Support\WebDestination;
use PHPUnit\Framework\TestCase;

/** A destination is redirected to as it was written, once it has been read the way a browser reads it. */
class WebDestinationTest extends TestCase
{
    public function test_an_empty_query_or_fragment_that_was_written_out_is_kept(): void
    {
        foreach ([
            'https://app.example.test/signed-out#' => 'https://app.example.test/signed-out#',
            'https://app.example.test/signed-out?' => 'https://app.example.test/signed-out?',
            'https://app.example.test/signed-out?#' => 'https://app.example.test/signed-out?#',
            'https://app.example.test/signed-out?a=1#' => 'https://app.example.test/signed-out?a=1#',
            'https://app.example.test/signed-out' => 'https://app.example.test/signed-out',
            'https://APP.example.test:443#top' => 'https://app.example.test/#top',
        ] as $written => $rebuilt) {
            $this->assertSame($rebuilt, WebDestination::parse($written)?->url(), $written);
        }
    }
}
