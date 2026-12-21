<?php

namespace Tests\Feature;

use BWH\Auth\OAuth\DelegatedAccess\DelegatedAccessException;
use BWH\AuthManager\Services\DelegatedAccess\DelegatedAccessTransport;
use BWH\AuthManager\Services\DelegatedAccess\TransportClock;
use GuzzleHttp\Psr7\FnStream;
use GuzzleHttp\Psr7\Utils;
use Illuminate\Http\Client\ConnectionException;
use Illuminate\Support\Facades\Exceptions;
use Illuminate\Support\Facades\Http;
use Tests\Concerns\AnswersEligibility;
use Tests\TestCase;

/** The eligibility question on the signed channel (docs/delegated-access-transport.md). No database: it reads none. */
final class DelegatedEligibilityTransportTest extends TestCase
{
    use AnswersEligibility;

    private const RESOURCE = 'https://app.example.test/mcp';

    protected function setUp(): void
    {
        parent::setUp();
        $this->connectEligibility();
    }

    private function ask(): array
    {
        return app(DelegatedAccessTransport::class)->eligibility('records', 'OpaqueSubjectA', 'records', self::RESOURCE, ['mcp:use', 'records:read']);
    }

    private function unusable(string $outcome, string $label = ''): void
    {
        try {
            $this->ask();
        } catch (DelegatedAccessException $failure) {
            $this->assertSame($outcome, $failure->outcome, $label);

            return;
        }
        $this->fail('An answer was accepted: '.$label);
    }

    public function test_the_provider_asks_as_itself_and_names_the_person_in_the_body(): void
    {
        $this->assertSame(['allowed_scopes' => ['mcp:use', 'records:read'], 'reason' => null], $this->ask());
        $this->allowed = ['mcp:use'];
        $this->assertSame(['allowed_scopes' => ['mcp:use'], 'reason' => 'not_permitted'], $this->ask());

        [$first, $second] = $this->asked;
        $this->assertSame([
            'contract_version' => 3, 'application' => 'records', 'operation' => 'eligibility', 'subject' => 'OpaqueSubjectA',
            'api' => 'records', 'resource' => self::RESOURCE, 'scopes' => ['mcp:use', 'records:read'],
        ], $first['body']);
        $this->assertSame(['typ' => 'application-access+jwt', 'alg' => 'RS256', 'kid' => 'eligibility-v1'], $first['header']);
        $claims = $first['claims'];
        $this->assertSame('https://login.example.test', $claims['iss']);
        $this->assertSame($claims['iss'], $claims['sub']);
        $this->assertSame('https://app.example.test/application-access', $claims['aud']);
        $this->assertSame(['records', 'POST', 60], [$claims['application'], $claims['method'], $claims['exp'] - $claims['iat']]);
        $request = Http::recorded()[0][0];
        $this->assertSame(hash('sha256', $request->body()), $claims['body_sha256']);
        [$head, $payload, $signature] = explode('.', substr($request->header('Authorization')[0], 7));
        $this->assertSame(1, openssl_verify("{$head}.{$payload}", base64_decode(strtr($signature, '-_', '+/')), $this->assertionPublicKey, OPENSSL_ALGO_SHA256));
        $this->assertNotSame($claims['jti'], $second['claims']['jti']);
    }

    public function test_the_signed_subject_is_exactly_the_canonical_issuer(): void
    {
        config(['delegated-access.issuer' => 'https://login.example.test/']);
        $this->ask();
        $this->assertSame('https://login.example.test', $this->asked[0]['claims']['iss']);
        $this->assertSame('https://login.example.test', $this->asked[0]['claims']['sub']);
    }

    public function test_only_a_200_that_answers_this_question_counts(): void
    {
        foreach ([201 => 'unavailable', 204 => 'unavailable', 302 => 'unavailable', 400 => 'unavailable', 401 => 'unavailable', 403 => 'not_authorized',
            404 => 'not_authorized', 409 => 'revision_conflict', 422 => 'invalid_request', 429 => 'unavailable', 500 => 'unavailable', 503 => 'unavailable'] as $status => $outcome) {
            $this->respond = static fn (array $answer) => Http::response($answer, $status, ['Location' => 'https://elsewhere.example.test']);
            $this->unusable($outcome, (string) $status);
        }
        foreach ([
            'another nonce' => ['nonce' => str_repeat('a', 64)], 'another subject' => ['subject' => 'OpaqueSubjectB'],
            'another API' => ['api' => 'billing'], 'another application' => ['application' => 'billing'],
            'another operation' => ['operation' => 'read'], 'an unasked scope' => ['allowed_scopes' => ['mcp:use', 'records:read', 'records:write']],
            'a withheld scope without a reason' => ['allowed_scopes' => []], 'a reason in words' => ['allowed_scopes' => [], 'reason' => 'Ask Example Person'],
        ] as $label => $change) {
            $this->respond = static fn (array $answer) => Http::response([...$answer, ...$change]);
            $this->unusable('invalid_response', $label);
        }
        $this->respond = static fn () => Http::response('not json');
        $this->unusable('invalid_response');
        $before = count($this->asked);
        $this->respond = static fn () => throw new ConnectionException('synthetic timeout');
        $this->unusable('unavailable', 'timeout');
        $this->assertCount($before + 1, $this->asked, 'Never retried.');
    }

    public function test_the_whole_exchange_has_two_seconds(): void
    {
        $this->ask();
        $options = $this->asked[0]['options'];
        $this->assertEquals([2, 2, false, false], [$options['timeout'], $options['connect_timeout'], $options['stream'], $options['allow_redirects']]);

        foreach (['1.9' => true, '2.0' => false] as $seconds => $usable) {
            $clock = new class extends TransportClock
            {
                public float $elapsed = 0;

                public function now(): float
                {
                    return $this->elapsed;
                }
            };
            $this->app->instance(TransportClock::class, $clock);
            $this->respond = static function (array $answer) use ($clock, $seconds) {
                $body = Utils::streamFor(json_encode($answer, JSON_THROW_ON_ERROR));

                return Http::response(FnStream::decorate($body, ['read' => static function (int $length) use ($body, $clock, $seconds): string {
                    $clock->elapsed = (float) $seconds;

                    return $body->read($length);
                }]));
            };
            $usable ? $this->assertNull($this->ask()['reason']) : $this->unusable('invalid_response');
        }
    }

    public function test_it_needs_delegated_access_an_opted_in_entry_and_the_applications_own_key(): void
    {
        Exceptions::fake();
        $working = config('delegated-access');
        $shared = tempnam(sys_get_temp_dir(), 'synthetic-shared-');
        copy($this->assertionKey, $shared);
        foreach ([
            'integration_disabled' => ['enabled' => false],
            'eligibility_not_offered' => ['applications' => ['records' => ['endpoint' => 'https://app.example.test/application-access', 'contract_version' => 3]]],
            'own_key_required' => ['keys_environment' => null, 'key_id' => 'shared-v1', 'private_key_path' => $shared],
            'invalid_configuration' => ['keys_environment' => 'malformed'],
        ] as $outcome => $change) {
            config(['delegated-access' => [...$working, ...$change]]);
            $this->unusable($outcome, $outcome);
        }
        config(['delegated-access' => [...$working, 'applications' => []]]);
        $this->unusable('eligibility_not_offered', 'no entry');
        config(['delegated-access' => [...$working, 'keys_environment' => 'records|eligibility-v1|/missing/key.pem']]);
        $this->unusable('invalid_configuration', 'unreadable key');
        unlink($shared);
        Http::assertNothingSent();
    }
}
