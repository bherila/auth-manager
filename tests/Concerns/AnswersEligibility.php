<?php

namespace Tests\Concerns;

use Closure;
use Illuminate\Http\Client\Request as ClientRequest;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Http;

/**
 * A synthetic application that answers eligibility questions over the signed channel.
 *
 * It allows everything asked unless a test narrows `$allowed`, and echoes the nonce of the
 * request's own assertion, as a real one must. `$respond` replaces the answer altogether.
 */
trait AnswersEligibility
{
    /** @var list<string>|null the scopes this person may have; null allows any */
    private ?array $allowed = null;

    private string $reason = 'not_permitted';

    /** @var Closure(array<string, mixed>, ClientRequest): mixed|null given the valid answer it replaces */
    private ?Closure $respond = null;

    /** @var list<array{body: array<string, mixed>, claims: array<string, mixed>, header: array<string, mixed>, options: array<string, mixed>, transactions: int}> */
    private array $asked = [];

    private string $assertionKey;

    private string $assertionPublicKey;

    private function connectEligibility(string $application = 'records'): void
    {
        $key = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
        openssl_pkey_export($key, $private);
        $this->assertionPublicKey = openssl_pkey_get_details($key)['key'];
        $this->assertionKey = tempnam(sys_get_temp_dir(), 'synthetic-eligibility-');
        file_put_contents($this->assertionKey, $private);
        $this->beforeApplicationDestroyed(fn () => @unlink($this->assertionKey));
        config(['delegated-access' => [
            'enabled' => true, 'issuer' => 'https://login.example.test', 'key_id' => null, 'private_key_path' => null,
            'keys_environment' => $application.'|eligibility-v1|'.$this->assertionKey,
            'applications' => [$application => ['endpoint' => 'https://app.example.test/application-access', 'contract_version' => 3, 'eligibility' => true]],
        ], 'auth-manager.api_eligibility.cache_store' => null]);

        Http::preventStrayRequests();
        Http::fake(function (ClientRequest $request, array $options) {
            $jwt = explode('.', substr($request->header('Authorization')[0], 7));
            $question = $request->data();
            $claims = json_decode(base64_decode(strtr($jwt[1], '-_', '+/')), true);
            $this->asked[] = ['body' => $question, 'claims' => $claims, 'options' => $options,
                'header' => json_decode(base64_decode(strtr($jwt[0], '-_', '+/')), true), 'transactions' => DB::transactionLevel()];
            $allowed = $this->allowed === null ? $question['scopes'] : array_values(array_intersect($question['scopes'], $this->allowed));
            $answer = [
                'contract_version' => 3, 'application' => $question['application'], 'operation' => 'eligibility',
                'subject' => $question['subject'], 'api' => $question['api'], 'nonce' => $claims['jti'],
                'allowed_scopes' => $allowed, 'reason' => $allowed === $question['scopes'] ? null : $this->reason,
            ];

            return $this->respond ? ($this->respond)($answer, $request) : Http::response($answer);
        });
    }

    /** The application stops answering. */
    private function applicationDown(): void
    {
        $this->respond = static fn () => Http::response(['error' => 'server_error'], 500);
    }

    /** @return list<list<string>> the scopes each question asked about, since the last call */
    private function questions(): array
    {
        $scopes = array_map(static fn (array $asked): array => $asked['body']['scopes'], $this->asked);
        $this->asked = [];

        return $scopes;
    }
}
