<?php

namespace Tests\Feature;

use BWH\AuthManager\Services\ApiAuthorization\ApiSigningKeys;
use Firebase\JWT\JWK;
use Firebase\JWT\JWT;
use Illuminate\Support\Facades\File;
use Illuminate\Support\Str;
use Laravel\Passport\Passport;
use RuntimeException;
use Tests\TestCase;

final class ApiSigningKeysTest extends TestCase
{
    private string $directory;

    private ?string $previous;

    protected function setUp(): void
    {
        parent::setUp();
        $this->directory = sys_get_temp_dir().'/api-keys-'.Str::uuid();
        $this->previous = Passport::$keyPath;
        Passport::loadKeysFrom($this->directory);
    }

    protected function tearDown(): void
    {
        Passport::$keyPath = $this->previous;
        File::deleteDirectory($this->directory);
        parent::tearDown();
    }

    public function test_publication_rotation_and_retirement_are_separate_operations(): void
    {
        $keys = new ApiSigningKeys;
        $this->getJson('/.well-known/jwks.json')->assertNotFound();
        config(['auth-manager.api_catalog.apis' => [['enabled' => true, 'legacy' => true]]]);
        $this->getJson('/.well-known/jwks.json')->assertNotFound();
        config(['auth-manager.api_catalog.apis' => [['enabled' => true]]]);
        $this->artisan('auth-manager:apis:keys:generate')->assertSuccessful();
        $published = $this->getJson('/.well-known/jwks.json')->assertOk()->assertJsonCount(1, 'keys')->json('keys.0');
        $this->assertEqualsCanonicalizing(['alg', 'use', 'kid', 'kty', 'e', 'n'], array_keys($published));
        $this->assertSame(512, strlen($published['n']));
        $kid = $published['kid'];
        $this->assertSame(0600, fileperms($this->directory.'/api-keys/'.$kid.'.pem') & 0777);
        $this->assertFileDoesNotExist($this->directory.'/oauth-private.key');
        $this->refused(fn () => $keys->activate($kid, false));
        $this->refused(fn () => $keys->sign(['sub' => 'synthetic']));
        $this->travel(61)->minutes();
        $this->artisan('auth-manager:apis:keys:activate', ['kid' => $kid])->assertSuccessful();
        $token = $keys->sign(['sub' => 'synthetic']);
        $header = new \stdClass;
        $this->assertSame('synthetic', JWT::decode($token, JWK::parseKey($published), $header)->sub);
        $this->assertSame('at+jwt', $header->typ);
        $this->assertSame($kid, $header->kid);
        $this->refused(fn () => $keys->retire($kid));
        $next = $keys->generate();
        $this->travel(61)->minutes();
        $keys->activate($next, false);
        $this->assertCount(2, $keys->published());
        $this->refused(fn () => $keys->retire($kid));
        $this->travel(16)->minutes();
        $this->artisan('auth-manager:apis:keys:retire', ['kid' => $kid])->assertSuccessful();
        $this->assertFileDoesNotExist($this->directory.'/api-keys/'.$kid.'.pem');
        $replacement = $keys->generate();
        $keys->activate($replacement, true);
        $this->assertSame([$replacement], array_column($keys->published(), 'kid'));
    }

    private function refused(callable $action): void
    {
        try {
            $action();
            $this->fail('The key is still in its safety window.');
        } catch (RuntimeException $expected) {
            $this->assertNotEmpty($expected->getMessage());
        }
    }
}
