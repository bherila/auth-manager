<?php

namespace Tests\Embedded;

use BWH\AuthManager\Embedded\EmbeddedContext;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\DirectoryCopy\DirectoryArchive;
use BWH\AuthManager\Services\DirectoryCopy\DirectoryTransfer;
use BWH\AuthManager\Services\OAuthClientGrantService;
use Illuminate\Container\Container;
use Illuminate\Contracts\Console\Kernel;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Facade;
use Laravel\Passport\Client;
use Laravel\Passport\ClientRepository;
use Laravel\Passport\Passport;

/**
 * The reverse of EmbeddedDirectoryCopyTest: a standalone provider's directory moves
 * into a host's embedded /auth provider, and the relying application's client and the
 * person's subject keep working there (docs/switching-modes.md).
 */
class StandaloneToEmbeddedDirectoryCopyTest extends EmbeddedTestCase
{
    public function test_a_standalone_directory_imports_into_the_embedded_provider_with_its_subjects_and_client(): void
    {
        $host = $this->app;
        $oldAppUrl = $_ENV['APP_URL'] ?? null;
        $_ENV['APP_URL'] = $_SERVER['APP_URL'] = 'https://id.example.test';
        try {
            // The source: the real standalone app, with its own key and database.
            $standalone = require dirname(__DIR__, 2).'/bootstrap/app.php';
            $standalone->make(Kernel::class)->bootstrap();
            $this->app = $standalone;
            Facade::setFacadeApplication($standalone);
            Facade::clearResolvedInstances();
            config(['app.key' => 'base64:'.base64_encode(str_repeat('s', 32)), 'database.default' => 'sqlite', 'database.connections.sqlite.database' => ':memory:', 'passport.connection' => 'sqlite', 'session.driver' => 'array']);
            DB::purge('sqlite');
            $this->artisan('migrate', ['--force' => true])->assertSuccessful();

            $user = User::factory()->create(['id' => 37, 'email' => 'person@example.test', 'password' => 'correct horse battery staple', 'user_role' => 'user']);
            $client = app(ClientRepository::class)->createAuthorizationCodeGrantClient('Example Host', [self::CALLBACK]);
            app(OAuthClientGrantService::class)->grant((string) $user->id, (string) $client->id);
            [$clientId, $secret] = [(string) $client->id, (string) $client->plainSecret];

            $archive = DirectoryArchive::decode(DirectoryArchive::encode(app(DirectoryTransfer::class)->snapshot()));
        } finally {
            $this->app = $host;
            Container::setInstance($host);
            Facade::setFacadeApplication($host);
            Facade::clearResolvedInstances();
            // Booting the standalone app replaced Eloquent's static resolver and dispatcher;
            // without this, models would keep using the standalone app's connections.
            Model::setConnectionResolver($host['db']);
            Model::setEventDispatcher($host['events']);
            // ...and pointed Passport's static key path at its own storage.
            Passport::loadKeysFrom($this->workDirectory.'/keys');
            if ($oldAppUrl === null) {
                unset($_ENV['APP_URL'], $_SERVER['APP_URL']);
            } else {
                $_ENV['APP_URL'] = $_SERVER['APP_URL'] = $oldAppUrl;
            }
        }

        // The target: this host's fresh embedded provider, in its own prefixed tables.
        $report = app(EmbeddedContext::class)->run(fn (): array => app(DirectoryTransfer::class)->import($archive['checksum'], $archive['payload'], true));
        $this->assertSame(0, $report['already_imported'] ?? 0);
        $this->assertSame(1, DB::table('users')->count(), 'The host users table is untouched.');
        $imported = app(EmbeddedContext::class)->run(fn (): ?Client => Client::query()->find($clientId));
        $this->assertInstanceOf(Client::class, $imported);

        // The same person signs in under /auth with their existing password, and the
        // relying application's preserved client secret still exchanges the code.
        $authorization = $this->authorizeThroughBrowser($imported, 'correct horse battery staple');
        $tokens = $this->exchange($imported, $secret, $authorization['code'], $authorization['verifier']);
        $this->freshRequest()->withToken($tokens['access_token'])->getJson('/auth/api/oauth/user')
            ->assertOk()
            ->assertJsonPath('sub', '37')
            ->assertJsonPath('email', 'person@example.test');

        // Replaying the same archive writes nothing.
        $replay = app(EmbeddedContext::class)->run(fn (): array => app(DirectoryTransfer::class)->import($archive['checksum'], $archive['payload'], true));
        $this->assertSame(1, $replay['already_imported']);
    }
}
