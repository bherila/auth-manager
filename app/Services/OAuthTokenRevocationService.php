<?php

namespace BWH\AuthManager\Services;

use Illuminate\Database\Query\Builder;
use Illuminate\Support\Collection;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;

class OAuthTokenRevocationService
{
    public function forSubject(string $subject): bool
    {
        $agents = Schema::hasTable('api_grants')
            ? DB::table('api_grants')->where('user_id', $subject)->delete() : 0;
        $agents += Schema::hasTable('api_personal_tokens')
            ? DB::table('api_personal_tokens')->where('user_id', $subject)->delete() : 0;
        // A revoked connection asks for consent again rather than reconnecting silently.
        $agents += Schema::hasTable('api_consents')
            ? DB::table('api_consents')->where('user_id', $subject)->whereNull('revoked_at')
                ->update(['revoked_at' => now(), 'updated_at' => now()]) : 0;
        $authCodes = DB::table('oauth_auth_codes')
            ->where('user_id', $subject)
            ->where('revoked', false)
            ->update(['revoked' => true]);
        $deviceCodes = DB::table('oauth_device_codes')
            ->where('user_id', $subject)
            ->where('revoked', false)
            ->update(['revoked' => true]);

        return $this->revoke(
            DB::table('oauth_access_tokens')->where('user_id', $subject),
        ) || $agents > 0 || $authCodes > 0 || $deviceCodes > 0;
    }

    public function forSubjectAndClient(string $subject, string $clientId): bool
    {
        $authCodes = DB::table('oauth_auth_codes')
            ->where('user_id', $subject)
            ->where('client_id', $clientId)
            ->where('revoked', false)
            ->update(['revoked' => true]);
        $deviceCodes = DB::table('oauth_device_codes')
            ->where('user_id', $subject)
            ->where('client_id', $clientId)
            ->where('revoked', false)
            ->update(['revoked' => true]);

        return $this->revoke(
            DB::table('oauth_access_tokens')
                ->where('user_id', $subject)
                ->where('client_id', $clientId),
        ) || $authCodes > 0 || $deviceCodes > 0;
    }

    public function purgeSubjectCredentials(string $subject): void
    {
        DB::table('oauth_auth_codes')->where('user_id', $subject)->delete();
        DB::table('oauth_device_codes')->where('user_id', $subject)->delete();

        DB::table('oauth_access_tokens')
            ->where('user_id', $subject)
            ->select('id')
            ->chunkById(500, function (Collection $tokens): void {
                $ids = $tokens->pluck('id');
                DB::table('oauth_refresh_tokens')->whereIn('access_token_id', $ids)->delete();
                DB::table('oauth_access_tokens')->whereIn('id', $ids)->delete();
            }, 'id');
    }

    private function revoke(Builder $accessTokens): bool
    {
        $changed = false;

        $accessTokens
            ->where('revoked', false)
            ->select('id')
            ->chunkById(500, function (Collection $tokens) use (&$changed): void {
                $ids = $tokens->pluck('id');
                $refreshTokens = DB::table('oauth_refresh_tokens')
                    ->whereIn('access_token_id', $ids)
                    ->where('revoked', false)
                    ->update(['revoked' => true]);
                $updatedAccessTokens = DB::table('oauth_access_tokens')
                    ->whereIn('id', $ids)
                    ->where('revoked', false)
                    ->update(['revoked' => true]);

                $changed = $changed || $refreshTokens > 0 || $updatedAccessTokens > 0;
            }, 'id');

        return $changed;
    }
}
