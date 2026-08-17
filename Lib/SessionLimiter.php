<?php

declare(strict_types=1);

namespace Modules\ModuleAuthentikSSO\Lib;

use MikoPBX\Common\Library\Auth\RedisTokenStorage;
use MikoPBX\Common\Providers\RedisClientProvider;
use MikoPBX\PBXCoreREST\Lib\Auth\JWTHelper;
use Phalcon\Di\Di;
use RuntimeException;

final class SessionLimiter
{
    private const string REFRESH_PREFIX = 'refresh_token:';
    private const string REVOKED_ACCESS_PREFIX = 'authentik-sso:revoked-access:';

    public function capToken(string $token): int
    {
        $redis = $this->redis();
        $storage = new RedisTokenStorage($redis);
        $session = $storage->get($token);
        if (!is_array($session) || ($session['authProvider'] ?? '') !== 'authentik-sso') {
            throw new RuntimeException('This session was not created by Authentik SSO.');
        }
        $remaining = $this->remainingLifetime($session);
        $currentTtl = $storage->getTTL($token);
        if ($currentTtl <= 0 || $currentTtl > $remaining) {
            if (!$storage->extend($token, $remaining)) {
                $storage->delete($token);
                throw new RuntimeException('Unable to apply the SSO session limit.');
            }
        }
        return $remaining;
    }

    /**
     * Enforce the cap without needing the raw refresh token. This is called by
     * the server-side post-login hook, so skipping the browser finalize request
     * cannot retain MikoPBX's default 30-day Redis lifetime.
     *
     * @return int number of Authentik sessions inspected
     */
    public function capAllSsoSessions(): int
    {
        $redis = $this->redis();
        $iterator = null;
        $inspected = 0;
        while (true) {
            $keys = $redis->scan($iterator, self::REFRESH_PREFIX . '*', 100);
            if (!is_array($keys) || $keys === []) {
                break;
            }
            foreach ($keys as $key) {
                if (!is_string($key) || !str_starts_with($key, self::REFRESH_PREFIX)) {
                    continue;
                }
                $encoded = $redis->get($key);
                if (!is_string($encoded)) {
                    continue;
                }
                $session = json_decode($encoded, true);
                if (!is_array($session) || ($session['authProvider'] ?? '') !== 'authentik-sso') {
                    continue;
                }
                $inspected++;
                $remaining = $this->remainingLifetime($session);
                $ttl = $redis->ttl($key);
                if (!is_int($ttl) || $ttl <= 0 || $ttl > $remaining) {
                    $changed = $redis->expire($key, $remaining);
                    if ($changed !== true && $changed !== 1) {
                        // Fail closed: an SSO token that cannot be capped must
                        // not keep MikoPBX's much longer default lifetime.
                        $redis->del($key);
                    }
                }
            }
        }
        return $inspected;
    }

    public function revokeSsoSessions(string $issuer, ?string $subject, ?string $sid): int
    {
        if (($subject === null || $subject === '') && ($sid === null || $sid === '')) {
            throw new RuntimeException('A logout subject or session identifier is required.');
        }
        $redis = $this->redis();
        $iterator = null;
        $deleted = 0;
        while (true) {
            $keys = $redis->scan($iterator, self::REFRESH_PREFIX . '*', 100);
            if (!is_array($keys) || $keys === []) {
                break;
            }
            foreach ($keys as $key) {
                if (!is_string($key) || !str_starts_with($key, self::REFRESH_PREFIX)) {
                    continue;
                }
                $encoded = $redis->get($key);
                if (!is_string($encoded)) {
                    continue;
                }
                $session = json_decode($encoded, true);
                if (!is_array($session)
                    || ($session['authProvider'] ?? '') !== 'authentik-sso'
                    || !hash_equals($issuer, (string) ($session['authentikIssuer'] ?? ''))) {
                    continue;
                }
                if ($subject !== null && $subject !== ''
                    && !hash_equals($subject, (string) ($session['authentikSub'] ?? ''))) {
                    continue;
                }
                if ($sid !== null && $sid !== ''
                    && !hash_equals($sid, (string) ($session['authentikSid'] ?? ''))) {
                    continue;
                }
                $userName = (string) ($session['userName'] ?? $session['userId'] ?? '');
                if ($userName !== '') {
                    $this->markAccessTokensRevoked($redis, $userName);
                }
                $result = $redis->del($key);
                if ($result !== true && (!is_int($result) || $result <= 0)) {
                    throw new RuntimeException('A matching MikoPBX refresh session could not be revoked.');
                }
                $deleted++;
            }
        }
        return $deleted;
    }

    /** @param array<string, mixed> $jwtPayload */
    public function isAccessTokenRevoked(array $jwtPayload): bool
    {
        $userName = $jwtPayload['userId'] ?? null;
        $issuedAt = $jwtPayload['iat'] ?? null;
        if (!is_string($userName) || $userName === '' || !is_int($issuedAt)) {
            return false;
        }
        $revokedAt = $this->redis()->get(self::REVOKED_ACCESS_PREFIX . hash('sha256', $userName));
        return (is_int($revokedAt) || (is_string($revokedAt) && ctype_digit($revokedAt)))
            && $issuedAt <= (int) $revokedAt;
    }

    private function markAccessTokensRevoked(object $redis, string $userName): void
    {
        $ttl = JWTHelper::ACCESS_TOKEN_TTL + JWTHelper::LEEWAY;
        $saved = $redis->setex(
            self::REVOKED_ACCESS_PREFIX . hash('sha256', $userName),
            $ttl,
            (string) time()
        );
        if ($saved !== true && $saved !== 'OK') {
            throw new RuntimeException('The access-token revocation marker could not be stored.');
        }
    }

    /** @param array<string, mixed> $session */
    private function remainingLifetime(array $session): int
    {
        $limit = (new OidcService())->sessionLimit();
        $createdAt = (int) ($session['createdAt'] ?? time());
        return max(1, min($limit, $createdAt + $limit - time()));
    }

    private function redis(): object
    {
        $di = Di::getDefault();
        if ($di === null) {
            throw new RuntimeException('Dependency injection container is unavailable.');
        }
        return $di->getShared(RedisClientProvider::SERVICE_NAME);
    }
}
