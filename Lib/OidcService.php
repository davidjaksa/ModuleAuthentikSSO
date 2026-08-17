<?php

declare(strict_types=1);

namespace Modules\ModuleAuthentikSSO\Lib;

use MikoPBX\Common\Providers\CryptProvider;
use MikoPBX\Common\Providers\ManagedCacheProvider;
use Modules\ModuleAuthentikSSO\Models\Settings;
use Modules\ModuleAuthentikSSO\Models\SsoIdentity;
use Phalcon\Di\Di;
use RuntimeException;
use Throwable;

final class OidcService
{
    private HttpClient $http;

    public function __construct(?HttpClient $http = null)
    {
        $this->http = $http ?? new HttpClient();
    }

    /** @return array{authorizationUrl:string,binding:string} */
    public function start(string $userAgent): array
    {
        $settings = $this->settings();
        $this->assertConfigured($settings);
        $discovery = $this->discovery($settings);

        $state = JwtVerifier::base64UrlEncode(random_bytes(32));
        $binding = JwtVerifier::base64UrlEncode(random_bytes(32));
        $nonce = JwtVerifier::base64UrlEncode(random_bytes(32));
        $verifier = JwtVerifier::base64UrlEncode(random_bytes(64));
        $challenge = JwtVerifier::base64UrlEncode(hash('sha256', $verifier, true));

        $transaction = [
            'bindingHash' => hash('sha256', $binding),
            'userAgentHash' => hash('sha256', $userAgent),
            'nonce' => $nonce,
            'verifier' => $verifier,
            'createdAt' => time(),
        ];
        $this->cache()->set(
            Constants::TRANSACTION_PREFIX . hash('sha256', $state),
            json_encode($transaction, JSON_THROW_ON_ERROR),
            Constants::TRANSACTION_TTL
        );

        $query = http_build_query([
            'response_type' => 'code',
            'client_id' => $settings->clientId,
            'redirect_uri' => $this->callbackUrl($settings),
            'scope' => 'openid profile email',
            'state' => $state,
            'nonce' => $nonce,
            'code_challenge' => $challenge,
            'code_challenge_method' => 'S256',
        ], '', '&', PHP_QUERY_RFC3986);

        return [
            'authorizationUrl' => $discovery['authorization_endpoint'] . '?' . $query,
            'binding' => $binding,
        ];
    }

    /** @return array{sessionToken:string,login:string} */
    public function finish(string $code, string $state, string $binding, string $userAgent): array
    {
        if ($code === '' || $state === '' || $binding === '') {
            throw new RuntimeException('The authorization callback is incomplete.');
        }

        $stateKey = Constants::TRANSACTION_PREFIX . hash('sha256', $state);
        $encoded = $this->cache()->get($stateKey);
        if (!is_string($encoded) || $encoded === '') {
            throw new RuntimeException('The login transaction has expired or was already used.');
        }
        $transaction = json_decode($encoded, true, 16, JSON_THROW_ON_ERROR);
        if (!is_array($transaction)
            || !hash_equals((string) ($transaction['bindingHash'] ?? ''), hash('sha256', $binding))
            || !hash_equals((string) ($transaction['userAgentHash'] ?? ''), hash('sha256', $userAgent))) {
            throw new RuntimeException('The login transaction does not belong to this browser.');
        }
        if ((int) ($transaction['createdAt'] ?? 0) < time() - Constants::TRANSACTION_TTL) {
            $this->cache()->delete($stateKey);
            throw new RuntimeException('The login transaction has expired.');
        }

        // Consume state before the remote exchange. OAuth codes are one-time too;
        // retrying starts a fresh transaction instead of creating a replay window.
        $this->cache()->delete($stateKey);
        $codeKey = Constants::USED_CODE_PREFIX . hash('sha256', $code);
        if ($this->cache()->get($codeKey)) {
            throw new RuntimeException('The authorization code was already used.');
        }
        $this->cache()->set($codeKey, '1', Constants::TRANSACTION_TTL);

        $settings = $this->settings();
        $this->assertConfigured($settings);
        $discovery = $this->discovery($settings);
        $tokens = $this->http->postForm(
            (string) $discovery['token_endpoint'],
            [
                'grant_type' => 'authorization_code',
                'code' => $code,
                'redirect_uri' => $this->callbackUrl($settings),
                'code_verifier' => (string) $transaction['verifier'],
            ],
            $settings->clientId,
            $this->clientSecret($settings)
        );
        if (!is_string($tokens['id_token'] ?? null)) {
            throw new RuntimeException('Authentik did not return an ID token.');
        }

        $verifier = new JwtVerifier();
        try {
            $claims = $verifier->verify(
                $tokens['id_token'],
                $this->jwks($discovery),
                $settings->issuer,
                $settings->clientId,
                (string) $transaction['nonce']
            );
        } catch (RuntimeException $exception) {
            // A legitimate signing-key rotation can make the one-hour JWKS cache
            // stale. Refresh only for a missing kid; never retry bad signatures.
            if ($exception->getMessage() !== 'No matching signing key was found.') {
                throw $exception;
            }
            $claims = $verifier->verify(
                $tokens['id_token'],
                $this->jwks($discovery, true),
                $settings->issuer,
                $settings->clientId,
                (string) $transaction['nonce']
            );
        }
        $groups = $claims['groups'] ?? [];
        if (!is_array($groups) || !in_array($settings->requiredGroup, $groups, true)) {
            throw new RuntimeException('Your Authentik account is not a member of the required MikoPBX group.');
        }

        $username = trim((string) ($claims['preferred_username'] ?? ''));
        if (!preg_match('/^[A-Za-z0-9][A-Za-z0-9._@+\-]{0,127}$/D', $username)) {
            throw new RuntimeException('Authentik returned an invalid preferred username.');
        }
        if (strlen((string) $claims['sub']) > 255) {
            throw new RuntimeException('Authentik returned an invalid subject identifier.');
        }
        $this->recordIdentity($settings->issuer, $claims, $username);

        $sessionToken = bin2hex(random_bytes(32));
        $sessionData = [
            'role' => 'admins',
            'homePage' => '/admin-cabinet/extensions/index',
            'userName' => $username,
            'authProvider' => 'authentik-sso',
            'authentikIssuer' => $settings->issuer,
            'authentikSub' => (string) $claims['sub'],
        ];
        if (is_string($claims['sid'] ?? null) && $claims['sid'] !== '') {
            $sessionData['authentikSid'] = substr($claims['sid'], 0, 255);
        }
        $this->cache()->set(
            Constants::SESSION_TOKEN_PREFIX . $sessionToken,
            json_encode($sessionData, JSON_THROW_ON_ERROR),
            Constants::SESSION_TOKEN_TTL
        );

        // Do not retain the Authentik token response beyond this request.
        unset($tokens, $claims);
        return ['sessionToken' => $sessionToken, 'login' => $username];
    }

    public function backchannelLogout(string $logoutToken): int
    {
        if ($logoutToken === '' || strlen($logoutToken) > 32_768) {
            throw new RuntimeException('The back-channel logout token is missing or invalid.');
        }
        $settings = $this->settings();
        if ($settings->clientId === '') {
            throw new RuntimeException('Authentik SSO is not configured.');
        }
        $discovery = $this->discovery($settings);
        $verifier = new JwtVerifier();
        try {
            $claims = $verifier->verifyLogoutToken(
                $logoutToken,
                $this->jwks($discovery),
                $settings->issuer,
                $settings->clientId
            );
        } catch (RuntimeException $exception) {
            if ($exception->getMessage() !== 'No matching signing key was found.') {
                throw $exception;
            }
            $claims = $verifier->verifyLogoutToken(
                $logoutToken,
                $this->jwks($discovery, true),
                $settings->issuer,
                $settings->clientId
            );
        }

        $replayKey = Constants::USED_LOGOUT_TOKEN_PREFIX . hash('sha256', (string) $claims['jti']);
        if ($this->cache()->get($replayKey)) {
            return 0;
        }
        $revoked = (new SessionLimiter())->revokeSsoSessions(
            $settings->issuer,
            is_string($claims['sub'] ?? null) ? $claims['sub'] : null,
            is_string($claims['sid'] ?? null) ? $claims['sid'] : null
        );
        $this->cache()->set($replayKey, '1', 3600);
        return $revoked;
    }

    /** @return array<string, mixed> */
    public function testDiscovery(?string $issuerOverride = null): array
    {
        $settings = $this->settings();
        if ($issuerOverride !== null) {
            $settings->issuer = $this->normalizeIssuer($issuerOverride);
        }
        $discovery = $this->fetchAndValidateDiscovery($settings);
        $jwks = $this->http->getJson((string) $discovery['jwks_uri']);
        $rsaKeys = array_values(array_filter(
            is_array($jwks['keys'] ?? null) ? $jwks['keys'] : [],
            static fn ($key): bool => is_array($key) && ($key['kty'] ?? '') === 'RSA'
        ));
        if ($rsaKeys === []) {
            throw new RuntimeException('Authentik did not publish an RSA signing key.');
        }
        return [
            'issuer' => $discovery['issuer'],
            'authorizationEndpoint' => $discovery['authorization_endpoint'],
            'tokenEndpoint' => $discovery['token_endpoint'],
            'signingKeys' => count($rsaKeys),
        ];
    }

    public function isReady(): bool
    {
        try {
            $settings = $this->settings();
            return $settings->enabled === '1' && $settings->clientId !== ''
                && !empty($settings->clientSecretEncrypted);
        } catch (Throwable) {
            return false;
        }
    }

    public function sessionLimit(): int
    {
        return min(86_400, max(3600, $this->settings()->sessionLimit));
    }

    private function settings(): Settings
    {
        $settings = Settings::findFirst();
        if ($settings === null) {
            throw new RuntimeException('Authentik SSO is not configured.');
        }
        $settings->issuer = $this->normalizeIssuer($settings->issuer);
        return $settings;
    }

    private function assertConfigured(Settings $settings): void
    {
        if ($settings->enabled !== '1' || $settings->clientId === '' || empty($settings->clientSecretEncrypted)) {
            throw new RuntimeException('Authentik SSO is not enabled or is incomplete.');
        }
    }

    private function clientSecret(Settings $settings): string
    {
        $di = Di::getDefault();
        if ($di === null) {
            throw new RuntimeException('Dependency injection container is unavailable.');
        }
        $crypt = $di->getShared(CryptProvider::SERVICE_NAME);
        $secret = $crypt->decryptBase64((string) $settings->clientSecretEncrypted);
        if (!is_string($secret) || $secret === '') {
            throw new RuntimeException('The saved client secret cannot be decrypted.');
        }
        return $secret;
    }

    /** @return array<string, mixed> */
    private function discovery(Settings $settings): array
    {
        $key = 'authentik-sso:discovery:' . hash('sha256', $settings->issuer);
        $cached = $this->cache()->get($key);
        if (is_string($cached) && $cached !== '') {
            $decoded = json_decode($cached, true);
            if (is_array($decoded)) {
                return $decoded;
            }
        }
        $discovery = $this->fetchAndValidateDiscovery($settings);
        $this->cache()->set($key, json_encode($discovery, JSON_THROW_ON_ERROR), 3600);
        return $discovery;
    }

    /** @return array<string, mixed> */
    private function fetchAndValidateDiscovery(Settings $settings): array
    {
        $discovery = $this->http->getJson($settings->issuer . '.well-known/openid-configuration');
        if (!is_string($discovery['issuer'] ?? null)
            || !hash_equals($settings->issuer, rtrim($discovery['issuer'], '/') . '/')) {
            throw new RuntimeException('Discovery returned an unexpected issuer.');
        }
        foreach (['authorization_endpoint', 'token_endpoint', 'jwks_uri'] as $field) {
            if (!is_string($discovery[$field] ?? null)) {
                throw new RuntimeException('Discovery is missing ' . $field . '.');
            }
            $this->assertEndpointHost($settings->issuer, $discovery[$field]);
        }
        $methods = $discovery['code_challenge_methods_supported'] ?? [];
        if (is_array($methods) && $methods !== [] && !in_array('S256', $methods, true)) {
            throw new RuntimeException('The provider does not advertise PKCE S256 support.');
        }
        $algorithms = $discovery['id_token_signing_alg_values_supported'] ?? [];
        if (is_array($algorithms) && !in_array('RS256', $algorithms, true)) {
            throw new RuntimeException('The provider does not advertise RS256 ID tokens.');
        }
        return $discovery;
    }

    /** @param array<string, mixed> $discovery @return array<string, mixed> */
    private function jwks(array $discovery, bool $forceRefresh = false): array
    {
        $key = 'authentik-sso:jwks:' . hash('sha256', (string) $discovery['jwks_uri']);
        if (!$forceRefresh) {
            $cached = $this->cache()->get($key);
            if (is_string($cached) && $cached !== '') {
                $decoded = json_decode($cached, true);
                if (is_array($decoded)) {
                    return $decoded;
                }
            }
        }
        $jwks = $this->http->getJson((string) $discovery['jwks_uri']);
        if (!is_array($jwks['keys'] ?? null) || $jwks['keys'] === []) {
            throw new RuntimeException('The JWKS response has no signing keys.');
        }
        $this->cache()->set($key, json_encode($jwks, JSON_THROW_ON_ERROR), 3600);
        return $jwks;
    }

    private function callbackUrl(Settings $settings): string
    {
        return rtrim($settings->canonicalUrl, '/') . '/admin-cabinet/session/index';
    }

    private function normalizeIssuer(string $issuer): string
    {
        $issuer = rtrim(trim($issuer), '/') . '/';
        $parts = parse_url($issuer);
        if (!is_array($parts) || ($parts['scheme'] ?? '') !== 'https' || empty($parts['host'])
            || isset($parts['user']) || isset($parts['pass']) || isset($parts['query'])
            || isset($parts['fragment'])) {
            throw new RuntimeException('The issuer must be an absolute HTTPS URL.');
        }
        return $issuer;
    }

    private function assertEndpointHost(string $issuer, string $endpoint): void
    {
        $issuerHost = parse_url($issuer, PHP_URL_HOST);
        $endpointHost = parse_url($endpoint, PHP_URL_HOST);
        if (!is_string($endpointHost) || parse_url($endpoint, PHP_URL_SCHEME) !== 'https'
            || !is_string($issuerHost) || !hash_equals(strtolower($issuerHost), strtolower($endpointHost))) {
            throw new RuntimeException('Discovery endpoints must use HTTPS on the issuer host.');
        }
    }

    /** @param array<string, mixed> $claims */
    private function recordIdentity(string $issuer, array $claims, string $username): void
    {
        $identity = SsoIdentity::findFirst([
            'conditions' => 'issuer = :issuer: AND subject = :subject:',
            'bind' => ['issuer' => $issuer, 'subject' => (string) $claims['sub']],
        ]);
        $now = gmdate('Y-m-d H:i:s');
        if ($identity === null) {
            $identity = new SsoIdentity();
            $identity->issuer = $issuer;
            $identity->subject = (string) $claims['sub'];
            $identity->firstLoginAt = $now;
        }
        $identity->username = substr($username, 0, 255);
        $identity->name = isset($claims['name']) ? substr((string) $claims['name'], 0, 255) : null;
        $identity->email = isset($claims['email']) ? substr((string) $claims['email'], 0, 255) : null;
        $identity->lastLoginAt = $now;
        if (!$identity->save()) {
            throw new RuntimeException('The SSO audit identity could not be saved.');
        }
    }

    private function cache(): object
    {
        $di = Di::getDefault();
        if ($di === null) {
            throw new RuntimeException('Dependency injection container is unavailable.');
        }
        return $di->getShared(ManagedCacheProvider::SERVICE_NAME);
    }
}
