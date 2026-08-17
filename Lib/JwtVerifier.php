<?php

declare(strict_types=1);

namespace Modules\ModuleAuthentikSSO\Lib;

use RuntimeException;

final class JwtVerifier
{
    /**
     * @param array<string, mixed> $jwks
     * @return array<string, mixed>
     */
    public function verify(string $jwt, array $jwks, string $issuer, string $clientId, string $nonce): array
    {
        $claims = $this->verifySignature($jwt, $jwks, 'ID token');

        $now = time();
        if (!hash_equals($issuer, (string) ($claims['iss'] ?? ''))) {
            throw new RuntimeException('The ID token issuer is invalid.');
        }
        $audience = $claims['aud'] ?? null;
        $audiences = is_array($audience) ? $audience : [$audience];
        if (!in_array($clientId, $audiences, true)) {
            throw new RuntimeException('The ID token audience is invalid.');
        }
        if (count($audiences) > 1 && !hash_equals($clientId, (string) ($claims['azp'] ?? ''))) {
            throw new RuntimeException('The ID token authorized party is invalid.');
        }
        if (!is_numeric($claims['exp'] ?? null) || (int) $claims['exp'] < $now - 30) {
            throw new RuntimeException('The ID token has expired.');
        }
        if (isset($claims['nbf']) && (!is_numeric($claims['nbf']) || (int) $claims['nbf'] > $now + 30)) {
            throw new RuntimeException('The ID token is not valid yet.');
        }
        if (isset($claims['iat']) && (!is_numeric($claims['iat']) || (int) $claims['iat'] > $now + 30)) {
            throw new RuntimeException('The ID token issue time is invalid.');
        }
        if (!is_string($claims['nonce'] ?? null) || !hash_equals($nonce, $claims['nonce'])) {
            throw new RuntimeException('The ID token nonce is invalid.');
        }
        if (!is_string($claims['sub'] ?? null) || $claims['sub'] === '') {
            throw new RuntimeException('The ID token has no stable subject.');
        }

        return $claims;
    }

    /**
     * Validate an OpenID Connect Back-Channel Logout token.
     *
     * @param array<string, mixed> $jwks
     * @return array<string, mixed>
     */
    public function verifyLogoutToken(string $jwt, array $jwks, string $issuer, string $clientId): array
    {
        $claims = $this->verifySignature($jwt, $jwks, 'logout token');
        if (!hash_equals($issuer, (string) ($claims['iss'] ?? ''))) {
            throw new RuntimeException('The logout token issuer is invalid.');
        }
        $audience = $claims['aud'] ?? null;
        $audiences = is_array($audience) ? $audience : [$audience];
        if (!in_array($clientId, $audiences, true)) {
            throw new RuntimeException('The logout token audience is invalid.');
        }
        $issuedAt = $claims['iat'] ?? null;
        if (!is_numeric($issuedAt) || (int) $issuedAt < time() - 600 || (int) $issuedAt > time() + 30) {
            throw new RuntimeException('The logout token issue time is invalid.');
        }
        if (!is_string($claims['jti'] ?? null) || $claims['jti'] === '' || strlen($claims['jti']) > 255) {
            throw new RuntimeException('The logout token has no valid token identifier.');
        }
        $eventName = 'http://schemas.openid.net/event/backchannel-logout';
        if (!is_array($claims['events'] ?? null)
            || !array_key_exists($eventName, $claims['events'])
            || !is_array($claims['events'][$eventName])) {
            throw new RuntimeException('The logout token has no back-channel logout event.');
        }
        if (array_key_exists('nonce', $claims)) {
            throw new RuntimeException('A logout token must not contain a nonce.');
        }
        $subject = is_string($claims['sub'] ?? null) ? $claims['sub'] : '';
        $sid = is_string($claims['sid'] ?? null) ? $claims['sid'] : '';
        if (($subject === '' && $sid === '') || strlen($subject) > 255 || strlen($sid) > 255) {
            throw new RuntimeException('The logout token has no valid subject or session identifier.');
        }
        return $claims;
    }

    /** @param array<string, mixed> $jwks @return array<string, mixed> */
    private function verifySignature(string $jwt, array $jwks, string $tokenName): array
    {
        $parts = explode('.', $jwt);
        if (count($parts) !== 3) {
            throw new RuntimeException('The ' . $tokenName . ' is malformed.');
        }
        $header = $this->decodeJsonPart($parts[0]);
        $claims = $this->decodeJsonPart($parts[1]);
        if (($header['alg'] ?? '') !== 'RS256' || !is_string($header['kid'] ?? null)) {
            throw new RuntimeException('The ' . $tokenName . ' must use a known RS256 signing key.');
        }
        $jwk = $this->findJwk($jwks, $header['kid']);
        $verified = openssl_verify(
            $parts[0] . '.' . $parts[1],
            self::base64UrlDecode($parts[2]),
            $this->jwkToPem($jwk),
            OPENSSL_ALGO_SHA256
        );
        if ($verified !== 1) {
            throw new RuntimeException('The ' . $tokenName . ' signature is invalid.');
        }
        return $claims;
    }

    /** @return array<string, mixed> */
    private function decodeJsonPart(string $part): array
    {
        $decoded = json_decode(self::base64UrlDecode($part), true, 32, JSON_THROW_ON_ERROR);
        if (!is_array($decoded)) {
            throw new RuntimeException('The ID token contains invalid JSON.');
        }
        return $decoded;
    }

    /** @param array<string, mixed> $jwks @return array<string, mixed> */
    private function findJwk(array $jwks, string $kid): array
    {
        foreach (($jwks['keys'] ?? []) as $key) {
            if (is_array($key) && ($key['kid'] ?? null) === $kid
                && ($key['kty'] ?? null) === 'RSA'
                && (!isset($key['use']) || $key['use'] === 'sig')) {
                return $key;
            }
        }
        throw new RuntimeException('No matching signing key was found.');
    }

    /** @param array<string, mixed> $jwk */
    private function jwkToPem(array $jwk): string
    {
        if (!empty($jwk['x5c'][0]) && is_string($jwk['x5c'][0])) {
            return "-----BEGIN CERTIFICATE-----\n"
                . chunk_split($jwk['x5c'][0], 64, "\n")
                . "-----END CERTIFICATE-----\n";
        }
        if (!is_string($jwk['n'] ?? null) || !is_string($jwk['e'] ?? null)) {
            throw new RuntimeException('The RSA signing key is incomplete.');
        }

        $modulus = $this->derInteger(self::base64UrlDecode($jwk['n']));
        $exponent = $this->derInteger(self::base64UrlDecode($jwk['e']));
        $rsaKey = $this->derSequence($modulus . $exponent);
        $algorithm = hex2bin('300d06092a864886f70d0101010500');
        $subjectKey = $this->derSequence($algorithm . "\x03" . $this->derLength(strlen($rsaKey) + 1) . "\x00" . $rsaKey);
        return "-----BEGIN PUBLIC KEY-----\n"
            . chunk_split(base64_encode($subjectKey), 64, "\n")
            . "-----END PUBLIC KEY-----\n";
    }

    private function derInteger(string $value): string
    {
        $value = ltrim($value, "\x00");
        if ($value === '') {
            $value = "\x00";
        } elseif ((ord($value[0]) & 0x80) !== 0) {
            $value = "\x00" . $value;
        }
        return "\x02" . $this->derLength(strlen($value)) . $value;
    }

    private function derSequence(string $value): string
    {
        return "\x30" . $this->derLength(strlen($value)) . $value;
    }

    private function derLength(int $length): string
    {
        if ($length < 128) {
            return chr($length);
        }
        $encoded = '';
        while ($length > 0) {
            $encoded = chr($length & 0xff) . $encoded;
            $length >>= 8;
        }
        return chr(0x80 | strlen($encoded)) . $encoded;
    }

    public static function base64UrlDecode(string $value): string
    {
        $decoded = base64_decode(strtr($value, '-_', '+/') . str_repeat('=', (4 - strlen($value) % 4) % 4), true);
        if ($decoded === false) {
            throw new RuntimeException('Invalid base64url data.');
        }
        return $decoded;
    }

    public static function base64UrlEncode(string $value): string
    {
        return rtrim(strtr(base64_encode($value), '+/', '-_'), '=');
    }
}
