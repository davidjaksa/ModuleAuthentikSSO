<?php

declare(strict_types=1);

require_once dirname(__DIR__) . '/Lib/JwtVerifier.php';

use Modules\ModuleAuthentikSSO\Lib\JwtVerifier;

/** @param array<string, mixed> $claims */
function makeToken(array $claims, mixed $privateKey, string $kid = 'test-key'): string
{
    $header = JwtVerifier::base64UrlEncode(json_encode(['alg' => 'RS256', 'kid' => $kid], JSON_THROW_ON_ERROR));
    $payload = JwtVerifier::base64UrlEncode(json_encode($claims, JSON_THROW_ON_ERROR));
    $input = $header . '.' . $payload;
    if (!openssl_sign($input, $signature, $privateKey, OPENSSL_ALGO_SHA256)) {
        throw new RuntimeException('Unable to sign test token.');
    }
    return $input . '.' . JwtVerifier::base64UrlEncode($signature);
}

/** @param callable():void $callback */
function expectFailure(string $name, callable $callback): void
{
    try {
        $callback();
    } catch (RuntimeException) {
        echo "PASS: {$name}\n";
        return;
    }
    throw new RuntimeException("Expected failure: {$name}");
}

$privateKey = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
if ($privateKey === false) {
    throw new RuntimeException('Unable to generate RSA test key.');
}
$details = openssl_pkey_get_details($privateKey);
if (!is_array($details) || !is_array($details['rsa'] ?? null)) {
    throw new RuntimeException('Unable to read RSA test key.');
}
$jwks = ['keys' => [[
    'kty' => 'RSA',
    'use' => 'sig',
    'alg' => 'RS256',
    'kid' => 'test-key',
    'n' => JwtVerifier::base64UrlEncode($details['rsa']['n']),
    'e' => JwtVerifier::base64UrlEncode($details['rsa']['e']),
]]];
$issuer = 'https://auth.example/application/o/mikopbx-login/';
$clientId = 'mikopbx-client';
$nonce = 'known-nonce';
$claims = [
    'iss' => $issuer,
    'aud' => $clientId,
    'exp' => time() + 300,
    'iat' => time(),
    'nonce' => $nonce,
    'sub' => 'stable-user-id',
    'preferred_username' => 'admin',
    'groups' => ['MikoPBX Admins'],
];
$verifier = new JwtVerifier();
$verified = $verifier->verify(makeToken($claims, $privateKey), $jwks, $issuer, $clientId, $nonce);
if (($verified['sub'] ?? '') !== 'stable-user-id') {
    throw new RuntimeException('Valid token did not verify.');
}
echo "PASS: valid RS256 token\n";

foreach ([
    'invalid issuer' => ['iss' => 'https://evil.example/'],
    'invalid audience' => ['aud' => 'other-client'],
    'expired token' => ['exp' => time() - 120],
    'nonce mismatch' => ['nonce' => 'wrong-nonce'],
    'missing subject' => ['sub' => ''],
] as $name => $changes) {
    expectFailure($name, static function () use ($verifier, $claims, $changes, $privateKey, $jwks, $issuer, $clientId, $nonce): void {
        $verifier->verify(makeToken(array_replace($claims, $changes), $privateKey), $jwks, $issuer, $clientId, $nonce);
    });
}

$tampered = makeToken($claims, $privateKey);
$tampered[strlen($tampered) - 2] = $tampered[strlen($tampered) - 2] === 'A' ? 'B' : 'A';
expectFailure('invalid signature', static fn () => $verifier->verify($tampered, $jwks, $issuer, $clientId, $nonce));
expectFailure('unknown signing key', static fn () => $verifier->verify(
    makeToken($claims, $privateKey, 'unknown'),
    $jwks,
    $issuer,
    $clientId,
    $nonce
));

$logoutClaims = [
    'iss' => $issuer,
    'aud' => $clientId,
    'iat' => time(),
    'jti' => 'logout-event-1',
    'sub' => 'stable-user-id',
    'sid' => 'authentik-session-id',
    'events' => ['http://schemas.openid.net/event/backchannel-logout' => []],
];
$verifiedLogout = $verifier->verifyLogoutToken(
    makeToken($logoutClaims, $privateKey),
    $jwks,
    $issuer,
    $clientId
);
if (($verifiedLogout['sid'] ?? '') !== 'authentik-session-id') {
    throw new RuntimeException('Valid logout token did not verify.');
}
echo "PASS: valid back-channel logout token\n";

foreach ([
    'logout invalid audience' => ['aud' => 'other-client'],
    'logout stale issue time' => ['iat' => time() - 700],
    'logout missing jti' => ['jti' => ''],
    'logout missing event' => ['events' => []],
    'logout nonce prohibited' => ['nonce' => 'must-not-exist'],
    'logout missing subject and sid' => ['sub' => '', 'sid' => ''],
] as $name => $changes) {
    expectFailure($name, static function () use (
        $verifier,
        $logoutClaims,
        $changes,
        $privateKey,
        $jwks,
        $issuer,
        $clientId
    ): void {
        $verifier->verifyLogoutToken(
            makeToken(array_replace($logoutClaims, $changes), $privateKey),
            $jwks,
            $issuer,
            $clientId
        );
    });
}

echo "JwtVerifier tests passed.\n";
