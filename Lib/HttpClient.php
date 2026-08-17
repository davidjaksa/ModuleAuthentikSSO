<?php

declare(strict_types=1);

namespace Modules\ModuleAuthentikSSO\Lib;

use RuntimeException;

final class HttpClient
{
    /** @return array<string, mixed> */
    public function getJson(string $url): array
    {
        return $this->requestJson($url, null, []);
    }

    /** @param array<string, string> $form @return array<string, mixed> */
    public function postForm(string $url, array $form, string $clientId, string $clientSecret): array
    {
        return $this->requestJson(
            $url,
            http_build_query($form, '', '&', PHP_QUERY_RFC3986),
            [
                'Content-Type: application/x-www-form-urlencoded',
                'Authorization: Basic ' . base64_encode($clientId . ':' . $clientSecret),
            ]
        );
    }

    /** @param list<string> $headers @return array<string, mixed> */
    private function requestJson(string $url, ?string $body, array $headers): array
    {
        $this->assertHttpsUrl($url);
        $handle = curl_init($url);
        if ($handle === false) {
            throw new RuntimeException('Unable to initialize the HTTPS client.');
        }

        $options = [
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_CONNECTTIMEOUT => 5,
            CURLOPT_TIMEOUT => 10,
            CURLOPT_SSL_VERIFYPEER => true,
            CURLOPT_SSL_VERIFYHOST => 2,
            CURLOPT_HTTPHEADER => array_merge(['Accept: application/json'], $headers),
            CURLOPT_PROTOCOLS => CURLPROTO_HTTPS,
        ];
        if ($body !== null) {
            $options[CURLOPT_POST] = true;
            $options[CURLOPT_POSTFIELDS] = $body;
        }
        curl_setopt_array($handle, $options);

        $response = curl_exec($handle);
        $status = (int) curl_getinfo($handle, CURLINFO_RESPONSE_CODE);
        $error = curl_error($handle);
        curl_close($handle);

        if (!is_string($response) || $response === '' || $status < 200 || $status >= 300) {
            throw new RuntimeException($error !== ''
                ? 'HTTPS request failed: ' . $error
                : 'HTTPS request returned status ' . $status . '.');
        }

        $decoded = json_decode($response, true, 64, JSON_THROW_ON_ERROR);
        if (!is_array($decoded)) {
            throw new RuntimeException('The endpoint returned an invalid JSON object.');
        }
        return $decoded;
    }

    private function assertHttpsUrl(string $url): void
    {
        $parts = parse_url($url);
        if (!is_array($parts) || ($parts['scheme'] ?? '') !== 'https' || empty($parts['host'])
            || isset($parts['user']) || isset($parts['pass']) || isset($parts['fragment'])) {
            throw new RuntimeException('Only absolute HTTPS endpoints are allowed.');
        }
    }
}
