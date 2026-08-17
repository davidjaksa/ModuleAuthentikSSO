<?php

declare(strict_types=1);

namespace Modules\ModuleAuthentikSSO\Lib\RestAPI\AuthentikSSO;

use MikoPBX\PBXCoreREST\Attributes\ApiResource;
use MikoPBX\PBXCoreREST\Attributes\HttpMapping;
use MikoPBX\PBXCoreREST\Attributes\ResourceSecurity;
use MikoPBX\PBXCoreREST\Attributes\SecurityType;
use MikoPBX\PBXCoreREST\Controllers\BaseRestController;
use Modules\ModuleAuthentikSSO\Lib\Constants;
use Modules\ModuleAuthentikSSO\Lib\OidcService;
use Modules\ModuleAuthentikSSO\Lib\SessionLimiter;
use Throwable;

#[ApiResource(
    path: '/pbxcore/api/v3/authentik-sso',
    tags: ['Authentik SSO'],
    description: 'Authentik OpenID Connect login',
    processor: OidcService::class
)]
#[ResourceSecurity('authentik_sso', requirements: [SecurityType::BEARER_TOKEN])]
#[HttpMapping(
    mapping: [
        'GET' => ['start'],
        'POST' => ['finish', 'finalizeSession', 'backchannelLogout'],
    ],
    resourceLevelMethods: [],
    collectionLevelMethods: [],
    customMethods: ['start', 'finish', 'finalizeSession', 'backchannelLogout']
)]
final class Controller extends BaseRestController
{
    protected string $processorClass = OidcService::class;

    public function handleCustomRequest(?string $idOrMethod = null, ?string $customMethod = null): void
    {
        try {
            $expectedMethods = [
                'start' => 'GET',
                'finish' => 'POST',
                'finalizeSession' => 'POST',
                'backchannelLogout' => 'POST',
            ];
            if (!isset($expectedMethods[$idOrMethod])
                || $this->request->getMethod() !== $expectedMethods[$idOrMethod]) {
                $this->json(false, null, ['Method not allowed.'], 405);
                return;
            }
            switch ($idOrMethod) {
                case 'start':
                    $this->startRequest();
                    break;
                case 'finish':
                    $this->finishRequest();
                    break;
                case 'finalizeSession':
                    $this->finalizeSessionRequest();
                    break;
                case 'backchannelLogout':
                    $this->backchannelLogoutRequest();
                    break;
                default:
                    $this->json(false, null, ['Unknown Authentik SSO endpoint.'], 404);
            }
        } catch (Throwable $exception) {
            $this->json(false, null, [$exception->getMessage()], 400);
        }
    }

    #[ResourceSecurity('authentik_sso_start', requirements: [SecurityType::PUBLIC])]
    public function start(): void
    {
    }

    #[ResourceSecurity('authentik_sso_finish', requirements: [SecurityType::PUBLIC])]
    public function finish(): void
    {
    }

    public function finalizeSession(): void
    {
    }

    #[ResourceSecurity('authentik_sso_backchannel_logout', requirements: [SecurityType::PUBLIC])]
    public function backchannelLogout(): void
    {
    }

    public function handleCRUDRequest(?string $id = null): void
    {
        $this->json(false, null, ['Endpoint not found.'], 404);
    }

    public function handleResourceCustomRequest(string $id, string $customMethod): void
    {
        $this->json(false, null, ['Endpoint not found.'], 404);
    }

    private function startRequest(): void
    {
        $started = (new OidcService())->start($this->request->getUserAgent());
        $this->cookies->set(
            Constants::TRANSACTION_COOKIE,
            $started['binding'],
            time() + Constants::TRANSACTION_TTL,
            '/',
            $this->request->isSecure(),
            '',
            true,
            ['samesite' => 'Lax']
        );
        $this->cookies->send();
        unset($started['binding']);
        $this->json(true, $started);
    }

    private function finishRequest(): void
    {
        $data = $this->requestData();
        $binding = '';
        if ($this->cookies->has(Constants::TRANSACTION_COOKIE)) {
            $binding = (string) $this->cookies->get(Constants::TRANSACTION_COOKIE)->getValue();
        }
        $finished = (new OidcService())->finish(
            (string) ($data['code'] ?? ''),
            (string) ($data['state'] ?? ''),
            $binding,
            $this->request->getUserAgent()
        );
        $this->cookies->set(
            Constants::TRANSACTION_COOKIE,
            '',
            time() - 3600,
            '/',
            $this->request->isSecure(),
            '',
            true,
            ['samesite' => 'Lax']
        );
        $this->cookies->send();
        $this->json(true, $finished);
    }

    private function finalizeSessionRequest(): void
    {
        if (!$this->cookies->has('refreshToken')) {
            throw new \RuntimeException('The MikoPBX refresh session is missing.');
        }
        $token = (string) $this->cookies->get('refreshToken')->getValue();
        if ($token === '') {
            throw new \RuntimeException('The MikoPBX refresh session is invalid.');
        }

        $remaining = (new SessionLimiter())->capToken($token);
        $this->json(true, ['expiresIn' => $remaining]);
    }

    private function backchannelLogoutRequest(): void
    {
        $data = $this->requestData();
        $revoked = (new OidcService())->backchannelLogout((string) ($data['logout_token'] ?? ''));
        $this->json(true, ['revokedSessions' => $revoked]);
    }

    /** @return array<string, mixed> */
    private function requestData(): array
    {
        $json = $this->request->getJsonRawBody(true);
        return is_array($json) ? $json : $this->request->getPost();
    }

    /** @param mixed $data @param list<string> $errors */
    private function json(bool $success, mixed $data = null, array $errors = [], int $status = 200): void
    {
        $this->response->setStatusCode($status);
        $this->response->setJsonContent([
            'result' => $success,
            'data' => $data,
            'messages' => $errors === [] ? [] : ['error' => $errors],
        ]);
    }
}
