<?php

declare(strict_types=1);

namespace Modules\ModuleAuthentikSSO\Lib;

use MikoPBX\AdminCabinet\Providers\AssetProvider;
use MikoPBX\Modules\Config\ConfigClass;
use MikoPBX\PBXCoreREST\Http\Request;
use MikoPBX\PBXCoreREST\Http\Response;
use MikoPBX\PBXCoreREST\Lib\PBXApiResult;
use MikoPBX\PBXCoreREST\Providers\RequestProvider;
use Phalcon\Assets\Manager;
use Phalcon\Mvc\Dispatcher;
use Phalcon\Mvc\Micro;
use Throwable;

final class AuthentikSSOConf extends ConfigClass
{
    public function onAfterAssetsPrepared(Manager $assets, Dispatcher $dispatcher): void
    {
        $service = new OidcService();
        if (!$service->isReady()) {
            return;
        }

        $assets->collection(AssetProvider::FOOTER_JS)
            ->addJs('js/cache/ModuleAuthentikSSO/authentik-sso-global.js', true);

        if (strtolower((string) $dispatcher->getControllerName()) === 'session'
            && strtolower((string) $dispatcher->getActionName()) === 'index') {
            $assets->collection(AssetProvider::FOOTER_JS)
                ->addJs('js/cache/ModuleAuthentikSSO/authentik-sso-login.js', true);
        }
    }

    public function moduleRestAPICallback(array $request): PBXApiResult
    {
        $result = new PBXApiResult();
        $result->processor = __METHOD__;
        $action = strtoupper((string) ($request['action'] ?? ''));
        try {
            if ($action !== 'TEST-DISCOVERY') {
                throw new \RuntimeException('Unknown Authentik SSO action.');
            }
            $data = is_array($request['data'] ?? null) ? $request['data'] : [];
            $issuer = isset($data['issuer']) ? (string) $data['issuer'] : null;
            $result->data = (new OidcService())->testDiscovery($issuer);
            $result->success = true;
        } catch (Throwable $exception) {
            $result->success = false;
            $result->messages['error'][] = $exception->getMessage();
        }
        return $result;
    }

    public function onBeforeExecuteRestAPIRoute(Micro $app): void
    {
        try {
            /** @var Request $request */
            $request = $app->getService(RequestProvider::SERVICE_NAME);
            $payload = $request->getJwtPayload();
            if (!is_array($payload) || !(new SessionLimiter())->isAccessTokenRevoked($payload)) {
                return;
            }

            /** @var Response $response */
            $response = $app->getService('response');
            $response
                ->setPayloadError('The Authentik session has been revoked.')
                ->setStatusCode(Response::UNAUTHORIZED)
                ->send();
            $app->stop();
        } catch (Throwable $exception) {
            if (class_exists(\MikoPBX\Core\System\SystemMessages::class)) {
                \MikoPBX\Core\System\SystemMessages::sysLogMsg(
                    __METHOD__,
                    'Unable to check Authentik access-token revocation: ' . $exception->getMessage(),
                    LOG_ERR
                );
            }
        }
    }

    public function onAfterExecuteRestAPIRoute(Micro $app): void
    {
        $uri = strtok((string) ($_SERVER['REQUEST_URI'] ?? ''), '?');
        if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST'
            || $uri !== '/pbxcore/api/v3/auth:login') {
            return;
        }
        try {
            (new SessionLimiter())->capAllSsoSessions();
        } catch (Throwable $exception) {
            if (class_exists(\MikoPBX\Core\System\SystemMessages::class)) {
                \MikoPBX\Core\System\SystemMessages::sysLogMsg(
                    __METHOD__,
                    'Unable to enforce Authentik SSO session limit: ' . $exception->getMessage(),
                    LOG_ERR
                );
            }
        }
    }
}
