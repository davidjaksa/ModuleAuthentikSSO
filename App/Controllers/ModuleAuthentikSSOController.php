<?php

declare(strict_types=1);

namespace Modules\ModuleAuthentikSSO\App\Controllers;

use MikoPBX\AdminCabinet\Controllers\BaseController;
use MikoPBX\AdminCabinet\Providers\AssetProvider;
use MikoPBX\Common\Providers\CryptProvider;
use Modules\ModuleAuthentikSSO\App\Forms\SettingsForm;
use Modules\ModuleAuthentikSSO\Lib\Constants;
use Modules\ModuleAuthentikSSO\Models\Settings;

final class ModuleAuthentikSSOController extends BaseController
{
    public bool $showModuleStatusToggle = true;

    public function initialize(): void
    {
        $this->view->logoImagePath = $this->url->get()
            . 'assets/img/cache/ModuleAuthentikSSO/logo.svg';
        parent::initialize();
    }

    public function indexAction(): void
    {
        $settings = Settings::findFirst() ?? new Settings();
        $this->assets->collection(AssetProvider::FOOTER_JS)
            ->addJs('js/pbx/main/form.js', true)
            ->addJs('js/cache/ModuleAuthentikSSO/module-authentik-sso-settings.js', true);
        $this->view->setVar('settingsForm', new SettingsForm($settings));
        $this->view->setVar('callbackUrl', rtrim($settings->canonicalUrl, '/')
            . '/admin-cabinet/session/index');
        $this->view->setVar('localLoginUrl', rtrim($settings->canonicalUrl, '/')
            . '/admin-cabinet/session/index?local=1');
        $this->view->setVar('backchannelLogoutUrl', rtrim($settings->canonicalUrl, '/')
            . '/pbxcore/api/v3/authentik-sso:backchannelLogout');
    }

    public function saveAction(): void
    {
        if (!$this->request->isPost()) {
            return;
        }

        $data = $this->request->getPost();
        $settings = Settings::findFirst() ?? new Settings();

        $issuer = $this->normalizeHttpsUrl((string) ($data['issuer'] ?? ''), true);
        $canonicalUrl = $this->normalizeHttpsUrl((string) ($data['canonicalUrl'] ?? ''), false);
        $clientId = trim((string) ($data['clientId'] ?? ''));
        $requiredGroup = trim((string) ($data['requiredGroup'] ?? ''));
        $hours = filter_var($data['sessionLimitHours'] ?? null, FILTER_VALIDATE_INT, [
            'options' => ['min_range' => 1, 'max_range' => 24],
        ]);

        if ($issuer === null || $canonicalUrl === null || $clientId === ''
            || $requiredGroup === '' || $hours === false
            || strlen($issuer) > 255 || strlen($canonicalUrl) > 255
            || strlen($clientId) > 255 || strlen($requiredGroup) > 255) {
            $this->flash->error($this->translation->_('authentik_sso_InvalidSettings'));
            $this->view->success = false;
            $this->dispatcher->forward(['action' => 'index']);
            return;
        }

        $settings->issuer = $issuer;
        $settings->canonicalUrl = $canonicalUrl;
        $settings->clientId = $clientId;
        $settings->requiredGroup = $requiredGroup;
        $settings->sessionLimit = $hours * 3600;
        $settings->enabled = isset($data['enabled']) ? '1' : '0';

        $postedSecret = (string) ($data['clientSecret'] ?? '');
        if (strlen($postedSecret) > 4096) {
            $this->flash->error($this->translation->_('authentik_sso_InvalidSettings'));
            $this->view->success = false;
            $this->dispatcher->forward(['action' => 'index']);
            return;
        }
        if ($postedSecret !== '' && $postedSecret !== Constants::MASKED_SECRET) {
            $crypt = $this->di->getShared(CryptProvider::SERVICE_NAME);
            $settings->clientSecretEncrypted = $crypt->encryptBase64($postedSecret);
        }

        if ($settings->enabled === '1' && empty($settings->clientSecretEncrypted)) {
            $this->flash->error($this->translation->_('authentik_sso_SecretRequired'));
            $this->view->success = false;
            $this->dispatcher->forward(['action' => 'index']);
            return;
        }

        $this->saveEntity($settings, 'module-authentik-s-s-o/module-authentik-s-s-o/index');
    }

    private function normalizeHttpsUrl(string $value, bool $trailingSlash): ?string
    {
        $value = trim($value);
        $parts = parse_url($value);
        if (!is_array($parts) || ($parts['scheme'] ?? '') !== 'https'
            || empty($parts['host']) || isset($parts['user']) || isset($parts['pass'])
            || isset($parts['query']) || isset($parts['fragment'])) {
            return null;
        }

        $normalized = rtrim($value, '/');
        return $trailingSlash ? $normalized . '/' : $normalized;
    }
}
