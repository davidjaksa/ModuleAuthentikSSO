<?php

declare(strict_types=1);

namespace Modules\ModuleAuthentikSSO\App\Forms;

use MikoPBX\AdminCabinet\Forms\BaseForm;
use Modules\ModuleAuthentikSSO\Lib\Constants;
use Phalcon\Forms\Element\Hidden;
use Phalcon\Forms\Element\Numeric;
use Phalcon\Forms\Element\Password;
use Phalcon\Forms\Element\Text;

final class SettingsForm extends BaseForm
{
    public function initialize($entity = null, $options = null): void
    {
        $this->add(new Hidden('id'));
        $this->addCheckBox('enabled', ($entity->enabled ?? '0') === '1');
        $this->add(new Text('issuer', [
            'value' => $entity->issuer ?? Constants::DEFAULT_ISSUER,
            'placeholder' => Constants::DEFAULT_ISSUER,
        ]));
        $this->add(new Text('clientId', [
            'value' => $entity->clientId ?? '',
            'autocomplete' => 'off',
        ]));
        $this->add(new Password('clientSecret', [
            'value' => empty($entity->clientSecretEncrypted) ? '' : Constants::MASKED_SECRET,
            'autocomplete' => 'new-password',
        ]));
        $this->add(new Text('requiredGroup', [
            'value' => $entity->requiredGroup ?? Constants::DEFAULT_GROUP,
        ]));
        $this->add(new Text('canonicalUrl', [
            'value' => $entity->canonicalUrl ?? Constants::DEFAULT_CANONICAL_URL,
        ]));
        $this->add(new Numeric('sessionLimitHours', [
            'value' => max(1, (int) round(($entity->sessionLimit ?? Constants::DEFAULT_SESSION_LIMIT) / 3600)),
            'min' => 1,
            'max' => 24,
        ]));
    }
}
