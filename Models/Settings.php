<?php

declare(strict_types=1);

namespace Modules\ModuleAuthentikSSO\Models;

use MikoPBX\Modules\Models\ModulesModelsBase;

final class Settings extends ModulesModelsBase
{
    /** @Primary @Identity @Column(type="integer", nullable=false) */
    public $id;

    /** @Column(type="string", nullable=false) */
    public string $issuer = 'https://auth.davidjaksa.com/application/o/mikopbx-login/';

    /** @Column(type="string", nullable=false) */
    public string $clientId = '';

    /** @Column(type="text", nullable=true) */
    public ?string $clientSecretEncrypted = null;

    /** @Column(type="string", nullable=false) */
    public string $requiredGroup = 'MikoPBX Admins';

    /** @Column(type="string", nullable=false) */
    public string $canonicalUrl = 'https://sip.davidjaksa.com';

    /** @Column(type="integer", nullable=false, default="28800") */
    public int $sessionLimit = 28800;

    /** @Column(type="string", length=1, nullable=false, default="0") */
    public string $enabled = '0';

    public function initialize(): void
    {
        $this->setSource('m_ModuleAuthentikSSOSettings');
        parent::initialize();
    }
}
