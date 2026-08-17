<?php

declare(strict_types=1);

namespace Modules\ModuleAuthentikSSO\Models;

use MikoPBX\Modules\Models\ModulesModelsBase;

final class SsoIdentity extends ModulesModelsBase
{
    /** @Primary @Identity @Column(type="integer", nullable=false) */
    public $id;

    /** @Column(type="string", nullable=false) */
    public string $issuer = '';

    /** @Column(type="string", nullable=false) */
    public string $subject = '';

    /** @Column(type="string", nullable=false) */
    public string $username = '';

    /** @Column(type="string", nullable=true) */
    public ?string $name = null;

    /** @Column(type="string", nullable=true) */
    public ?string $email = null;

    /** @Column(type="datetime", nullable=false) */
    public string $firstLoginAt = '';

    /** @Column(type="datetime", nullable=false) */
    public string $lastLoginAt = '';

    public function initialize(): void
    {
        $this->setSource('m_ModuleAuthentikSSOIdentities');
        parent::initialize();
    }
}
