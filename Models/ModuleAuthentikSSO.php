<?php

declare(strict_types=1);

namespace Modules\ModuleAuthentikSSO\Models;

use MikoPBX\Modules\Models\ModulesModelsBase;

final class ModuleAuthentikSSO extends ModulesModelsBase
{
    /** @Primary @Identity @Column(type="integer", nullable=false) */
    public $id;

    public function initialize(): void
    {
        $this->setSource('m_ModuleAuthentikSSO');
        parent::initialize();
    }
}
