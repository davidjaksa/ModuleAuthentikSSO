<?php

declare(strict_types=1);

namespace Modules\ModuleAuthentikSSO\Setup;

use MikoPBX\Modules\Setup\PbxExtensionSetupBase;

final class PbxExtensionSetup extends PbxExtensionSetupBase
{
    public function installDB(): bool
    {
        // Let the base installer create and migrate all annotated model tables.
        // The settings row is intentionally created on the first successful save
        // from the module UI. Creating it here fails on MikoPBX 2026.2 because
        // module-model metadata is not yet fully available during installDB().
        return parent::installDB();
    }
}
