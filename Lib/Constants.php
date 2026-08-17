<?php

declare(strict_types=1);

namespace Modules\ModuleAuthentikSSO\Lib;

final class Constants
{
    public const string DEFAULT_ISSUER = 'https://auth.davidjaksa.com/application/o/mikopbx-login/';
    public const string DEFAULT_GROUP = 'MikoPBX Admins';
    public const string DEFAULT_CANONICAL_URL = 'https://sip.davidjaksa.com';
    public const int DEFAULT_SESSION_LIMIT = 28_800;
    public const string MASKED_SECRET = '••••••••••••••••';
    public const int TRANSACTION_TTL = 300;
    public const int SESSION_TOKEN_TTL = 60;
    public const string TRANSACTION_COOKIE = 'authentik_sso_tx';
    public const string TRANSACTION_PREFIX = 'authentik-sso:transaction:';
    public const string USED_CODE_PREFIX = 'authentik-sso:used-code:';
    public const string USED_LOGOUT_TOKEN_PREFIX = 'authentik-sso:used-logout-token:';
    public const string SESSION_TOKEN_PREFIX = 'passkey:session-token:';

    private function __construct()
    {
    }
}
