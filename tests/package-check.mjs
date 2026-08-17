import assert from 'node:assert/strict';
import { readFile, readdir, stat } from 'node:fs/promises';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = dirname(dirname(fileURLToPath(import.meta.url)));
const manifest = JSON.parse(await readFile(join(root, 'module.json'), 'utf8'));
assert.equal(manifest.moduleUniqueID, 'ModuleAuthentikSSO');
assert.equal(manifest.version, '1.0.5');
assert.equal(manifest.min_pbx_version, '2026.2.118');
assert.ok(!Object.hasOwn(manifest, 'lic_product_id'));
assert.ok(!Object.hasOwn(manifest, 'lic_feature_id'));

const required = [
  'App/Controllers/ModuleAuthentikSSOController.php',
  'App/Forms/SettingsForm.php',
  'App/Module.php',
  'Lib/AuthentikSSOConf.php',
  'Lib/HttpClient.php',
  'Lib/JwtVerifier.php',
  'Lib/OidcService.php',
  'Lib/SessionLimiter.php',
  'Lib/RestAPI/AuthentikSSO/Controller.php',
  'Models/Settings.php',
  'Models/SsoIdentity.php',
  'Setup/PbxExtensionSetup.php',
  'public/assets/js/authentik-sso-login.js',
  'LICENSE',
  'README.md',
];
for (const path of required) assert.ok((await stat(join(root, path))).isFile(), `missing ${path}`);

const read = (path) => readFile(join(root, path), 'utf8');
const oidc = await read('Lib/OidcService.php');
for (const invariant of [
  "'code_challenge_method' => 'S256'",
  "'scope' => 'openid profile email'",
  "in_array($settings->requiredGroup, $groups, true)",
  'SESSION_TOKEN_PREFIX',
  "'authProvider' => 'authentik-sso'",
  "unset($tokens, $claims)",
]) assert.ok(oidc.includes(invariant), `missing OIDC invariant: ${invariant}`);

const jwt = await read('Lib/JwtVerifier.php');
for (const invariant of ['RS256', 'openssl_verify', "claims['iss']", "claims['aud']", "claims['exp']", "claims['nonce']"]) {
  assert.ok(jwt.includes(invariant), `missing JWT validation: ${invariant}`);
}
for (const invariant of ['verifyLogoutToken', 'backchannel-logout', "claims['jti']", "claims['sid']"]) {
  assert.ok(jwt.includes(invariant), `missing logout-token validation: ${invariant}`);
}

const controller = await read('Lib/RestAPI/AuthentikSSO/Controller.php');
assert.ok(controller.includes("path: '/pbxcore/api/v3/authentik-sso'"));
assert.ok(controller.includes("SecurityType::PUBLIC"));
assert.ok(controller.includes("SessionLimiter"));
assert.ok(controller.includes('backchannelLogout'));
assert.ok(controller.includes("SecurityType::PUBLIC"));
const limiter = await read('Lib/SessionLimiter.php');
assert.ok(limiter.includes("'authProvider'] ?? '') !== 'authentik-sso'"));
assert.ok(limiter.includes('capAllSsoSessions'));
assert.ok(limiter.includes('expire($key, $remaining)'));
assert.ok(limiter.includes('del($key)'));
assert.ok(limiter.includes('revokeSsoSessions'));
assert.ok(limiter.includes('isAccessTokenRevoked'));
assert.ok(limiter.includes('REVOKED_ACCESS_PREFIX'));
const configHook = await read('Lib/AuthentikSSOConf.php');
assert.ok(configHook.includes('onBeforeExecuteRestAPIRoute'));
assert.ok(configHook.includes('The Authentik session has been revoked.'));
assert.ok(configHook.includes('onAfterExecuteRestAPIRoute'));
assert.ok(configHook.includes("'/pbxcore/api/v3/auth:login'"));

const loginJs = await read('public/assets/js/src/authentik-sso-login.js');
assert.ok(loginJs.includes("params.get('local') === '1'"));
assert.ok(loginJs.includes(':finalizeSession'));
assert.ok(loginJs.includes('authentikSsoSuppressOnce'));
assert.ok(!loginJs.includes('clientSecret'));
new Function(loginJs);
new Function(await read('public/assets/js/src/authentik-sso-global.js'));
new Function(await read('public/assets/js/src/module-authentik-sso-settings.js'));

const settingsController = await read('App/Controllers/ModuleAuthentikSSOController.php');
assert.ok(settingsController.includes('encryptBase64'));
assert.ok(!settingsController.includes('clientSecretEncrypted = $postedSecret'));

const forbiddenPatterns = [
  /ModuleLdapSync/,
  /ModuleOpenLdapSync/,
  /lic_product_id/,
  /lic_feature_id/,
];
async function walk(directory) {
  const files = [];
  for (const entry of await readdir(directory, { withFileTypes: true })) {
    if (['.git', 'dist'].includes(entry.name)) continue;
    const path = join(directory, entry.name);
    if (entry.isDirectory()) files.push(...await walk(path));
    else files.push(path);
  }
  return files;
}
for (const file of await walk(root)) {
  if (file.endsWith('tests/package-check.mjs')) continue;
  const content = await readFile(file, 'utf8');
  for (const pattern of forbiddenPatterns) assert.ok(!pattern.test(content), `${pattern} found in ${file}`);
}

const license = await read('LICENSE');
assert.ok(license.includes('GNU GENERAL PUBLIC LICENSE'));
assert.ok(license.includes('Version 3, 29 June 2007'));
assert.ok(license.length > 30_000, 'GPL license text is incomplete');

console.log('ModuleAuthentikSSO package and security invariants passed.');
