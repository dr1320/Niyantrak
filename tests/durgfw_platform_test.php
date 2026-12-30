<?php
/**
 * DURG-FW platform detection, adapter, backup validation, and <durgfw>/<DurgFW> config normalization.
 *
 * Run against a disposable database:
 *   tests/lib/make_test_db.sh && DB_NAME=opnsense_fw_test php tests/durgfw_platform_test.php
 */

require_once __DIR__ . '/bootstrap.php';
require_once TEST_ROOT . '/inc/bootstrap_agent.php';
require_once TEST_ROOT . '/inc/agent_commands.php';
require_once TEST_ROOT . '/inc/backup_storage.php';
require_once TEST_ROOT . '/inc/platform/platform.php';

$FIX = TEST_ROOT . '/tests/fixtures/configs/durgfw-26.7.4-synthetic.xml';

T::group('DURG-FW detection');

$d1 = platform_detect([
    'agent_platform' => [
        'family'          => 'durgfw',
        'product_version' => '26.7.4_143',
        'markers'         => ['durgfw_version_bin' => true],
    ],
    'config_root' => 'durgfw',
]);
T::eq('durgfw', $d1['family'], 'detects durgfw family from durgfw_version_bin and <durgfw> root');
T::eq('high', $d1['confidence'], 'high confidence');
T::eq(null, $d1['conflict'], 'no conflict');

$d2 = platform_detect(['config_root' => 'durgfw']);
T::eq('durgfw', $d2['family'], 'detects durgfw from <durgfw> config root alone');
T::eq('high', $d2['confidence'], 'high confidence from config root');

$dConflict = platform_detect([
    'agent_platform' => ['markers' => ['opnsense_version_bin' => true]],
    'config_root'    => 'durgfw',
]);
T::eq(null, $dConflict['family'], 'conflicting opnsense_version_bin and <durgfw> root yields unknown');
T::ok(is_string($dConflict['conflict']) && str_contains($dConflict['conflict'], 'Evidence disagrees'), 'conflict recorded');

T::group('DURG-FW adapter');

$adapter = platform_adapter('durgfw');
T::eq('durgfw', $adapter->family(), 'adapter family is durgfw');
T::eq('DURG-FW', $adapter->label(), 'adapter label is DURG-FW');
T::eq('durgfw', $adapter->configRoot(), 'config root is durgfw');
T::eq('/conf/config.xml', $adapter->configPath(), 'config path is /conf/config.xml');
T::ok(str_contains((string)$adapter->buildAction('check_updates', []), 'durgfw-update -c'), 'check_updates uses durgfw-update');
T::ok(str_contains((string)$adapter->buildAction('install_updates', []), 'durgfw-update -bkp'), 'install_updates uses durgfw-update');
T::ok(str_contains((string)$adapter->installConfigShell('CFG', 'test'), 'DurgFW\\Core\\Config'), 'installConfigShell uses DurgFW namespace');
T::ok(str_contains((string)$adapter->installConfigShell('CFG', 'test'), '/usr/local/durgfw/mvc'), 'installConfigShell uses /usr/local/durgfw/mvc');
T::ok(in_array('opnsense-update', $adapter->foreignTools(), true), 'opnsense-update is treated as foreign on DURG-FW');

T::group('DURG-FW backup validation and config normalization');

$xml = file_get_contents($FIX);
T::ok(is_string($xml) && $xml !== '', 'fixture file readable');

$vOk = validate_backup_upload($FIX, strlen($xml), 'durgfw');
T::ok($vOk['ok'], 'validate_backup_upload accepts <durgfw> when expectedRoot=durgfw');
T::eq('durgfw', $vOk['root'], 'reported root is durgfw');

$vAny = validate_backup_upload($FIX, strlen($xml), null);
T::ok($vAny['ok'], 'validate_backup_upload accepts <durgfw> when expectedRoot=null');

$vWrong = validate_backup_upload($FIX, strlen($xml), 'opnsense');
T::ok(!$vWrong['ok'], 'validate_backup_upload rejects <durgfw> for opnsense firewall');

$norm = platform_normalize_config($xml, 'durgfw');
T::ok($norm['ok'], 'platform_normalize_config succeeds for <durgfw>');
T::eq('durgfw', $norm['platform'], 'normalized platform is durgfw');
T::eq('durgfw', $norm['root'], 'normalized root is durgfw');
T::eq('durgfw-lab01', $norm['system']['hostname'], 'hostname parsed');
T::eq(true, $norm['system']['ssh_enabled'], 'ssh_enabled parsed');
T::eq(1, count($norm['aliases']), 'MVC alias parsed from /durgfw/DurgFW/Firewall/Alias');
T::eq('durg_cms', $norm['aliases'][0]['name'] ?? null, 'durg_cms alias name parsed');
T::eq(1, count($norm['filter_rules']), 'MVC rule parsed from /durgfw/DurgFW/Firewall/Filter');
T::eq('DURG-CMS access', $norm['filter_rules'][0]['description'] ?? null, 'DURG-CMS access rule parsed');
T::eq(1, count($norm['gateways']), 'gateway parsed from /durgfw/DurgFW/Gateways');
T::eq(1, count($norm['logging']['remote_servers']), 'syslog target parsed from /durgfw/DurgFW/Syslog');

T::group('DURG-FW capabilities');

$caps = platform_capabilities([
    'id' => 0,
    'platform_family' => 'durgfw',
    'platform_os_version' => '26.7.4_143',
    'platform_verified_at' => date('Y-m-d H:i:s'),
    'platform_probe' => json_encode(['durgfw_config_api' => true]),
]);
T::eq('untested', $caps['telemetry.checkin']['state'], 'DURG-FW capabilities start untested until real device validation');
T::eq('untested', $caps['firmware.install']['state'], 'firmware.install is untested on DURG-FW');

T::summary();
