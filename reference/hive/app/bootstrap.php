<?php
declare(strict_types=1);
require_once __DIR__ . '/security_session.php';
if (defined('VALMIS_PUBLIC_NO_SESSION') && VALMIS_PUBLIC_NO_SESSION === true) {
    valmis_public_request();
} else {
    valmis_start_session();
}
$configFile = getenv('VALMIS_CONFIG') ?: '/volume1/hive-web-runtime/valmis/config/configv2.php';
if (is_file($configFile)) require_once $configFile;
function db(): PDO { global $DB_HOST,$DB_NAME,$DB_USER,$DB_PASS; static $pdo=null; if(!$pdo){$pdo=new PDO('mysql:host='.($DB_HOST??getenv('DB_HOST')).';dbname='.($DB_NAME??getenv('DB_NAME')).';charset=utf8mb4', $DB_USER??getenv('DB_USER'),$DB_PASS??getenv('DB_PASS'),[PDO::ATTR_ERRMODE=>PDO::ERRMODE_EXCEPTION,PDO::ATTR_DEFAULT_FETCH_MODE=>PDO::FETCH_ASSOC,PDO::ATTR_EMULATE_PREPARES=>false]);}return $pdo; }
function e(?string $s): string {return htmlspecialchars($s??'',ENT_QUOTES|ENT_SUBSTITUTE,'UTF-8');}
$lang=($_GET['lang']??$_SESSION['lang']??'fr');$lang=in_array($lang,['fr','en'],true)?$lang:'fr';if (session_status() === PHP_SESSION_ACTIVE) $_SESSION['lang']=$lang;
function tr(string $fr,string $en):string {global $lang;return $lang==='en'?$en:$fr;}
function localized(array $row,string $key='title'):string {global $lang;return $lang==='en'&&!empty($row[$key.'_en'])?$row[$key.'_en']:($row[$key]??'');}
function rows(string $table,string $order='sort_order ASC, id DESC'):array {try{return db()->query("SELECT * FROM `$table` ORDER BY $order")->fetchAll();}catch(Throwable $e){error_log('Database read failed: '.$e->getMessage());return [];}}
/** Accept only absolute HTTP(S) URLs for externally supplied links. */
function safe_external_url(?string $value): string {
    $value = trim($value ?? '');
    if ($value === '' || preg_match('/[\x00-\x20\x7F]/', $value)) return '';
    $parts = parse_url($value);
    if ($parts === false ||
        !in_array(strtolower($parts['scheme'] ?? ''), ['http', 'https'], true) ||
        empty($parts['host']) ||
        isset($parts['user']) || isset($parts['pass'])) return '';
    return $value;
}
function csrf():string {return $_SESSION['csrf']??=bin2hex(random_bytes(32));}
function check_csrf():void {if(!hash_equals(csrf(),(string)($_POST['csrf']??''))) {http_response_code(403);exit('Invalid CSRF token');}}
function admin():bool{return ($_SESSION['valmis_admin']??false)===true;}
function require_admin():void {if(!admin()){header('Location: /admin/login.php');exit;}}
function url(string $path):string {global $lang;return $path.'?lang='.$lang;}
