<?php
// Mes cours : lecture d'un dossier partagé de Nuage (Nextcloud), sans rien copier.
// Le mot de passe du partage n'est jamais écrit en clair : il est chiffré avec un jeton que seul l'appareil possède.
ini_set('display_errors', '0'); // un avertissement ne doit jamais se mêler aux réponses
const SESSION = 3600;            // un ordinateur se reverrouille après 1 h sans activité
const APPAREIL = 180 * 86400;    // un appareil personnel reste reconnu 180 jours après sa dernière visite
const QR = 180;                  // durée d'un QR code

function data_dir() {
    $b = dirname(__DIR__);
    while (is_dir($b . '/.git') && dirname($b) !== $b) $b = dirname($b); // hors du dossier du site
    $d = getenv('COURS_DATA') ?: $b . '/cours-data';
    if (!is_dir($d) && !@mkdir($d, 0700, true)) return null;
    return $d;
}
function jlire($f) { $s = @file_get_contents($f); return $s === false ? null : json_decode($s, true); }
function jecrire($f, $v) { $t = $f . '.' . bin2hex(random_bytes(4)) . '.tmp'; if (file_put_contents($t, json_encode($v)) === false) return false; chmod($t, 0600); return rename($t, $f); }
function fermer_boite($cle, $txt) { $iv = random_bytes(12); $c = openssl_encrypt($txt, 'aes-256-gcm', $cle, OPENSSL_RAW_DATA, $iv, $tag); return base64_encode($iv . $tag . $c); }
function ouvrir_boite($cle, $b) { $b = base64_decode($b); $r = openssl_decrypt(substr($b, 28), 'aes-256-gcm', $cle, OPENSSL_RAW_DATA, substr($b, 0, 12), substr($b, 12, 16)); return $r === false ? null : $r; }
function cle($jeton) { return hash_hmac('sha256', 'mot-de-passe', $jeton, true); }

/* ---- appareils et sessions : fichiers s-… (temporaire) et d-… (appareil personnel) ---- */
function cookie($nom, $val, $duree) {
    setcookie($nom, $val, ['expires' => $duree ? time() + $duree : 0, 'path' => rtrim(dirname($_SERVER['SCRIPT_NAME']), '/') . '/', 'secure' => !getenv('COURS_TEST'), 'httponly' => true, 'samesite' => 'Strict']);
}
function creer_acces($dir, $type, $mdp) {
    $j = bin2hex(random_bytes(32));
    jecrire("$dir/$type-" . hash('sha256', $j) . '.json', ['m' => fermer_boite(cle($j), $mdp), 'exp' => time() + ($type === 'd' ? APPAREIL : SESSION)]);
    cookie($type === 'd' ? 'cours_d' : 'cours_s', $j, $type === 'd' ? APPAREIL : 0);
}
/** Renvoie ['mdp','type','exp'] si l'appareil est autorisé, sinon null. */
function acces($dir, $types = ['s', 'd']) {
    foreach ($types as $t) {
        $j = $_COOKIE["cours_$t"] ?? '';
        if (!is_string($j) || !preg_match('/^[0-9a-f]{64}$/', $j)) continue;
        $f = "$dir/$t-" . hash('sha256', $j) . '.json';
        $s = jlire($f);
        if (!$s) continue;
        if ($s['exp'] < time()) { @unlink($f); continue; }
        $m = ouvrir_boite(cle($j), $s['m']);
        if ($m === null) continue;
        $max = $t === 'd' ? APPAREIL : SESSION;
        if ($s['exp'] - time() < $max * 0.9) { $s['exp'] = time() + $max; jecrire($f, $s); if ($t === 'd') cookie('cours_d', $j, APPAREIL); }
        return ['mdp' => $m, 'type' => $t, 'exp' => $s['exp'], 'f' => $f];
    }
    return null;
}
function oublier($dir, $t) {
    $j = $_COOKIE["cours_$t"] ?? '';
    if (is_string($j) && preg_match('/^[0-9a-f]{64}$/', $j)) @unlink("$dir/$t-" . hash('sha256', $j) . '.json');
    cookie("cours_$t", '', -86400);
}
function menage($dir) { foreach (glob("$dir/[sdq]-*.json") ?: [] as $f) { $s = jlire($f); if (!$s || $s['exp'] < time()) @unlink($f); } }

/* ---- essais de mot de passe : 5 par quart d'heure et par adresse, 20 par heure en tout ---- */
function essai($dir, $rate) {
    $h = fopen("$dir/essais.lock", 'c'); flock($h, LOCK_EX);
    $f = "$dir/essais.json"; $t = time(); $ip = substr(hash('sha256', $_SERVER['REMOTE_ADDR'] ?? ''), 0, 16);
    $l = array_values(array_filter(jlire($f) ?: [], fn($e) => $e[0] > $t - 3600));
    $moi = count(array_filter($l, fn($e) => $e[1] === $ip && $e[0] > $t - 900));
    $ok = $moi < 5 && count($l) < 20;
    if ($rate) { $l[] = [$t, $ip]; jecrire($f, $l); }
    flock($h, LOCK_UN); fclose($h);
    return $ok;
}

/* ---- Nuage ---- */
function lien_lire($txt) {
    if (!preg_match('~^https://([a-z0-9.-]+)/(?:index\.php/)?s/([A-Za-z0-9]{8,64})(?:[/?#].*)?$~', trim($txt), $m)) return null;
    if (!preg_match('/^nuage\d*\.apps\.education\.fr$/', $m[1])) return null;
    return ['h' => 'https://' . $m[1], 't' => $m[2]];
}
/** Deux adresses possibles selon la version de Nextcloud. */
function dav($c) {
    $h = getenv('COURS_TEST') ?: $c['h'];
    return ($c['v'] ?? 1) === 2 ? [$h, '/public.php/dav/files/' . $c['t'], 'anonymous'] : [$h, '/public.php/webdav', $c['t']];
}
function chemin($p) { // découpe et contrôle ; null si interdit
    $o = [];
    foreach (explode('/', (string)$p) as $s) {
        if ($s === '') continue;
        if ($s[0] === '.' || preg_match('/[\x00-\x1f\\\\]/', $s) || cache($s)) return null;
        $o[] = $s;
    }
    return $o;
}
/** Jamais affiché : données d'élèves, fichiers cachés, fichiers de travail de LaTeX. */
function cache($n) {
    return $n[0] === '.' || preg_match('/^\(?admin\)?$/i', trim($n)) || preg_match('/\.(aux|log|out|toc|fls|fdb_latexmk|synctex(\.gz)?|nav|snm|vrb|bbl|blg|idx|ilg|ind|xdv|tmp|bak)$|~$/i', $n) || preg_match('/^(desktop\.ini|thumbs\.db)$/i', $n);
}
function req($c, $mdp, $seg, $opt) {
    [$h, $b, $u] = dav($c);
    $x = curl_init($h . $b . '/' . implode('/', array_map('rawurlencode', $seg)));
    curl_setopt_array($x, $opt + [CURLOPT_USERPWD => $u . ':' . $mdp, CURLOPT_HTTPAUTH => CURLAUTH_BASIC, CURLOPT_CONNECTTIMEOUT => 8, CURLOPT_TIMEOUT => 15, CURLOPT_FOLLOWLOCATION => false, CURLOPT_USERAGENT => 'MesCours/1.0']);
    return $x;
}
/** Renvoie [code HTTP, liste]. */
function lister($c, $mdp, $seg) {
    $x = req($c, $mdp, $seg, [CURLOPT_RETURNTRANSFER => true, CURLOPT_CUSTOMREQUEST => 'PROPFIND', CURLOPT_HTTPHEADER => ['Depth: 1', 'Content-Type: application/xml', 'X-Requested-With: XMLHttpRequest'],
        CURLOPT_POSTFIELDS => '<?xml version="1.0"?><d:propfind xmlns:d="DAV:"><d:prop><d:resourcetype/><d:getcontentlength/><d:getlastmodified/></d:prop></d:propfind>']);
    $r = curl_exec($x); $code = curl_getinfo($x, CURLINFO_RESPONSE_CODE); if ($r === false) $GLOBALS['souci'] = curl_error($x);
    if ($code !== 207) return [$code, []];
    $d = new DOMDocument();
    if (!@$d->loadXML($r, LIBXML_NONET)) return [502, []];
    $q = new DOMXPath($d); $q->registerNamespace('d', 'DAV:');
    $base = dav($c)[1]; $ici = implode('/', $seg); $l = [];
    foreach ($q->query('//d:response') as $n) {
        $p = rawurldecode(parse_url($q->evaluate('string(d:href)', $n), PHP_URL_PATH) ?: '');
        $k = strpos($p, $base); if ($k === false) continue;
        $p = trim(substr($p, $k + strlen($base)), '/');
        if ($p === $ici) { if ($q->query('.//d:collection', $n)->length === 0) return [415, []]; continue; }
        $nom = $ici === '' ? $p : substr($p, strlen($ici) + 1);
        if ($nom === '' || strpos($nom, '/') !== false || cache($nom)) continue;
        $dos = $q->query('.//d:collection', $n)->length > 0;
        $l[] = ['n' => $nom, 'd' => $dos, 't' => $dos ? 0 : (int)$q->evaluate('string(.//d:getcontentlength)', $n), 'm' => strtotime($q->evaluate('string(.//d:getlastmodified)', $n)) ?: 0];
    }
    return [207, $l];
}
/** Essaie un lien et un mot de passe. Renvoie [code, version]. */
function essayer($c, $mdp) {
    $der = 0;
    foreach ([1, 2] as $v) { [$code] = lister(['v' => $v] + $c, $mdp, []); if ($code === 207) return [207, $v]; if ($code === 401 || $der === 0) $der = $code; if ($code === 0) break; }
    return [$der, 0];
}
function envoyer_fichier($c, $mdp, $seg, $tel) {
    $nom = end($seg); $e = strtolower(pathinfo($nom, PATHINFO_EXTENSION));
    $types = ['pdf' => 'application/pdf', 'png' => 'image/png', 'jpg' => 'image/jpeg', 'jpeg' => 'image/jpeg', 'gif' => 'image/gif', 'webp' => 'image/webp'];
    foreach (['tex', 'sty', 'cls', 'txt', 'py', 'csv', 'md', 'bib', 'tikz'] as $k) $types[$k] = 'text/plain; charset=utf-8';
    $code = 0; $lance = false; $taille = null;
    $x = req($c, $mdp, $seg, [CURLOPT_HTTPHEADER => ['X-Requested-With: XMLHttpRequest'], CURLOPT_TIMEOUT => 300,
        CURLOPT_HEADERFUNCTION => function ($x, $l) use (&$code, &$taille) {
            if (preg_match('~^HTTP/\S+ (\d+)~', $l, $m)) { $code = (int)$m[1]; $taille = null; }
            if (preg_match('~^content-length:\s*(\d+)~i', $l, $m)) $taille = $m[1];
            return strlen($l); },
        CURLOPT_WRITEFUNCTION => function ($x, $d) use (&$code, &$lance, &$taille, $types, $e, $nom, $tel) {
            if ($code !== 200) return strlen($d);
            if (!$lance) { $lance = true;
                header('Content-Type: ' . ($types[$e] ?? 'application/octet-stream'));
                header('Content-Disposition: ' . ($tel || !isset($types[$e]) ? 'attachment' : 'inline') . "; filename*=UTF-8''" . rawurlencode($nom));
                if ($taille !== null) header('Content-Length: ' . $taille); }
            echo $d; flush(); return strlen($d); }]);
    while (ob_get_level()) ob_end_clean();
    curl_exec($x);
    if (!$lance) { if ($code === 200) { header('Content-Type: text/plain; charset=utf-8'); return; } http_response_code($code === 404 ? 404 : 502); header('Content-Type: text/plain; charset=utf-8'); echo $code === 404 ? 'Fichier introuvable dans Nuage.' : 'Nuage ne répond pas correctement (code ' . $code . ').'; }
}
