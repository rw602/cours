<?php
require __DIR__ . '/lib.php';
header('Cache-Control: no-store'); header('X-Content-Type-Options: nosniff'); header('Referrer-Policy: no-referrer'); header('X-Frame-Options: DENY');
function fin($v, $code = 200) { http_response_code($code); header('Content-Type: application/json; charset=utf-8'); echo json_encode($v, JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE); exit; }
register_shutdown_function(function () { $e = error_get_last(); if ($e && in_array($e['type'], [E_ERROR, E_PARSE, E_COMPILE_ERROR, E_CORE_ERROR]) && !headers_sent()) fin(['e' => 'php', 'info' => strtok(str_replace(__DIR__, '', $e['message']), "\n")], 500); });
$dir = data_dir(); if (!$dir) fin(['e' => 'dossier'], 500);
$cfg = jlire("$dir/lien.json");

if ($_SERVER['REQUEST_METHOD'] === 'GET') {
    if (isset($_GET['etat'])) { $a = acces($dir); fin(['config' => (bool)$cfg, 'ouvert' => (bool)($a && $cfg), 'perso' => $a && $a['type'] === 'd', 'fin' => $a['exp'] ?? 0]); }
    $a = $cfg ? acces($dir) : null; if (!$a) fin(['e' => 'verrou'], 401);
    if (isset($_GET['l'])) {
        $s = is_string($_GET['l']) ? chemin($_GET['l']) : null; if ($s === null) fin(['e' => 'chemin'], 404);
        [$code, $l] = lister($cfg, $a['mdp'], $s);
        if ($code === 401) { @unlink($a['f']); fin(['e' => 'verrou'], 401); } // mot de passe changé dans Nuage
        if ($code !== 207) fin(['e' => $code === 404 ? 'absent' : 'nuage', 'code' => $code, 'info' => $GLOBALS['souci'] ?? ''], $code === 404 ? 404 : 502);
        fin(['l' => $l, 'fin' => $a['type'] === 's' ? $a['exp'] : 0]);
    }
    if (isset($_GET['f'])) { $s = is_string($_GET['f']) ? chemin($_GET['f']) : null; if (!$s) fin(['e' => 'chemin'], 404); envoyer_fichier($cfg, $a['mdp'], $s, isset($_GET['d'])); exit; }
    if (isset($_GET['z'])) { $s = is_string($_GET['z']) ? chemin($_GET['z']) : null; if (!$s) fin(['e' => 'chemin'], 404); envoyer_dossier($cfg, $a['mdp'], $s, in_array($_GET['t'] ?? '', ['pdf', 'tex'], true) ? $_GET['t'] : ''); exit; }
    fin(['e' => 'demande'], 400);
}
if ($_SERVER['REQUEST_METHOD'] !== 'POST' || ($_SERVER['HTTP_X_COURS'] ?? '') !== '1') fin(['e' => 'demande'], 400);
$q = json_decode(file_get_contents('php://input', false, null, 0, 4096), true) ?: []; $txt = fn($k) => is_string($q[$k] ?? null) ? $q[$k] : '';
if (random_int(0, 20) === 0) menage($dir);

switch ($txt('a')) {
case 'config': // premier réglage, ou changement de lien depuis un appareil déjà autorisé
    if ($cfg && !acces($dir, ['d'])) fin(['e' => 'verrou'], 401);
    $c = lien_lire($txt('lien')); if (!$c) fin(['e' => 'lien'], 400);
    if (!essai($dir, false)) fin(['e' => 'essais'], 429);
    $m = $txt('mdp'); if ($m === '') fin(['e' => 'mdp'], 403);
    [$code, $v] = essayer($c, $m);
    if ($code === 401) { essai($dir, true); fin(['e' => 'mdp'], 403); }
    if ($code !== 207) fin(['e' => 'nuage', 'code' => $code, 'info' => $GLOBALS['souci'] ?? ''], 502);
    [$libre] = lister(['v' => $v] + $c, '', []); if ($libre === 207) fin(['e' => 'libre'], 400); // partage sans mot de passe
    if (!jecrire("$dir/lien.json", ['v' => $v] + $c)) fin(['e' => 'dossier'], 500);
    oublier($dir, 's'); creer_acces($dir, empty($q['perso']) ? 's' : 'd', $m); fin(['ok' => 1]);
case 'ouvrir':
    if (!$cfg) fin(['e' => 'config'], 400);
    if (!essai($dir, false)) fin(['e' => 'essais'], 429);
    $m = $txt('mdp'); if ($m === '') fin(['e' => 'mdp'], 403);
    [$code] = lister($cfg, $m, []);
    if ($code === 401) { essai($dir, true); fin(['e' => 'mdp'], 403); }
    if ($code !== 207) fin(['e' => 'nuage', 'code' => $code, 'info' => $GLOBALS['souci'] ?? ''], 502);
    creer_acces($dir, empty($q['perso']) ? 's' : 'd', $m); fin(['ok' => 1]);
case 'fermer': oublier($dir, 's'); oublier($dir, 'd'); fin(['ok' => 1]);
case 'toutfermer': if (!acces($dir, ['d'])) fin(['e' => 'verrou'], 401); foreach (glob("$dir/s-*.json") ?: [] as $f) @unlink($f); fin(['ok' => 1]);
case 'qr': // l'ordinateur demande un QR code ; $attente reste chez lui, seul $id est dans le QR
    if (!$cfg) fin(['e' => 'config'], 400);
    menage($dir); if (count(glob("$dir/q-*.json") ?: []) > 60) fin(['e' => 'essais'], 429);
    $id = bin2hex(random_bytes(12)); $w = bin2hex(random_bytes(32)); $n = str_pad((string)random_int(0, 99), 2, '0', STR_PAD_LEFT);
    jecrire("$dir/q-$id.json", ['w' => hash('sha256', $w), 'k' => base64_encode(cle($w)), 'n' => $n, 'exp' => time() + QR]);
    fin(['id' => $id, 'attente' => $w, 'n' => $n, 'duree' => QR]);
case 'attendre': case 'voir': case 'autoriser':
    $id = $txt('id'); if (!preg_match('/^[0-9a-f]{24}$/', $id)) fin(['e' => 'qr'], 404);
    $f = "$dir/q-$id.json"; $p = jlire($f); if (!$p || $p['exp'] < time()) fin(['e' => 'qr'], 404);
    if ($q['a'] === 'attendre') {
        if (!hash_equals($p['w'], hash('sha256', $txt('attente')))) fin(['e' => 'qr'], 404);
        if (empty($p['m'])) fin(['ok' => 0]);
        @unlink($f); $m = ouvrir_boite(cle($txt('attente')), $p['m']); if ($m === null) fin(['e' => 'qr'], 404);
        creer_acces($dir, 's', $m); fin(['ok' => 1]);
    }
    $a = acces($dir, ['d']); if (!$a) fin(['e' => 'verrou'], 401); // seul un appareil personnel peut autoriser
    if ($q['a'] === 'voir') fin(['n' => $p['n']]);
    $p['m'] = fermer_boite(base64_decode($p['k']), $a['mdp']); unset($p['k']); $p['exp'] = time() + 60; jecrire($f, $p); fin(['ok' => 1]);
}
fin(['e' => 'demande'], 400);
