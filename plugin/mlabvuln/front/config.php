<?php

use GlpiPlugin\Mlabvuln\CpeRule;
use GlpiPlugin\Mlabvuln\Mlab;
use GlpiPlugin\Mlabvuln\Monitoring;
use GlpiPlugin\Mlabvuln\Release;
use GlpiPlugin\Mlabvuln\Scanner;

Session::checkRight('config', UPDATE);

if (isset($_POST['save'])) {
    $url = trim($_POST['api_url'] ?? '');
    if (!preg_match('~^https?://~', $url)) {
        Session::addMessageAfterRedirect(__s('URL invalide'), false, ERROR);
        Html::back();
    }
    $values = [
        'api_url'            => $url,
        'rescan_hours'       => max(1, (int) $_POST['rescan_hours']),
        'product_cache_days' => max(1, (int) $_POST['product_cache_days']),
        'cve_refresh_days'   => max(1, (int) $_POST['cve_refresh_days']),
        'ticket_mode'        => in_array($_POST['ticket_mode'], ['off', 'kev', 'kev_epss'], true) ? $_POST['ticket_mode'] : 'kev',
        'epss_threshold'     => min(1, max(0, (float) $_POST['epss_threshold'])),
        'monitoring_mode'    => isset(Monitoring::MODES[$_POST['monitoring_mode'] ?? '']) ? $_POST['monitoring_mode'] : 'off',
        'auto_solve'         => empty($_POST['auto_solve']) ? 0 : 1,
        'update_check'       => empty($_POST['update_check']) ? 0 : 1,
        'telemetry'          => empty($_POST['telemetry']) ? 0 : 1,
    ];
    // blank field = keep the current token
    foreach (['api_token' => 'clear_token', 'mlab_key' => 'clear_mlab_key'] as $secret => $clear) {
        if (!empty($_POST[$clear])) {
            $values[$secret] = '';
        } elseif (trim($_POST[$secret] ?? '') !== '') {
            $values[$secret] = trim($_POST[$secret]);
        }
    }
    Config::setConfigurationValues('plugin:mlabvuln', $values);
    Session::addMessageAfterRedirect(__s('Configuration enregistrée'));
    Html::back();
}
if (isset($_POST['rescan'])) {
    global $DB;
    $DB->update('glpi_plugin_mlabvuln_scans', ['date_scan' => null], [new \Glpi\DBAL\QueryExpression('1 = 1')]);
    $DB->update('glpi_plugin_mlabvuln_products', ['date_sync' => null], [new \Glpi\DBAL\QueryExpression('1 = 1')]);
    Session::addMessageAfterRedirect(__s('Tout sera rescanné au prochain passage de la tâche.'));
    Html::back();
}
if (isset($_POST['check_key'])) {
    try {
        foreach ((new Mlab(Scanner::config()))->check() as $line) {
            Session::addMessageAfterRedirect(htmlescape($line));
        }
    } catch (RuntimeException $e) {
        Session::addMessageAfterRedirect(htmlescape($e->getMessage()), false, ERROR);
    }
    Html::back();
}
if (isset($_POST['run'])) {
    set_time_limit(600);
    $stats = (new Scanner())->run(100, 'manual');
    Session::addMessageAfterRedirect(htmlescape('Scan : ' . json_encode($stats)));
    Html::back();
}

Html::header('mlab vuln', '', 'config', 'plugin');
$cfg = Scanner::config();
$field = fn($name, $label, $type = 'number', $extra = '') => sprintf(
    '<div class="mb-3 col-md-4"><label class="form-label">%s</label><input class="form-control" type="%s" name="%s" value="%s" %s></div>',
    htmlescape($label), $type, $name, htmlescape($cfg[$name]), $extra
);
$modes = ['off' => 'Désactivé', 'kev' => 'CVE KEV uniquement', 'kev_epss' => 'KEV + EPSS ≥ seuil'];
$options = '';
foreach ($modes as $k => $v) {
    $options .= sprintf('<option value="%s" %s>%s</option>', $k, $cfg['ticket_mode'] === $k ? 'selected' : '', htmlescape($v));
}
$token_state = $cfg['api_token'] !== ''
    ? '<span class="badge bg-success text-white">configuré</span> <label class="ms-2"><input type="checkbox" name="clear_token" value="1"> supprimer</label>'
    : '<span class="badge bg-secondary text-white">aucun, quotas anonymes</span>';
$key_state = $cfg['mlab_key'] !== ''
    ? '<span class="badge bg-success text-white">configurée</span> <label class="ms-2"><input type="checkbox" name="clear_mlab_key" value="1"> supprimer</label>'
    : '<span class="badge bg-secondary text-white">aucune</span>';
$monitoring = '';
foreach (Monitoring::MODES as $k => $v) {
    $monitoring .= sprintf('<option value="%s" %s>%s</option>', $k, $cfg['monitoring_mode'] === $k ? 'selected' : '', htmlescape($v));
}
$monitoring_status = $cfg['monitoring_status'] !== '' ? 'Dernier passage : ' . htmlescape($cfg['monitoring_status']) : '';
foreach (['files_error' => 'Pièces jointes', 'incidents_error' => 'Suivi des incidents'] as $k => $label) {
    $monitoring_status .= $cfg[$k] !== '' ? '<br>' . htmlescape("$label, dernier échec : {$cfg[$k]}") : '';
}
$auto_solve = $cfg['auto_solve'] ? 'checked' : '';
$update_check = $cfg['update_check'] ? 'checked' : '';
$version = PLUGIN_MLABVULN_VERSION;
$newer = Release::newer($cfg);
$update = $newer === '' ? '' : sprintf(
    '<div class="alert alert-warning">La version <b>%s</b> du plugin est disponible (version installée : %s).
     <a target="_blank" rel="noopener" href="%s">Nouveautés et téléchargement</a> · <a target="_blank" rel="noopener" href="https://github.com/mlab-sh/mlab-glpi#upgrade">Comment mettre à jour</a>. Faire une sauvegarde avant.</div>',
    htmlescape($newer),
    $version,
    htmlescape(Release::PAGE . "/tag/v$newer")
);
$telemetry = $cfg['telemetry'] ? 'checked' : '';
$token = Session::getNewCSRFToken();
echo <<<HTML
<div class="container-fluid"><div class="card"><div class="card-body">
<h2>mlab vuln (vuln.mlab.sh) <small class="text-muted">$version</small></h2>
$update
<form method="post"><input type="hidden" name="_glpi_csrf_token" value="$token"><div class="row">
{$field('api_url', 'URL de l\'API', 'url', 'class="col-12"')}
<div class="mb-3 col-md-8"><label class="form-label">Token API vuln.mlab.sh (Bearer, généré sur <a target="_blank" href="https://vuln.mlab.sh/me/tokens">/me/tokens</a>) $token_state</label>
<input class="form-control" type="password" name="api_token" autocomplete="new-password" placeholder="laisser vide pour conserver le token actuel"></div>
{$field('rescan_hours', 'Rescanner une version toutes les (heures)')}
{$field('product_cache_days', 'Cache CVE par produit CPE (jours)')}
{$field('cve_refresh_days', 'Rafraîchir EPSS/KEV (jours)')}
<div class="mb-3 col-md-4"><label class="form-label">Tickets automatiques</label><select class="form-select" name="ticket_mode">$options</select></div>
{$field('epss_threshold', 'Seuil EPSS (0 à 1)', 'number', 'step="0.01" min="0" max="1"')}
<div class="mb-3 col-12"><label class="form-check"><input class="form-check-input" type="checkbox" name="auto_solve" value="1" $auto_solve><span class="form-check-label">Passer le ticket en « Résolu » quand sa CVE n'est plus sur aucune machine, ou quand son incident mlab.sh est clos. Décoché : un suivi privé seulement.</span></label></div>
<h3 class="col-12 mt-3">mlab.sh</h3>
<div class="mb-3 col-md-8"><label class="form-label">Clé API mlab.sh, créée dans <a target="_blank" href="https://mlab.sh/orga/settings#api-keys">les réglages de l'organisation</a> $key_state</label>
<input class="form-control" type="password" name="mlab_key" autocomplete="new-password" placeholder="laisser vide pour conserver la clé actuelle">
<div class="form-text">Différente du token vuln.mlab.sh. Droits utiles : scan.batch (analyse des tickets), scan.lookup (IP inconnues), scan.file (pièces jointes), cases.write et cases.read (incidents et leur suivi), monitoring.read (surveillance).</div></div>
<div class="mb-3 col-md-4"><label class="form-label">Tickets pour la surveillance mlab.sh</label><select class="form-select" name="monitoring_mode">$monitoring</select>
<div class="form-text">Plans Team et Enterprise. $monitoring_status</div></div>
<div class="mb-3 col-12"><label class="form-check"><input class="form-check-input" type="checkbox" name="update_check" value="1" $update_check>
<span class="form-check-label">Chercher une nouvelle version du plugin une fois par jour sur GitHub. Rien n'est installé automatiquement.</span></label></div>
<div class="mb-3 col-12"><label class="form-check"><input class="form-check-input" type="checkbox" name="telemetry" value="1" $telemetry>
<span class="form-check-label">Envoyer des statistiques d'usage à vuln.mlab.sh : identifiant d'installation aléatoire, version de GLPI, système du serveur, déclencheur du scan (tâche ou manuel), taille du parc par tranche. Aucun nom de machine, d'entité ou d'organisation.</span></label></div>
</div><button class="btn btn-primary" name="save" value="1">Enregistrer</button></form>
<hr>
HTML;
printf(
    '<p><a class="btn btn-outline-secondary" href="%s">Gérer les règles CPE (Windows / macOS)</a>
     <a class="btn btn-outline-secondary" href="%s">Voir les vulnérabilités</a></p>',
    htmlescape(CpeRule::getSearchURL()),
    htmlescape(GlpiPlugin\Mlabvuln\Cve::getSearchURL())
);
$token = Session::getNewCSRFToken();
echo <<<HTML
<form method="post" class="d-inline"><input type="hidden" name="_glpi_csrf_token" value="$token">
<button class="btn btn-warning" name="run" value="1">Scanner maintenant (100 versions)</button></form>
HTML;
$token = Session::getNewCSRFToken();
echo <<<HTML
<form method="post" class="d-inline"><input type="hidden" name="_glpi_csrf_token" value="$token">
<button class="btn btn-outline-secondary" name="check_key" value="1">Tester la clé mlab.sh</button></form>
HTML;
$token = Session::getNewCSRFToken();
echo <<<HTML
<form method="post" class="d-inline"><input type="hidden" name="_glpi_csrf_token" value="$token">
<button class="btn btn-outline-danger" name="rescan" value="1">Tout rescanner au prochain passage</button></form>
<p class="text-muted mt-3">La tâche planifiée <code>scan</code> (Configuration › Actions automatiques) traite les versions par lots.
En ligne de commande : <code>php front/cron.php --force scan</code>.</p>
</div></div></div>
HTML;
Html::footer();
