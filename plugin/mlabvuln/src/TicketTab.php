<?php

namespace GlpiPlugin\Mlabvuln;

use CommonGLPI;
use ITILFollowup;
use RuntimeException;
use Session;
use Ticket;

/** "mlab.sh" tab of a ticket: check its indicators, declare it as a security incident. */
final class TicketTab extends CommonGLPI
{
    private const NOTE = 'Analyse mlab.sh';
    private const MAX_IP_LOOKUPS = 10;
    private const MAX_ASSETS = 50;

    private const LEVELS = [
        'malicious'  => 'MALVEILLANT',
        'suspicious' => 'Suspect',
        'unknown'    => 'Pas de verdict',
        'benign'     => 'Sans danger connu',
        'unchecked'  => 'Non vérifié',
    ];
    public const TYPES = [
        'phishing'           => 'Phishing',
        'account_compromise' => 'Compte compromis',
        'ransomware'         => 'Rançongiciel',
        'malware'            => 'Logiciel malveillant',
        'data_leak'          => 'Fuite de données',
        'ai_intrusion'       => 'Intrusion assistée par IA',
        'deepfake_fraud'     => 'Fraude au président (deepfake)',
        'other'              => 'Autre',
    ];
    private const SEVERITIES = ['' => 'Par défaut pour ce type', 1 => 'S1 Critique', 2 => 'S2 Haute', 3 => 'S3 Moyenne', 4 => 'S4 Basse'];
    private const FLAGS = [
        'personal_data' => 'Données personnelles touchées (RGPD)',
        'nis2'          => 'Entité soumise à NIS2',
        'financial'     => 'Entité financière (DORA)',
        'is_test'       => 'Exercice',
    ];
    private const DEADLINES = ['sent' => 'Envoyée', 'waiting' => 'En attente', 'not_required' => 'Non requise', 'due' => 'À faire', 'overdue' => 'EN RETARD'];
    private const ASSET_KINDS = ['Computer' => 'host', 'NetworkEquipment' => 'network', 'Software' => 'service', 'Appliance' => 'service'];

    public static function getTypeName($nb = 0)
    {
        return 'mlab.sh';
    }

    public static function getIcon()
    {
        return 'ti ti-shield-search';
    }

    /** Results are written as private follow-ups: only for those who can read and write them. */
    public static function canAnalyze(Ticket $ticket): bool
    {
        return Session::getCurrentInterface() === 'central'
            && $ticket->canViewItem()
            && Session::haveRight('followup', ITILFollowup::SEEPRIVATE)
            && $ticket->canAddFollowups()
            && !in_array($ticket->fields['status'], $ticket->getClosedStatusArray());
    }

    public static function canDeclare(Ticket $ticket): bool
    {
        return self::canAnalyze($ticket) && Ticket::canUpdate() && $ticket->canUpdateItem();
    }

    public function getTabNameForItem(CommonGLPI $item, $withtemplate = 0)
    {
        return $item instanceof Ticket && !$item->isNewItem() && Scanner::config()['mlab_key'] !== '' && self::canAnalyze($item)
            ? self::createTabEntry(self::getTypeName(), 0, $item::class, self::getIcon())
            : '';
    }

    public static function displayTabContentForItem(CommonGLPI $item, $tabnum = 1, $withtemplate = 0)
    {
        if (!$item instanceof Ticket || !self::canAnalyze($item)) {
            return false;
        }
        self::showIndicators($item);
        self::showDocuments($item);
        if (self::canDeclare($item)) {
            self::showIncident($item);
        }
        return true;
    }

    /** @return array<string, string> value => kind, from the ticket and its follow-ups */
    private static function indicators(Ticket $ticket): array
    {
        global $DB;
        $text = $ticket->fields['name'] . "\n" . $ticket->fields['content'];
        foreach ($DB->request(['SELECT' => 'content', 'FROM' => 'glpi_itilfollowups', 'WHERE' => ['itemtype' => 'Ticket', 'items_id' => $ticket->getID()]]) as $f) {
            if (!str_contains($f['content'], self::NOTE)) {
                $text .= "\n" . $f['content'];
            }
        }
        return Ioc::extract($text, self::ownHosts());
    }

    public static function ownHosts(): array
    {
        global $CFG_GLPI;
        return array_filter([strtolower((string) parse_url($CFG_GLPI['url_base'] ?? '', PHP_URL_HOST)), 'mlab.sh']);
    }

    /** Addresses of our own users among what was found. */
    public static function ownEmails(array $found): array
    {
        global $DB;
        $emails = array_keys($found, 'email');
        return $emails ? array_map('strtolower', array_column(iterator_to_array($DB->request([
            'SELECT' => 'email', 'FROM' => 'glpi_useremails', 'WHERE' => ['email' => $emails],
        ])), 'email')) : [];
    }

    private static function form(Ticket $ticket, string $action, string $body, string $button): void
    {
        global $CFG_GLPI;
        printf(
            '<form method="post" action="%s/plugins/mlabvuln/front/ticket.php" data-submit-once>
             <input type="hidden" name="_glpi_csrf_token" value="%s"><input type="hidden" name="tickets_id" value="%d">
             %s<button class="btn btn-primary" name="%s" value="1">%s</button></form>',
            htmlescape($CFG_GLPI['root_doc']),
            htmlescape(Session::getNewCSRFToken()),
            $ticket->getID(),
            $body,
            $action,
            htmlescape($button)
        );
    }

    private static function checkbox(string $name, string $value, string $label, bool $checked = false): string
    {
        return sprintf(
            '<label class="form-check"><input class="form-check-input" type="checkbox" name="%s" value="%s" %s><span class="form-check-label text-break">%s</span></label>',
            htmlescape($name),
            htmlescape($value),
            $checked ? 'checked' : '',
            htmlescape($label)
        );
    }

    private static function showIndicators(Ticket $ticket): void
    {
        echo '<div class="card m-2"><div class="card-body"><h3>Vérifier les indicateurs du ticket</h3>';
        $found = self::indicators($ticket);
        if (!$found) {
            echo '<p class="text-muted">Aucune URL, adresse e-mail, IP publique, empreinte ou domaine dans le texte de ce ticket.</p></div></div>';
            return;
        }
        $users = self::ownEmails($found); // left unticked
        $body = '<p class="text-muted">Seules les lignes cochées sont envoyées à mlab.sh, jamais le texte du ticket. Le résultat est ajouté en suivi privé.</p>';
        foreach ($found as $value => $kind) {
            $value = (string) $value;
            $body .= self::checkbox('indicators[]', $value, "$kind : " . Ioc::defang($value), !in_array($value, $users, true));
        }
        if (in_array('ip', $found, true)) {
            $body .= '<hr>' . self::checkbox('lookup_ips', '1', sprintf(
                'Rechercher aussi les IP que mlab.sh ne connaît pas encore : consomme une recherche du quota de l\'organisation par IP, %d au plus.',
                self::MAX_IP_LOOKUPS
            ));
        }
        self::form($ticket, 'analyze', $body, 'Vérifier sur mlab.sh');
        echo '</div></div>';
    }

    private static function showDocuments(Ticket $ticket): void
    {
        $docs = Attachments::documents($ticket);
        if (!$docs) {
            return;
        }
        echo '<div class="card m-2"><div class="card-body"><h3>Analyser les pièces jointes</h3>';
        $pending = Attachments::pending($ticket->getID());
        $body = '';
        foreach ($docs as $id => $d) {
            $body .= isset($pending[$id])
                ? '<p class="mb-1">' . htmlescape($d['filename']) . ' : analyse en cours</p>'
                : self::checkbox('documents[]', (string) $id, $d['filename'] . (Attachments::isMail($d) ? ' (e-mail, lu ici)' : ''));
        }
        self::form($ticket, 'files', '<p class="text-muted">Un fichier coché est envoyé à mlab.sh, sous un nom neutre, et consomme une analyse de fichier du quota. S\'il y est déjà connu, seule son empreinte est envoyée.
            Un e-mail (.eml) n\'est pas envoyé : il est lu ici, et seuls ses liens, ses adresses et les empreintes de ses pièces jointes sont vérifiés. Résultat en suivi privé.</p>'
            . $body . '<hr>' . self::checkbox('public', '1', 'Accepter un rapport public, visible par tous sur mlab.sh. Nécessaire avec le plan Free, à ne pas cocher pour un fichier confidentiel.')
            . '<br>', 'Analyser les fichiers cochés');
        echo '</div></div>';
    }

    private static function incident(int $tickets_id): ?array
    {
        global $DB;
        return $DB->request(['FROM' => 'glpi_plugin_mlabvuln_links', 'WHERE' => ['itemkey' => "incident:$tickets_id"]])->current();
    }

    /** @return array<string, array{string, string}> "itemtype:id" => [mlab asset kind, name] */
    private static function assets(Ticket $ticket): array
    {
        global $DB;
        $out = [];
        foreach ($DB->request(['FROM' => 'glpi_items_tickets', 'WHERE' => ['tickets_id' => $ticket->getID()], 'LIMIT' => self::MAX_ASSETS]) as $l) {
            $item = getItemForItemtype($l['itemtype']);
            if ($item && $item->getFromDB($l['items_id']) && $item->canViewItem() && (string) ($item->fields['name'] ?? '') !== '') {
                $out["{$l['itemtype']}:{$l['items_id']}"] = [self::ASSET_KINDS[$l['itemtype']] ?? 'other', $item->fields['name']];
            }
        }
        return $out;
    }

    private static function showIncident(Ticket $ticket): void
    {
        echo '<div class="card m-2"><div class="card-body"><h3>Déclarer un incident de sécurité</h3>';
        if ($link = self::incident($ticket->getID())) {
            echo $link['ref'] !== ''
                ? '<p>Incident ouvert sur mlab.sh : <a target="_blank" rel="noopener" href="' . htmlescape(self::incidentUrl($link['ref'])) . '">voir le dossier</a></p>'
                : '<p>Déclaration en cours.</p>';
            $s = Sync::state($link);
            if ($s['at']) {
                echo '<p>' . htmlescape('Phase : ' . Sync::phase($s['phase']) . ' (lu le ' . date('d/m/Y H:i T', $s['at']) . ')') . '</p>';
            }
            if ($s['deadlines']) {
                echo '<table class="table table-sm"><thead><tr><th>Notification</th><th>Autorité</th><th>Échéance</th><th>État</th></tr></thead><tbody>';
                foreach ($s['deadlines'] as $d) {
                    printf(
                        '<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>',
                        htmlescape("{$d['framework']} : {$d['label']}"),
                        htmlescape($d['authority']),
                        $d['due'] !== '' ? htmlescape(date('d/m/Y H:i T', strtotime("{$d['due']} UTC"))) : '',
                        htmlescape(self::DEADLINES[$d['state']] ?? $d['state'])
                    );
                }
                echo '</tbody></table>';
            }
            echo '</div></div>';
            return;
        }
        $options = fn(array $list, $selected) => implode('', array_map(
            fn($k, $v) => sprintf('<option value="%s" %s>%s</option>', htmlescape($k), (string) $k === $selected ? 'selected' : '', htmlescape($v)),
            array_keys($list),
            $list
        ));
        $summary = trim(strip_tags(html_entity_decode(preg_replace('~<(?:br|/p|/div|/li)\b[^>]*>~i', "\n", $ticket->fields['content']))));
        $body = '<p class="text-muted">Ouvre un incident dans l\'organisation mlab.sh, avec ses échéances de notification. Tout ce qui est affiché ici est envoyé : retirer ce qui ne doit pas l\'être.
            Incidents ouverts à la fois selon le plan : 1 (Free), 5 (Pro), 25 (Team), illimité (Enterprise). Un exercice ne compte pas.</p>'
            . sprintf('<label class="form-label">Titre</label><input class="form-control mb-2" name="title" maxlength="150" required value="%s">', htmlescape(mb_substr($ticket->fields['name'], 0, 150)))
            . sprintf('<label class="form-label">Résumé</label><textarea class="form-control mb-2" name="summary" rows="6" maxlength="4000">%s</textarea>', htmlescape(mb_substr($summary, 0, 4000)))
            . '<div class="row mb-2"><div class="col-md-6"><label class="form-label">Type</label><select class="form-select" name="incident_type">' . $options(self::TYPES, 'other') . '</select></div>'
            . '<div class="col-md-6"><label class="form-label">Gravité</label><select class="form-select" name="severity">' . $options(self::SEVERITIES, '') . '</select></div></div>';
        foreach (self::FLAGS as $name => $label) {
            $body .= self::checkbox($name, '1', $label);
        }
        if ($assets = self::assets($ticket)) {
            $body .= '<p class="mt-2 mb-1">Éléments touchés</p>';
            foreach ($assets as $key => [, $name]) {
                $body .= self::checkbox('assets[]', $key, $name, true);
            }
        }
        self::form($ticket, 'declare', "$body<br>", 'Déclarer l\'incident sur mlab.sh');
        echo '</div></div>';
    }

    private static function incidentUrl(string $uuid): string
    {
        return rtrim(Scanner::config()['mlab_url'], '/') . '/incidents/' . rawurlencode($uuid);
    }

    /** Private follow-up. A ticket on hold or solved stays so, unless $extra says otherwise. */
    public static function note(Ticket $ticket, string $html, array $extra = ['_no_reopen' => 1]): void
    {
        $ok = (new ITILFollowup())->add([
            'itemtype' => 'Ticket', 'items_id' => $ticket->getID(), 'is_private' => 1,
            'content'  => '<p><b>' . self::NOTE . '</b></p>' . $html,
        ] + $extra);
        if (!$ok) {
            throw new RuntimeException('Le suivi privé n\'a pas pu être ajouté.');
        }
    }

    /** @return string message for the user */
    public static function analyze(Ticket $ticket, array $post): string
    {
        // only what the ticket really contains can be sent
        $asked = array_filter((array) ($post['indicators'] ?? []), 'is_string');
        $values = array_values(array_intersect(array_map('strval', array_keys(self::indicators($ticket))), $asked));
        if (!$values) {
            throw new RuntimeException('Aucun indicateur coché.');
        }
        $api = new Mlab(Scanner::config());
        $rows = $api->batch($values);

        $notes = [];
        $cold = array_column(array_filter($rows, fn($r) => ($r['kind'] ?? '') === 'ip' && !empty($r['needs_lookup'])), 'value');
        if ($cold && !empty($post['lookup_ips'])) {
            $done = [];
            foreach (array_slice($cold, 0, self::MAX_IP_LOOKUPS) as $ip) {
                try {
                    $api->get('/scan/ip', ['ip' => $ip]);
                    $done[] = $ip;
                } catch (RuntimeException $e) {
                    $notes[] = $e->getMessage();
                    break; // quota spent or refused: the next ones would fail too
                }
            }
            if ($done) {
                try {
                    // same scale as the others: read the verdicts again, now cached
                    $rows = array_merge(array_filter($rows, fn($r) => !in_array($r['value'] ?? '', $done, true)), $api->batch($done));
                } catch (RuntimeException $e) {
                    $notes[] = $e->getMessage();
                }
                $notes[] = count($done) . ' recherche(s) d\'IP décomptée(s) du quota.';
            }
        }

        [$html, $count] = self::verdicts($rows, count($values), $api, $notes);
        self::note($ticket, $html);
        return sprintf(
            'mlab.sh : %d malveillant(s), %d suspect(s) sur %d. Détail en suivi privé.',
            $count['malicious'] ?? 0,
            $count['suspicious'] ?? 0,
            count($rows)
        );
    }

    /** @return array{string, array<string, int>} table of the answers, worst first, and number of rows by level */
    public static function verdicts(array $rows, int $asked, Mlab $api, array $notes = []): array
    {
        $order = array_flip(array_keys(self::LEVELS));
        foreach ($rows as &$r) {
            $r['level'] = !empty($r['known']) && isset($order[$r['level'] ?? '']) ? $r['level'] : 'unchecked';
        }
        unset($r);
        usort($rows, fn($a, $b) => $order[$a['level']] <=> $order[$b['level']]);
        $count = array_count_values(array_column($rows, 'level'));

        $html = '<table><thead><tr><th>Verdict</th><th>Indicateur</th><th>Détail</th><th></th></tr></thead><tbody>';
        foreach ($rows as $r) {
            $link = (string) ($r['link'] ?? '');
            $html .= sprintf(
                '<tr><td>%s</td><td>%s : %s</td><td>%s</td><td>%s</td></tr>',
                htmlescape(self::LEVELS[$r['level']]),
                htmlescape((string) ($r['kind'] ?? '')),
                htmlescape(Ioc::defang((string) ($r['value'] ?? ''))),
                htmlescape(mb_substr(Ioc::defang((string) ($r['summary'] ?? '')), 0, 300)),
                $link !== '' ? '<a href="' . htmlescape($api->url($link)) . '">mlab.sh</a>' : ''
            );
        }
        $html .= '</tbody></table>';
        if (!empty($count['unchecked'])) {
            $notes[] = 'Non vérifié : mlab.sh n\'a encore rien sur cette valeur, ce n\'est pas un signe qu\'elle est sûre.';
        }
        if (count($rows) < $asked) {
            $notes[] = ($asked - count($rows)) . ' indicateur(s) sans réponse de mlab.sh.';
        }
        foreach ($notes as $n) {
            $html .= '<p>' . htmlescape($n) . '</p>';
        }
        return [$html, $count];
    }

    /** @return string message for the user */
    public static function declare(Ticket $ticket, array $post): string
    {
        global $DB;
        $text = fn(string $k, int $max) => mb_substr(trim(is_string($post[$k] ?? null) ? $post[$k] : ''), 0, $max);
        $type = $text('incident_type', 40);
        $body = [
            'title'       => $text('title', 150),
            'summary'     => $text('summary', 4000),
            'type'        => isset(self::TYPES[$type]) ? $type : 'other',
            'detected_at' => gmdate('Y-m-d H:i', min(time(), strtotime($ticket->fields['date']) ?: time())),
            'tags'        => ['glpi'],
        ];
        if ($body['title'] === '') {
            throw new RuntimeException('Un incident a besoin d\'un titre.');
        }
        if (in_array($text('severity', 1), ['1', '2', '3', '4'], true)) {
            $body['severity'] = (int) $post['severity'];
        }
        foreach (array_keys(self::FLAGS) as $flag) {
            $body[$flag] = !empty($post[$flag]);
        }
        $api = new Mlab(Scanner::config());

        // taken before the call: a double click must not open two incidents
        $id = $ticket->getID();
        try {
            $free = !self::incident($id) && $DB->insert('glpi_plugin_mlabvuln_links', ['itemkey' => "incident:$id", 'tickets_id' => $id]);
        } catch (\Throwable) {
            $free = false; // unique key: the other click was faster
        }
        if (!$free) {
            throw new RuntimeException('Ce ticket est déjà déclaré.');
        }
        try {
            $uuid = (string) ($api->post('/cases/incident/create', $body)['uuid'] ?? '');
            if ($uuid === '') {
                throw new RuntimeException('mlab.sh : réponse incomplète', 0);
            }
        } catch (RuntimeException $e) {
            $DB->delete('glpi_plugin_mlabvuln_links', ['itemkey' => "incident:$id"]);
            // anything but a clear refusal: the request may have gone through
            throw in_array($e->getCode(), [400, 401, 403, 404, 429], true)
                ? $e
                : new RuntimeException($e->getMessage() . '. L\'incident a pu être créé : vérifier sur mlab.sh avant de recommencer.', 0, $e);
        }
        $DB->update('glpi_plugin_mlabvuln_links', ['ref' => $uuid], ['itemkey' => "incident:$id"]);

        $failed = [];
        $asked = array_filter((array) ($post['assets'] ?? []), 'is_string');
        foreach (array_intersect_key(self::assets($ticket), array_flip($asked)) as [$kind, $name]) {
            try {
                $api->post('/cases/incident/asset', ['uuid' => $uuid, 'action' => 'add', 'kind' => $kind, 'name' => $name]);
            } catch (RuntimeException $e) {
                $failed[] = $name;
                if ($e->getCode() !== 400) {
                    $failed[] = $e->getMessage();
                    break;
                }
            }
        }
        $missing = $failed ? ' Éléments non ajoutés à partir de : ' . implode(', ', $failed) : '';
        self::note($ticket, '<p>Incident de sécurité ouvert : <a href="' . htmlescape(self::incidentUrl($uuid)) . '">dossier mlab.sh</a></p>'
            . ($missing ? '<p>' . htmlescape($missing) . '</p>' : ''));
        try {
            Sync::incident($api, self::incident($id)); // deadlines at once, not in an hour
        } catch (RuntimeException) {
            // the incident is open: the task will try again and show its error in the settings
        }
        return 'Incident ouvert sur mlab.sh.' . $missing;
    }
}
