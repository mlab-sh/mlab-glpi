<?php

namespace GlpiPlugin\Mlabvuln;

use CommonGLPI;
use Config;
use CronTask;
use RuntimeException;
use Ticket;

/** Opens a GLPI ticket for each vulnerability mlab.sh finds on the monitored domains and IPs. */
final class Monitoring extends CommonGLPI
{
    /** mode => queries, most urgent first */
    private const QUERIES = [
        'kev'      => [['kev' => 1]],
        'critical' => [['kev' => 1], ['severity' => 'critical']],
        'high'     => [['kev' => 1], ['severity' => 'critical'], ['severity' => 'high']],
    ];
    public const MODES = ['off' => 'Désactivé', 'kev' => 'KEV uniquement', 'critical' => 'KEV + critiques', 'high' => 'KEV + critiques + hautes'];

    // a first run on a large scope must not flood the helpdesk; the rest comes at the next runs
    private const MAX_TICKETS = 20;
    private const PAGE = 200;

    public static function getTypeName($nb = 0)
    {
        return 'mlab.sh';
    }

    public static function cronInfo($name): array
    {
        return ['description' => 'Tickets pour les vulnérabilités surveillées par mlab.sh'];
    }

    public static function cronMonitoring(CronTask $task): int
    {
        $cfg = Scanner::config();
        if (!isset(self::QUERIES[$cfg['monitoring_mode']]) || $cfg['mlab_key'] === '') {
            return 0;
        }
        $created = 0;
        try {
            [$created, $left] = self::run(new Mlab($cfg), $cfg['monitoring_mode']);
            $status = "$created ticket(s) créé(s)" . ($left ? ", $left en attente du prochain passage" : '');
        } catch (RuntimeException $e) {
            $status = $e->getMessage();
        }
        // shown on the settings page: an expired key or a plan change must not go unnoticed
        Config::setConfigurationValues('plugin:mlabvuln', ['monitoring_status' => date('Y-m-d H:i') . " : $status"]);
        $task->addVolume($created);
        $task->log($status);
        return $created > 0 ? 1 : 0;
    }

    /** @return array{int, int} tickets created, findings left for the next run */
    private static function run(Mlab $api, string $mode): array
    {
        global $DB;
        $rows = [];
        foreach (self::QUERIES[$mode] as $query) {
            $offset = 0;
            do {
                $page = $api->get('/scan/monitoring/findings', $query + ['limit' => self::PAGE, 'offset' => $offset]);
                foreach ($page['rows'] ?? [] as $r) {
                    $rows['finding:' . sha1($r['ref'] . '|' . ($r['product'] ?? ''))] ??= $r;
                }
                $next = $page['next_offset'] ?? null;
                $more = $next !== null && $next > $offset;
                $offset = $next;
            } while ($more);
        }
        // one ticket per finding, once: closing the ticket is the team's decision, do not open it again
        foreach (array_chunk(array_keys($rows), 500) as $keys) {
            foreach ($DB->request(['SELECT' => 'itemkey', 'FROM' => 'glpi_plugin_mlabvuln_links', 'WHERE' => ['itemkey' => $keys]]) as $known) {
                unset($rows[$known['itemkey']]);
            }
        }
        $created = 0;
        foreach (array_slice($rows, 0, self::MAX_TICKETS, true) as $key => $r) {
            if ($id = (new Ticket())->add(self::ticket($r, $api))) {
                $DB->insert('glpi_plugin_mlabvuln_links', ['itemkey' => $key, 'ref' => mb_substr($r['ref'], 0, 255), 'tickets_id' => $id]);
                $created++;
            }
        }
        return [$created, count($rows) - $created];
    }

    private static function ticket(array $r, Mlab $api): array
    {
        $list = fn($v) => implode(', ', array_filter(array_map(fn($x) => is_scalar($x) ? (string) $x : '', (array) $v), 'strlen'));
        $kev = !empty($r['kev']);
        $hosts = $list($r['sample_hosts'] ?? []);
        $facts = array_filter([
            'Sévérité'            => $list($r['severity'] ?? '') . ($kev ? ' (exploitée activement, CISA KEV)' : ''),
            'Produit'             => trim($list($r['product'] ?? '') . ' ' . $list($r['version'] ?? '')),
            'Corrigé en'          => $list($r['fixed_versions'] ?? ''),
            'CVSS'                => $list($r['cvss'] ?? ''),
            'EPSS'                => isset($r['epss']) && is_numeric($r['epss']) ? sprintf('%.1f%%', $r['epss'] * 100) : '',
            'Hôtes touchés'       => (int) ($r['hosts'] ?? 0) . ($hosts !== '' ? " : $hosts" : ''),
            'Vu la première fois' => substr($list($r['first_seen'] ?? ''), 0, 10),
        ], 'strlen');
        $lines = '';
        foreach ($facts as $label => $v) {
            $lines .= '<li>' . htmlescape("$label : $v") . '</li>';
        }
        $severity = $r['severity'] ?? '';
        $level = $kev ? 5 : (['critical' => 5, 'high' => 4][$severity] ?? 3);
        $input = [
            'name'        => mb_substr(sprintf('[mlab.sh] %s%s : %s', $r['ref'], $kev ? ' (KEV)' : '', $list($r['product'] ?? '') ?: $hosts), 0, 250),
            'content'     => '<p>' . htmlescape($list($r['title'] ?? '')) . "</p><ul>$lines</ul><p><a href=\""
                . htmlescape($api->url('/vulnerabilities/findings?q=' . rawurlencode($r['ref']))) . '">Détail sur mlab.sh</a></p>',
            'entities_id' => 0,
            'type'        => Ticket::INCIDENT_TYPE,
            'urgency'     => $level,
            'impact'      => $level,
        ];
        $due = strtotime($list($r['kev_due_date'] ?? ''));
        if ($due && $due > time()) {
            $input['time_to_resolve'] = date('Y-m-d', $due) . ' 23:59:59';
        }
        return $input;
    }
}
