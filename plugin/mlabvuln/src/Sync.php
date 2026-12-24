<?php

namespace GlpiPlugin\Mlabvuln;

use CommonGLPI;
use Config;
use CronTask;
use ITILSolution;
use RuntimeException;
use Ticket;

/** Brings back to tickets what happens later on mlab.sh: file reports, life of the incidents. */
final class Sync extends CommonGLPI
{
    private const PHASES = ['triage' => 'Triage', 'investigating' => 'Investigation', 'contained' => 'Contenu', 'resolved' => 'Résolu', 'closed' => 'Clos'];
    private const RESOLUTIONS = [
        'true_positive'  => 'incident confirmé',
        'false_positive' => 'faux positif',
        'benign'         => 'activité normale',
        'duplicate'      => 'doublon',
        'test'           => 'test ou exercice',
    ];

    public static function getTypeName($nb = 0)
    {
        return 'mlab.sh';
    }

    public static function cronInfo($name): array
    {
        return ['description' => $name === 'files' ? 'Résultats des fichiers envoyés à mlab.sh' : 'Suivi des incidents déclarés sur mlab.sh'];
    }

    public static function cronFiles(CronTask $task): int
    {
        return self::cron($task, 'file:%', fn(Mlab $api) => Attachments::collect($api));
    }

    public static function cronIncidents(CronTask $task): int
    {
        return self::cron($task, 'incident:%', fn(Mlab $api) => self::incidents($api));
    }

    private static function cron(CronTask $task, string $like, callable $job): int
    {
        $cfg = Scanner::config();
        if ($cfg['mlab_key'] === '' || !countElementsInTable('glpi_plugin_mlabvuln_links', ['itemkey' => ['LIKE', $like]])) {
            return 0;
        }
        $n = 0;
        $error = '';
        try {
            $n = $job(new Mlab($cfg));
        } catch (RuntimeException $e) {
            $error = date('Y-m-d H:i') . " : {$e->getMessage()}";
            $task->log($e->getMessage());
        }
        // one key per task: a success of one must not hide the failure of the other
        Config::setConfigurationValues('plugin:mlabvuln', [$like === 'file:%' ? 'files_error' : 'incidents_error' => $error]);
        $task->addVolume($n);
        return $n > 0 ? 1 : 0;
    }

    private static function incidents(Mlab $api): int
    {
        global $DB;
        $n = 0;
        foreach ($DB->request(['FROM' => 'glpi_plugin_mlabvuln_links', 'WHERE' => ['itemkey' => ['LIKE', 'incident:%'], 'ref' => ['<>', '']]]) as $l) {
            if (!in_array(self::state($l)['phase'], ['closed', 'gone'], true)) {
                $n += (int) self::incident($api, $l);
            }
        }
        return $n;
    }

    /** @return array{phase: string, deadlines: array, ticket: string, at: int} what was last read */
    public static function state(array $link): array
    {
        return (json_decode((string) ($link['state'] ?? ''), true) ?: []) + ['phase' => '', 'deadlines' => [], 'ticket' => '', 'at' => 0];
    }

    public static function phase(string $phase): string
    {
        return self::PHASES[$phase] ?? $phase;
    }

    /** @return bool whether something was written on the ticket */
    public static function incident(Mlab $api, array $link): bool
    {
        global $DB;
        $ticket = new Ticket();
        if (!$ticket->getFromDB($link['tickets_id'])) {
            return false;
        }
        $old = $new = self::state($link);
        $save = fn(array $s) => $DB->update('glpi_plugin_mlabvuln_links', ['state' => json_encode($s)], ['id' => $link['id']]);
        try {
            $d = $api->post('/cases/detail', ['uuid' => $link['ref']]);
        } catch (RuntimeException $e) {
            if ($e->getCode() !== 404) {
                throw $e;
            }
            $save(['phase' => 'gone', 'deadlines' => []] + $old);
            TicketTab::note($ticket, '<p>L\'incident n\'est plus accessible sur mlab.sh (supprimé ou devenu privé) : suivi arrêté.</p>');
            return true;
        }
        $phase = (string) ($d['incident']['phase'] ?? '');
        if ($phase === '') {
            throw new RuntimeException('mlab.sh : réponse incomplète', 502);
        }
        $new['phase'] = $phase;
        $new['at'] = time();
        $new['deadlines'] = [];
        foreach ((array) ($d['deadlines'] ?? []) as $x) {
            $new['deadlines'][] = array_map(fn($k) => mb_substr((string) ($x[$k] ?? ''), 0, 200), ['label' => 'label', 'framework' => 'framework', 'authority' => 'authority', 'due' => 'due_at', 'state' => 'state']);
        }
        // saved before writing on the ticket: a failure further on must not repeat the follow-up every hour
        $save($new);

        $changed = $phase !== $old['phase'] && ($old['phase'] !== '' || $phase === 'closed');
        if ($changed) {
            $html = '<p>Incident mlab.sh : <b>' . htmlescape(self::phase($phase)) . '</b></p>';
            if ($phase === 'closed') {
                $end = (string) ($d['incident']['resolution'] ?? '');
                $html .= '<p>' . htmlescape('Conclusion : ' . (self::RESOLUTIONS[$end] ?? ($end ?: 'non précisée'))) . '</p>'
                    . '<p>' . nl2br(htmlescape(mb_substr((string) ($d['incident']['closing_note'] ?? ''), 0, 4000))) . '</p>';
            }
            TicketTab::note($ticket, $html);
            if ($phase === 'closed') {
                self::solve($ticket, 'L\'incident de sécurité lié à ce ticket est clos.');
            }
        }

        // the other way: tell the incident when the ticket is over. Number and status only.
        $over = in_array($ticket->fields['status'], [Ticket::SOLVED, Ticket::CLOSED]) ? 'over' : '';
        if ($phase !== 'closed' && $over !== $new['ticket']) {
            $api->post('/cases/incident/event', ['uuid' => $link['ref'], 'body' => sprintf('GLPI ticket #%d %s.', $ticket->getID(), $over ? 'solved' : 'reopened')]);
            $save(['ticket' => $over] + $new);
        }
        return $changed;
    }

    /** Marks the ticket as solved, only if the setting allows it. The text is seen by the requester. */
    public static function solve(Ticket $ticket, string $text): void
    {
        $ticket->getFromDB($ticket->getID());
        if (Scanner::config()['auto_solve'] && !in_array($ticket->fields['status'], [Ticket::SOLVED, Ticket::CLOSED])) {
            (new ITILSolution())->add(['itemtype' => 'Ticket', 'items_id' => $ticket->getID(), 'content' => '<p>' . htmlescape($text) . '</p>']);
        }
    }
}
