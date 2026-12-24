<?php

namespace GlpiPlugin\Mlabvuln;

use Document;
use Document_Item;
use RuntimeException;
use Ticket;

/** Attachments of a ticket: a file goes to mlab.sh file analysis, an email (.eml) is read here. Only on click. */
final class Attachments
{
    private const MAX_FILES = 5;
    private const MAX_BYTES = 95 * 1024 * 1024; // largest plan
    private const MAX_EML = 25 * 1024 * 1024;   // read in memory
    private const GIVE_UP = 86400;

    private const VERDICTS = [
        'malicious'    => 'MALVEILLANT',
        'suspicious'   => 'Suspect',
        'known_good'   => 'Logiciel légitime connu',
        'no_detection' => 'Rien détecté (ne prouve pas que le fichier est sûr)',
    ];

    /** @return array<int, array> documents of the ticket the user can see, without images (signatures, screenshots) */
    public static function documents(Ticket $ticket): array
    {
        $out = [];
        foreach ((new Document_Item())->find([$ticket->getAssociatedDocumentsCriteria()]) as $link) {
            $doc = new Document();
            if ($doc->getFromDB($link['documents_id']) && !$doc->fields['is_deleted'] && $doc->fields['filepath'] && !str_starts_with((string) $doc->fields['mime'], 'image/')) {
                $out[$doc->getID()] = $doc->fields;
            }
        }
        return $out;
    }

    public static function isMail(array $doc): bool
    {
        return $doc['mime'] === 'message/rfc822' || str_ends_with(strtolower($doc['filename']), '.eml');
    }

    /** @return array<int, string> documents waiting for their report */
    public static function pending(int $tickets_id): array
    {
        global $DB;
        $out = [];
        foreach ($DB->request(['FROM' => 'glpi_plugin_mlabvuln_links', 'WHERE' => ['tickets_id' => $tickets_id, 'itemkey' => ['LIKE', 'file:%']]]) as $l) {
            $out[(int) substr(strrchr($l['itemkey'], ':'), 1)] = $l['ref'];
        }
        return $out;
    }

    /** @return string message for the user */
    public static function analyze(Ticket $ticket, array $post): string
    {
        global $DB;
        $asked = array_filter((array) ($post['documents'] ?? []), 'is_string');
        $docs = array_diff_key(array_intersect_key(self::documents($ticket), array_flip($asked)), self::pending($ticket->getID()));
        if (!$docs) {
            throw new RuntimeException('Aucun fichier coché.');
        }
        $api = new Mlab(Scanner::config());
        $done = $sent = 0;
        $errors = [];
        foreach (array_slice($docs, 0, self::MAX_FILES, true) as $id => $doc) {
            $path = GLPI_DOC_DIR . '/' . $doc['filepath'];
            try {
                $size = is_file($path) ? filesize($path) : 0;
                if ($size < 1 || $size > (self::isMail($doc) ? self::MAX_EML : self::MAX_BYTES)) {
                    throw new RuntimeException('fichier absent, vide ou trop gros', 400);
                }
                if (self::isMail($doc)) {
                    self::mail($ticket, $doc, (string) file_get_contents($path), $api);
                    $done++;
                    continue;
                }
                $sha = hash_file('sha256', $path);
                // asked by hash first: a file mlab.sh already analysed is not sent at all
                $report = self::report($api, $sha);
                if ($report === null || $report['status'] === 'failed') {
                    // neutral name: the real one can hold personal data, only its extension matters
                    $ext = preg_replace('~[^a-z0-9]~', '', strtolower(pathinfo($doc['filename'], PATHINFO_EXTENSION)));
                    $api->upload($path, "glpi-$id" . ($ext !== '' ? ".$ext" : ''), empty($post['public']) ? 'private' : 'public');
                } elseif (self::over($report)) {
                    self::result($ticket, $doc['filename'], $sha, $report, $api);
                    $done++;
                    continue;
                }
                $DB->updateOrInsert(
                    'glpi_plugin_mlabvuln_links',
                    ['ref' => $sha, 'tickets_id' => $ticket->getID(), 'state' => (string) time()],
                    ['itemkey' => 'file:' . $ticket->getID() . ":$id"]
                );
                $sent++;
            } catch (RuntimeException $e) {
                $errors[] = "{$doc['filename']} : {$e->getMessage()}";
                if ($e->getCode() !== 400) {
                    break; // key, permission, quota, outage: the next ones would fail too
                }
            }
        }
        $message = trim(($done ? "$done résultat(s) en suivi privé. " : '')
            . ($sent ? "$sent fichier(s) en cours d'analyse, résultat en suivi privé dans quelques minutes. " : '')
            . (count($docs) > self::MAX_FILES ? self::MAX_FILES . ' fichiers au plus par envoi. ' : '')
            . implode(' · ', $errors));
        if ($errors) {
            throw new RuntimeException($message);
        }
        return $message;
    }

    /** Reports that are ready, for the cron. @return int number of reports written */
    public static function collect(Mlab $api): int
    {
        global $DB;
        $n = 0;
        foreach ($DB->request(['FROM' => 'glpi_plugin_mlabvuln_links', 'WHERE' => ['itemkey' => ['LIKE', 'file:%']], 'ORDER' => 'id', 'LIMIT' => 50]) as $l) {
            $ticket = new Ticket();
            $doc = new Document();
            $exists = $ticket->getFromDB($l['tickets_id']);
            $name = $doc->getFromDB((int) substr(strrchr($l['itemkey'], ':'), 1)) ? $doc->fields['filename'] : $l['ref'];
            $report = $exists ? self::report($api, $l['ref']) : null;
            if ($exists && self::over($report)) {
                self::result($ticket, $name, $l['ref'], $report, $api);
                $n++;
            } elseif ($exists && time() - (int) $l['state'] < self::GIVE_UP) {
                continue;
            } elseif ($exists) {
                TicketTab::note($ticket, '<p>' . htmlescape("$name : pas de résultat après 24 h, relancer l'analyse.") . '</p>');
            }
            $DB->delete('glpi_plugin_mlabvuln_links', ['id' => $l['id']]);
        }
        return $n;
    }

    private static function report(Mlab $api, string $sha): ?array
    {
        try {
            return $api->get('/scan/file/results', ['sha256' => $sha]) + ['status' => 'pending'];
        } catch (RuntimeException $e) {
            if ($e->getCode() === 404) {
                return null; // unknown, or private to another organization
            }
            throw $e;
        }
    }

    private static function over(?array $report): bool
    {
        return in_array($report['status'] ?? '', ['completed', 'partial', 'failed'], true);
    }

    private static function result(Ticket $ticket, string $name, string $sha, array $r, Mlab $api): void
    {
        $verdict = $r['status'] === 'failed' ? 'L\'analyse n\'a pas abouti' : (self::VERDICTS[$r['verdict'] ?? ''] ?? 'Pas de verdict');
        $html = '<p>' . htmlescape("$name : ") . '<b>' . htmlescape($verdict) . '</b></p>';
        if ($r['status'] === 'partial') {
            $html .= '<p>Analyse incomplète : certains outils n\'ont pas répondu.</p>';
        }
        $items = '';
        foreach (array_slice((array) ($r['findings'] ?? []), 0, 10) as $f) {
            $line = implode(' : ', array_filter([(string) ($f['severity'] ?? ''), (string) ($f['title'] ?? ''), (string) ($f['detail'] ?? '')], 'strlen'));
            $items .= '<li>' . htmlescape(mb_substr(Ioc::defang($line), 0, 300)) . '</li>';
        }
        $html .= ($items !== '' ? "<ul>$items</ul>" : '')
            . "<p>SHA-256 : $sha</p>" . '<p><a href="' . htmlescape($api->url("/file/$sha")) . '">Rapport sur mlab.sh</a></p>';
        TicketTab::note($ticket, $html);
    }

    private static function mail(Ticket $ticket, array $doc, string $raw, Mlab $api): void
    {
        $m = Mail::read($raw);
        $found = Ioc::extract(htmlspecialchars("{$m['from']}\n{$m['reply_to']}") . "\n" . $m['html'], TicketTab::ownHosts());
        $values = array_map('strval', array_keys(array_diff_key($found, array_flip(TicketTab::ownEmails($found)))));
        // hashes only: to analyse an attachment itself, add it to the ticket
        $values = array_slice(array_values(array_unique(array_merge(array_values($m['files']), $values))), 0, Ioc::MAX);
        $rows = $values ? $api->batch($values) : [];

        $alerts = [];
        $from = Mail::domain($m['from']);
        $reply = Mail::domain($m['reply_to']);
        if ($reply !== '' && $reply !== $from) {
            $alerts[] = 'La réponse part vers un autre domaine que celui de l\'expéditeur.';
        }
        foreach ($m['auth'] as $k => $v) {
            if ($v !== 'pass') {
                $alerts[] = "$k : $v.";
            }
        }
        if (!$m['auth']) {
            $alerts[] = 'Pas de résultat SPF, DKIM ou DMARC dans ce mail.';
        }
        $html = '<p><b>' . htmlescape($doc['filename']) . '</b></p><ul>'
            . '<li>' . htmlescape('De : ' . Ioc::defang($m['from'])) . '</li>'
            . ($m['reply_to'] !== '' ? '<li>' . htmlescape('Répondre à : ' . Ioc::defang($m['reply_to'])) . '</li>' : '')
            . '<li>' . htmlescape('Objet : ' . Ioc::defang($m['subject'])) . '</li>';
        foreach ($m['files'] as $name => $sha) {
            $html .= '<li>' . htmlescape("Pièce jointe : $name ($sha)") . '</li>';
        }
        $html .= '</ul>';
        foreach ($alerts as $a) {
            $html .= '<p>' . htmlescape($a) . '</p>';
        }
        TicketTab::note($ticket, $html . ($rows ? TicketTab::verdicts($rows, count($values), $api)[0] : ''));
    }
}
