<?php

namespace GlpiPlugin\Mlabvuln;

use GuzzleHttp\Exception\GuzzleException;
use RuntimeException;
use Toolbox;

/**
 * Client for the mlab.sh API (not vuln.mlab.sh). Needs an organization API key.
 * Refusals (plan, permission, quota) throw a RuntimeException: message for a person, HTTP status as code (0 = no answer).
 */
final class Mlab
{
    private \GuzzleHttp\Client $http;
    private string $base;

    public function __construct(array $cfg)
    {
        if ($cfg['mlab_key'] === '') {
            throw new RuntimeException('Aucune clé API mlab.sh configurée.', 401);
        }
        $this->base = rtrim($cfg['mlab_url'], '/');
        $this->http = Toolbox::getGuzzleClient([
            'timeout'         => 30,
            'http_errors'     => false,
            'allow_redirects' => false, // the key goes to mlab.sh only
            'headers'         => [
                'User-Agent'    => 'mlab-glpi/' . PLUGIN_MLABVULN_VERSION,
                'Accept'        => 'application/json',
                'Authorization' => 'Bearer ' . $cfg['mlab_key'],
            ],
        ]);
    }

    public function url(string $path): string
    {
        return preg_match('~^https?://~', $path) ? $path : $this->base . $path;
    }

    public function get(string $path, array $query = []): array
    {
        return $this->call('GET', "/api/v1$path", ['query' => $query]);
    }

    public function post(string $path, array $body): array
    {
        return $this->call('POST', "/api/v1$path", ['json' => $body]);
    }

    /** @param string $visibility private (paid plans, refused on Free) or public. Always said: the default depends on the plan. */
    public function upload(string $file, string $name, string $visibility): array
    {
        return $this->call('POST', '/upload/file', ['timeout' => 280, 'multipart' => [
            ['name' => 'visibility', 'contents' => $visibility],
            ['name' => 'file', 'contents' => fopen($file, 'r'), 'filename' => $name],
        ]]);
    }

    private function call(string $method, string $path, array $opts): array
    {
        try {
            $res = $this->http->request($method, "$this->base$path", $opts);
        } catch (GuzzleException $e) {
            throw new RuntimeException('mlab.sh injoignable : ' . $e->getMessage(), 0, $e);
        }
        $code = $res->getStatusCode();
        $body = json_decode((string) $res->getBody(), true);
        if ($code === 200 && is_array($body)) {
            return $body;
        }
        // a text on the API, {code, message, detail} on /upload/file
        $error = $body['error'] ?? null;
        $key = is_array($error) ? (string) ($error['message'] ?? '') : '';
        $error = is_array($error) ? ($error['detail'] ?? $key) : $error;
        $error = is_string($error) && $error !== '' ? mb_substr($error, 0, 300) : "HTTP $code";
        if ($key === 'private_requires_paid_plan') {
            throw new RuntimeException('le plan Free ne fait que des rapports publics, rien n\'a été analysé. Cocher « Accepter un rapport public » si le fichier n\'est pas confidentiel.', 403);
        }
        if ($code === 413 || $key === 'unsupported_type') {
            throw new RuntimeException($code === 413 ? 'fichier trop gros pour le plan (10 Mo en Free, 95 Mo ensuite)' : 'type de fichier non pris en charge par mlab.sh', 400);
        }
        throw new RuntimeException(match ($code) {
            401     => 'Clé API mlab.sh refusée : inconnue, supprimée ou expirée (90 jours par défaut).',
            // the message names the missing permission
            403     => "Clé API mlab.sh sans le droit nécessaire : $error",
            429     => sprintf('Quota mlab.sh épuisé, prochain essai possible dans %d min : %s', ceil(((int) $res->getHeaderLine('Retry-After') ?: 3600) / 60), $error),
            200     => 'mlab.sh : réponse illisible',
            // plan limits come as a 400 with a message for a person, there is no error code to test
            default => "mlab.sh : $error",
        }, $code);
    }

    /** One line per thing the key can do, for the settings page. Spends no quota. */
    public function check(): array
    {
        $ip = $this->get('/limit/ip');
        $out = [sprintf('Clé valide. Recherches d\'IP : %d restantes sur %d (24 h glissantes).', $ip['remaining'] ?? 0, $ip['total'] ?? 0)];
        try {
            $this->batch(['192.0.2.1']);
            $out[] = 'Analyse des tickets : disponible.';
        } catch (RuntimeException $e) {
            $out[] = 'Analyse des tickets : ' . $e->getMessage();
        }
        try {
            $out[] = 'Surveillance : ' . (isset($this->get('/scan/monitoring/stats')['findings'])
                ? 'disponible.'
                : 'non disponible (plans Team et Enterprise, surveillance activée sur mlab.sh).');
        } catch (RuntimeException $e) {
            $out[] = 'Surveillance : ' . $e->getMessage();
        }
        $file = $this->get('/limit/file');
        $probe = function (string $label, callable $call) use (&$out) {
            try {
                $call();
                $out[] = "$label : disponible.";
            } catch (RuntimeException $e) {
                $out[] = "$label : " . ($e->getCode() === 404 ? 'disponible.' : $e->getMessage()); // nothing under that id: the right is there
            }
        };
        $probe(sprintf('Pièces jointes (%d analyses restantes sur %d)', $file['remaining'] ?? 0, $file['total'] ?? 0), fn() => $this->get('/scan/file/results', ['sha256' => str_repeat('0', 64)]));
        $probe('Suivi des incidents', fn() => $this->post('/cases/detail', ['uuid' => '00000000-0000-0000-0000-000000000000']));
        // no harmless way to test it: the route only writes
        $out[] = 'Incidents : droit cases.write nécessaire, vérifié à la première déclaration. Incidents ouverts à la fois : 1 (Free), 5 (Pro), 25 (Team), illimité (Enterprise).';
        return $out;
    }

    /** What mlab.sh already knows about each value. Free on every plan. */
    public function batch(array $values): array
    {
        $res = $this->post('/scan/batch', ['indicators' => implode("\n", array_map([Ioc::class, 'encode'], $values))]);
        if (!is_array($res['indicators'] ?? null)) {
            throw new RuntimeException('mlab.sh : réponse incomplète', 502);
        }
        return $res['indicators'];
    }
}
