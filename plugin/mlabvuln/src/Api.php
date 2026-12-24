<?php

namespace GlpiPlugin\Mlabvuln;

use GuzzleHttp\HandlerStack;
use GuzzleHttp\Middleware;
use GuzzleHttp\Pool;
use Psr\Http\Message\RequestInterface;
use Psr\Http\Message\ResponseInterface;
use RuntimeException;
use Throwable;
use Toolbox;

/**
 * Thin client for vuln.mlab.sh. Any non-2xx throws: a 5xx is an outage, never "clean".
 * Packages and KEV/EPSS go in batches; what has no batch route goes through many() with bounded concurrency.
 */
final class Api
{
    private const CONCURRENCY = 8;
    // answers carry full advisories ("linux" alone is 35 MB): keep batches well under the server's 512 cap
    public const SCAN_BATCH = 100;
    public const ENRICH_BATCH = 500;

    private \GuzzleHttp\Client $http;
    private array $ready = [];   // path => time its next batch is allowed

    public function __construct(private string $base, string $token = '', string $client = '')
    {
        $headers = ['User-Agent' => 'mlab-glpi/' . PLUGIN_MLABVULN_VERSION, 'Accept' => 'application/json'];
        if ($token !== '') {
            $headers['Authorization'] = 'Bearer ' . $token;
        }
        $stack = HandlerStack::create();
        // with a token, /scan stores the package list in the account's scan history: scan anonymously
        $stack->push(Middleware::mapRequest(fn(RequestInterface $r) => str_ends_with($r->getUri()->getPath(), '/api/v2/scan')
            ? $r->withoutHeader('Authorization')
            : $r));
        if ($client !== '') {
            // checked on each request, redirects included: usage stats never go to another host
            $stack->push(Middleware::mapRequest(fn(RequestInterface $r) => $r->getUri()->getHost() === Telemetry::HOST
                ? $r->withHeader('X-Mlab-Client', $client)
                : $r->withoutHeader('X-Mlab-Client')));
        }
        $this->http = Toolbox::getGuzzleClient([
            'handler'     => $stack,
            'timeout'     => 60,
            'http_errors' => false,
            // the API rejects default library user-agents (403)
            'headers'     => $headers,
        ]);
    }

    private function url(string $path): string
    {
        return rtrim($this->base, '/') . $path;
    }

    private function decode(ResponseInterface $res, string $path): array
    {
        $code = $res->getStatusCode();
        if ($code === 404) {
            return [];
        }
        if ($code === 401 || $code === 403) {
            throw new RuntimeException("vuln.mlab.sh $path: HTTP $code, token API invalide ou expiré");
        }
        if ($code < 200 || $code >= 300) {
            throw new RuntimeException("vuln.mlab.sh $path: HTTP $code");
        }
        $body = json_decode((string) $res->getBody(), true, flags: JSON_THROW_ON_ERROR);
        // v1 routes answer HTTP 200 even on failure, with {"error": "..."}: only "CVE not found" means absent
        if (isset($body['error'])) {
            if ($body['error'] === 'CVE not found') {
                return [];
            }
            throw new RuntimeException("vuln.mlab.sh $path: " . mb_substr((string) $body['error'], 0, 200));
        }
        return $body;
    }

    private function call(string $method, string $path, array $opts = []): array
    {
        for ($try = 0; ; $try++) {
            $res = $this->http->request($method, $this->url($path), $opts);
            if ($res->getStatusCode() === 429 && $try < 3) {
                sleep(min(60, (int) ($res->getHeaderLine('Retry-After') ?: 5)));
                continue;
            }
            return $this->decode($res, $path);
        }
    }

    /**
     * Run requests concurrently. $requests: key => [method, path, opts].
     * @return array key => decoded array | Throwable
     */
    private function many(array $requests, ?callable $each = null): array
    {
        $keys = array_keys($requests);
        $out = $throttled = [];
        $gen = function () use ($requests) {
            foreach ($requests as [$method, $path, $opts]) {
                yield fn() => $this->http->requestAsync($method, $this->url($path), $opts);
            }
        };
        (new Pool($this->http, $gen(), [
            'concurrency' => self::CONCURRENCY,
            'fulfilled'   => function (ResponseInterface $res, int $i) use ($keys, $requests, $each, &$out, &$throttled) {
                $k = $keys[$i];
                if ($res->getStatusCode() === 429) {
                    $throttled[] = $k;
                    return;
                }
                try {
                    $out[$k] = $this->decode($res, $requests[$k][1]);
                } catch (Throwable $e) {
                    $out[$k] = $e;
                }
                if ($each) {
                    $each($k, $out[$k]);
                    unset($out[$k]);
                }
            },
            'rejected'    => function ($reason, int $i) use ($keys, $each, &$out) {
                $k = $keys[$i];
                $out[$k] = $reason instanceof Throwable ? $reason : new RuntimeException((string) $reason);
                if ($each) {
                    $each($k, $out[$k]);
                    unset($out[$k]);
                }
            },
        ]))->promise()->wait();

        // rate-limited ones: sequential, honouring Retry-After
        foreach ($throttled as $k) {
            try {
                $out[$k] = $this->call(...$requests[$k]);
            } catch (Throwable $e) {
                $out[$k] = $e;
            }
            if ($each) {
                $each($k, $out[$k]);
                unset($out[$k]);
            }
        }
        return $out;
    }

    /**
     * POST a batch and return its results, one per item sent, in order.
     * Waits out the server's gap between two batches (10 s when anonymous).
     */
    private function batch(string $path, array $json, int $count): array
    {
        $wait = ($this->ready[$path] ?? 0) - microtime(true);
        if ($wait > 0) {
            usleep((int) ($wait * 1e6));
        }
        $this->ready[$path] = microtime(true) + 10;
        $body = $this->call('POST', $path, ['json' => $json]);
        $this->ready[$path] = microtime(true) + ($body['limits']['cooldown_secs'] ?? 10);
        // a short or missing list must never read as "no vulnerabilities"
        if (count($body['results'] ?? []) !== $count) {
            throw new RuntimeException("vuln.mlab.sh $path: réponse incomplète");
        }
        return $body['results'];
    }

    /**
     * OSV lookups, SCAN_BATCH at most. $queries: list of [ecosystem, name, version].
     * @return array same order, list of OSV vulns | Throwable
     */
    public function scan(array $queries): array
    {
        try {
            $results = $this->batch('/api/v2/scan', ['packages' => array_map(
                fn($q) => ['ecosystem' => $q[0], 'name' => $q[1], 'version' => $q[2]],
                $queries
            )], count($queries));
        } catch (Throwable $e) {
            return array_fill(0, count($queries), $e);
        }
        return array_map(fn($r) => ($r['ok'] ?? false) && is_array($r['vulns'] ?? null)
            ? $r['vulns']
            : new RuntimeException('vuln.mlab.sh /api/v2/scan: paquet non vérifié'), $results);
    }

    /**
     * Current KEV / EPSS, ENRICH_BATCH at most.
     * @return array CVE id => ['in_kev' => bool, 'epss' => ?float] | Throwable
     */
    public function enrich(array $ids): array
    {
        try {
            return array_column($this->batch('/api/v2/enrich', ['cves' => $ids], count($ids)), null, 'cve');
        } catch (Throwable $e) {
            return array_fill_keys($ids, $e);
        }
    }

    /** @return array CVE id => detail array (empty if unknown) | Throwable */
    public function cveMany(array $ids): array
    {
        $req = [];
        foreach ($ids as $id) {
            $req[$id] = ['GET', '/api/v1/cve/' . rawurlencode($id), []];
        }
        return $this->many($req);
    }

    /**
     * Stream every result of a full-text search (0-based pages of 100) to $each, page by page:
     * Chrome is ~70 pages, keeping them all decoded costs 200 MB.
     */
    public function searchAll(string $q, int $max_pages, callable $each): void
    {
        $first = $this->call('GET', '/api/v1/cve', ['query' => ['q' => $q, 'limit' => 100, 'page' => 0]]);
        array_map($each, $first['cves'] ?? []);
        $pages = min($max_pages, (int) ceil(($first['total_results'] ?? 0) / 100));
        $req = [];
        for ($p = 1; $p < $pages; $p++) {
            $req[$p] = ['GET', '/api/v1/cve', ['query' => ['q' => $q, 'limit' => 100, 'page' => $p]]];
        }
        $error = null;
        $this->many($req, function ($k, $page) use ($each, &$error) {
            if ($page instanceof Throwable) {
                $error ??= $page;
                return;
            }
            array_map($each, $page['cves'] ?? []);
        });
        if ($error) {
            throw $error; // partial product data would silently hide CVEs
        }
    }
}
