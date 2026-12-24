<?php

namespace GlpiPlugin\Mlabvuln;

/**
 * Reads a raw email (.eml) locally: mlab.sh has no route for them, and an email is full of personal data.
 * Lenient on purpose, phishing mails are often malformed. No GLPI dependency (tested by tests/check.php).
 */
final class Mail
{
    /** @return array{from: string, reply_to: string, subject: string, auth: array<string, string>, html: string, files: array<string, string>} files: name => sha256 */
    public static function read(string $raw): array
    {
        [$h] = self::split($raw);
        $out = ['from' => self::header($h, 'from'), 'reply_to' => self::header($h, 'reply-to'), 'subject' => self::header($h, 'subject'), 'auth' => [], 'html' => '', 'files' => []];
        // first one only: the receiving server adds its own on top, the sender can forge the others
        preg_match_all('~\b(spf|dkim|dmarc)\s*=\s*([a-z]+)~i', (string) current((array) ($h['authentication-results'] ?? '')), $m, PREG_SET_ORDER);
        foreach ($m as [, $k, $v]) {
            $out['auth'][strtoupper($k)] ??= strtolower($v);
        }
        self::part($raw, $out, 0);
        return $out;
    }

    /** Domain of the address in a From / Reply-To header. */
    public static function domain(string $header): string
    {
        return preg_match('~@([a-z0-9.-]+)[^@]*$~i', $header, $m) ? strtolower($m[1]) : '';
    }

    private static function split(string $raw): array
    {
        [$head, $body] = preg_split('~\r?\n\r?\n~', ltrim($raw), 2) + ['', ''];
        $h = [];
        foreach (preg_split('~\r?\n(?![ \t])~', $head) as $line) {
            [$k, $v] = explode(':', $line, 2) + ['', ''];
            $h[strtolower(trim($k))][] = trim(preg_replace('~\r?\n[ \t]+~', ' ', $v));
        }
        return [$h, $body];
    }

    private static function header(array $h, string $name): string
    {
        $v = $h[$name][0] ?? '';
        return (string) (@iconv_mime_decode($v, ICONV_MIME_DECODE_CONTINUE_ON_ERROR, 'UTF-8') ?: mb_scrub($v, 'UTF-8'));
    }

    private static function part(string $raw, array &$out, int $depth): void
    {
        [$h, $body] = self::split($raw);
        $type = $h['content-type'][0] ?? 'text/plain';
        if ($depth < 10 && stripos($type, 'multipart/') === 0 && preg_match('~boundary\s*=\s*(?:"([^"]+)"|([^\s;]+))~i', $type, $m)) {
            $parts = preg_split('~^--' . preg_quote($m[1] ?: $m[2], '~') . '(?:--)?[ \t]*\r?$\n?~m', $body);
            foreach (array_slice($parts, 1) as $p) {
                if (trim($p) !== '') {
                    self::part(preg_replace('~\r?\n$~D', '', $p), $out, $depth + 1); // that line break belongs to the boundary
                }
            }
            return;
        }
        $body = match (strtolower($h['content-transfer-encoding'][0] ?? '')) {
            'base64'           => (string) base64_decode($body),
            'quoted-printable' => quoted_printable_decode($body),
            default            => $body,
        };
        $named = preg_match('~\b(?:file)?name\*?(?:0\*?)?\s*=\s*(?:"([^"]+)"|([^\s;]+))~i', ($h['content-disposition'][0] ?? '') . ';' . $type, $m);
        if ($named || stripos($h['content-disposition'][0] ?? '', 'attachment') === 0) {
            $name = $named ? self::header(['n' => [$m[1] ?: $m[2]]], 'n') : 'sans nom';
            $out['files'][isset($out['files'][$name]) ? $name . ' (' . count($out['files']) . ')' : $name] = hash('sha256', $body);
        } elseif (stripos($type, 'message/rfc822') === 0 && $depth < 10) {
            self::part($body, $out, $depth + 1);
        } elseif (stripos($type, 'text/') === 0) {
            $charset = preg_match('~charset\s*=\s*"?([\w.:-]+)~i', $type, $m) ? $m[1] : 'UTF-8';
            $text = (string) (@iconv($charset, 'UTF-8//IGNORE', $body) ?: mb_scrub($body, 'UTF-8'));
            $out['html'] .= "\n" . (stripos($type, 'text/html') === 0 ? $text : htmlspecialchars($text));
        }
    }
}
