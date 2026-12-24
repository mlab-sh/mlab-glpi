<?php

namespace GlpiPlugin\Mlabvuln;

/**
 * Indicators (URL, email, IP, hash, domain) found in ticket text. Runs locally: nothing is sent from here.
 * No GLPI dependency (tested by tests/check.php).
 */
final class Ioc
{
    public const MAX = 100;

    private const PATTERNS = [
        'url'    => '~\bhttps?://[^\s"\'<>()\[\]{}\\\\^`|]+~i',
        'email'  => '~\b[a-z0-9._%+-]+@(?:[a-z0-9-]+\.)+[a-z]{2,24}\b~i',
        'ip'     => '~(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?![\d.]*\d)~',
        'hash'   => '~\b(?:[a-f0-9]{64}|[a-f0-9]{40}|[a-f0-9]{32})\b~i',
        'domain' => '~(?<![\w.@-])(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,10}\b(?!\.?[\w@-])~i',
    ];

    // "invoice.pdf" reads like a domain
    private const FILES = '~\.(?:pdf|docx?|xlsx?|pptx?|odt|ods|txt|csv|png|jpe?g|gif|svg|zip|rar|gz|tar|exe|msi|dll|bat|js|vbs|html?|php|eml|msg|iso|lnk|xml|json|log|ini|local|lan)$~i';

    private const DEFANGED = ['[.]' => '.', '(.)' => '.', '[dot]' => '.', '(dot)' => '.', '[:]' => ':', '[://]' => '://',
        '[@]' => '@', '[at]' => '@', '(at)' => '@', 'hxxps://' => 'https://', 'hxxp://' => 'http://'];

    /**
     * @param string $html       ticket content; link targets count, a phishing link rarely shows its real address
     * @param array  $skip_hosts own hosts, left out with everything under them
     * @return array<string, string> value => kind, MAX at most
     */
    public static function extract(string $html, array $skip_hosts = []): array
    {
        preg_match_all('~\bhref\s*=\s*(["\'])(.*?)\1~is', $html, $m);
        $text = implode("\n", $m[2]) . "\n" . strip_tags(preg_replace('~<(?:br|/?(?:p|div|li|tr|td|th|h\d))\b[^>]*>~i', "\n", $html));
        $text = str_ireplace(array_keys(self::DEFANGED), self::DEFANGED, html_entity_decode($text, ENT_QUOTES | ENT_HTML5));

        $out = [];
        foreach (self::PATTERNS as $kind => $re) {
            preg_match_all($re, $text, $m);
            foreach ($m[0] as $v) {
                $v = $kind === 'url' ? rtrim($v, '.,;:!?*') : strtolower($v);
                $host = match ($kind) {
                    'url'    => strtolower((string) parse_url($v, PHP_URL_HOST)),
                    'email'  => substr(strrchr($v, '@'), 1),
                    'domain' => $v,
                    default  => '',
                };
                if (
                    ($kind === 'url' && $host === '')
                    || ($kind === 'domain' && preg_match(self::FILES, $v))
                    // private and reserved addresses mean nothing outside
                    || ($kind === 'ip' && !filter_var($v, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE))
                    || array_filter($skip_hosts, fn($h) => $host === $h || str_ends_with($host, ".$h"))
                ) {
                    continue;
                }
                $out[$v] ??= $kind;
            }
            // already covered: do not find the host of a URL again as a domain or an IP
            $text = preg_replace($re, ' ', $text);
        }
        return array_slice($out, 0, self::MAX, true);
    }

    /** The batch route splits its input on , and ; which are legal in a URL. */
    public static function encode(string $v): string
    {
        return strtr($v, [',' => '%2C', ';' => '%3B']);
    }

    /** Not clickable any more. */
    public static function defang(string $v): string
    {
        return str_replace(['http', '.', '@'], ['hxxp', '[.]', '[@]'], $v);
    }
}
