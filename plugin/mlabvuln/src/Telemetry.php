<?php

namespace GlpiPlugin\Mlabvuln;

/**
 * Usage stats header sent to vuln.mlab.sh (X-Mlab-Client).
 * No GLPI dependency (tested by tests/check.php).
 */
final class Telemetry
{
    public const HOST = 'vuln.mlab.sh';

    /** The setting and MLAB_TELEMETRY can each turn it off. */
    public static function enabled(bool $setting): bool
    {
        return $setting && !in_array(strtolower(trim((string) getenv('MLAB_TELEMETRY'))), ['0', 'false', 'off', 'no'], true);
    }

    /** Number of computers as a range, never the exact number. '' = unknown. */
    public static function fleet(int $n): string
    {
        return match (true) {
            $n < 1     => '',
            $n <= 50   => '1-50',
            $n <= 500  => '51-500',
            $n <= 5000 => '501-5000',
            default    => '5000+',
        };
    }

    public static function uuid(): string
    {
        $b = random_bytes(16);
        $b[6] = chr(ord($b[6]) & 0x0f | 0x40); // version 4
        $b[8] = chr(ord($b[8]) & 0x3f | 0x80); // RFC 4122 variant
        return vsprintf('%s%s-%s-%s-%s-%s%s%s', str_split(bin2hex($b), 4));
    }

    /** Unknown (empty) fields are left out. The five fields fit well under the 512 character limit. */
    public static function header(string $iid, string $glpi_version, string $os, string $trigger, int $computers): string
    {
        $os = strtolower($os);
        $fields = [
            'v'       => '1',
            'iid'     => $iid,
            'host'    => $glpi_version === '' ? '' : "glpi/$glpi_version",
            'os'      => in_array($os, ['darwin', 'linux', 'windows'], true) ? $os : '',
            'trigger' => $trigger,
            'fleet'   => self::fleet($computers),
        ];
        $out = [];
        foreach ($fields as $k => $v) {
            if ($v !== '') {
                $out[] = "$k=" . substr(preg_replace('~[^A-Za-z0-9._/+,-]~', '-', $v), 0, 64);
            }
        }
        return implode('; ', $out);
    }
}
