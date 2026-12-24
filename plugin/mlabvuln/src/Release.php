<?php

namespace GlpiPlugin\Mlabvuln;

use CommonGLPI;
use Config;
use CronTask;
use Throwable;
use Toolbox;

/** Looks once a day for a newer release of the plugin. Only says so: it never downloads or installs anything. */
final class Release extends CommonGLPI
{
    public const PAGE = 'https://github.com/mlab-sh/mlab-glpi/releases';
    private const API = 'https://api.github.com/repos/mlab-sh/mlab-glpi/releases/latest';

    public static function getTypeName($nb = 0)
    {
        return 'mlab vuln';
    }

    public static function cronInfo($name): array
    {
        return ['description' => 'Recherche d\'une nouvelle version du plugin mlab vuln'];
    }

    public static function cronRelease(CronTask $task): int
    {
        if (!Scanner::config()['update_check']) {
            return 0;
        }
        try {
            // nothing about this installation, not even its version
            $res = Toolbox::getGuzzleClient(['timeout' => 15, 'headers' => ['User-Agent' => 'mlab-glpi', 'Accept' => 'application/vnd.github+json']])->get(self::API);
            $tag = json_decode((string) $res->getBody(), true)['tag_name'] ?? '';
        } catch (Throwable $e) {
            $task->log('GitHub : ' . mb_substr($e->getMessage(), 0, 200));
            return 0; // no internet access is a normal setup: keep what is known, try again tomorrow
        }
        if (!is_string($tag) || !preg_match('~^v?(\d+\.\d+\.\d+)$~D', $tag, $m)) {
            return 0;
        }
        Config::setConfigurationValues('plugin:mlabvuln', ['latest_version' => $m[1]]);
        return 1;
    }

    /** The newer version, or '' when up to date, unknown or not to be checked. */
    public static function newer(array $cfg): string
    {
        return $cfg['update_check'] && version_compare($cfg['latest_version'], PLUGIN_MLABVULN_VERSION, '>') ? $cfg['latest_version'] : '';
    }
}
