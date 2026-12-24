<?php

// php plugin/mlabvuln/tests/check.php
require __DIR__ . '/../src/Matcher.php';
require __DIR__ . '/../src/Telemetry.php';
require __DIR__ . '/../src/Ioc.php';
require __DIR__ . '/../src/Mail.php';

use GlpiPlugin\Mlabvuln\Ioc;
use GlpiPlugin\Mlabvuln\Mail;
use GlpiPlugin\Mlabvuln\Matcher as M;
use GlpiPlugin\Mlabvuln\Telemetry as T;


$eq = function ($a, $b) {
    if ($a !== $b) {
        throw new Exception('expected ' . var_export($b, true) . ' got ' . var_export($a, true));
    }
};

$eq(M::ecosystem('Debian GNU/Linux 12 (bookworm)'), 'Debian:12');
$eq(M::ecosystem('Ubuntu 22.04.3 LTS'), 'Ubuntu:22.04:LTS');
$eq(M::ecosystem('Ubuntu 23.10'), 'Ubuntu:23.10');
$eq(M::ecosystem('Alpine Linux v3.18'), 'Alpine:v3.18');
$eq(M::ecosystem('Rocky Linux 9.3 (Blue Onyx)'), 'Rocky Linux:9');
$eq(M::ecosystem('AlmaLinux 9.4 (Seafoam Ocelot)'), 'AlmaLinux:9');
$eq(M::ecosystem('Microsoft Windows 11 Professionnel'), null);

$eq(M::normalizeVersion('118.0.5993.70 (x64)'), '118.0.5993.70');
$eq(M::cpeParts('cpe:2.3:a:notepad-plus-plus:notepad\+\+:*:*')[4], 'notepad++');

$range = ['criteria' => 'cpe:2.3:a:7-zip:7-zip:*:*:*:*:*:*:*:*', 'vulnerable' => true, 'version_end_excluding' => '24.09'];
$eq(M::cpeMatches($range, '7-zip', '7-zip', '23.01'), true);
$eq(M::cpeMatches($range, '7-zip', '7-zip', '24.09'), false);
$eq(M::cpeMatches($range, 'google', 'chrome', '23.01'), false);
$eq(M::cpeMatches(['vulnerable' => false] + $range, '7-zip', '7-zip', '23.01'), false);
$exact = ['criteria' => 'cpe:2.3:a:putty:putty:0.80:*:*:*:*:*:*:*', 'vulnerable' => true];
$eq(M::cpeMatches($exact, 'putty', 'putty', '0.80.0.0'), false);
$eq(M::cpeMatches($exact, 'putty', 'putty', '0.80'), true);
$both = ['criteria' => 'cpe:2.3:a:google:chrome:*:*', 'vulnerable' => true,
    'version_start_including' => '100.0', 'version_end_including' => '118.0.5993.70'];
$eq(M::cpeMatches($both, 'google', 'chrome', '118.0.5993.70'), true);
$eq(M::cpeMatches($both, 'google', 'chrome', '99.0'), false);

$eq(M::priority(true, 0.0, 0.0), 'critical');
$eq(M::priority(false, 0.5, 5.0), 'high');
$eq(M::priority(false, 0.0, 7.5), 'medium');

// full CVE record: once per 30 days whatever the refresh interval, always when it is a month or more
foreach ([1, 3, 5] as $days) {
    $hits = 0;
    for ($d = 20000; $d < 20030; $d += $days) {
        $hits += (int) M::fullRefresh('CVE-2024-3094', $d, $days);
    }
    $eq($hits, 1);
}
$eq(M::fullRefresh('CVE-2024-3094', 20000, 30), true);

foreach ([0 => '', 1 => '1-50', 50 => '1-50', 51 => '51-500', 500 => '51-500', 501 => '501-5000', 5000 => '501-5000', 5001 => '5000+'] as $n => $range) {
    $eq(T::fleet($n), $range);
}
$id = T::uuid();
$eq(preg_match('/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/', $id), 1);
$eq($id === T::uuid(), false);
$eq(T::header($id, '11.0.14', 'Linux', 'cron', 1234), "v=1; iid=$id; host=glpi/11.0.14; os=linux; trigger=cron; fleet=501-5000");
$eq(T::header('', '', 'Solaris', 'manual', 0), 'v=1; trigger=manual'); // unknown = left out
$eq(T::header('', "11.0; x=é\r\nA: b", 'Linux', 'cron', 1), 'v=1; host=glpi/11.0--x-----A--b; os=linux; trigger=cron; fleet=1-50');
$long = str_repeat('a', 999);
$eq(strlen(T::header($long, $long, 'Windows', $long, 9999)) <= 512, true);
$eq(preg_match('~iid=a{64};~', T::header($long, '', '', '', 1)), 1);

putenv('MLAB_TELEMETRY');
$eq([T::enabled(true), T::enabled(false)], [true, false]);
foreach (['0', 'false', 'OFF', 'No'] as $v) {
    putenv("MLAB_TELEMETRY=$v");
    $eq(T::enabled(true), false);
}
foreach (['', '1'] as $v) {
    putenv("MLAB_TELEMETRY=$v");
    $eq([T::enabled(true), T::enabled(false)], [true, false]);
}

$html = '<p>Bonjour, reçu de <b>Paul@Evil-Corp.example</b> : <a href="https://evil.example/login?a=1&amp;b=2,3">https://banque.example</a></p>'
    . '<p>hxxp://bad[.]example/x. facture.pdf, 8.8.8.8 et 192.168.1.10 puis 1.2.3.4.5, voir phish.example.</p>'
    . '<p>44D88612FEA8A8F36DE82E1278ABB02F <a href="https://glpi.acme.test/front/ticket.form.php?id=1">ticket</a> https://banque.example</p>';
$eq(Ioc::extract($html, ['acme.test']), [
    'https://evil.example/login?a=1&b=2,3' => 'url',
    'https://banque.example' => 'url',
    'http://bad.example/x' => 'url',
    'paul@evil-corp.example' => 'email',
    '8.8.8.8' => 'ip',
    '44d88612fea8a8f36de82e1278abb02f' => 'hash',
    'phish.example' => 'domain',
]);
$eq(Ioc::extract('<p>Mon imprimante ne marche plus. Merci.Cordialement</p>'), []);
$eq(Ioc::extract('https://notacme.test/ https://x.acme.test/', ['acme.test']), ['https://notacme.test/' => 'url']);
$eq(count(Ioc::extract(implode(' ', array_map(fn($i) => "https://h$i.example/", range(1, 500))))), Ioc::MAX);
$eq(Ioc::encode('https://a.example/x,y;z'), 'https://a.example/x%2Cy%3Bz');
$eq(Ioc::defang('https://a.example/'), 'hxxps://a[.]example/');

$eml = implode("\r\n", [
    'Authentication-Results: mx.corp.example; spf=fail smtp.mailfrom=evil.example;', "\tdkim=none; dmarc=fail",
    'Authentication-Results: forged; spf=pass dkim=pass dmarc=pass',
    'From: =?UTF-8?B?QmFucXVlIMOpdMOp?= <info@banque.example>', 'Reply-To: x@evil.example', 'Subject: =?iso-8859-1?Q?Facture_impay=E9e?=',
    'Content-Type: multipart/mixed; boundary="a=b"', '', 'preamble',
    '--a=b', 'Content-Type: multipart/alternative; boundary=zz', '',
    '--zz', 'Content-Type: text/html; charset=utf-8', 'Content-Transfer-Encoding: quoted-printable', '', '<a href=3D"https://evil.example/pa=', 'y">ici</a>', '--zz--',
    '--a=b', 'Content-Type: application/zip; name="facture.zip"', 'Content-Transfer-Encoding: base64', 'Content-Disposition: attachment; filename="facture.zip"', '', base64_encode('PK-test'), '--a=b',
    'Content-Disposition: attachment; filename=note.txt', '', "ligne", '--a=b--', '',
]);
$m = Mail::read($eml);
$eq([$m['from'], $m['reply_to'], $m['subject']], ['Banque été <info@banque.example>', 'x@evil.example', 'Facture impayée']);
$eq($m['auth'], ['SPF' => 'fail', 'DKIM' => 'none', 'DMARC' => 'fail']);
$eq($m['files'], ['facture.zip' => hash('sha256', 'PK-test'), 'note.txt' => hash('sha256', 'ligne')]);
$eq(Ioc::extract($m['html']), ['https://evil.example/pay' => 'url']);
$eq([Mail::domain($m['from']), Mail::domain('"a@b.example" <c@d.example>'), Mail::domain('')], ['banque.example', 'd.example', '']);
$eq(Mail::read('')['files'], []);
$eq(Mail::read("Subject: x\n\nhttps://plain.example/a")['subject'], 'x');

echo "ok\n";
