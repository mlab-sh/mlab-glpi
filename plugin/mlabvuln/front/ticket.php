<?php

use GlpiPlugin\Mlabvuln\Attachments;
use GlpiPlugin\Mlabvuln\TicketTab;

// actions of the "mlab.sh" tab of a ticket (the CSRF token is checked by GLPI)
Session::checkLoginUser();

$ticket = new Ticket();
$declare = isset($_POST['declare']);
if (
    !(isset($_POST['analyze']) || isset($_POST['files']) || $declare)
    || !$ticket->getFromDB((int) ($_POST['tickets_id'] ?? 0))
    || !($declare ? TicketTab::canDeclare($ticket) : TicketTab::canAnalyze($ticket))
) {
    throw new \Glpi\Exception\Http\AccessDeniedHttpException();
}
set_time_limit(1500);
try {
    $message = match (true) {
        $declare                => TicketTab::declare($ticket, $_POST),
        isset($_POST['files'])  => Attachments::analyze($ticket, $_POST),
        default                 => TicketTab::analyze($ticket, $_POST),
    };
    Session::addMessageAfterRedirect(htmlescape($message));
} catch (RuntimeException $e) {
    Session::addMessageAfterRedirect(htmlescape($e->getMessage()), false, ERROR);
}
Html::back();
