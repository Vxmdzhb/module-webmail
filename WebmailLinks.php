<?php
declare(strict_types=1);

namespace AstrX\Webmail;

use AstrX\User\UserHomeSection;

/**
 * The webmail's link on the user home page (the mailbox). Its admin page is in
 * the admin menu like every other (Admin > Navbar), and so on the dashboard.
 */
final class WebmailLinks implements UserHomeSection
{
    public function userHomeSections(): array
    {
        return ['webmail' => 'webmail.heading'];
    }
}
