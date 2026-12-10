<?php
/**
 * Uninstalling leaves nothing behind: not the secret, not the service user.
 *
 * @package Kujira
 */

defined( 'WP_UNINSTALL_PLUGIN' ) || exit;

require_once __DIR__ . '/includes/class-kujira-signature.php';
require_once __DIR__ . '/includes/class-kujira-activity.php';
require_once __DIR__ . '/includes/class-kujira-store.php';
require_once __DIR__ . '/includes/class-kujira-service-user.php';
require_once __DIR__ . '/includes/class-kujira-events.php';
require_once __DIR__ . '/includes/class-kujira-listeners.php';
require_once __DIR__ . '/includes/class-kujira-security.php';
require_once __DIR__ . '/includes/class-kujira-actions.php';

Kujira_Service_User::remove();
Kujira_Store::wipe();
