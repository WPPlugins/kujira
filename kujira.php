<?php
/**
 * Plugin Name:       Kujira – AI Agents
 * Description:       Connects this site to its Kujira agent.
 * Version:           0.5.1
 * Requires at least: 6.4
 * Requires PHP:      7.4
 * Author:            Kujira
 * Author URI:        https://kujira.so
 * License:           GPL-2.0-or-later
 * License URI:       https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain:       kujira
 * Domain Path:       /languages
 *
 * @package Kujira
 */

defined( 'ABSPATH' ) || exit;

define( 'KUJIRA_VERSION', '0.5.1' );
define( 'KUJIRA_FILE', __FILE__ );

// Overridable from wp-config.php, for a staging control plane.
if ( ! defined( 'KUJIRA_API_URL' ) ) {
	define( 'KUJIRA_API_URL', 'https://api.kujira.so' );
}
if ( ! defined( 'KUJIRA_APP_URL' ) ) {
	define( 'KUJIRA_APP_URL', 'https://app.kujira.so' );
}

require_once __DIR__ . '/includes/class-kujira-signature.php';
require_once __DIR__ . '/includes/class-kujira-store.php';
require_once __DIR__ . '/includes/class-kujira-policy.php';
require_once __DIR__ . '/includes/class-kujira-service-user.php';
require_once __DIR__ . '/includes/class-kujira-activity.php';
require_once __DIR__ . '/includes/class-kujira-client.php';
require_once __DIR__ . '/includes/class-kujira-connection.php';
require_once __DIR__ . '/includes/class-kujira-events.php';
require_once __DIR__ . '/includes/class-kujira-listeners.php';
require_once __DIR__ . '/includes/class-kujira-security.php';
require_once __DIR__ . '/includes/class-kujira-tools.php';
require_once __DIR__ . '/includes/class-kujira-rest.php';
require_once __DIR__ . '/includes/class-kujira-admin.php';

// Only in the edition downloaded from Kujira.
if ( is_readable( __DIR__ . '/includes/full.php' ) ) {
	require_once __DIR__ . '/includes/full.php';
}

Kujira_Service_User::register();
Kujira_Store::register();
Kujira_Events::register();
Kujira_Listeners::register();
Kujira_Security::register();
Kujira_Rest::register();
Kujira_Admin::register();
