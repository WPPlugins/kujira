=== Kujira – AI Agents ===
Contributors: 50l3r
Tags: ai, agents, automation, maintenance, security
Requires at least: 6.4
Tested up to: 7.2
Requires PHP: 7.4
Stable tag: 0.5.1
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Connects your site to a Kujira agent so it can publish, look after your content and warn you when something is wrong.

== Description ==

Kujira runs AI agents for your team. This plugin connects your site to one of them: the agent acts on your site with the permissions you set in Kujira, and everything it does is listed here.

Create your agent at [kujira.so](https://kujira.so). To set it up, follow the [WordPress guide](https://docs.kujira.so/en/integrations/wordpress).

The plugin makes no external calls until an administrator connects the site.

= External service =

Once connected, this plugin talks to Kujira (https://kujira.so): it sends the site's address, WordPress, PHP and plugin versions, and whatever the agent asks to read, and receives the actions the agent performs. If the channel listens to them, it also sends events that can carry personal data: the author and text of comments to moderate, new users' logins and names, order notes, and the fields of submitted forms (never those that look like a password, a card or an account number). The security signals carry IP addresses, user names tried and browsers' user agents.

The security signals are a best effort, not a malware scanner: a site that is already taken can silence or fool them (a file's date can be changed, the plugin can be disabled). They help most before and during an attack. Terms: https://kujira.so/terms. Privacy: https://kujira.so/privacy.

== Changelog ==

= 0.5.1 =
* The plugin only ever uses the account it created itself: another one with the same name is never taken over.

= 0.5.0 =
* The plugin downloaded from Kujira updates itself, only with versions Kujira signed. Automatic updates start on and can be turned off in the plugins screen.
* The plugin downloaded from Kujira has a root mode, off until an administrator turns it on: the agent reads, writes and deletes files, keeping a copy of each one for a day. Root mode is full control: whoever can write PHP can read every secret of the site, so what is hidden when reading avoids accidents and is not a barrier.

= 0.4.4 =
* Security: the plugin's actions only run inside a signed call, an account it did not create is never adopted, application passwords can't be made through the channel, and backup folders are closed to the web.

= 0.4.3 =
* The plugin's texts are now written in English, with a Spanish translation included.

= 0.4.2 =
* Maintenance mode also closes the login form, the REST API, XML-RPC and anonymous AJAX to visitors.

= 0.4.1 =
* The agent can see which addresses are blocked and until when.

= 0.4.0 =
* The agent can update plugins, themes and WordPress (plugins and themes go back to their copy if the site breaks), and contain an attack: quarantine a file, log everyone out, demote a user, deactivate a plugin, block an address or put the site in maintenance. Each is allowed or asked for in the channel.

= 0.3.1 =
* Available updates are reported even when WordPress had not checked for them recently.

= 0.3.0 =
* Signs of an attack reach the agent: repeated failed logins, an administrator logging in from somewhere new, new administrators, access settings changed, probing for secret files, modified core or plugin files, suspicious PHP files, code not from wordpress.org and spam bursts.

= 0.2.0 =
* The agent hears what happens on the site: content changing state, comments to moderate, new users, orders, form submissions, available updates, critical site health and fatal errors. Only what the channel listens to, sent in the background.

= 0.1.1 =
* The agent's name and organization show on the screen, and the permissions arrive with the connection.

= 0.1.0 =
* First version.
