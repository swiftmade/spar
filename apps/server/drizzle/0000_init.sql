CREATE TABLE `advisories` (
	`id` text PRIMARY KEY NOT NULL,
	`modified` text NOT NULL,
	`data` text NOT NULL
);
--> statement-breakpoint
CREATE TABLE `alerts` (
	`asset_id` integer NOT NULL,
	`fingerprint` text NOT NULL,
	`reason` text NOT NULL,
	`created_at` integer NOT NULL,
	`sent_at` integer,
	`baseline` integer DEFAULT false NOT NULL,
	PRIMARY KEY(`asset_id`, `fingerprint`, `reason`),
	FOREIGN KEY (`asset_id`) REFERENCES `assets`(`id`) ON UPDATE no action ON DELETE cascade
);
--> statement-breakpoint
CREATE TABLE `asset_links` (
	`from_asset_id` integer NOT NULL,
	`to_asset_id` integer NOT NULL,
	`relation` text NOT NULL,
	`confirmed` integer DEFAULT false NOT NULL,
	`evidence` text,
	`created_at` integer DEFAULT (unixepoch()) NOT NULL,
	PRIMARY KEY(`from_asset_id`, `to_asset_id`, `relation`),
	FOREIGN KEY (`from_asset_id`) REFERENCES `assets`(`id`) ON UPDATE no action ON DELETE cascade,
	FOREIGN KEY (`to_asset_id`) REFERENCES `assets`(`id`) ON UPDATE no action ON DELETE cascade
);
--> statement-breakpoint
CREATE INDEX `asset_links_to` ON `asset_links` (`to_asset_id`);--> statement-breakpoint
CREATE TABLE `asset_projects` (
	`asset_id` integer NOT NULL,
	`project_id` integer NOT NULL,
	PRIMARY KEY(`asset_id`, `project_id`),
	FOREIGN KEY (`asset_id`) REFERENCES `assets`(`id`) ON UPDATE no action ON DELETE cascade,
	FOREIGN KEY (`project_id`) REFERENCES `projects`(`id`) ON UPDATE no action ON DELETE cascade
);
--> statement-breakpoint
CREATE INDEX `asset_projects_project` ON `asset_projects` (`project_id`);--> statement-breakpoint
CREATE TABLE `asset_sources` (
	`asset_id` integer NOT NULL,
	`source` text NOT NULL,
	`first_completed_at` integer NOT NULL,
	PRIMARY KEY(`asset_id`, `source`),
	FOREIGN KEY (`asset_id`) REFERENCES `assets`(`id`) ON UPDATE no action ON DELETE cascade
);
--> statement-breakpoint
CREATE TABLE `assets` (
	`id` integer PRIMARY KEY AUTOINCREMENT NOT NULL,
	`type` text NOT NULL,
	`name` text NOT NULL,
	`created_at` integer DEFAULT (unixepoch()) NOT NULL
);
--> statement-breakpoint
CREATE TABLE `domain_icons` (
	`asset_id` integer PRIMARY KEY NOT NULL,
	`content_type` text NOT NULL,
	`data` blob NOT NULL,
	`hash` text NOT NULL,
	FOREIGN KEY (`asset_id`) REFERENCES `assets`(`id`) ON UPDATE no action ON DELETE cascade
);
--> statement-breakpoint
CREATE TABLE `domains` (
	`asset_id` integer PRIMARY KEY NOT NULL,
	`hostname` text NOT NULL,
	`verification_token` text NOT NULL,
	`verified_at` integer,
	`last_checked_at` integer,
	`last_error` text,
	FOREIGN KEY (`asset_id`) REFERENCES `assets`(`id`) ON UPDATE no action ON DELETE cascade
);
--> statement-breakpoint
CREATE UNIQUE INDEX `domains_hostname_unique` ON `domains` (`hostname`);--> statement-breakpoint
CREATE TABLE `explanations` (
	`key` text PRIMARY KEY NOT NULL,
	`advisory` text NOT NULL,
	`explanation` text,
	`created_at` integer DEFAULT (unixepoch()) NOT NULL
);
--> statement-breakpoint
CREATE TABLE `findings` (
	`id` integer PRIMARY KEY AUTOINCREMENT NOT NULL,
	`asset_id` integer NOT NULL,
	`attributed_asset_id` integer,
	`attribution` text,
	`fingerprint` text NOT NULL,
	`issue_key` text NOT NULL,
	`kind` text NOT NULL,
	`tool` text NOT NULL,
	`rule_id` text NOT NULL,
	`title` text NOT NULL,
	`severity` text NOT NULL,
	`file` text,
	`line` integer,
	`vulnerability_id` text,
	`details` text NOT NULL,
	`status` text DEFAULT 'open' NOT NULL,
	`ignored_reason` text,
	`justification` text,
	`ignored_at` integer,
	`keep_open` integer DEFAULT false NOT NULL,
	`ignored_until` integer,
	`ignore_rule_id` integer,
	`auto_ignored` integer DEFAULT false NOT NULL,
	`first_seen_run_id` integer,
	`last_seen_run_id` integer,
	`first_seen_at` integer NOT NULL,
	`last_seen_at` integer NOT NULL,
	`fixed_at` integer,
	`marked_fixed_at` integer,
	`fixed_note` text,
	`reopened_at` integer,
	FOREIGN KEY (`asset_id`) REFERENCES `assets`(`id`) ON UPDATE no action ON DELETE cascade,
	FOREIGN KEY (`attributed_asset_id`) REFERENCES `assets`(`id`) ON UPDATE no action ON DELETE set null,
	FOREIGN KEY (`ignore_rule_id`) REFERENCES `ignore_rules`(`id`) ON UPDATE no action ON DELETE set null
);
--> statement-breakpoint
CREATE UNIQUE INDEX `findings_asset_fingerprint` ON `findings` (`asset_id`,`fingerprint`);--> statement-breakpoint
CREATE INDEX `findings_status_asset` ON `findings` (`status`,`asset_id`);--> statement-breakpoint
CREATE INDEX `findings_attributed_asset` ON `findings` (`attributed_asset_id`);--> statement-breakpoint
CREATE TABLE `github_app` (
	`id` integer PRIMARY KEY NOT NULL,
	`slug` text NOT NULL,
	`name` text NOT NULL,
	`html_url` text NOT NULL,
	`owner_login` text NOT NULL,
	`client_id` text NOT NULL,
	`client_secret` text NOT NULL,
	`webhook_secret` text,
	`private_key` text NOT NULL,
	`created_at` integer DEFAULT (unixepoch()) NOT NULL
);
--> statement-breakpoint
CREATE TABLE `hosts` (
	`asset_id` integer PRIMARY KEY NOT NULL,
	`key_hash` text NOT NULL,
	`last_report_at` integer,
	`agent_version` text,
	`facts` text,
	`maintenance` text,
	FOREIGN KEY (`asset_id`) REFERENCES `assets`(`id`) ON UPDATE no action ON DELETE cascade
);
--> statement-breakpoint
CREATE UNIQUE INDEX `hosts_key_hash_unique` ON `hosts` (`key_hash`);--> statement-breakpoint
CREATE TABLE `ignore_rules` (
	`id` integer PRIMARY KEY AUTOINCREMENT NOT NULL,
	`asset_id` integer NOT NULL,
	`match` text NOT NULL,
	`reason` text NOT NULL,
	`until` integer,
	`created_at` integer DEFAULT (unixepoch()) NOT NULL,
	FOREIGN KEY (`asset_id`) REFERENCES `assets`(`id`) ON UPDATE no action ON DELETE cascade
);
--> statement-breakpoint
CREATE UNIQUE INDEX `ignore_rules_asset_match` ON `ignore_rules` (`asset_id`,`match`);--> statement-breakpoint
CREATE TABLE `installations` (
	`id` integer PRIMARY KEY NOT NULL,
	`account_login` text NOT NULL,
	`account_type` text NOT NULL,
	`repository_selection` text NOT NULL,
	`suspended` integer DEFAULT false NOT NULL,
	`created_at` integer DEFAULT (unixepoch()) NOT NULL
);
--> statement-breakpoint
CREATE TABLE `package_licenses` (
	`ecosystem` text NOT NULL,
	`name` text NOT NULL,
	`version` text NOT NULL,
	`licenses` text NOT NULL,
	`checked_at` integer NOT NULL,
	PRIMARY KEY(`ecosystem`, `name`, `version`)
);
--> statement-breakpoint
CREATE TABLE `packages` (
	`id` integer PRIMARY KEY AUTOINCREMENT NOT NULL,
	`asset_id` integer NOT NULL,
	`type` text NOT NULL,
	`target` text NOT NULL,
	`name` text NOT NULL,
	`version` text NOT NULL,
	`direct` integer NOT NULL,
	`dev` integer DEFAULT false NOT NULL,
	`via` text,
	`used_in` text,
	`purl` text,
	`licenses` text,
	FOREIGN KEY (`asset_id`) REFERENCES `assets`(`id`) ON UPDATE no action ON DELETE cascade
);
--> statement-breakpoint
CREATE INDEX `packages_asset` ON `packages` (`asset_id`);--> statement-breakpoint
CREATE TABLE `pentests` (
	`id` integer PRIMARY KEY AUTOINCREMENT NOT NULL,
	`asset_id` integer NOT NULL,
	`hostname` text NOT NULL,
	`status` text DEFAULT 'queued' NOT NULL,
	`error` text,
	`started_by` text NOT NULL,
	`created_at` integer DEFAULT (unixepoch()) NOT NULL,
	`started_at` integer,
	`finished_at` integer,
	`percent` integer DEFAULT 0 NOT NULL,
	`requests` integer DEFAULT 0 NOT NULL,
	`templates` integer,
	`templates_version` text,
	`results` text,
	FOREIGN KEY (`asset_id`) REFERENCES `assets`(`id`) ON UPDATE no action ON DELETE cascade
);
--> statement-breakpoint
CREATE INDEX `pentests_asset` ON `pentests` (`asset_id`);--> statement-breakpoint
CREATE TABLE `projects` (
	`id` integer PRIMARY KEY AUTOINCREMENT NOT NULL,
	`name` text NOT NULL,
	`license_use` text DEFAULT 'distribution' NOT NULL,
	`licenses_allowed` text DEFAULT '[]' NOT NULL,
	`licenses_denied` text DEFAULT '[]' NOT NULL,
	`created_at` integer DEFAULT (unixepoch()) NOT NULL
);
--> statement-breakpoint
CREATE UNIQUE INDEX `projects_name_unique` ON `projects` (`name`);--> statement-breakpoint
CREATE TABLE `pull_request_reviews` (
	`id` integer PRIMARY KEY AUTOINCREMENT NOT NULL,
	`repository_id` integer NOT NULL,
	`number` integer NOT NULL,
	`comment_id` integer,
	`head_sha` text NOT NULL,
	`run_id` integer NOT NULL,
	`new_count` integer NOT NULL,
	`fixed_count` integer NOT NULL,
	`updated_at` integer NOT NULL,
	FOREIGN KEY (`repository_id`) REFERENCES `repositories`(`id`) ON UPDATE no action ON DELETE cascade
);
--> statement-breakpoint
CREATE UNIQUE INDEX `pull_request_reviews_repository_number` ON `pull_request_reviews` (`repository_id`,`number`);--> statement-breakpoint
CREATE TABLE `releases` (
	`id` integer PRIMARY KEY NOT NULL,
	`asset_id` integer NOT NULL,
	`tag` text NOT NULL,
	`published_at` integer NOT NULL,
	`status` text NOT NULL,
	`note` text,
	`commit` text,
	`requested_at` integer,
	`sbom` text,
	FOREIGN KEY (`asset_id`) REFERENCES `assets`(`id`) ON UPDATE no action ON DELETE cascade
);
--> statement-breakpoint
CREATE INDEX `releases_asset` ON `releases` (`asset_id`);--> statement-breakpoint
CREATE TABLE `repositories` (
	`id` integer PRIMARY KEY NOT NULL,
	`asset_id` integer NOT NULL,
	`installation_id` integer NOT NULL,
	`full_name` text NOT NULL,
	`default_branch` text NOT NULL,
	`private` integer NOT NULL,
	`archived` integer NOT NULL,
	`setup_status` text DEFAULT 'pending' NOT NULL,
	`setup_pr_number` integer,
	`setup_pr_url` text,
	`setup_error` text,
	`setup_pr_workflow_hash` text,
	`workflow_hash` text,
	`active` integer DEFAULT false NOT NULL,
	`releases_since` integer,
	`created_at` integer DEFAULT (unixepoch()) NOT NULL,
	FOREIGN KEY (`asset_id`) REFERENCES `assets`(`id`) ON UPDATE no action ON DELETE cascade,
	FOREIGN KEY (`installation_id`) REFERENCES `installations`(`id`) ON UPDATE no action ON DELETE cascade
);
--> statement-breakpoint
CREATE UNIQUE INDEX `repositories_asset_id_unique` ON `repositories` (`asset_id`);--> statement-breakpoint
CREATE TABLE `scan_runs` (
	`id` integer PRIMARY KEY NOT NULL,
	`asset_id` integer NOT NULL,
	`event` text NOT NULL,
	`branch` text,
	`head_sha` text NOT NULL,
	`html_url` text NOT NULL,
	`status` text NOT NULL,
	`attempt` integer DEFAULT 1 NOT NULL,
	`note` text,
	`finding_count` integer,
	`completed_at` integer NOT NULL,
	`created_at` integer DEFAULT (unixepoch()) NOT NULL,
	FOREIGN KEY (`asset_id`) REFERENCES `assets`(`id`) ON UPDATE no action ON DELETE cascade
);
--> statement-breakpoint
CREATE INDEX `scan_runs_asset` ON `scan_runs` (`asset_id`);--> statement-breakpoint
CREATE TABLE `sessions` (
	`id` text PRIMARY KEY NOT NULL,
	`user_id` integer NOT NULL,
	`expires_at` integer NOT NULL,
	FOREIGN KEY (`user_id`) REFERENCES `users`(`id`) ON UPDATE no action ON DELETE cascade
);
--> statement-breakpoint
CREATE TABLE `settings` (
	`key` text PRIMARY KEY NOT NULL,
	`value` text NOT NULL
);
--> statement-breakpoint
CREATE TABLE `users` (
	`id` integer PRIMARY KEY AUTOINCREMENT NOT NULL,
	`email` text NOT NULL,
	`password_hash` text NOT NULL,
	`created_at` integer DEFAULT (unixepoch()) NOT NULL
);
--> statement-breakpoint
CREATE UNIQUE INDEX `users_email_unique` ON `users` (`email`);--> statement-breakpoint
CREATE TABLE `vulnerability_intel` (
	`id` text PRIMARY KEY NOT NULL,
	`epss` real,
	`epss_percentile` real,
	`known_exploited` integer DEFAULT false NOT NULL,
	`updated_at` integer NOT NULL
);--> statement-breakpoint
-- Written by hand: drizzle does not know triggers. Deleting a repository deletes its asset, and with it everything found on it.
CREATE TRIGGER `repositories_delete_asset` AFTER DELETE ON `repositories` BEGIN DELETE FROM `assets` WHERE `id` = OLD.`asset_id`; END;
